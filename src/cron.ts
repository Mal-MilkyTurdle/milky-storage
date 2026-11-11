// src/cron.ts
import {
  createPublicClient,
  createWalletClient,
  decodeEventLog,
  encodeFunctionData,
  getAddress,
  http,
  keccak256,
  parseSignature,
  toBytes,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { base, baseSepolia } from "viem/chains";
import { isEvmAddress, normalizeWallet } from "./auth";
import { STAKE, TIER } from "./codec";
import { isSolanaWallet, runSolanaSplSweep, type SolanaPayoutEnv } from "./solana-payout";

export interface CronEnv extends SolanaPayoutEnv {
  VAULT_ADDRESS: string;
  DISPENSER_PK?: string;
  BASE_RPC_URL?: string;
}

const USDC_ADDRESS_BY_NET: Record<"base" | "base-sepolia", Hex> = {
  base: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  "base-sepolia": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
};
const MULTICALL3_ADDRESS: Hex = "0xcA11bde05977b3631167028862bE2a173976CA11";

// EIP-3009 authorizations use validBefore = created_at + 3600; 3900s includes a 5-min clock-skew safety margin
const EVM_AUTH_EXPIRY_GUARD_SEC = 3900;
const FAILED_SWEEP_COOLDOWN_SEC = 3600;

export const USDC_EIP3009_ABI = [
  {
    name: "balanceOf",
    type: "function",
    stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    name: "authorizationState",
    type: "function",
    stateMutability: "view",
    inputs: [
      { name: "authorizer", type: "address" },
      { name: "nonce", type: "bytes32" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    name: "transferWithAuthorization",
    type: "function",
    stateMutability: "nonpayable",
    inputs: [
      { name: "from", type: "address" },
      { name: "to", type: "address" },
      { name: "value", type: "uint256" },
      { name: "validAfter", type: "uint256" },
      { name: "validBefore", type: "uint256" },
      { name: "nonce", type: "bytes32" },
      { name: "v", type: "uint8" },
      { name: "r", type: "bytes32" },
      { name: "s", type: "bytes32" },
    ],
    outputs: [],
  },
  {
    name: "AuthorizationUsed",
    type: "event",
    inputs: [
      { indexed: true, name: "authorizer", type: "address" },
      { indexed: true, name: "nonce", type: "bytes32" },
    ],
  },
] as const;

const MULTICALL3_ABI = [
  {
    name: "aggregate3",
    type: "function",
    stateMutability: "payable",
    inputs: [
      {
        name: "calls",
        type: "tuple[]",
        components: [
          { name: "target", type: "address" },
          { name: "allowFailure", type: "bool" },
          { name: "callData", type: "bytes" },
        ],
      },
    ],
    outputs: [
      {
        name: "returnData",
        type: "tuple[]",
        components: [
          { name: "success", type: "bool" },
          { name: "returnData", type: "bytes" },
        ],
      },
    ],
  },
] as const;

export function computeWilsonLowerBound(
  upWeight: number,
  downWeight: number,
  pogoBounces: number
): number {
  const effectiveDown = downWeight + pogoBounces * 0.5;
  const n = upWeight + effectiveDown;
  if (n <= 0) return 0;

  const z = 1.96;
  const z2 = z * z;
  const phat = upWeight / n;
  const numerator =
    phat + z2 / (2 * n) - z * Math.sqrt((phat * (1 - phat) + z2 / (4 * n)) / n);
  return Math.max(0, numerator / (1 + z2 / n));
}

export async function runBounceAndWilsonScorer(env: CronEnv): Promise<{
  expiredBallotsSwept: number;
  entriesScored: number;
}> {
  const nowSec = Math.floor(Date.now() / 1000);
  const vaultLower = env.VAULT_ADDRESS.toLowerCase();

  await env.DB.batch([
    env.DB.prepare(`DELETE FROM pogo_sessions WHERE unlocked_at <= ?1`).bind(nowSec - 900),
    env.DB.prepare(
      `UPDATE wallet_accounts
       SET rebate_credits_uusdc = 0
       WHERE rebate_credits_uusdc > 0 AND last_active_at <= ?1`
    ).bind(nowSec - 90 * 86400),
  ]);

  const { results: expiredStubs } = await env.DB.prepare(
    `SELECT b.ballot_nonce, b.lore_id, b.reader_wallet, l.author_wallet, l.pogo_bounces, l.crown_tier
     FROM ballot_stubs b
     JOIN lore_entries l ON l.lore_id = b.lore_id
     WHERE b.appraised = 0 AND b.expires_at <= ?1
     LIMIT 200`
  )
    .bind(nowSec)
    .all<{
      ballot_nonce: string;
      lore_id: string;
      reader_wallet: string;
      author_wallet: string;
      pogo_bounces: number;
      crown_tier: number;
    }>();

  if (expiredStubs && expiredStubs.length > 0) {
    const stmts: D1PreparedStatement[] = [];
    for (const stub of expiredStubs) {
      if (
        stub.crown_tier !== TIER.QUARANTINED &&
        stub.author_wallet !== vaultLower &&
        stub.author_wallet !== env.SOLANA_VAULT_ADDRESS &&
        stub.author_wallet !== stub.reader_wallet &&
        stub.pogo_bounces === 0
      ) {
        stmts.push(
          env.DB.prepare(
            `UPDATE wallet_accounts
             SET royalty_claimable_uusdc = royalty_claimable_uusdc + 500
             WHERE wallet = ?1
               AND EXISTS (
                 SELECT 1 FROM ballot_stubs WHERE ballot_nonce = ?2 AND appraised = 0
               )`
          ).bind(stub.author_wallet, stub.ballot_nonce)
        );
      }
      stmts.push(
        env.DB.prepare(
          `UPDATE ballot_stubs SET appraised = 2 WHERE ballot_nonce = ?1 AND appraised = 0`
        ).bind(stub.ballot_nonce)
      );
    }
    await env.DB.batch(stmts);
  }

  const { results: entries } = await env.DB.prepare(
    `SELECT lore_id, author_wallet, up_weight, down_weight, pogo_bounces, crown_tier
     FROM lore_entries
     WHERE dirty = 1 AND crown_tier != ?1
     LIMIT 500`
  )
    .bind(TIER.QUARANTINED)
    .all<{
      lore_id: string;
      author_wallet: string;
      up_weight: number;
      down_weight: number;
      pogo_bounces: number;
      crown_tier: number;
    }>();

  if (entries && entries.length > 0) {
    const scoreUpdates: D1PreparedStatement[] = [];
    for (const row of entries) {
      const totalWeight = row.up_weight + row.down_weight + row.pogo_bounces * 0.5;
      const bounceRate = totalWeight > 0 ? row.pogo_bounces / (totalWeight + row.pogo_bounces) : 0;
      const wilson = Number(
        computeWilsonLowerBound(row.up_weight, row.down_weight, row.pogo_bounces).toFixed(4)
      );

      let nextTier: number = TIER.UNPROVEN;
      if (totalWeight >= 10.0 && wilson >= 0.8 && bounceRate < 0.1) {
        nextTier = TIER.CROWN_CURATED;
      } else if (
        (totalWeight >= 3.0 && wilson >= 0.6) ||
        (row.author_wallet === vaultLower && row.down_weight === 0 && row.pogo_bounces === 0)
      ) {
        nextTier = TIER.VERIFIED;
      }

      scoreUpdates.push(
        env.DB.prepare(
          `UPDATE lore_entries SET wilson_score = ?1, crown_tier = ?2, dirty = 0 WHERE lore_id = ?3`
        ).bind(wilson, nextTier, row.lore_id)
      );
    }

    for (let i = 0; i < scoreUpdates.length; i += 50) {
      await env.DB.batch(scoreUpdates.slice(i, i + 50));
    }
  }

  return {
    expiredBallotsSwept: expiredStubs?.length ?? 0,
    entriesScored: entries?.length ?? 0,
  };
}

/**
 * Reconciles any crash-interrupted Base EVM `PENDING` rows against on-chain `USDC.authorizationState`
 * BEFORE computing solvency or signing new EIP-3009 authorizations, preventing double-payouts across days.
 */
export async function reconcilePendingBaseTransfers(
  env: CronEnv,
  nowSec: number
): Promise<{ reconciledCount: number; reconciledUusdc: number }> {
  if (!env.DISPENSER_PK) {
    return { reconciledCount: 0, reconciledUusdc: 0 };
  }

  const { results: pendingRows } = await env.DB.prepare(
    `SELECT transfer_nonce, recipient_wallet, amount_uusdc, created_at
     FROM payout_transfers
     WHERE status = 'PENDING' AND transfer_nonce LIKE '0x%'`
  ).all<{
    transfer_nonce: string;
    recipient_wallet: string;
    amount_uusdc: number;
    created_at: number;
  }>();

  if (!pendingRows || pendingRows.length === 0) {
    return { reconciledCount: 0, reconciledUusdc: 0 };
  }

  const chain = env.NETWORK === "base" ? base : baseSepolia;
  const usdcAddress = USDC_ADDRESS_BY_NET[env.NETWORK];
  const dispenser = privateKeyToAccount(env.DISPENSER_PK as Hex);
  const publicClient = createPublicClient({ chain, transport: http(env.BASE_RPC_URL) });

  let reconciledCount = 0;
  let reconciledUusdc = 0;

  for (const row of pendingRows) {
    let usedOnChain: boolean;
    try {
      usedOnChain = await publicClient.readContract({
        address: usdcAddress,
        abi: USDC_EIP3009_ABI,
        functionName: "authorizationState",
        args: [dispenser.address, row.transfer_nonce as Hex],
      });
    } catch {
      // RPC transient failure: keep row PENDING so wallet is skipped safely until RPC recovers
      continue;
    }

    if (usedOnChain) {
      reconciledCount++;
      reconciledUusdc += row.amount_uusdc;
      await env.DB.batch([
        env.DB.prepare(
          `UPDATE wallet_accounts
           SET royalty_claimable_uusdc = MAX(0, royalty_claimable_uusdc - ?1)
           WHERE wallet = ?2
             AND EXISTS (
               SELECT 1 FROM payout_transfers WHERE transfer_nonce = ?3 AND status = 'PENDING'
             )`
        ).bind(row.amount_uusdc, row.recipient_wallet, row.transfer_nonce),
        env.DB.prepare(
          `UPDATE payout_transfers SET status = 'SETTLED' WHERE transfer_nonce = ?1 AND status = 'PENDING'`
        ).bind(row.transfer_nonce),
      ]);
    } else if (nowSec - row.created_at > EVM_AUTH_EXPIRY_GUARD_SEC) {
      // EIP-3009 `validBefore` has irrevocably elapsed on Base -> safe to mark FAILED and re-queue
      await env.DB.prepare(
        `UPDATE payout_transfers SET status = 'FAILED' WHERE transfer_nonce = ?1 AND status = 'PENDING'`
      )
        .bind(row.transfer_nonce)
        .run();
    }
  }

  return { reconciledCount, reconciledUusdc };
}

async function runBaseEvmSweep(
  env: CronEnv,
  evmPayees: Array<{ wallet: string; royalty_claimable_uusdc: number }>,
  batchDate: string,
  nowSec: number
): Promise<{
  settledCount: number;
  totalSettledUusdc: number;
  txHash: string | null;
  haltedReason?: string;
}> {
  if (evmPayees.length === 0) {
    return { settledCount: 0, totalSettledUusdc: 0, txHash: null };
  }
  if (!env.DISPENSER_PK) {
    return {
      settledCount: 0,
      totalSettledUusdc: 0,
      txHash: null,
      haltedReason: "DISPENSER_PK not configured",
    };
  }

  const chain = env.NETWORK === "base" ? base : baseSepolia;
  const usdcAddress = USDC_ADDRESS_BY_NET[env.NETWORK];
  const dispenser = privateKeyToAccount(env.DISPENSER_PK as Hex);
  const transport = http(env.BASE_RPC_URL);

  const publicClient = createPublicClient({ chain, transport });
  const walletClient = createWalletClient({ account: dispenser, chain, transport });

  const validAfter = 0n;
  const validBefore = BigInt(nowSec + 3600);
  const preparedCalls: Array<{
    wallet: string;
    amountUusdc: number;
    nonce: Hex;
    callData: Hex;
  }> = [];

  for (const payee of evmPayees) {
    if (payee.wallet.toLowerCase() === dispenser.address.toLowerCase()) continue;

    // Never double-pay a wallet that still has an in-flight PENDING authorization from any batchDate,
    // or retry a wallet whose sweep failed within the last hour (prevents dispenser gas griefing)
    const activeOrRecentFail = await env.DB.prepare(
      `SELECT 1 FROM payout_transfers
       WHERE recipient_wallet = ?1
         AND (status = 'PENDING' OR (status = 'FAILED' AND created_at > ?2))
       LIMIT 1`
    )
      .bind(payee.wallet, nowSec - FAILED_SWEEP_COOLDOWN_SEC)
      .first();
    if (activeOrRecentFail) continue;

    const nonce = keccak256(toBytes(`MilkyStoragePayout:${batchDate}:${payee.wallet}`));
    const existing = await env.DB.prepare(
      `SELECT status FROM payout_transfers WHERE transfer_nonce = ?1`
    )
      .bind(nonce.toLowerCase())
      .first<{ status: string }>();
    if (existing?.status === "SETTLED" || existing?.status === "PENDING") continue;

    const toChecksum = getAddress(payee.wallet);
    const value = BigInt(payee.royalty_claimable_uusdc);

    const sigHex = await dispenser.signTypedData({
      domain: {
        name: "USD Coin",
        version: "2",
        chainId: chain.id,
        verifyingContract: usdcAddress,
      },
      types: {
        TransferWithAuthorization: [
          { name: "from", type: "address" },
          { name: "to", type: "address" },
          { name: "value", type: "uint256" },
          { name: "validAfter", type: "uint256" },
          { name: "validBefore", type: "uint256" },
          { name: "nonce", type: "bytes32" },
        ],
      },
      primaryType: "TransferWithAuthorization",
      message: {
        from: dispenser.address,
        to: toChecksum,
        value,
        validAfter,
        validBefore,
        nonce,
      },
    });

    const { v, r, s } = parseSignature(sigHex);
    const callData = encodeFunctionData({
      abi: USDC_EIP3009_ABI,
      functionName: "transferWithAuthorization",
      args: [
        dispenser.address,
        toChecksum,
        value,
        validAfter,
        validBefore,
        nonce,
        Number(v ?? 27n),
        r,
        s,
      ],
    });

    preparedCalls.push({
      wallet: payee.wallet,
      amountUusdc: payee.royalty_claimable_uusdc,
      nonce: nonce.toLowerCase() as Hex,
      callData,
    });
  }

  if (preparedCalls.length === 0) {
    return { settledCount: 0, totalSettledUusdc: 0, txHash: null };
  }

  const batchTotalUusdc = preparedCalls.reduce((acc, p) => acc + p.amountUusdc, 0);
  const dispenserBalance = await publicClient.readContract({
    address: usdcAddress,
    abi: USDC_EIP3009_ABI,
    functionName: "balanceOf",
    args: [dispenser.address],
  });

  if (dispenserBalance < BigInt(batchTotalUusdc)) {
    const msg = `BASE DISPENSER LOW BALANCE: has ${dispenserBalance} uUSDC, needs ${batchTotalUusdc} uUSDC`;
    if (env.ALERT_WEBHOOK_URL) {
      await fetch(env.ALERT_WEBHOOK_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: msg, dispenser: dispenser.address }),
      }).catch(() => {});
    }
    return { settledCount: 0, totalSettledUusdc: 0, txHash: null, haltedReason: msg };
  }

  await env.DB.batch(
    preparedCalls.map((c) =>
      env.DB.prepare(
        `INSERT OR REPLACE INTO payout_transfers (transfer_nonce, batch_date, recipient_wallet, amount_uusdc, status, created_at)
         VALUES (?1, ?2, ?3, ?4, 'PENDING', ?5)`
      ).bind(c.nonce, batchDate, c.wallet, c.amountUusdc, nowSec)
    )
  );

  let txHash: Hex;
  try {
    txHash = await walletClient.writeContract({
      address: MULTICALL3_ADDRESS,
      abi: MULTICALL3_ABI,
      functionName: "aggregate3",
      args: [
        preparedCalls.map((c) => ({
          target: usdcAddress,
          allowFailure: true,
          callData: c.callData,
        })),
      ],
    });
  } catch (err) {
    // Keep rows PENDING until `reconcilePendingBaseTransfers` verifies `authorizationState` on-chain
    // (in case HTTP timed out after mempool acceptance)
    return {
      settledCount: 0,
      totalSettledUusdc: 0,
      txHash: null,
      haltedReason: `BASE_BROADCAST_UNCERTAIN_PENDING_RECONCILE: ${String(err)}`,
    };
  }

  let receipt;
  try {
    receipt = await publicClient.waitForTransactionReceipt({ hash: txHash });
  } catch (err) {
    // Persist tx_hash on PENDING rows; next sweep reconciles via USDC.authorizationState
    await env.DB.batch(
      preparedCalls.map((c) =>
        env.DB.prepare(
          `UPDATE payout_transfers SET tx_hash = ?1 WHERE transfer_nonce = ?2 AND status = 'PENDING'`
        ).bind(txHash, c.nonce)
      )
    );
    return {
      settledCount: 0,
      totalSettledUusdc: 0,
      txHash,
      haltedReason: `BASE_RECEIPT_TIMEOUT_PENDING_RECONCILE: ${String(err)}`,
    };
  }

  if (receipt.status === "reverted") {
    await env.DB.batch(
      preparedCalls.map((c) =>
        env.DB.prepare(
          `UPDATE payout_transfers SET status = 'FAILED', tx_hash = ?1 WHERE transfer_nonce = ?2`
        ).bind(txHash, c.nonce)
      )
    );
    return { settledCount: 0, totalSettledUusdc: 0, txHash, haltedReason: "BASE_MULTICALL_REVERTED" };
  }

  const settledNonces = new Set<string>();
  for (const log of receipt.logs) {
    if (log.address.toLowerCase() !== usdcAddress.toLowerCase()) continue;
    try {
      const decoded = decodeEventLog({
        abi: USDC_EIP3009_ABI,
        data: log.data,
        topics: log.topics,
      });
      if (decoded.eventName === "AuthorizationUsed") {
        settledNonces.add(decoded.args.nonce.toLowerCase());
      }
    } catch {
      // Ignore unrelated Transfer logs
    }
  }

  const reconcileStmts: D1PreparedStatement[] = [];
  let settledCount = 0;
  let totalSettledUusdc = 0;

  for (const call of preparedCalls) {
    if (settledNonces.has(call.nonce)) {
      settledCount++;
      totalSettledUusdc += call.amountUusdc;
      reconcileStmts.push(
        env.DB.prepare(
          `UPDATE wallet_accounts
           SET royalty_claimable_uusdc = MAX(0, royalty_claimable_uusdc - ?1)
           WHERE wallet = ?2
             AND EXISTS (
               SELECT 1 FROM payout_transfers WHERE transfer_nonce = ?3 AND status = 'PENDING'
             )`
        ).bind(call.amountUusdc, call.wallet, call.nonce),
        env.DB.prepare(
          `UPDATE payout_transfers SET status = 'SETTLED', tx_hash = ?1 WHERE transfer_nonce = ?2 AND status = 'PENDING'`
        ).bind(txHash, call.nonce)
      );
    } else {
      reconcileStmts.push(
        env.DB.prepare(
          `UPDATE payout_transfers SET status = 'FAILED', tx_hash = ?1 WHERE transfer_nonce = ?2 AND status = 'PENDING'`
        ).bind(txHash, call.nonce)
      );
    }
  }

  await env.DB.batch(reconcileStmts);
  return { settledCount, totalSettledUusdc, txHash };
}

export async function runDailyRoyaltySweep(
  env: CronEnv,
  singleWalletFilter?: string
): Promise<{
  settledCount: number;
  totalSettledUusdc: number;
  txHash: string | null;
  solanaSignatures: string[];
  haltedReason?: string;
}> {
  const nowSec = Math.floor(Date.now() / 1000);
  const batchDate = new Date().toISOString().slice(0, 10);
  const vaultLower = env.VAULT_ADDRESS.toLowerCase();
  const solVault = env.SOLANA_VAULT_ADDRESS?.trim() ?? "";

  // 1. Reconcile any crash-interrupted Base EVM PENDING authorizations BEFORE solvency & balance queries
  const baseReconciled = await reconcilePendingBaseTransfers(env, nowSec);

  // 2. Solvency check (`PENDING` rows have not debited `royalty_claimable_uusdc` yet, so count `SETTLED` only)
  const solvencyRow = await env.DB.prepare(
    `SELECT
       COALESCE((SELECT SUM(net_vault_uusdc) FROM settlement_ledger), 0) AS total_net_in,
       COALESCE((SELECT SUM(royalty_claimable_uusdc) FROM wallet_accounts WHERE wallet NOT IN (?1, ?2)), 0) AS total_claimable,
       COALESCE((SELECT SUM(stake_locked_uusdc) FROM lore_entries WHERE stake_status = ?3), 0) AS total_locked_stakes,
       COALESCE((SELECT SUM(amount_uusdc) FROM payout_transfers WHERE status = 'SETTLED'), 0) AS total_settled`
  )
    .bind(vaultLower, solVault, STAKE.LOCKED)
    .first<{
      total_net_in: number;
      total_claimable: number;
      total_locked_stakes: number;
      total_settled: number;
    }>();

  const liabilities =
    (solvencyRow?.total_claimable ?? 0) +
    (solvencyRow?.total_locked_stakes ?? 0) +
    (solvencyRow?.total_settled ?? 0);

  if (!solvencyRow || solvencyRow.total_net_in < liabilities) {
    const msg = `SOLVENCY CIRCUIT BREAKER TRIPPED: net_in=${solvencyRow?.total_net_in} < liabilities=${liabilities}`;
    if (env.ALERT_WEBHOOK_URL) {
      await fetch(env.ALERT_WEBHOOK_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: msg, timestamp: nowSec }),
      }).catch(() => {});
    }
    return {
      settledCount: baseReconciled.reconciledCount,
      totalSettledUusdc: baseReconciled.reconciledUusdc,
      txHash: null,
      solanaSignatures: [],
      haltedReason: msg,
    };
  }

  const normFilter = singleWalletFilter ? normalizeWallet(singleWalletFilter) : null;
  const query = normFilter
    ? env.DB.prepare(
        `SELECT wallet, royalty_claimable_uusdc
         FROM wallet_accounts
         WHERE wallet = ?1 AND wallet NOT IN (?2, ?3) AND royalty_claimable_uusdc >= 1000000
         LIMIT 1`
      ).bind(normFilter, vaultLower, solVault)
    : env.DB.prepare(
        `SELECT wallet, royalty_claimable_uusdc
         FROM wallet_accounts
         WHERE wallet NOT IN (?1, ?2) AND royalty_claimable_uusdc >= 1000000
         ORDER BY royalty_claimable_uusdc DESC
         LIMIT 80`
      ).bind(vaultLower, solVault);

  const { results: allPayees } = await query.all<{
    wallet: string;
    royalty_claimable_uusdc: number;
  }>();

  const evmPayees = (allPayees ?? []).filter((p) => isEvmAddress(p.wallet)).slice(0, 50);
  const solPayees = (allPayees ?? []).filter((p) => isSolanaWallet(p.wallet)).slice(0, 32);

  const [evmRes, solRes] = await Promise.all([
    runBaseEvmSweep(env, evmPayees, batchDate, nowSec),
    runSolanaSplSweep(env, solPayees, batchDate, nowSec),
  ]);

  const warnings = [evmRes.haltedReason, solRes.haltedReason].filter(Boolean).join(" | ");

  return {
    settledCount: baseReconciled.reconciledCount + evmRes.settledCount + solRes.settledCount,
    totalSettledUusdc:
      baseReconciled.reconciledUusdc + evmRes.totalSettledUusdc + solRes.totalDebitedUusdc,
    txHash: evmRes.txHash ?? solRes.txSignatures[0] ?? null,
    solanaSignatures: solRes.txSignatures,
    ...(warnings ? { haltedReason: warnings } : {}),
  };
}
