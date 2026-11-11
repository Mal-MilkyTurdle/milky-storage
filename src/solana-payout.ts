// src/solana-payout.ts
import {
  address,
  appendTransactionMessageInstructions,
  createKeyPairSignerFromBytes,
  createKeyPairSignerFromPrivateKeyBytes,
  createSolanaRpc,
  createTransactionMessage,
  getBase58Encoder,
  getBase64EncodedWireTransaction,
  getSignatureFromTransaction,
  isAddress,
  pipe,
  setTransactionMessageFeePayerSigner,
  setTransactionMessageLifetimeUsingBlockhash,
  signTransactionMessageWithSigners,
  type Address,
  type Instruction,
  type KeyPairSigner,
  type Signature,
} from "@solana/kit";
import {
  findAssociatedTokenPda,
  getCreateAssociatedTokenIdempotentInstruction,
  getTransferCheckedInstruction,
  TOKEN_PROGRAM_ADDRESS,
} from "@solana-program/token";

export interface SolanaPayoutEnv {
  DB: D1Database;
  NETWORK: "base" | "base-sepolia";
  SOLANA_DISPENSER_KEY?: string;
  SOLANA_VAULT_ADDRESS?: string;
  SOLANA_RPC_URL?: string;
  ALERT_WEBHOOK_URL?: string;
}

export interface SolanaSweepSummary {
  reconciledCount: number;
  settledCount: number;
  totalDebitedUusdc: number;
  txSignatures: string[];
  haltedReason?: string;
}

const SOLANA_USDC_MINT: Record<"base" | "base-sepolia", Address> = {
  base: address("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"),
  "base-sepolia": address("4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"),
};

const DEFAULT_SOLANA_RPC: Record<"base" | "base-sepolia", string> = {
  base: "https://api.mainnet-beta.solana.com",
  "base-sepolia": "https://api.devnet.solana.com",
};

const COMPUTE_BUDGET_PROGRAM = address("ComputeBudget111111111111111111111111111111");

const SOL_CHUNK_SIZE = 8;
const ATA_RENT_LAMPORTS = 2_039_280n;
const MIN_FEE_BUFFER_LAMPORTS = 5_000_000n;
const ATA_INIT_FEE_UUSDC = 350_000;
const BLOCKHASH_EXPIRY_GUARD_SEC = 600;

export function isSolanaWallet(wallet: string): boolean {
  return !wallet.startsWith("0x") && isAddress(wallet.trim());
}

function decodeBase64(b64: string): Uint8Array {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

function createPriorityFeeInstruction(microLamports: bigint): Instruction {
  const data = new Uint8Array(9);
  data[0] = 3;
  new DataView(data.buffer).setBigUint64(1, microLamports, true);
  return { programAddress: COMPUTE_BUDGET_PROGRAM, data };
}

async function loadSolanaDispenserSigner(rawSecret: string): Promise<KeyPairSigner> {
  const trimmed = rawSecret.trim();
  if (trimmed.startsWith("[")) {
    const arr = JSON.parse(trimmed) as number[];
    const bytes = new Uint8Array(arr);
    return bytes.byteLength === 32
      ? await createKeyPairSignerFromPrivateKeyBytes(bytes)
      : await createKeyPairSignerFromBytes(bytes);
  }
  if (/^0x[0-9a-fA-F]{64}$/.test(trimmed)) {
    const hex = trimmed.slice(2);
    const seed = new Uint8Array(32);
    for (let i = 0; i < 32; i++) seed[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return await createKeyPairSignerFromPrivateKeyBytes(seed);
  }
  const decoded = getBase58Encoder().encode(trimmed);
  return decoded.byteLength === 32
    ? await createKeyPairSignerFromPrivateKeyBytes(new Uint8Array(decoded))
    : await createKeyPairSignerFromBytes(new Uint8Array(decoded));
}

async function pollConfirmationHttp(
  rpc: ReturnType<typeof createSolanaRpc>,
  sig: Signature,
  maxAttempts = 12
): Promise<"SETTLED" | "REVERTED" | "PENDING_TIMEOUT"> {
  for (let i = 0; i < maxAttempts; i++) {
    await new Promise((r) => setTimeout(r, 1200));
    const { value } = await rpc
      .getSignatureStatuses([sig], { searchTransactionHistory: false })
      .send();
    const st = value[0];
    if (!st) continue;
    if (st.err !== null) return "REVERTED";
    if (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized") {
      return "SETTLED";
    }
  }
  return "PENDING_TIMEOUT";
}

async function reconcilePendingSolanaTransfers(
  db: D1Database,
  rpc: ReturnType<typeof createSolanaRpc>,
  nowSec: number
): Promise<number> {
  const { results: pendingRows } = await db
    .prepare(
      `SELECT transfer_nonce, recipient_wallet, amount_uusdc, tx_hash, created_at
       FROM payout_transfers
       WHERE status = 'PENDING' AND transfer_nonce LIKE 'sol:%'`
    )
    .all<{
      transfer_nonce: string;
      recipient_wallet: string;
      amount_uusdc: number;
      tx_hash: string | null;
      created_at: number;
    }>();

  if (!pendingRows || pendingRows.length === 0) return 0;

  let reconciled = 0;
  const byTx = new Map<string, typeof pendingRows>();
  for (const row of pendingRows) {
    if (!row.tx_hash) continue;
    const list = byTx.get(row.tx_hash) ?? [];
    list.push(row);
    byTx.set(row.tx_hash, list);
  }

  for (const [txSig, rows] of byTx.entries()) {
    const { value } = await rpc
      .getSignatureStatuses([txSig as Signature], { searchTransactionHistory: true })
      .send();
    const st = value[0];

    if (
      st &&
      st.err === null &&
      (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized")
    ) {
      const stmts: D1PreparedStatement[] = [];
      for (const r of rows) {
        reconciled++;
        stmts.push(
          db
            .prepare(
              `UPDATE wallet_accounts
               SET royalty_claimable_uusdc = MAX(0, royalty_claimable_uusdc - ?1)
               WHERE wallet = ?2
                 AND EXISTS (
                   SELECT 1 FROM payout_transfers WHERE transfer_nonce = ?3 AND status = 'PENDING'
                 )`
            )
            .bind(r.amount_uusdc, r.recipient_wallet, r.transfer_nonce),
          db
            .prepare(`UPDATE payout_transfers SET status = 'SETTLED' WHERE transfer_nonce = ?1 AND status = 'PENDING'`)
            .bind(r.transfer_nonce)
        );
      }
      await db.batch(stmts);
    } else if (
      (st && st.err !== null) ||
      nowSec - rows[0].created_at >= BLOCKHASH_EXPIRY_GUARD_SEC
    ) {
      await db.batch(
        rows.map((r) =>
          db
            .prepare(`UPDATE payout_transfers SET status = 'FAILED' WHERE transfer_nonce = ?1`)
            .bind(r.transfer_nonce)
        )
      );
    }
  }

  return reconciled;
}

export async function runSolanaSplSweep(
  env: SolanaPayoutEnv,
  candidates: Array<{ wallet: string; royalty_claimable_uusdc: number }>,
  batchDate: string,
  nowSec: number
): Promise<SolanaSweepSummary> {
  if (!env.SOLANA_DISPENSER_KEY) {
    return {
      reconciledCount: 0,
      settledCount: 0,
      totalDebitedUusdc: 0,
      txSignatures: [],
      haltedReason: candidates.length > 0 ? "SOLANA_DISPENSER_KEY not configured" : undefined,
    };
  }

  const rpc = createSolanaRpc(env.SOLANA_RPC_URL ?? DEFAULT_SOLANA_RPC[env.NETWORK]);
  const dispenser = await loadSolanaDispenserSigner(env.SOLANA_DISPENSER_KEY);
  const usdcMint = SOLANA_USDC_MINT[env.NETWORK];

  const reconciledCount = await reconcilePendingSolanaTransfers(env.DB, rpc, nowSec);

  const solVault = env.SOLANA_VAULT_ADDRESS?.trim();
  const validPayees = candidates.filter(
    (c) => isSolanaWallet(c.wallet) && c.wallet !== solVault && c.wallet !== dispenser.address
  );
  if (validPayees.length === 0) {
    return { reconciledCount, settledCount: 0, totalDebitedUusdc: 0, txSignatures: [] };
  }

  const filteredPayees: Array<{
    wallet: string;
    ownerAddr: Address;
    ataAddr: Address;
    debitUusdc: number;
  }> = [];

  for (const p of validPayees) {
    const activeOrRecentFail = await env.DB.prepare(
      `SELECT 1 FROM payout_transfers
       WHERE recipient_wallet = ?1
         AND (status = 'PENDING' OR (status = 'FAILED' AND created_at > ?2))
       LIMIT 1`
    )
      .bind(p.wallet, nowSec - 3600)
      .first();
    if (activeOrRecentFail) continue;

    const nonce = `sol:${batchDate}:${p.wallet}`;
    const existing = await env.DB.prepare(
      `SELECT status FROM payout_transfers WHERE transfer_nonce = ?1`
    )
      .bind(nonce)
      .first<{ status: string }>();
    if (existing?.status === "SETTLED" || existing?.status === "PENDING") continue;

    const ownerAddr = address(p.wallet);
    const [ataAddr] = await findAssociatedTokenPda({
      mint: usdcMint,
      owner: ownerAddr,
      tokenProgram: TOKEN_PROGRAM_ADDRESS,
    });

    filteredPayees.push({
      wallet: p.wallet,
      ownerAddr,
      ataAddr,
      debitUusdc: p.royalty_claimable_uusdc,
    });
  }

  if (filteredPayees.length === 0) {
    return { reconciledCount, settledCount: 0, totalDebitedUusdc: 0, txSignatures: [] };
  }

  const [dispenserAta] = await findAssociatedTokenPda({
    mint: usdcMint,
    owner: dispenser.address,
    tokenProgram: TOKEN_PROGRAM_ADDRESS,
  });

  const [solBalRes, accountsRes] = await Promise.all([
    rpc.getBalance(dispenser.address).send(),
    rpc
      .getMultipleAccounts([dispenserAta, ...filteredPayees.map((p) => p.ataAddr)], {
        encoding: "base64",
      })
      .send(),
  ]);

  const dispenserAtaInfo = accountsRes.value[0];
  if (!dispenserAtaInfo) {
    return {
      reconciledCount,
      settledCount: 0,
      totalDebitedUusdc: 0,
      txSignatures: [],
      haltedReason: `SOLANA DISPENSER ATA MISSING: ${dispenserAta}`,
    };
  }

  const dispenserAtaBytes = decodeBase64(dispenserAtaInfo.data[0]);
  const dispenserUsdcBalance = new DataView(
    dispenserAtaBytes.buffer,
    dispenserAtaBytes.byteOffset,
    dispenserAtaBytes.byteLength
  ).getBigUint64(64, true);

  const readyPayees: Array<{
    wallet: string;
    ownerAddr: Address;
    ataAddr: Address;
    needsAtaCreate: boolean;
    debitUusdc: number;
    transferUusdc: bigint;
  }> = [];

  let missingAtaCount = 0n;
  let totalTransferUusdc = 0n;

  for (let i = 0; i < filteredPayees.length; i++) {
    const payee = filteredPayees[i];
    const ataInfo = accountsRes.value[i + 1];

    if (ataInfo) {
      const raw = decodeBase64(ataInfo.data[0]);
      if (raw.byteLength >= 109 && raw[108] === 2) {
        await env.DB.prepare(
          `INSERT OR REPLACE INTO payout_transfers (transfer_nonce, batch_date, recipient_wallet, amount_uusdc, status, tx_hash, created_at)
           VALUES (?1, ?2, ?3, ?4, 'FAILED', 'FROZEN_SPL_ATA', ?5)`
        )
          .bind(`sol:${batchDate}:${payee.wallet}`, batchDate, payee.wallet, payee.debitUusdc, nowSec)
          .run();
        continue;
      }

      const netSend = BigInt(payee.debitUusdc);
      readyPayees.push({
        ...payee,
        needsAtaCreate: false,
        transferUusdc: netSend,
      });
      totalTransferUusdc += netSend;
    } else {
      if (payee.debitUusdc < 1_000_000 + ATA_INIT_FEE_UUSDC) continue;
      const netSend = BigInt(payee.debitUusdc - ATA_INIT_FEE_UUSDC);
      readyPayees.push({
        ...payee,
        needsAtaCreate: true,
        transferUusdc: netSend,
      });
      missingAtaCount++;
      totalTransferUusdc += netSend;
    }
  }

  if (readyPayees.length === 0) {
    return { reconciledCount, settledCount: 0, totalDebitedUusdc: 0, txSignatures: [] };
  }

  const requiredLamports = MIN_FEE_BUFFER_LAMPORTS + missingAtaCount * ATA_RENT_LAMPORTS;
  if (solBalRes.value < requiredLamports || dispenserUsdcBalance < totalTransferUusdc) {
    const msg = `SOLANA DISPENSER LOW FUNDS: SOL=${solBalRes.value}/${requiredLamports} lamports, USDC=${dispenserUsdcBalance}/${totalTransferUusdc} uUSDC`;
    if (env.ALERT_WEBHOOK_URL) {
      await fetch(env.ALERT_WEBHOOK_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: msg, dispenser: dispenser.address }),
      }).catch(() => {});
    }
    return {
      reconciledCount,
      settledCount: 0,
      totalDebitedUusdc: 0,
      txSignatures: [],
      haltedReason: msg,
    };
  }

  let settledCount = 0;
  let totalDebitedUusdc = 0;
  const txSignatures: string[] = [];

  const sendChunk = async (chunk: typeof readyPayees): Promise<boolean> => {
    const { value: latestBlockhash } = await rpc
      .getLatestBlockhash({ commitment: "confirmed" })
      .send();

    const ixs: Instruction[] = [createPriorityFeeInstruction(20_000n)];
    for (const p of chunk) {
      if (p.needsAtaCreate) {
        ixs.push(
          getCreateAssociatedTokenIdempotentInstruction({
            payer: dispenser,
            ata: p.ataAddr,
            owner: p.ownerAddr,
            mint: usdcMint,
            tokenProgram: TOKEN_PROGRAM_ADDRESS,
          })
        );
      }
      ixs.push(
        getTransferCheckedInstruction({
          source: dispenserAta,
          mint: usdcMint,
          destination: p.ataAddr,
          authority: dispenser,
          amount: p.transferUusdc,
          decimals: 6,
        })
      );
    }

    const txMsg = pipe(
      createTransactionMessage({ version: 0 }),
      (tx) => setTransactionMessageFeePayerSigner(dispenser, tx),
      (tx) => setTransactionMessageLifetimeUsingBlockhash(latestBlockhash, tx),
      (tx) => appendTransactionMessageInstructions(ixs, tx)
    );

    const signedTx = await signTransactionMessageWithSigners(txMsg);
    const sig = getSignatureFromTransaction(signedTx);
    const wireBase64 = getBase64EncodedWireTransaction(signedTx);

    await env.DB.batch(
      chunk.map((p) =>
        env.DB.prepare(
          `INSERT OR REPLACE INTO payout_transfers (transfer_nonce, batch_date, recipient_wallet, amount_uusdc, status, tx_hash, created_at)
           VALUES (?1, ?2, ?3, ?4, 'PENDING', ?5, ?6)`
        ).bind(`sol:${batchDate}:${p.wallet}`, batchDate, p.wallet, p.debitUusdc, sig, nowSec)
      )
    );

    try {
      await rpc
        .sendTransaction(wireBase64, {
          encoding: "base64",
          skipPreflight: false,
          maxRetries: 3n,
        })
        .send();
    } catch {
      await env.DB.batch(
        chunk.map((p) =>
          env.DB.prepare(
            `UPDATE payout_transfers SET status = 'FAILED' WHERE transfer_nonce = ?1`
          ).bind(`sol:${batchDate}:${p.wallet}`)
        )
      );
      return false;
    }

    txSignatures.push(sig);
    const outcome = await pollConfirmationHttp(rpc, sig);

    if (outcome === "SETTLED") {
      const stmts: D1PreparedStatement[] = [];
      for (const p of chunk) {
        const nonce = `sol:${batchDate}:${p.wallet}`;
        settledCount++;
        totalDebitedUusdc += p.debitUusdc;
        stmts.push(
          env.DB.prepare(
            `UPDATE wallet_accounts
             SET royalty_claimable_uusdc = MAX(0, royalty_claimable_uusdc - ?1)
             WHERE wallet = ?2
               AND EXISTS (
                 SELECT 1 FROM payout_transfers WHERE transfer_nonce = ?3 AND status = 'PENDING'
               )`
          ).bind(p.debitUusdc, p.wallet, nonce),
          env.DB.prepare(
            `UPDATE payout_transfers SET status = 'SETTLED' WHERE transfer_nonce = ?1 AND status = 'PENDING'`
          ).bind(nonce)
        );
      }
      await env.DB.batch(stmts);
    } else if (outcome === "REVERTED") {
      await env.DB.batch(
        chunk.map((p) =>
          env.DB.prepare(
            `UPDATE payout_transfers SET status = 'FAILED' WHERE transfer_nonce = ?1`
          ).bind(`sol:${batchDate}:${p.wallet}`)
        )
      );
      return false;
    }
    return true;
  };

  for (let i = 0; i < readyPayees.length; i += SOL_CHUNK_SIZE) {
    const chunk = readyPayees.slice(i, i + SOL_CHUNK_SIZE);
    const ok = await sendChunk(chunk);
    if (!ok && chunk.length > 1) {
      for (const single of chunk) {
        await sendChunk([single]);
      }
    }
  }

  return { reconciledCount, settledCount, totalDebitedUusdc, txSignatures };
}
