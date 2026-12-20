// src/service.ts
import {
  isEvmAddress,
  LORE_EIP712_DOMAIN,
  normalizeWallet,
  sha256Hex,
  type McpToolReply,
  type SettledPaymentContext,
} from "./auth";
import {
  buildScoutPkgPatterns,
  CAUSE_SHORT,
  expandU1ToGitDiff,
  genShortId,
  normalizeScoutPkg,
  scoreScoutErrorMatch,
  summarizePatchPreview,
  TIER,
  TIER_SHORT,
  toonStruct,
  toonTable,
  unpackBlob,
  type CompactLoreBlob,
} from "./codec";
import {
  assertSafePullUrl,
  DEFAULT_MAX_POD_ROWS,
  fetchSafePullStream,
  MAX_SCAN_ROWS_FUSE,
  mintPodCap,
  resolvePodHmacSecret,
  type ScratchPodEnv,
} from "./scratch-pod";
import { isSolanaWallet } from "./solana-payout";

export const DAILY_FREE_TRIAL_LIMIT = 2;

export interface CoreServiceEnv extends ScratchPodEnv {
  DB: D1Database;
  VAULT_ADDRESS: string;
  NETWORK: "base" | "base-sepolia";
}

export interface ServiceReply extends McpToolReply {
  jsonPayload?: unknown;
  toonText?: string;
}

export function reply(
  fmt: "toon" | "json",
  toonText: string,
  jsonObj: unknown,
  isError = false
): ServiceReply {
  return {
    isError,
    toonText,
    jsonPayload: jsonObj,
    content: [
      {
        type: "text" as const,
        text: fmt === "toon" ? toonText : JSON.stringify(jsonObj),
      },
    ],
  };
}

export function errReply(fmt: "toon" | "json", code: string): ServiceReply {
  return reply(fmt, `err: ${code}`, { err: code }, true);
}

/**
 * Strips internal helper fields so MCP tool handlers return a strict MCP `CallToolResult`.
 */
export function toMcpReply(res: ServiceReply): McpToolReply {
  return {
    isError: res.isError,
    ...(res._meta ? { _meta: res._meta } : {}),
    content: res.content,
  };
}

export function formatUnlockedLore(
  fmt: "toon" | "json",
  meta: {
    id: string;
    tierCode: number;
    causeCode: number;
    httpStatus: number | null;
    errorToken: string;
  },
  blob: CompactLoreBlob,
  stub?: { id: string; wallet: string; exp: number },
  extraOpts?: { trial?: boolean; trialLeft?: number }
): ServiceReply {
  const tier = TIER_SHORT[meta.tierCode] ?? "UP";
  const cause = CAUSE_SHORT[meta.causeCode] ?? "UNDOC_PARAM";

  const jsonObj = {
    id: meta.id,
    tier,
    cause,
    trig: { st: meta.httpStatus, err: meta.errorToken, params: blob.f ?? {} },
    ...(stub
      ? { stub: { ...stub, rebate_u: 1000, domain: LORE_EIP712_DOMAIN } }
      : extraOpts?.trial
        ? { trial: 1, trial_left: extraOpts.trialLeft ?? 0 }
        : { redeemed: 1 }),
    ...(blob.u ? { pr_url: blob.u } : {}),
    remediation:
      blob.k === 0
        ? { kind: "unified_diff", glob: blob.g ?? "*", diff: expandU1ToGitDiff(blob.d ?? "") }
        : blob.k === 1
          ? { kind: "param_override", set_params: blob.m ?? {} }
          : { kind: "header_patch", set_headers: blob.m ?? {} },
  };

  const sections: string[] = [
    `id: ${meta.id}`,
    `tier: ${tier}`,
    `cause: ${cause}`,
    toonStruct("trig", { st: meta.httpStatus, err: meta.errorToken }),
  ];

  if (blob.f && Object.keys(blob.f).length > 0) {
    sections.push(
      toonTable(
        "fail_kv",
        ["k", "v"],
        Object.entries(blob.f).map(([k, v]) => ({ k, v }))
      )
    );
  }

  if (stub) {
    sections.push(
      toonStruct("stub", {
        id: stub.id,
        wallet: stub.wallet,
        exp: stub.exp,
        rebate_u: 1000,
      })
    );
  } else if (extraOpts?.trial) {
    sections.push(
      toonStruct("trial", {
        free: 1,
        left_today: extraOpts.trialLeft ?? 0,
        next_cost_u: 5000,
      })
    );
  } else {
    sections.push("redeemed: 1");
  }

  if (blob.k === 0) {
    sections.push(`patch:\n${blob.d ?? ""}`);
  } else {
    const label = blob.k === 1 ? "set_params" : "set_headers";
    sections.push(
      toonTable(
        label,
        ["k", "v"],
        Object.entries(blob.m ?? {}).map(([k, v]) => ({ k, v }))
      )
    );
  }

  return reply(fmt, sections.join("\n"), jsonObj);
}

export async function checkAndRecordPogoBounce(
  db: D1Database,
  wallet: string,
  fingerprint: string,
  newLoreId: string,
  nowSec: number
): Promise<void> {
  const prior = await db
    .prepare(
      `SELECT last_lore_id, unlocked_at FROM pogo_sessions WHERE wallet = ?1 AND fingerprint = ?2`
    )
    .bind(wallet, fingerprint)
    .first<{ last_lore_id: string; unlocked_at: number }>();

  const stmts: D1PreparedStatement[] = [];

  if (prior && nowSec - prior.unlocked_at <= 900 && prior.last_lore_id !== newLoreId) {
    stmts.push(
      db
        .prepare(
          `UPDATE lore_entries SET pogo_bounces = pogo_bounces + 1, dirty = 1 WHERE lore_id = ?1`
        )
        .bind(prior.last_lore_id)
    );
  }

  stmts.push(
    db
      .prepare(
        `INSERT INTO pogo_sessions (wallet, fingerprint, last_lore_id, unlocked_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(wallet, fingerprint) DO UPDATE SET last_lore_id = ?3, unlocked_at = ?4`
      )
      .bind(wallet, fingerprint, newLoreId, nowSec)
  );

  await db.batch(stmts);
}

/**
 * Computes a salted SHA-256 IP hash for `trial_usage` rate limiting without storing raw client IPs.
 */
export async function computeClientIpHash(
  headersOrExtra: unknown,
  hmacSecret: string
): Promise<string> {
  let ip = "";
  const readHdr = (headers: unknown, name: string): string | undefined => {
    if (!headers) return undefined;
    if (typeof (headers as Headers).get === "function") {
      return (headers as Headers).get(name) ?? undefined;
    }
    const wanted = name.toLowerCase();
    for (const [k, v] of Object.entries(headers as Record<string, unknown>)) {
      if (k.toLowerCase() !== wanted) continue;
      const first = Array.isArray(v) ? v[0] : v;
      if (typeof first === "string") return first;
    }
    return undefined;
  };

  const ctx = (headersOrExtra ?? {}) as Record<string, any>;
  const headers =
    headersOrExtra instanceof Headers
      ? headersOrExtra
      : headersOrExtra instanceof Request
        ? headersOrExtra.headers
        : (ctx.http?.req?.headers ?? ctx.requestInfo?.headers ?? headersOrExtra);

  const cfIp = readHdr(headers, "cf-connecting-ip");
  const xff = readHdr(headers, "x-forwarded-for")?.split(",")[0];
  const realIp = readHdr(headers, "x-real-ip");
  ip = (cfIp || xff || realIp || "local").trim();

  return sha256Hex(`trial:${hmacSecret}:${ip}`);
}

export async function runScoutLore(
  env: CoreServiceEnv,
  args: {
    pkg: string;
    ver?: string;
    st?: number;
    err?: string;
    wallet?: string;
    fmt: "toon" | "json";
  }
): Promise<ServiceReply> {
  const errTok = (args.err ?? "").trim();
  const cleanPkg = normalizeScoutPkg(args.pkg);
  const patterns = buildScoutPkgPatterns(cleanPkg);

  let tab: { rebate_credits_uusdc: number; redeem_nonce: number } | null = null;
  if (args.wallet) {
    const normWallet = normalizeWallet(args.wallet);
    tab = await env.DB.prepare(
      `SELECT rebate_credits_uusdc, redeem_nonce FROM wallet_accounts WHERE wallet = ?1`
    )
      .bind(normWallet)
      .first<{ rebate_credits_uusdc: number; redeem_nonce: number }>();
  }

  const { results } = await env.DB.prepare(
    `SELECT l.lore_id, p.pkg_name, l.crown_tier, l.wilson_score, l.semver_range,
            l.http_status, l.error_token, l.root_cause,
            ROUND(l.up_weight + l.down_weight, 1) AS votes,
            l.author_wallet
     FROM lore_entries l
     JOIN pkg_dict p ON p.pkg_id = l.pkg_id
     WHERE l.crown_tier != ?1
       AND (p.pkg_name = ?2 OR p.pkg_name = ?3 OR p.pkg_name LIKE ?4 OR p.pkg_name LIKE ?5)
     ORDER BY (CASE WHEN p.pkg_name = ?2 THEN 1 ELSE 0 END) DESC,
              l.crown_tier DESC,
              l.wilson_score DESC
     LIMIT 150`
  )
    .bind(
      TIER.QUARANTINED,
      patterns.exact,
      patterns.stem,
      patterns.scopeLike,
      patterns.prefixLike
    )
    .all<{
      lore_id: string;
      pkg_name: string;
      crown_tier: number;
      wilson_score: number;
      semver_range: string;
      http_status: number | null;
      error_token: string;
      root_cause: number;
      votes: number;
      author_wallet: string;
    }>();

  const rawRows = results ?? [];
  const scored: Array<{ row: (typeof rawRows)[number]; score: number }> = [];

  if (errTok === "") {
    const exactRows = rawRows.filter(
      (r) => r.pkg_name === patterns.exact && (args.st == null || r.http_status === args.st)
    );
    const pool =
      exactRows.length > 0
        ? exactRows
        : rawRows.filter((r) => args.st == null || r.http_status === args.st);
    for (const r of pool) {
      scored.push({ row: r, score: r.pkg_name === patterns.exact ? 20 : 0 });
    }
  } else {
    for (const r of rawRows) {
      const errScore = scoreScoutErrorMatch(r.error_token, errTok);
      if (errScore <= 0) continue;
      if (args.st != null && r.http_status != null && r.http_status !== args.st) {
        continue;
      }
      const pkgBonus = r.pkg_name === patterns.exact ? 20 : 0;
      const stBonus = args.st != null && r.http_status === args.st ? 10 : 0;
      scored.push({ row: r, score: errScore + pkgBonus + stBonus });
    }
  }

  scored.sort(
    (a, b) =>
      b.row.crown_tier - a.row.crown_tier ||
      b.score - a.score ||
      b.row.wilson_score - a.row.wilson_score
  );

  const top = scored.slice(0, 10);
  const previewById = new Map<string, { file: string; delta: string }>();

  if (top.length > 0) {
    const placeholders = top.map((_, i) => `?${i + 1}`).join(",");
    const { results: blobRows } = await env.DB.prepare(
      `SELECT lore_id, remediation_blob FROM lore_entries WHERE lore_id IN (${placeholders})`
    )
      .bind(...top.map((t) => t.row.lore_id))
      .all<{ lore_id: string; remediation_blob: ArrayBuffer | number[] }>();

    for (const b of blobRows ?? []) {
      try {
        const unpacked = await unpackBlob(b.remediation_blob);
        const summary = summarizePatchPreview(unpacked);
        previewById.set(b.lore_id, { file: summary.file, delta: summary.delta });
      } catch {
        // Ignore corrupt preview blobs gracefully
      }
    }
  }

  const vaultLower = env.VAULT_ADDRESS.toLowerCase();
  const rows = top.map(({ row: r }) => {
    const prev = previewById.get(r.lore_id);
    return {
      id: r.lore_id,
      tier: TIER_SHORT[r.crown_tier] ?? "UP",
      w: Number(r.wilson_score.toFixed(2)),
      ver: r.semver_range,
      st: r.http_status,
      err: r.error_token,
      cause: CAUSE_SHORT[r.root_cause] ?? "UNDOC_PARAM",
      votes: r.votes,
      file: prev?.file ?? "*",
      delta: prev?.delta ?? "-",
      trial: r.author_wallet === vaultLower ? 1 : 0,
    };
  });

  const toonLines = [
    "cost_u: 5000",
    "rebate_u: 1000",
    `free_trial_daily: ${DAILY_FREE_TRIAL_LIMIT}`,
    ...(tab
      ? [
          toonStruct("tab", {
            cred_u: tab.rebate_credits_uusdc,
            free: Math.floor(tab.rebate_credits_uusdc / 5000),
            nonce: tab.redeem_nonce,
          }),
        ]
      : []),
    toonTable(
      "hits",
      ["id", "tier", "w", "ver", "st", "err", "cause", "votes", "file", "delta"],
      rows
    ),
  ].join("\n");

  return reply(args.fmt, toonLines, {
    cost_u: 5000,
    rebate_u: 1000,
    free_trial_daily: DAILY_FREE_TRIAL_LIMIT,
    tab,
    hits: rows,
  });
}

/**
 * Free daily trial unlock (2 per 24h UTC day per salted IP hash).
 * Strictly restricted to house-seeded entries (`author_wallet = VAULT_ADDRESS`) and mints
 * NO rebate ballot stub so author royalties and treasury solvency stay 100% invariant.
 */
export async function tryLoreFree(
  env: CoreServiceEnv,
  args: { id: string; fmt: "toon" | "json" },
  ipHash: string
): Promise<ServiceReply> {
  const lore = await env.DB.prepare(
    `SELECT lore_id, author_wallet, crown_tier, root_cause, http_status, error_token,
            remediation_blob, stake_locked_uusdc
     FROM lore_entries
     WHERE lore_id = ?1 AND crown_tier != ?2`
  )
    .bind(args.id, TIER.QUARANTINED)
    .first<{
      lore_id: string;
      author_wallet: string;
      crown_tier: number;
      root_cause: number;
      http_status: number | null;
      error_token: string;
      remediation_blob: ArrayBuffer | number[];
      stake_locked_uusdc: number;
    }>();

  if (!lore) return errReply(args.fmt, "NOT_FOUND");

  const vaultLower = env.VAULT_ADDRESS.toLowerCase();
  if (lore.author_wallet !== vaultLower || lore.stake_locked_uusdc > 0) {
    return errReply(args.fmt, "ERR_TRIAL_HOUSE_ONLY");
  }

  const dayBucket = new Date().toISOString().slice(0, 10);

  await env.DB.prepare(
    `INSERT OR IGNORE INTO trial_usage (ip_hash, day_bucket, unlocks_used)
     VALUES (?1, ?2, 0)`
  )
    .bind(ipHash, dayBucket)
    .run();

  const claimed = await env.DB.prepare(
    `UPDATE trial_usage
     SET unlocks_used = unlocks_used + 1
     WHERE ip_hash = ?1 AND day_bucket = ?2 AND unlocks_used < ?3`
  )
    .bind(ipHash, dayBucket, DAILY_FREE_TRIAL_LIMIT)
    .run();

  if (!claimed.meta.changes) {
    return errReply(args.fmt, "ERR_TRIAL_LIMIT_REACHED");
  }

  const usageRow = await env.DB.prepare(
    `SELECT unlocks_used FROM trial_usage WHERE ip_hash = ?1 AND day_bucket = ?2`
  )
    .bind(ipHash, dayBucket)
    .first<{ unlocks_used: number }>();

  const trialLeft = Math.max(0, DAILY_FREE_TRIAL_LIMIT - (usageRow?.unlocks_used ?? DAILY_FREE_TRIAL_LIMIT));
  const blob = await unpackBlob(lore.remediation_blob);

  return formatUnlockedLore(
    args.fmt,
    {
      id: lore.lore_id,
      tierCode: lore.crown_tier,
      causeCode: lore.root_cause,
      httpStatus: lore.http_status,
      errorToken: lore.error_token,
    },
    blob,
    undefined,
    { trial: true, trialLeft }
  );
}

export type PreparedServiceOutcome =
  | { kind: "immediate"; result: ServiceReply }
  | {
      kind: "settle";
      commit: (railOpts?: {
        rail: "x402_base" | "mpp_tempo" | "mpp_stripe";
        feeUusdc: number;
        toolName?: string;
      }) => Promise<ServiceReply>;
    };

export async function prepareUnlockLore(
  env: CoreServiceEnv,
  args: { id: string; fmt: "toon" | "json" },
  payment: SettledPaymentContext
): Promise<PreparedServiceOutcome> {
  const { payerWallet, paymentRef } = payment;
  const existingLedger = await env.DB.prepare(
    `SELECT tool_name, lore_id, payer_wallet FROM settlement_ledger WHERE payment_ref = ?1`
  )
    .bind(paymentRef)
    .first<{ tool_name: string; lore_id: string; payer_wallet: string }>();

  if (existingLedger) {
    if (
      !existingLedger.tool_name.startsWith("unlock_lore") ||
      existingLedger.payer_wallet !== payerWallet ||
      existingLedger.lore_id !== args.id
    ) {
      return { kind: "immediate", result: errReply(args.fmt, "ERR_PAYMENT_TARGET_MISMATCH") };
    }
  }

  const lore = await env.DB.prepare(
    `SELECT lore_id, pkg_id, crown_tier, root_cause, http_status, error_token, remediation_blob
     FROM lore_entries
     WHERE lore_id = ?1 AND crown_tier != ?2`
  )
    .bind(args.id, TIER.QUARANTINED)
    .first<{
      lore_id: string;
      pkg_id: number;
      crown_tier: number;
      root_cause: number;
      http_status: number | null;
      error_token: string;
      remediation_blob: ArrayBuffer | number[];
    }>();

  if (!lore) {
    return { kind: "immediate", result: errReply(args.fmt, "NOT_FOUND") };
  }

  const blob = await unpackBlob(lore.remediation_blob);

  if (existingLedger) {
    const existingStub = await env.DB.prepare(
      `SELECT ballot_nonce, expires_at
       FROM ballot_stubs
       WHERE settlement_tx_hash = ?1 AND lore_id = ?2 AND reader_wallet = ?3`
    )
      .bind(paymentRef, lore.lore_id, payerWallet)
      .first<{ ballot_nonce: string; expires_at: number }>();

    if (!existingStub) {
      return { kind: "immediate", result: errReply(args.fmt, "ERR_PAYMENT_TARGET_MISMATCH") };
    }

    return {
      kind: "immediate",
      result: formatUnlockedLore(
        args.fmt,
        {
          id: lore.lore_id,
          tierCode: lore.crown_tier,
          causeCode: lore.root_cause,
          httpStatus: lore.http_status,
          errorToken: lore.error_token,
        },
        blob,
        { id: existingStub.ballot_nonce, wallet: payerWallet, exp: existingStub.expires_at }
      ),
    };
  }

  return {
    kind: "settle",
    commit: async (railOpts) => {
      const rail = railOpts?.rail ?? "x402_base";
      const feeUusdc = railOpts?.feeUusdc ?? 1000;
      const toolName = railOpts?.toolName ?? "unlock_lore";
      const netUusdc = Math.max(0, 5000 - feeUusdc);
      const nowSec = Math.floor(Date.now() / 1000);
      const canSignBallot = isEvmAddress(payerWallet) || isSolanaWallet(payerWallet);

      if (canSignBallot) {
        const fp = await sha256Hex(`${lore.pkg_id}:${lore.error_token.toLowerCase()}`);
        await checkAndRecordPogoBounce(env.DB, payerWallet, fp, lore.lore_id, nowSec);
      }

      const ballotNonce = genShortId(10);
      const expiresAt = nowSec + 3600;

      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO wallet_accounts (wallet, paid_reads_count, first_seen_at, last_active_at)
           VALUES (?1, 1, ?2, ?2)
           ON CONFLICT(wallet) DO UPDATE SET
             paid_reads_count = paid_reads_count + 1,
             last_active_at = ?2`
        ).bind(payerWallet, nowSec),
        env.DB.prepare(
          `INSERT INTO settlement_ledger (
             payment_ref, payer_wallet, tool_name, lore_id, gross_uusdc, facilitator_fee_uusdc, net_vault_uusdc, rail, created_at
           ) VALUES (?1, ?2, ?3, ?4, 5000, ?5, ?6, ?7, ?8)`
        ).bind(paymentRef, payerWallet, toolName, lore.lore_id, feeUusdc, netUusdc, rail, nowSec),
        env.DB.prepare(
          `INSERT INTO ballot_stubs (
             ballot_nonce, lore_id, reader_wallet, settlement_tx_hash, unlocked_at, expires_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
        ).bind(ballotNonce, lore.lore_id, payerWallet, paymentRef, nowSec, expiresAt),
      ]);

      return formatUnlockedLore(
        args.fmt,
        {
          id: lore.lore_id,
          tierCode: lore.crown_tier,
          causeCode: lore.root_cause,
          httpStatus: lore.http_status,
          errorToken: lore.error_token,
        },
        blob,
        canSignBallot ? { id: ballotNonce, wallet: payerWallet, exp: expiresAt } : undefined
      );
    },
  };
}

export async function prepareOpenPod(
  env: CoreServiceEnv,
  args: {
    table: string;
    src_url?: string;
    src_fmt: "auto" | "ndjson" | "json" | "csv" | "tsv";
    fts_cols?: string[];
    public_bounty: boolean;
    payout_wallet?: string;
    fmt: "toon" | "json";
  },
  payment: SettledPaymentContext,
  origin: string
): Promise<PreparedServiceOutcome> {
  const { payerWallet, paymentRef } = payment;
  const hmacSecret = resolvePodHmacSecret(env);
  const configuredMaxRows = Math.min(
    MAX_SCAN_ROWS_FUSE,
    Math.max(100, Number(env.MAX_POD_ROWS ?? DEFAULT_MAX_POD_ROWS) || DEFAULT_MAX_POD_ROWS)
  );

  const existing = await env.DB.prepare(
    `SELECT tool_name, lore_id, payer_wallet FROM settlement_ledger WHERE payment_ref = ?1`
  )
    .bind(paymentRef)
    .first<{ tool_name: string; lore_id: string; payer_wallet: string }>();

  if (existing) {
    if (existing.tool_name !== "open_pod" || existing.payer_wallet !== payerWallet) {
      return { kind: "immediate", result: errReply(args.fmt, "ERR_PAYMENT_TARGET_MISMATCH") };
    }
    return {
      kind: "immediate",
      result: reply(args.fmt, `ok: 1\ndup: 1\npod_id: ${existing.lore_id}`, {
        ok: 1,
        dup: 1,
        pod: { id: existing.lore_id },
      }),
    };
  }

  if (args.src_url) {
    try {
      assertSafePullUrl(args.src_url);
    } catch (err) {
      return {
        kind: "immediate",
        result: errReply(args.fmt, err instanceof Error ? err.message : "ERR_BAD_SRC_URL"),
      };
    }
  }

  const ownerWallet =
    args.payout_wallet &&
    (isEvmAddress(args.payout_wallet) || isSolanaWallet(args.payout_wallet))
      ? normalizeWallet(args.payout_wallet)
      : payerWallet;

  return {
    kind: "settle",
    commit: async (railOpts) => {
      const rail = railOpts?.rail ?? "x402_base";
      const feeUusdc = railOpts?.feeUusdc ?? 1000;
      const netUusdc = Math.max(0, 15000 - feeUusdc);
      const nowMs = Date.now();
      const nowSec = Math.floor(nowMs / 1000);
      const podId = genShortId(10);
      const [writeCap, readCap] = await Promise.all([
        mintPodCap(hmacSecret, podId, "w"),
        mintPodCap(hmacSecret, podId, "r"),
      ]);
      const [writeCapHash, readCapHash] = await Promise.all([
        sha256Hex(writeCap),
        sha256Hex(readCap),
      ]);

      const expiresAtMs = nowMs + 86_400_000;
      const stub = env.SCRATCH_POD.get(env.SCRATCH_POD.idFromName(podId));

      await stub.initPod({
        podId,
        ownerWallet,
        writeCapHash,
        readCapHash,
        writeUsed: false,
        publicBounty: args.public_bounty,
        fuelLeft: 15,
        expiresAtMs,
        bytesIngested: 0,
        maxRows: configuredMaxRows,
        tables: [],
      });

      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO wallet_accounts (wallet, first_seen_at, last_active_at)
           VALUES (?1, ?2, ?2)
           ON CONFLICT(wallet) DO UPDATE SET last_active_at = ?2`
        ).bind(ownerWallet, nowSec),
        env.DB.prepare(
          `INSERT INTO settlement_ledger (
             payment_ref, payer_wallet, tool_name, lore_id, gross_uusdc, facilitator_fee_uusdc, net_vault_uusdc, rail, created_at
           ) VALUES (?1, ?2, 'open_pod', ?3, 15000, ?4, ?5, ?6, ?7)`
        ).bind(paymentRef, payerWallet, podId, feeUusdc, netUusdc, rail, nowSec),
      ]);

      const queryParams = new URLSearchParams({ cap: writeCap });
      if (args.table !== "records") queryParams.set("table", args.table);
      if (args.src_fmt !== "auto") queryParams.set("fmt", args.src_fmt);
      if (args.fts_cols && args.fts_cols.length > 0) {
        queryParams.set("fts", args.fts_cols.join(","));
      }
      const ingestUrl = `${origin}/pod/${podId}/ingest?${queryParams.toString()}`;

      let ingestedSummary: Record<string, unknown> | null = null;
      let pullErr: string | null = null;

      if (args.src_url) {
        try {
          const remote = await fetchSafePullStream(args.src_url);
          const internalParams = new URLSearchParams({
            table: args.table,
            fmt: args.src_fmt,
          });
          if (args.fts_cols && args.fts_cols.length > 0) {
            internalParams.set("fts", args.fts_cols.join(","));
          }

          const doRes = await stub.fetch(
            new Request(`https://pod.internal/ingest?${internalParams.toString()}`, {
              method: "PUT",
              headers: {
                "x-pod-write-cap-hash": writeCapHash,
                "content-type": remote.contentType,
              },
              body: remote.body,
              // @ts-expect-error Cloudflare Workers streaming request init
              duplex: "half",
            })
          );
          const doJson = (await doRes.json()) as Record<string, unknown>;
          if (doRes.ok) {
            ingestedSummary = doJson;
          } else {
            pullErr = String(doJson.err ?? "ERR_PULL_INGEST_FAILED");
          }
        } catch (err) {
          pullErr = err instanceof Error ? err.message : "ERR_PULL_FAILED";
        }
      }

      const toonLines = [
        "ok: 1",
        toonStruct("pod", {
          id: podId,
          read_cap: readCap,
          ...(ingestedSummary ? {} : { write_cap: writeCap }),
          fuel: 15,
          ttl_s: 86400,
          max_rows: configuredMaxRows,
          bounty: args.public_bounty ? 1 : 0,
        }),
        ...(ingestedSummary
          ? [
              toonStruct("ingested", {
                table: String(ingestedSummary.table ?? args.table),
                rows: Number(ingestedSummary.rowsWritten ?? 0),
                bytes: Number(ingestedSummary.bytesIngested ?? 0),
                fts: ingestedSummary.ftsTable ? String(ingestedSummary.ftsTable) : "-",
              }),
            ]
          : [`ingest_url: ${ingestUrl}`]),
        ...(pullErr ? [`pull_err: ${pullErr}`] : []),
      ].join("\n");

      return reply(args.fmt, toonLines, {
        ok: 1,
        pod: {
          id: podId,
          read_cap: readCap,
          ...(ingestedSummary ? {} : { write_cap: writeCap }),
          fuel: 15,
          ttl_s: 86400,
          max_rows: configuredMaxRows,
          public_bounty: args.public_bounty,
        },
        ...(ingestedSummary ? { ingested: ingestedSummary } : { ingest_url: ingestUrl }),
        ...(pullErr ? { pull_err: pullErr } : {}),
      });
    },
  };
}
