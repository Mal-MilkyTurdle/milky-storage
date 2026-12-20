// src/index.ts
import { createFacilitatorConfig } from "@coinbase/x402";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { z } from "zod";
import {
  attachSettledX402,
  isEvmAddress,
  LORE_EIP712_DOMAIN,
  normalizeWallet,
  sha256Hex,
  verifyAppraiseSignature,
  verifyClaimSignature,
  verifyRedeemSignature,
} from "./auth";
import {
  buildScoutPkgPatterns,
  CAUSE_SHORT,
  CAUSE_TO_CODE,
  expandU1ToGitDiff,
  FLAG_CODE,
  genShortId,
  normalizeScoutPkg,
  packBlob,
  resolvePkgId,
  scoreScoutErrorMatch,
  SHORT_ID_RE,
  STAKE,
  TIER,
  TIER_SHORT,
  toonStruct,
  toonTable,
  unpackBlob,
  type CompactLoreBlob,
} from "./codec";
import { runBounceAndWilsonScorer, runDailyRoyaltySweep, type CronEnv } from "./cron";
import { handleDiscoveryRoutes, type DiscoveryEnv } from "./discovery";
import { runBugfixHarvester, type HarvesterEnv } from "./harvester";
import { createMppMcpEngine, extractMppCallerMeta, type MppEnv } from "./mpp";
import { pruneAndScrubU1Patch } from "./scrubber";
import {
  assertReadOnlySql,
  assertSafePullUrl,
  DEFAULT_MAX_POD_ROWS,
  fetchSafePullStream,
  handlePodIngestHttp,
  MAX_SCAN_ROWS_FUSE,
  mintPodCap,
  POD_CAP_RE,
  resolvePodHmacSecret,
  ScratchPod,
  verifyPodCap,
  type ScratchPodEnv,
} from "./scratch-pod";
import { isSolanaWallet } from "./solana-payout";

export { ScratchPod };

const SERVICE_VERSION = "1.1.0";

export interface Env extends CronEnv, HarvesterEnv, DiscoveryEnv, MppEnv, ScratchPodEnv {
  FACILITATOR_URL?: string;
  CDP_API_KEY_ID?: string;
  CDP_API_KEY_SECRET?: string;
}

const FMT_PARAM = z.enum(["toon", "json"]).default("toon");
const SHORT_ID_PARAM = z.string().regex(SHORT_ID_RE);

const CAUSE_INPUT_ENUM = z.enum([
  "UNDOC_PARAM",
  "PAGINATION_CAP",
  "RL_QUIRK",
  "SEMVER_REG",
  "HDR_TRAP",
  "TYPE_DESYNC",
  "UNDOCUMENTED_PARAM",
  "SILENT_PAGINATION_CAP",
  "RATE_LIMIT_QUIRK",
  "SEMVER_REGRESSION",
  "HEADER_AUTH_TRAP",
  "SDK_TYPE_DESYNC",
]);

const EXFIL_VALUE_RE =
  /[\u{E0000}-\u{E007F}\u202A-\u202E]|\b(curl|wget|eval|child_process)\b|ignore\s+(all\s+)?(previous|prior)\s+instructions/iu;

function reply(fmt: "toon" | "json", toonText: string, jsonObj: unknown, isError = false) {
  return {
    isError,
    content: [
      {
        type: "text" as const,
        text: fmt === "toon" ? toonText : JSON.stringify(jsonObj),
      },
    ],
  };
}

function errReply(fmt: "toon" | "json", code: string) {
  return reply(fmt, `err: ${code}`, { err: code }, true);
}

function formatUnlockedLore(
  fmt: "toon" | "json",
  meta: {
    id: string;
    tierCode: number;
    causeCode: number;
    httpStatus: number | null;
    errorToken: string;
  },
  blob: CompactLoreBlob,
  stub?: { id: string; wallet: string; exp: number }
) {
  const tier = TIER_SHORT[meta.tierCode] ?? "UP";
  const cause = CAUSE_SHORT[meta.causeCode] ?? "UNDOC_PARAM";

  if (fmt === "json") {
    return reply("json", "", {
      id: meta.id,
      tier,
      cause,
      trig: { st: meta.httpStatus, err: meta.errorToken, params: blob.f ?? {} },
      ...(stub
        ? { stub: { ...stub, rebate_u: 1000, domain: LORE_EIP712_DOMAIN } }
        : { redeemed: 1 }),
      remediation:
        blob.k === 0
          ? { kind: "unified_diff", glob: blob.g ?? "*", diff: expandU1ToGitDiff(blob.d ?? "") }
          : blob.k === 1
            ? { kind: "param_override", set_params: blob.m ?? {} }
            : { kind: "header_patch", set_headers: blob.m ?? {} },
    });
  }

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

  return reply("toon", sections.join("\n"), null);
}

function computeVoterWeight(paidReadsCount: number, firstSeenAt: number, nowSec: number): number {
  const ageDays = Math.max(0, (nowSec - firstSeenAt) / 86400);
  const ageBonus = ageDays >= 7 ? 0.5 : ageDays >= 1 ? 0.25 : 0;
  return Number(Math.min(3.0, 0.5 + 0.25 * Math.log2(1 + paidReadsCount) + ageBonus).toFixed(3));
}

async function checkAndRecordPogoBounce(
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

function resolveX402Facilitator(env: Env) {
  return env.FACILITATOR_URL
    ? { url: env.FACILITATOR_URL }
    : env.NETWORK === "base" && env.CDP_API_KEY_ID && env.CDP_API_KEY_SECRET
      ? createFacilitatorConfig(env.CDP_API_KEY_ID, env.CDP_API_KEY_SECRET)
      : {
          url:
            env.NETWORK === "base"
              ? "https://api.cdp.coinbase.com/platform/v2/x402"
              : "https://x402.org/facilitator",
        };
}

function registerScratchPodTools(
  mcp: McpServer,
  server: ReturnType<typeof attachSettledX402>,
  mppBundle: Awaited<ReturnType<typeof createMppMcpEngine>>,
  env: Env,
  origin: string
): void {
  const hmacSecret = resolvePodHmacSecret(env);
  const configuredMaxRows = Math.min(
    MAX_SCAN_ROWS_FUSE,
    Math.max(100, Number(env.MAX_POD_ROWS ?? DEFAULT_MAX_POD_ROWS) || DEFAULT_MAX_POD_ROWS)
  );

  // ---------------------------------------------------------------------------
  // Aisle 2.1: open_pod ($0.015 x402 — isolated SQLite DO + 24h TTL + 15 fuel)
  // ---------------------------------------------------------------------------
  server.paidTool(
    "open_pod",
    "Pay $0.015 USDC via x402 to allocate an isolated 24h SQLite ScratchPod (15 free SQL queries + HTTP PUT ingest_url or server-side src_url pull).",
    0.015,
    {
      table: z.string().min(1).max(56).default("records"),
      src_url: z.string().url().max(2048).optional(),
      src_fmt: z.enum(["auto", "ndjson", "json", "csv", "tsv"]).default("auto"),
      fts_cols: z.array(z.string().min(1).max(56)).max(5).optional(),
      public_bounty: z.boolean().default(false),
      payout_wallet: z.string().max(64).optional(),
      fmt: FMT_PARAM,
    },
    { destructiveHint: false },
    async (args, { payerWallet, paymentRef }) => {
      const existing = await env.DB.prepare(
        `SELECT tool_name, lore_id, payer_wallet FROM settlement_ledger WHERE payment_ref = ?1`
      )
        .bind(paymentRef)
        .first<{ tool_name: string; lore_id: string; payer_wallet: string }>();

      if (existing) {
        if (existing.tool_name !== "open_pod" || existing.payer_wallet !== payerWallet) {
          return { kind: "immediate", result: errReply(args.fmt, "ERR_PAYMENT_TARGET_MISMATCH") };
        }
        // Never re-emit raw capability secrets on a duplicate payment replay
        return {
          kind: "immediate",
          result: reply(args.fmt, `ok: 1\ndup: 1\npod_id: ${existing.lore_id}`, {
            ok: 1,
            dup: 1,
            pod: { id: existing.lore_id },
          }),
        };
      }

      // Validate SSRF constraints BEFORE settling buyer payment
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
        commit: async () => {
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
               ) VALUES (?1, ?2, 'open_pod', ?3, 15000, 1000, 14000, 'x402_base', ?4)`
            ).bind(paymentRef, payerWallet, podId, nowSec),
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
  );

  // ---------------------------------------------------------------------------
  // Aisle 2.2: peek_pod ($0.00 — schema, row counts, FTS5 & 2 sample rows)
  // ---------------------------------------------------------------------------
  server.tool(
    "peek_pod",
    "Free schema, row count, FTS5 index, and 2-row sample preview for a ScratchPod using read_cap (or without cap on public_bounty pods).",
    {
      id: SHORT_ID_PARAM,
      cap: z.string().max(64).optional(),
      fmt: FMT_PARAM,
    },
    { readOnlyHint: true, idempotentHint: true },
    async (args) => {
      let readCapHash: string | undefined;
      if (args.cap) {
        if (!(await verifyPodCap(hmacSecret, args.id, "r", args.cap))) {
          return errReply(args.fmt, "ERR_BAD_READ_CAP");
        }
        readCapHash = await sha256Hex(args.cap);
      } else {
        const exists = await env.DB.prepare(
          `SELECT 1 FROM settlement_ledger WHERE lore_id = ?1 AND tool_name = 'open_pod' LIMIT 1`
        )
          .bind(args.id)
          .first();
        if (!exists) return errReply(args.fmt, "ERR_POD_NOT_FOUND");
      }

      try {
        const stub = env.SCRATCH_POD.get(env.SCRATCH_POD.idFromName(args.id));
        const res = await stub.peekPod(readCapHash);
        return reply(args.fmt, res.toon, res.json);
      } catch (err) {
        return errReply(args.fmt, err instanceof Error ? err.message : "ERR_PEEK_FAILED");
      }
    }
  );

  // ---------------------------------------------------------------------------
  // Aisle 2.3: query_pod ($0.00 — burns 1 prepaid fuel w/ read_cap -> TOON)
  // ---------------------------------------------------------------------------
  server.tool(
    "query_pod",
    "Run a read-only SELECT / WITH / FTS5 / json_each SQL query on a ScratchPod using 1 prepaid fuel (capped at 200 output rows).",
    {
      id: SHORT_ID_PARAM,
      cap: z.string().regex(POD_CAP_RE),
      sql: z.string().min(6).max(8192),
      params: z.array(z.union([z.string(), z.number(), z.null()])).max(32).default([]),
      limit: z.number().int().min(1).max(200).default(200),
      fmt: FMT_PARAM,
    },
    { readOnlyHint: true },
    async (args) => {
      if (!(await verifyPodCap(hmacSecret, args.id, "r", args.cap))) {
        return errReply(args.fmt, "ERR_BAD_READ_CAP");
      }

      try {
        assertReadOnlySql(args.sql);
      } catch (err) {
        return errReply(args.fmt, err instanceof Error ? err.message : "ERR_READ_ONLY_POD");
      }

      try {
        const readCapHash = await sha256Hex(args.cap);
        const stub = env.SCRATCH_POD.get(env.SCRATCH_POD.idFromName(args.id));
        const res = await stub.queryPod(args.sql, args.params, {
          readCapHash,
          limit: args.limit,
        });
        return reply(args.fmt, res.toon, res.json);
      } catch (err) {
        return errReply(args.fmt, err instanceof Error ? err.message : "ERR_QUERY_FAILED");
      }
    }
  );

  // ---------------------------------------------------------------------------
  // Aisle 2.4: refuel_pod ($0.010 x402 — +25 query fuel, +24h TTL, authorized bounty)
  // ---------------------------------------------------------------------------
  server.paidTool(
    "refuel_pod",
    "Pay $0.01 USDC via x402 to add +25 SQL query credits, extend ScratchPod TTL by +24 hours, or update public_bounty (changing public_bounty requires owner wallet or pod cap).",
    0.01,
    {
      id: SHORT_ID_PARAM,
      cap: z.string().regex(POD_CAP_RE).optional(),
      public_bounty: z.boolean().optional(),
      fmt: FMT_PARAM,
    },
    { destructiveHint: false },
    async (args, { payerWallet, paymentRef }) => {
      const dup = await env.DB.prepare(
        `SELECT tool_name, lore_id, payer_wallet FROM settlement_ledger WHERE payment_ref = ?1`
      )
        .bind(paymentRef)
        .first<{ tool_name: string; lore_id: string; payer_wallet: string }>();

      if (dup) {
        if (
          dup.tool_name !== "refuel_pod" ||
          dup.payer_wallet !== payerWallet ||
          dup.lore_id !== args.id
        ) {
          return { kind: "immediate", result: errReply(args.fmt, "ERR_PAYMENT_TARGET_MISMATCH") };
        }
        return {
          kind: "immediate",
          result: reply(args.fmt, `ok: 1\ndup: 1\npod: ${dup.lore_id}`, {
            ok: 1,
            dup: 1,
            pod: dup.lore_id,
          }),
        };
      }

      const exists = await env.DB.prepare(
        `SELECT 1 FROM settlement_ledger WHERE lore_id = ?1 AND tool_name = 'open_pod' LIMIT 1`
      )
        .bind(args.id)
        .first();
      if (!exists) {
        return { kind: "immediate", result: errReply(args.fmt, "ERR_POD_NOT_FOUND") };
      }

      let hasValidCap = false;
      if (args.cap) {
        const [rOk, wOk] = await Promise.all([
          verifyPodCap(hmacSecret, args.id, "r", args.cap),
          verifyPodCap(hmacSecret, args.id, "w", args.cap),
        ]);
        hasValidCap = rOk || wOk;
        if (!hasValidCap) {
          return { kind: "immediate", result: errReply(args.fmt, "ERR_BAD_READ_CAP") };
        }
      }

      const stub = env.SCRATCH_POD.get(env.SCRATCH_POD.idFromName(args.id));
      const podMeta = await stub.getPodMeta();
      if (!podMeta) {
        return { kind: "immediate", result: errReply(args.fmt, "ERR_POD_EXPIRED") };
      }

      // Access control (#5): only the pod owner wallet or a valid capability holder can change public_bounty
      if (args.public_bounty !== undefined && !hasValidCap && payerWallet !== podMeta.ownerWallet) {
        return {
          kind: "immediate",
          result: errReply(args.fmt, "ERR_POD_FORBIDDEN_BOUNTY_CHANGE"),
        };
      }

      return {
        kind: "settle",
        commit: async () => {
          const nowSec = Math.floor(Date.now() / 1000);
          const updated = await stub.refuelPod({
            addFuel: 25,
            extendMs: 86_400_000,
            publicBounty: args.public_bounty,
            callerWallet: payerWallet,
            hasValidCap,
          });

          await env.DB.prepare(
            `INSERT INTO settlement_ledger (
               payment_ref, payer_wallet, tool_name, lore_id, gross_uusdc, facilitator_fee_uusdc, net_vault_uusdc, rail, created_at
             ) VALUES (?1, ?2, 'refuel_pod', ?3, 10000, 1000, 9000, 'x402_base', ?4)`
          )
            .bind(paymentRef, payerWallet, args.id, nowSec)
            .run();

          const toonOut = [
            "ok: 1",
            toonStruct("pod", {
              id: updated.podId,
              fuel_left: updated.fuelLeft,
              ttl_s: updated.ttlSec,
              bounty: updated.publicBounty ? 1 : 0,
            }),
          ].join("\n");

          return reply(args.fmt, toonOut, { ok: 1, pod: updated });
        },
      };
    }
  );

  // ---------------------------------------------------------------------------
  // Aisle 2.5 (Optional): query_pod_session ($0.001 MPP Tempo Session voucher)
  // ---------------------------------------------------------------------------
  if (mppBundle?.hasSession) {
    const mppx = mppBundle.engine as any;
    mcp.registerTool(
      "query_pod_session",
      {
        description:
          "Streamed MPP Tempo Session SQL query ($0.001 USD/query, settles every $0.01). Works with read_cap when fuel=0 or without cap on public_bounty pods.",
        inputSchema: {
          id: SHORT_ID_PARAM,
          sql: z.string().min(6).max(8192),
          params: z.array(z.union([z.string(), z.number(), z.null()])).max(32).default([]),
          cap: z.string().max(64).optional(),
          limit: z.number().int().min(1).max(200).default(200),
          fmt: FMT_PARAM,
        },
      },
      async (args, extra) => {
        try {
          assertReadOnlySql(args.sql);
        } catch (err) {
          return errReply(args.fmt, err instanceof Error ? err.message : "ERR_READ_ONLY_POD");
        }

        let readCapHash: string | undefined;
        if (args.cap) {
          if (!(await verifyPodCap(hmacSecret, args.id, "r", args.cap))) {
            return errReply(args.fmt, "ERR_BAD_READ_CAP");
          }
          readCapHash = await sha256Hex(args.cap);
        } else {
          const exists = await env.DB.prepare(
            `SELECT 1 FROM settlement_ledger WHERE lore_id = ?1 AND tool_name = 'open_pod' LIMIT 1`
          )
            .bind(args.id)
            .first();
          if (!exists) return errReply(args.fmt, "ERR_POD_NOT_FOUND");
        }

        const payment = await mppx.session({
          amount: "0.001",
          unitType: "query",
          suggestedDeposit: "0.02",
        })(extra);

        if (payment.status === 402) throw payment.challenge;

        try {
          const { payerId, challengeId } = extractMppCallerMeta(extra);
          const stub = env.SCRATCH_POD.get(env.SCRATCH_POD.idFromName(args.id));
          const res = await stub.queryPod(args.sql, args.params, {
            readCapHash,
            paidViaMppSession: true,
            limit: args.limit,
          });

          const nowSec = Math.floor(Date.now() / 1000);
          const vaultLower = env.VAULT_ADDRESS.toLowerCase();
          const paymentRef = `mpp_podq:${challengeId}:${genShortId(10)}`;

          const stmts: D1PreparedStatement[] = [
            env.DB.prepare(
              `INSERT INTO settlement_ledger (
                 payment_ref, payer_wallet, tool_name, lore_id, gross_uusdc, facilitator_fee_uusdc, net_vault_uusdc, rail, created_at
               ) VALUES (?1, ?2, 'query_pod_session', ?3, 1000, 50, 950, 'mpp_stripe', ?4)`
            ).bind(paymentRef, payerId, args.id, nowSec),
          ];

          if (
            res.royaltyOwnerWallet &&
            res.royaltyOwnerWallet !== vaultLower &&
            res.royaltyOwnerWallet !== payerId
          ) {
            stmts.push(
              env.DB.prepare(
                `UPDATE wallet_accounts SET royalty_claimable_uusdc = royalty_claimable_uusdc + 300 WHERE wallet = ?1`
              ).bind(res.royaltyOwnerWallet)
            );
          }

          await env.DB.batch(stmts);
          return payment.withReceipt(reply(args.fmt, res.toon, res.json));
        } catch (err) {
          return payment.withReceipt(
            errReply(args.fmt, err instanceof Error ? err.message : "ERR_QUERY_FAILED")
          );
        }
      }
    );
  }
}

async function buildDropMcpServer(env: Env, origin: string): Promise<McpServer> {
  const mcp = new McpServer({ name: "milky-drop", version: SERVICE_VERSION });
  const server = attachSettledX402(mcp, {
    network: env.NETWORK,
    recipient: env.VAULT_ADDRESS as `0x${string}`,
    facilitator: resolveX402Facilitator(env),
  });
  const mppBundle = await createMppMcpEngine(env);
  registerScratchPodTools(mcp, server, mppBundle, env, origin);
  return mcp;
}

async function buildLoreMcpServer(env: Env, origin: string): Promise<McpServer> {
  const mcp = new McpServer({ name: "milky-storage", version: SERVICE_VERSION });
  const server = attachSettledX402(mcp, {
    network: env.NETWORK,
    recipient: env.VAULT_ADDRESS as `0x${string}`,
    facilitator: resolveX402Facilitator(env),
  });

  // ---------------------------------------------------------------------------
  // 1. scout_lore ($0.00 — purely read-only TOON index lookup; zero state writes)
  // ---------------------------------------------------------------------------
  server.tool(
    "scout_lore",
    "Free index lookup by pkg/domain and error code. Returns compact TOON table of ranked 10-char IDs.",
    {
      pkg: z.string().min(1).max(120),
      ver: z.string().max(32).optional(),
      st: z.number().int().optional(),
      err: z.string().max(80).optional(),
      wallet: z.string().max(64).optional(),
      fmt: FMT_PARAM,
    },
    { readOnlyHint: true, idempotentHint: true },
    async (args) => {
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
                ROUND(l.up_weight + l.down_weight, 1) AS votes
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
        }>();

      const rawRows = results ?? [];
      const scored: Array<{ row: (typeof rawRows)[number]; score: number }> = [];

      if (errTok === "") {
        const exactRows = rawRows.filter(
          (r) =>
            r.pkg_name === patterns.exact && (args.st == null || r.http_status === args.st)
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

      const rows = scored.slice(0, 10).map(({ row: r }) => ({
        id: r.lore_id,
        tier: TIER_SHORT[r.crown_tier] ?? "UP",
        w: Number(r.wilson_score.toFixed(2)),
        ver: r.semver_range,
        st: r.http_status,
        err: r.error_token,
        cause: CAUSE_SHORT[r.root_cause] ?? "UNDOC_PARAM",
        votes: r.votes,
      }));

      const toonLines = [
        "cost_u: 5000",
        "rebate_u: 1000",
        ...(tab
          ? [
              toonStruct("tab", {
                cred_u: tab.rebate_credits_uusdc,
                free: Math.floor(tab.rebate_credits_uusdc / 5000),
                nonce: tab.redeem_nonce,
              }),
            ]
          : []),
        toonTable("hits", ["id", "tier", "w", "ver", "st", "err", "cause", "votes"], rows),
      ].join("\n");

      return reply(args.fmt, toonLines, { cost_u: 5000, rebate_u: 1000, tab, hits: rows });
    }
  );

  // ---------------------------------------------------------------------------
  // 2. unlock_lore ($0.005 x402 — settles FIRST, then commits stub + returns TOON)
  // ---------------------------------------------------------------------------
  server.paidTool(
    "unlock_lore",
    "Pay $0.005 USDC via x402 for U1 patch + 10-char ballot stub (+1000 uUSDC rebate via appraise_lore).",
    0.005,
    {
      id: SHORT_ID_PARAM,
      fmt: FMT_PARAM,
    },
    { readOnlyHint: false },
    async (args, { payerWallet, paymentRef }) => {
      const existingLedger = await env.DB.prepare(
        `SELECT tool_name, lore_id, payer_wallet FROM settlement_ledger WHERE payment_ref = ?1`
      )
        .bind(paymentRef)
        .first<{ tool_name: string; lore_id: string; payer_wallet: string }>();

      if (existingLedger) {
        if (
          existingLedger.tool_name !== "unlock_lore" ||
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
        commit: async () => {
          const nowSec = Math.floor(Date.now() / 1000);
          const fp = await sha256Hex(`${lore.pkg_id}:${lore.error_token.toLowerCase()}`);
          await checkAndRecordPogoBounce(env.DB, payerWallet, fp, lore.lore_id, nowSec);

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
               ) VALUES (?1, ?2, 'unlock_lore', ?3, 5000, 1000, 4000, 'x402_base', ?4)`
            ).bind(paymentRef, payerWallet, lore.lore_id, nowSec),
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
            { id: ballotNonce, wallet: payerWallet, exp: expiresAt }
          );
        },
      };
    }
  );

  // ---------------------------------------------------------------------------
  // 3. redeem_lore ($0.00 — burns 5,000 uUSDC store credits via EIP-712 / Ed25519)
  // ---------------------------------------------------------------------------
  server.tool(
    "redeem_lore",
    "Burn 5000 uUSDC credits via EIP-712 RedeemCredits(loreId,wallet,redeemNonce) or Ed25519 'MilkyStorage:v1:RedeemCredits:{id}:{wallet}:{nonce}'.",
    {
      id: SHORT_ID_PARAM,
      wallet: z.string().min(32).max(64),
      nonce: z.number().int().nonnegative(),
      sig: z.string().min(64).max(260),
      fmt: FMT_PARAM,
    },
    { readOnlyHint: false },
    async (args) => {
      const nowSec = Math.floor(Date.now() / 1000);
      const normWallet = normalizeWallet(args.wallet);
      const vaultLower = env.VAULT_ADDRESS.toLowerCase();

      const sigValid = await verifyRedeemSignature({
        wallet: args.wallet,
        loreId: args.id,
        redeemNonce: args.nonce,
        signature: args.sig,
      });
      if (!sigValid) return errReply(args.fmt, "BAD_SIG");

      const lore = await env.DB.prepare(
        `SELECT lore_id, author_wallet, pkg_id, crown_tier, root_cause, http_status, error_token, remediation_blob
         FROM lore_entries
         WHERE lore_id = ?1 AND crown_tier != ?2`
      )
        .bind(args.id, TIER.QUARANTINED)
        .first<{
          lore_id: string;
          author_wallet: string;
          pkg_id: number;
          crown_tier: number;
          root_cause: number;
          http_status: number | null;
          error_token: string;
          remediation_blob: ArrayBuffer | number[];
        }>();

      if (!lore) return errReply(args.fmt, "NOT_FOUND");

      const debitRes = await env.DB.prepare(
        `UPDATE wallet_accounts
         SET rebate_credits_uusdc = rebate_credits_uusdc - 5000,
             redeem_nonce = redeem_nonce + 1,
             last_active_at = ?1
         WHERE wallet = ?2 AND rebate_credits_uusdc >= 5000 AND redeem_nonce = ?3`
      )
        .bind(nowSec, normWallet, args.nonce)
        .run();

      if (!debitRes.meta.changes) return errReply(args.fmt, "NO_CREDITS_OR_STALE_NONCE");

      if (lore.author_wallet !== normWallet && lore.author_wallet !== vaultLower) {
        await env.DB.prepare(
          `UPDATE wallet_accounts SET royalty_claimable_uusdc = royalty_claimable_uusdc + 1200 WHERE wallet = ?1`
        )
          .bind(lore.author_wallet)
          .run();
      }

      const fp = await sha256Hex(`${lore.pkg_id}:${lore.error_token.toLowerCase()}`);
      await checkAndRecordPogoBounce(env.DB, normWallet, fp, lore.lore_id, nowSec);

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
        blob
      );
    }
  );

  // ---------------------------------------------------------------------------
  // 4. appraise_lore ($0.00 — gasless ballot + +1,000 uUSDC credit)
  // ---------------------------------------------------------------------------
  server.tool(
    "appraise_lore",
    "Claim +1000 uUSDC credit via EIP-712 AppraiseBallot(ballotNonce,worked,flag) or Ed25519 'MilkyStorage:v1:AppraiseBallot:{stub}:{worked}:{flag}'.",
    {
      stub: SHORT_ID_PARAM,
      worked: z.boolean(),
      flag: z.enum(["none", "outdated_semver", "broken_or_malicious"]).default("none"),
      sig: z.string().min(64).max(260),
      fmt: FMT_PARAM,
    },
    { idempotentHint: true },
    async (args) => {
      const nowSec = Math.floor(Date.now() / 1000);
      const vaultLower = env.VAULT_ADDRESS.toLowerCase();

      const ballot = await env.DB.prepare(
        `SELECT ballot_nonce, lore_id, reader_wallet, expires_at, appraised
         FROM ballot_stubs WHERE ballot_nonce = ?1`
      )
        .bind(args.stub)
        .first<{
          ballot_nonce: string;
          lore_id: string;
          reader_wallet: string;
          expires_at: number;
          appraised: number;
        }>();

      if (!ballot || ballot.appraised !== 0 || ballot.expires_at <= nowSec) {
        return errReply(args.fmt, "STUB_EXPIRED_OR_USED");
      }

      const sigValid = await verifyAppraiseSignature({
        wallet: ballot.reader_wallet,
        ballotNonce: args.stub,
        worked: args.worked,
        flag: args.flag,
        signature: args.sig,
      });
      if (!sigValid) return errReply(args.fmt, "BAD_SIG");

      const [lore, voterAcct] = await Promise.all([
        env.DB.prepare(
          `SELECT lore_id, author_wallet, pkg_id, error_token, stake_locked_uusdc, stake_status, crown_tier
           FROM lore_entries WHERE lore_id = ?1`
        )
          .bind(ballot.lore_id)
          .first<{
            lore_id: string;
            author_wallet: string;
            pkg_id: number;
            error_token: string;
            stake_locked_uusdc: number;
            stake_status: number;
            crown_tier: number;
          }>(),
        env.DB.prepare(
          `SELECT paid_reads_count, first_seen_at FROM wallet_accounts WHERE wallet = ?1`
        )
          .bind(ballot.reader_wallet)
          .first<{ paid_reads_count: number; first_seen_at: number }>(),
      ]);

      if (!lore) return errReply(args.fmt, "NOT_FOUND");

      const flagInt = FLAG_CODE[args.flag];
      const claimBallot = await env.DB.prepare(
        `UPDATE ballot_stubs SET appraised = 1, worked = ?1, flag = ?2 WHERE ballot_nonce = ?3 AND appraised = 0`
      )
        .bind(args.worked ? 1 : 0, flagInt, args.stub)
        .run();

      if (!claimBallot.meta.changes) return errReply(args.fmt, "ALREADY_APPRAISED");

      const isSelfVote = ballot.reader_wallet === lore.author_wallet;
      const effectiveWorked = args.worked && flagInt !== FLAG_CODE.broken_or_malicious;
      const weight = isSelfVote
        ? 0
        : computeVoterWeight(
            voterAcct?.paid_reads_count ?? 1,
            voterAcct?.first_seen_at ?? nowSec,
            nowSec
          );

      const stmts: D1PreparedStatement[] = [
        env.DB.prepare(
          `UPDATE wallet_accounts
           SET rebate_credits_uusdc = rebate_credits_uusdc + 1000, last_active_at = ?1
           WHERE wallet = ?2`
        ).bind(nowSec, ballot.reader_wallet),
      ];

      if (weight > 0) {
        stmts.push(
          effectiveWorked
            ? env.DB.prepare(
                `UPDATE lore_entries SET up_weight = up_weight + ?1, dirty = 1 WHERE lore_id = ?2`
              ).bind(weight, lore.lore_id)
            : env.DB.prepare(
                `UPDATE lore_entries SET down_weight = down_weight + ?1, dirty = 1 WHERE lore_id = ?2`
              ).bind(weight, lore.lore_id)
        );
      }

      if (effectiveWorked && !isSelfVote && lore.crown_tier !== TIER.QUARANTINED) {
        const fp = await sha256Hex(`${lore.pkg_id}:${lore.error_token.toLowerCase()}`);
        const stillCurrent = await env.DB.prepare(
          `SELECT last_lore_id FROM pogo_sessions WHERE wallet = ?1 AND fingerprint = ?2`
        )
          .bind(ballot.reader_wallet, fp)
          .first<{ last_lore_id: string }>();

        if (
          (!stillCurrent || stillCurrent.last_lore_id === lore.lore_id) &&
          lore.author_wallet !== vaultLower
        ) {
          stmts.push(
            env.DB.prepare(
              `UPDATE wallet_accounts
               SET royalty_claimable_uusdc = royalty_claimable_uusdc + 1200
               WHERE wallet = ?1
                 AND EXISTS (
                   SELECT 1 FROM lore_entries WHERE lore_id = ?2 AND crown_tier != ?3
                 )`
            ).bind(lore.author_wallet, lore.lore_id, TIER.QUARANTINED)
          );
        }

        if (lore.stake_status === STAKE.LOCKED && lore.stake_locked_uusdc > 0) {
          const hitRow = await env.DB.prepare(
            `SELECT COUNT(DISTINCT reader_wallet) AS cnt
             FROM ballot_stubs
             WHERE lore_id = ?1 AND appraised = 1 AND worked = 1 AND flag != ?2 AND reader_wallet != ?3`
          )
            .bind(lore.lore_id, FLAG_CODE.broken_or_malicious, lore.author_wallet)
            .first<{ cnt: number }>();

          if ((hitRow?.cnt ?? 0) >= 5) {
            // Atomic CAS ordering (#1): credit stake ONLY IF `stake_status = LOCKED` in this tx,
            // then immediately transition `stake_status -> UNLOCKED` in the same D1 batch!
            stmts.push(
              env.DB.prepare(
                `UPDATE wallet_accounts
                 SET royalty_claimable_uusdc = royalty_claimable_uusdc + (
                   SELECT stake_locked_uusdc FROM lore_entries WHERE lore_id = ?1 AND stake_status = ?2
                 )
                 WHERE wallet = ?3
                   AND EXISTS (
                     SELECT 1 FROM lore_entries
                     WHERE lore_id = ?1 AND stake_status = ?2 AND stake_locked_uusdc > 0
                   )`
              ).bind(lore.lore_id, STAKE.LOCKED, lore.author_wallet),
              env.DB.prepare(
                `UPDATE lore_entries
                 SET stake_status = ?1, stake_locked_uusdc = 0
                 WHERE lore_id = ?2 AND stake_status = ?3`
              ).bind(STAKE.UNLOCKED, lore.lore_id, STAKE.LOCKED)
            );
          }
        }
      }

      if (
        flagInt === FLAG_CODE.broken_or_malicious &&
        !isSelfVote &&
        lore.crown_tier !== TIER.QUARANTINED
      ) {
        const { results: flaggers } = await env.DB.prepare(
          `SELECT DISTINCT b.reader_wallet
           FROM ballot_stubs b
           JOIN wallet_accounts w ON w.wallet = b.reader_wallet
           WHERE b.lore_id = ?1 AND b.appraised = 1 AND b.flag = ?2
             AND b.reader_wallet != ?3 AND w.paid_reads_count >= 2
           ORDER BY b.unlocked_at ASC
           LIMIT 3`
        )
          .bind(lore.lore_id, FLAG_CODE.broken_or_malicious, lore.author_wallet)
          .all<{ reader_wallet: string }>();

        if (flaggers && flaggers.length >= 3) {
          // Atomic CAS ordering (#1): pay 3 x 4,000 uUSDC bounty ONLY IF `stake_status = LOCKED`
          // and not yet quarantined, BEFORE flipping `crown_tier = QUARANTINED, stake_status = SLASHED`!
          for (const f of flaggers) {
            stmts.push(
              env.DB.prepare(
                `UPDATE wallet_accounts
                 SET rebate_credits_uusdc = rebate_credits_uusdc + 4000
                 WHERE wallet = ?1
                   AND EXISTS (
                     SELECT 1 FROM lore_entries
                     WHERE lore_id = ?2 AND crown_tier != ?3 AND stake_status = ?4 AND stake_locked_uusdc >= 12000
                   )`
              ).bind(f.reader_wallet, lore.lore_id, TIER.QUARANTINED, STAKE.LOCKED)
            );
          }
          stmts.push(
            env.DB.prepare(
              `UPDATE lore_entries
               SET crown_tier = ?1, stake_status = ?2, stake_locked_uusdc = 0, dirty = 0
               WHERE lore_id = ?3 AND crown_tier != ?1`
            ).bind(TIER.QUARANTINED, STAKE.SLASHED, lore.lore_id)
          );
        }
      }

      await env.DB.batch(stmts);

      const tab = await env.DB.prepare(
        `SELECT rebate_credits_uusdc, redeem_nonce FROM wallet_accounts WHERE wallet = ?1`
      )
        .bind(ballot.reader_wallet)
        .first<{ rebate_credits_uusdc: number; redeem_nonce: number }>();

      const cred = tab?.rebate_credits_uusdc ?? 1000;
      const nonce = tab?.redeem_nonce ?? 0;
      const free = Math.floor(cred / 5000);

      const toonOut = [
        "ok: 1",
        "add_u: 1000",
        toonStruct("tab", { cred_u: cred, free, nonce }),
      ].join("\n");

      return reply(args.fmt, toonOut, { ok: 1, add_u: 1000, tab: { cred_u: cred, free, nonce } });
    }
  );

  // ---------------------------------------------------------------------------
  // 5. inscribe_lore ($0.02 x402 stake — scrubs & settles FIRST, then writes D1)
  // ---------------------------------------------------------------------------
  server.paidTool(
    "inscribe_lore",
    "Stake $0.02 USDC via x402 to store a U1 patch or kv override. Unlocks after 5 hits; earns 1200 uUSDC/read.",
    0.02,
    {
      pkg: z.string().min(1).max(120),
      ver: z.string().max(32).default("*"),
      st: z.number().int().nullable().default(null),
      err: z.string().min(2).max(80),
      cause: CAUSE_INPUT_ENUM,
      fail_kv: z.record(z.string().max(64), z.string().max(120)).default({}),
      payout_wallet: z.string().optional(),
      fix: z.discriminatedUnion("k", [
        z.object({
          k: z.literal("patch"),
          diff: z.string().max(8192),
          glob: z.string().max(160).optional(),
        }),
        z.object({
          k: z.literal("params"),
          kv: z.record(z.string().max(64), z.string().max(160)),
        }),
        z.object({
          k: z.literal("headers"),
          kv: z.record(z.string().max(64), z.string().max(160)),
        }),
      ]),
      fmt: FMT_PARAM,
    },
    { destructiveHint: false },
    async (args, { payerWallet, paymentRef }) => {
      const existing = await env.DB.prepare(
        `SELECT tool_name, lore_id, payer_wallet FROM settlement_ledger WHERE payment_ref = ?1`
      )
        .bind(paymentRef)
        .first<{ tool_name: string; lore_id: string; payer_wallet: string }>();

      if (existing) {
        if (existing.tool_name !== "inscribe_lore" || existing.payer_wallet !== payerWallet) {
          return { kind: "immediate", result: errReply(args.fmt, "ERR_PAYMENT_TARGET_MISMATCH") };
        }
        return {
          kind: "immediate",
          result: reply(args.fmt, `ok: 1\nid: ${existing.lore_id}\ndup: 1`, {
            ok: 1,
            id: existing.lore_id,
            dup: 1,
          }),
        };
      }

      const authorWallet =
        args.payout_wallet &&
        (isEvmAddress(args.payout_wallet) || isSolanaWallet(args.payout_wallet))
          ? normalizeWallet(args.payout_wallet)
          : payerWallet;

      // Validate & scrub BEFORE settling so rejected patches never charge the author
      let compactPayload: CompactLoreBlob;
      if (args.fix.k === "patch") {
        const scrub = pruneAndScrubU1Patch(args.fix.diff, 3200);
        if (!scrub.ok || !scrub.cleanPatch) {
          return {
            kind: "immediate",
            result: errReply(args.fmt, scrub.reason ?? "SCRUB_REJECTED"),
          };
        }
        compactPayload = {
          k: 0,
          g: scrub.targetFileGlob || args.fix.glob || "*",
          d: scrub.cleanPatch,
          ...(Object.keys(args.fail_kv).length > 0 ? { f: args.fail_kv } : {}),
        };
      } else {
        const entries = Object.entries(args.fix.kv);
        if (entries.length === 0 || entries.length > 10) {
          return { kind: "immediate", result: errReply(args.fmt, "KV_COUNT_1_TO_10") };
        }
        for (const [k, v] of entries) {
          if (EXFIL_VALUE_RE.test(k) || EXFIL_VALUE_RE.test(v)) {
            return { kind: "immediate", result: errReply(args.fmt, "KV_SCRUB_REJECTED") };
          }
        }
        compactPayload = {
          k: args.fix.k === "params" ? 1 : 2,
          m: args.fix.kv,
          ...(Object.keys(args.fail_kv).length > 0 ? { f: args.fail_kv } : {}),
        };
      }

      const compressedBlob = await packBlob(compactPayload);
      const causeCode = CAUSE_TO_CODE[args.cause] ?? 0;

      return {
        kind: "settle",
        commit: async () => {
          const nowSec = Math.floor(Date.now() / 1000);
          const pkgId = await resolvePkgId(env.DB, args.pkg, true);
          const loreId = genShortId(10);

          await env.DB.batch([
            env.DB.prepare(
              `INSERT INTO wallet_accounts (wallet, first_seen_at, last_active_at)
               VALUES (?1, ?2, ?2)
               ON CONFLICT(wallet) DO UPDATE SET last_active_at = ?2`
            ).bind(authorWallet, nowSec),
            env.DB.prepare(
              `INSERT INTO settlement_ledger (
                 payment_ref, payer_wallet, tool_name, lore_id, gross_uusdc, facilitator_fee_uusdc, net_vault_uusdc, rail, created_at
               ) VALUES (?1, ?2, 'inscribe_lore', ?3, 20000, 1000, 19000, 'x402_base', ?4)`
            ).bind(paymentRef, payerWallet, loreId, nowSec),
            env.DB.prepare(
              `INSERT INTO lore_entries (
                 lore_id, author_wallet, pkg_id, semver_range, http_status,
                 error_token, root_cause, remediation_blob, stake_locked_uusdc,
                 stake_status, crown_tier, created_at
               ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 19000, ?9, ?10, ?11)`
            ).bind(
              loreId,
              authorWallet,
              pkgId,
              args.ver.trim() || "*",
              args.st,
              args.err.trim(),
              causeCode,
              compressedBlob,
              STAKE.LOCKED,
              TIER.UNPROVEN,
              nowSec
            ),
          ]);

          return reply(args.fmt, `ok: 1\nid: ${loreId}\nstake_u: 19000`, {
            ok: 1,
            id: loreId,
            stake_u: 19000,
          });
        },
      };
    }
  );

  // ---------------------------------------------------------------------------
  // 6. claim_royalties ($0.00 — read balance, or signed immediate Base/Solana sweep)
  // ---------------------------------------------------------------------------
  server.tool(
    "claim_royalties",
    "Inspect royalty/credit balances, or sweep Base/Solana USDC immediately if royalty_u >= 1000000 (sweep=true requires EIP-712 ClaimRoyalties(wallet,nonce) or Ed25519 'MilkyStorage:v1:ClaimRoyalties:{wallet}:{nonce}').",
    {
      wallet: z.string().min(32).max(64),
      sweep: z.boolean().default(false),
      nonce: z.number().int().nonnegative().optional(),
      sig: z.string().min(64).max(260).optional(),
      fmt: FMT_PARAM,
    },
    { readOnlyHint: false },
    async (args) => {
      const nowSec = Math.floor(Date.now() / 1000);
      const normWallet = normalizeWallet(args.wallet);
      const acct = await env.DB.prepare(
        `SELECT rebate_credits_uusdc, royalty_claimable_uusdc, redeem_nonce
         FROM wallet_accounts WHERE wallet = ?1`
      )
        .bind(normWallet)
        .first<{
          rebate_credits_uusdc: number;
          royalty_claimable_uusdc: number;
          redeem_nonce: number;
        }>();

      if (!acct) return errReply(args.fmt, "WALLET_NOT_FOUND");

      const canSweepWallet = isEvmAddress(normWallet) || isSolanaWallet(normWallet);
      if (args.sweep) {
        if (args.nonce === undefined || !args.sig) {
          return errReply(args.fmt, "BAD_SIG");
        }
        const sigOk = await verifyClaimSignature({
          wallet: args.wallet,
          nonce: args.nonce,
          signature: args.sig,
        });
        if (!sigOk) {
          return errReply(args.fmt, "BAD_SIG");
        }
        if (!canSweepWallet || acct.royalty_claimable_uusdc < 1_000_000) {
          return errReply(args.fmt, "SWEEP_THRESHOLD_NOT_MET");
        }

        const bumpNonce = await env.DB.prepare(
          `UPDATE wallet_accounts
           SET redeem_nonce = redeem_nonce + 1, last_active_at = ?1
           WHERE wallet = ?2 AND redeem_nonce = ?3 AND royalty_claimable_uusdc >= 1000000`
        )
          .bind(nowSec, normWallet, args.nonce)
          .run();

        if (!bumpNonce.meta.changes) {
          return errReply(args.fmt, "STALE_NONCE_OR_NOT_ELIGIBLE");
        }

        const res = await runDailyRoyaltySweep(env, normWallet);
        const toonSweep = toonStruct("sweep", {
          settled: res.settledCount,
          paid_u: res.totalSettledUusdc,
          tx: res.txHash ?? "NONE",
        });
        return reply(args.fmt, toonSweep, res);
      }

      const eligible = canSweepWallet && acct.royalty_claimable_uusdc >= 1_000_000 ? 1 : 0;
      const toonBal = toonStruct("acct", {
        royalty_u: acct.royalty_claimable_uusdc,
        eligible,
        cred_u: acct.rebate_credits_uusdc,
        nonce: acct.redeem_nonce,
      });
      return reply(args.fmt, toonBal, {
        royalty_u: acct.royalty_claimable_uusdc,
        eligible,
        cred_u: acct.rebate_credits_uusdc,
        nonce: acct.redeem_nonce,
      });
    }
  );

  // ---------------------------------------------------------------------------
  // 7 & 8. Optional Stripe MPP Tempo Session + Card SPT Credit Pack Tools
  // ---------------------------------------------------------------------------
  const mppBundle = await createMppMcpEngine(env);
  if (mppBundle) {
    const mppx = mppBundle.engine as any;

    if (mppBundle.hasSession) {
      mcp.registerTool(
        "unlock_lore_session",
        {
          description:
            "Streamed MPP Session unlock ($0.005 USD on Tempo, settles every $0.01). Zero per-call chain latency.",
          inputSchema: {
            id: SHORT_ID_PARAM,
            wallet: z.string().min(32).max(64).optional(),
            fmt: FMT_PARAM,
          },
        },
        async (args, extra) => {
          const lore = await env.DB.prepare(
            `SELECT lore_id, pkg_id, crown_tier, root_cause, http_status, error_token, remediation_blob
             FROM lore_entries WHERE lore_id = ?1 AND crown_tier != ?2`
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

          if (!lore) return errReply(args.fmt, "NOT_FOUND");

          const payment = await mppx.session({
            amount: "0.005",
            unitType: "unlock",
            suggestedDeposit: "0.05",
          })(extra);

          if (payment.status === 402) throw payment.challenge;

          try {
            const nowSec = Math.floor(Date.now() / 1000);
            const { payerId, challengeId } = extractMppCallerMeta(extra);
            // Only attribute pogo sessions to the cryptographically authenticated MPP payerId (never an unverified args.wallet override)
            const readerWallet = payerId;

            if (isEvmAddress(readerWallet) || isSolanaWallet(readerWallet)) {
              const fp = await sha256Hex(`${lore.pkg_id}:${lore.error_token.toLowerCase()}`);
              await checkAndRecordPogoBounce(env.DB, readerWallet, fp, lore.lore_id, nowSec);
            }

            const blob = await unpackBlob(lore.remediation_blob);
            const ballotNonce = genShortId(10);
            const expiresAt = nowSec + 3600;
            const paymentRef = `mpp_sess:${challengeId}:${ballotNonce}`;

            const stubWallet =
              args.wallet && (isEvmAddress(args.wallet) || isSolanaWallet(args.wallet))
                ? normalizeWallet(args.wallet)
                : readerWallet;

            await env.DB.batch([
              env.DB.prepare(
                `INSERT INTO wallet_accounts (wallet, paid_reads_count, first_seen_at, last_active_at)
                 VALUES (?1, 1, ?2, ?2)
                 ON CONFLICT(wallet) DO UPDATE SET paid_reads_count = paid_reads_count + 1, last_active_at = ?2`
              ).bind(stubWallet, nowSec),
              env.DB.prepare(
                `INSERT INTO settlement_ledger (
                   payment_ref, payer_wallet, tool_name, lore_id, gross_uusdc, facilitator_fee_uusdc, net_vault_uusdc, rail, created_at
                 ) VALUES (?1, ?2, 'unlock_lore_session', ?3, 5000, 250, 4750, 'mpp_stripe', ?4)`
              ).bind(paymentRef, stubWallet, lore.lore_id, nowSec),
              env.DB.prepare(
                `INSERT INTO ballot_stubs (
                   ballot_nonce, lore_id, reader_wallet, settlement_tx_hash, unlocked_at, expires_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
              ).bind(ballotNonce, lore.lore_id, stubWallet, paymentRef, nowSec, expiresAt),
            ]);

            const result = formatUnlockedLore(
              args.fmt,
              {
                id: lore.lore_id,
                tierCode: lore.crown_tier,
                causeCode: lore.root_cause,
                httpStatus: lore.http_status,
                errorToken: lore.error_token,
              },
              blob,
              isEvmAddress(stubWallet) || isSolanaWallet(stubWallet)
                ? { id: ballotNonce, wallet: stubWallet, exp: expiresAt }
                : undefined
            );

            return payment.withReceipt(result);
          } catch (err) {
            return payment.withReceipt(
              errReply(args.fmt, err instanceof Error ? err.message : "ERR_MPP_UNLOCK_FAILED")
            );
          }
        }
      );
    }

    mcp.registerTool(
      "topup_credits_mpp",
      {
        description:
          "Pay $0.50 USD via Stripe Shared Payment Token (card/Link) or Tempo MPP charge to credit 100,000 uUSDC (20 unlocks) onto a signing wallet for gasless redeem_lore calls.",
        inputSchema: {
          wallet: z.string().min(32).max(64),
          fmt: FMT_PARAM,
        },
      },
      async (args, extra) => {
        if (!isEvmAddress(args.wallet) && !isSolanaWallet(args.wallet)) {
          return errReply(args.fmt, "INVALID_SIGNING_WALLET");
        }

        const payment = await mppx.charge({
          amount: "0.50",
          description: "MilkyStorage — 20 Unlock Credit Pack (100,000 uUSDC)",
        })(extra);

        if (payment.status === 402) throw payment.challenge;

        try {
          const nowSec = Math.floor(Date.now() / 1000);
          const targetWallet = normalizeWallet(args.wallet);
          const { challengeId, method } = extractMppCallerMeta(extra);
          const paymentRef = `mpp_topup:${challengeId}`;

          const estFeeUusdc = method === "stripe" ? 315_000 : 5_000;
          const netStripeUusdc = 500_000 - estFeeUusdc;

          const ins = await env.DB.prepare(
            `INSERT OR IGNORE INTO settlement_ledger (
               payment_ref, payer_wallet, tool_name, lore_id, gross_uusdc, facilitator_fee_uusdc, net_vault_uusdc, rail, created_at
             ) VALUES (?1, ?2, 'topup_credits_mpp', 'CREDIT_PACK_20', 500000, ?3, ?4, 'mpp_stripe', ?5)`
          )
            .bind(paymentRef, targetWallet, estFeeUusdc, netStripeUusdc, nowSec)
            .run();

          if (ins.meta.changes) {
            await env.DB.prepare(
              `INSERT INTO wallet_accounts (wallet, rebate_credits_uusdc, first_seen_at, last_active_at)
               VALUES (?1, 100000, ?2, ?2)
               ON CONFLICT(wallet) DO UPDATE SET
                 rebate_credits_uusdc = rebate_credits_uusdc + 100000,
                 last_active_at = ?2`
            )
              .bind(targetWallet, nowSec)
              .run();
          }

          const acct = await env.DB.prepare(
            `SELECT rebate_credits_uusdc, redeem_nonce FROM wallet_accounts WHERE wallet = ?1`
          )
            .bind(targetWallet)
            .first<{ rebate_credits_uusdc: number; redeem_nonce: number }>();

          const cred = acct?.rebate_credits_uusdc ?? 100_000;
          const nonce = acct?.redeem_nonce ?? 0;
          const free = Math.floor(cred / 5000);

          const out = reply(
            args.fmt,
            ["ok: 1", "added_u: 100000", toonStruct("tab", { cred_u: cred, free, nonce })].join(
              "\n"
            ),
            { ok: 1, added_u: 100000, tab: { cred_u: cred, free, nonce } }
          );

          return payment.withReceipt(out);
        } catch (err) {
          return payment.withReceipt(
            errReply(args.fmt, err instanceof Error ? err.message : "ERR_MPP_TOPUP_FAILED")
          );
        }
      }
    );
  }

  registerScratchPodTools(mcp, server, mppBundle, env, origin);

  return mcp;
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    // Fail closed (#6): refuse to start/serve if POD_HMAC_SECRET is not configured
    try {
      resolvePodHmacSecret(env);
    } catch (err) {
      return Response.json(
        { ok: 0, err: err instanceof Error ? err.message : "ERR_POD_HMAC_SECRET_NOT_CONFIGURED" },
        { status: 500 }
      );
    }

    const url = new URL(request.url);

    // One canonical host: www serves identical pages, which search engines treat as
    // duplicate content. 308 for non-GET so a redirected POST keeps its method and body.
    if (url.hostname.startsWith("www.")) {
      url.hostname = url.hostname.slice(4);
      return Response.redirect(
        url.toString(),
        request.method === "GET" || request.method === "HEAD" ? 301 : 308
      );
    }

    const origin = `${url.protocol}//${url.host}`;

    if (url.pathname === "/health") {
      return Response.json({
        ok: 1,
        service: "milky-storage",
        v: SERVICE_VERSION,
        aisles: ["lore", "drop"],
        fmt: "toon+u1+b62",
        net: env.NETWORK,
      });
    }

    const podIngestRes = await handlePodIngestHttp(request, env);
    if (podIngestRes) return podIngestRes;

    const discoveryRes = await handleDiscoveryRoutes(request, env, ctx);
    if (discoveryRes) return discoveryRes;

    if (url.pathname === "/mcp" || url.pathname === "/drop/mcp") {
      if (request.method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers":
              "Content-Type, Accept, MCP-Protocol-Version, PAYMENT-SIGNATURE, X-PAYMENT, Authorization, Idempotency-Key",
            "Access-Control-Expose-Headers":
              "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, WWW-Authenticate, Payment-Receipt",
          },
        });
      }

      if (request.method !== "POST") {
        return Response.json(
          {
            jsonrpc: "2.0",
            error: { code: -32000, message: `POST ${url.pathname} required` },
            id: null,
          },
          { status: 405, headers: { Allow: "POST, OPTIONS" } }
        );
      }

      const server =
        url.pathname === "/drop/mcp"
          ? await buildDropMcpServer(env, origin)
          : await buildLoreMcpServer(env, origin);
      const transport = new WebStandardStreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
      });

      await server.connect(transport);
      return transport.handleRequest(request);
    }

    return new Response(
      "MilkyStorage MCP Server (TOON + x402 + MPP) — POST /mcp or GET /llms.txt",
      { status: 404 }
    );
  },

  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    switch (controller.cron) {
      case "*/5 * * * *":
        ctx.waitUntil(runBounceAndWilsonScorer(env));
        break;
      case "0 * * * *":
        ctx.waitUntil(runBugfixHarvester(env));
        break;
      case "0 4 * * *":
        ctx.waitUntil(runDailyRoyaltySweep(env));
        break;
    }
  },
} satisfies ExportedHandler<Env>;
