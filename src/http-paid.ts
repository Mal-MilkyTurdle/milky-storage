// src/http-paid.ts
import type { FacilitatorConfig } from "@x402/core/server";
import type { Hex } from "viem";
import { z } from "zod";
import {
  buildX402HttpChallenge,
  processX402HttpPayment,
  type BazaarPostSpec,
  type X402HttpConfig,
} from "./auth";
import { SHORT_ID_RE } from "./codec";
import { createMppHttpEngine, extractMppHttpCallerMeta, type MppEnv } from "./mpp";
import { resolvePodHmacSecret } from "./scratch-pod";
import {
  computeClientIpHash,
  prepareOpenPod,
  prepareUnlockLore,
  runScoutLore,
  tryLoreFree,
  type CoreServiceEnv,
  type ServiceReply,
} from "./service";

export interface PaidRestEnv extends CoreServiceEnv, MppEnv {}

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Accept, PAYMENT-SIGNATURE, X-PAYMENT, Authorization, Idempotency-Key",
  "Access-Control-Expose-Headers":
    "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, WWW-Authenticate, Payment-Receipt",
  "Cache-Control": "no-store",
} as const;

const FMT_SCHEMA = z.enum(["toon", "json"]).default("toon");

const UNLOCK_BODY_SCHEMA = z.object({
  id: z.string().regex(SHORT_ID_RE),
  fmt: FMT_SCHEMA,
});

const OPEN_POD_BODY_SCHEMA = z.object({
  table: z.string().min(1).max(56).default("records"),
  src_url: z.string().url().max(2048).optional(),
  src_fmt: z.enum(["auto", "ndjson", "json", "csv", "tsv"]).default("auto"),
  fts_cols: z.array(z.string().min(1).max(56)).max(5).optional(),
  public_bounty: z.boolean().default(false),
  payout_wallet: z.string().max(64).optional(),
  fmt: FMT_SCHEMA,
});

const UNLOCK_BAZAAR_SPEC: BazaarPostSpec = {
  inputExample: { id: "YsvQq5HJ0h", fmt: "json" },
  inputSchema: {
    type: "object",
    properties: {
      id: { type: "string", pattern: "^[0-9A-Za-z]{10}$", description: "10-char Base62 lore ID from GET /v1/lore/scout" },
      fmt: { type: "string", enum: ["toon", "json"], default: "toon" },
    },
    required: ["id"],
  },
  outputExample: {
    id: "YsvQq5HJ0h",
    tier: "VF",
    cause: "TYPE_DESYNC",
    trig: { st: null, err: "InsufficientFundsError", params: {} },
    stub: { id: "9xKm2PqR4t", wallet: "0x70997970c51812dc3a010c7d01b50e0d17dc79c8", exp: 1794900000, rebate_u: 1000 },
    remediation: { kind: "unified_diff", glob: "src/errors/transaction.ts", diff: "..." },
  },
};

const OPEN_POD_BAZAAR_SPEC: BazaarPostSpec = {
  inputExample: { table: "logs", src_fmt: "ndjson", fts_cols: ["message"], fmt: "json" },
  inputSchema: {
    type: "object",
    properties: {
      table: { type: "string", default: "records" },
      src_url: { type: "string", format: "uri" },
      src_fmt: { type: "string", enum: ["auto", "ndjson", "json", "csv", "tsv"], default: "auto" },
      fts_cols: { type: "array", items: { type: "string" }, maxItems: 5 },
      public_bounty: { type: "boolean", default: false },
      payout_wallet: { type: "string" },
      fmt: { type: "string", enum: ["toon", "json"], default: "toon" },
    },
  },
  outputExample: {
    ok: 1,
    pod: { id: "Ab12Cd34Ef", read_cap: "...", write_cap: "...", fuel: 15, ttl_s: 86400 },
    ingest_url: "https://milkycache.dev/pod/Ab12Cd34Ef/ingest?cap=...",
  },
};

function serviceReplyToHttpResponse(
  res: ServiceReply,
  fmt: "toon" | "json",
  errorStatus = 400
): Response {
  const errCode =
    res.isError && res.jsonPayload && typeof res.jsonPayload === "object"
      ? String((res.jsonPayload as Record<string, unknown>).err ?? "")
      : "";

  const status = !res.isError
    ? 200
    : errCode === "NOT_FOUND" || errCode === "ERR_POD_NOT_FOUND"
      ? 404
      : errCode === "ERR_TRIAL_LIMIT_REACHED"
        ? 429
        : errCode === "ERR_TRIAL_HOUSE_ONLY" || errCode === "ERR_PAYMENT_TARGET_MISMATCH"
          ? 403
          : errorStatus;

  if (fmt === "json") {
    return Response.json(res.jsonPayload ?? { text: res.content[0]?.text ?? "" }, {
      status,
      headers: CORS_HEADERS,
    });
  }

  return new Response(res.toonText ?? res.content[0]?.text ?? "", {
    status,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      ...CORS_HEADERS,
    },
  });
}

function hasMppPaymentAuth(request: Request): boolean {
  const auth = request.headers.get("Authorization") ?? "";
  return /^payment\s+/i.test(auth.trim());
}

function hasX402PaymentHeader(request: Request): boolean {
  return Boolean(request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT"));
}

async function buildDualChallengeResponse(params: {
  request: Request;
  env: PaidRestEnv;
  origin: string;
  x402Cfg: X402HttpConfig;
  url: string;
  description: string;
  priceUSD: number;
  mppAmount: string;
  bazaar: BazaarPostSpec;
}): Promise<Response> {
  const x402Challenge = await buildX402HttpChallenge(params.x402Cfg, {
    url: params.url,
    description: params.description,
    priceUSD: params.priceUSD,
    bazaar: params.bazaar,
  });

  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "PAYMENT-REQUIRED": x402Challenge.headerValue,
    ...CORS_HEADERS,
  });

  let mppWwwAuth: string | null = null;
  const host = new URL(params.origin).host;
  const mppHttp = await createMppHttpEngine(params.env, host);
  if (mppHttp) {
    try {
      const mppRes = await (mppHttp.engine as any).charge({
        amount: params.mppAmount,
        description: params.description,
      })(params.request);
      if (mppRes?.status === 402 && mppRes.challenge instanceof Response) {
        mppWwwAuth = mppRes.challenge.headers.get("WWW-Authenticate");
        if (mppWwwAuth) {
          headers.set("WWW-Authenticate", mppWwwAuth);
        }
      }
    } catch {
      // Fall back cleanly to x402 challenge if MPP challenge construction fails
    }
  }

  return new Response(
    JSON.stringify({
      ...x402Challenge.payload,
      ...(mppWwwAuth ? { mpp: { www_authenticate: mppWwwAuth, amount_usd: params.mppAmount } } : {}),
    }),
    { status: 402, headers }
  );
}

export async function handlePaidRestRoutes(
  request: Request,
  env: PaidRestEnv,
  origin: string,
  facilitator: FacilitatorConfig
): Promise<Response | null> {
  const url = new URL(request.url);
  const path = url.pathname;

  if (!path.startsWith("/v1/")) return null;

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  // 1. Free scout lookup: GET /v1/lore/scout?pkg=...&err=...&st=...&wallet=...&fmt=toon|json
  if (path === "/v1/lore/scout") {
    if (request.method !== "GET") {
      return Response.json({ err: "METHOD_NOT_ALLOWED" }, { status: 405, headers: CORS_HEADERS });
    }
    const pkg = url.searchParams.get("pkg")?.trim() ?? "";
    if (!pkg || pkg.length > 120) {
      return Response.json({ err: "INVALID_PKG" }, { status: 400, headers: CORS_HEADERS });
    }
    const fmt = url.searchParams.get("fmt") === "json" ? "json" : "toon";
    const rawSt = url.searchParams.get("st");
    const st = rawSt !== null && /^\d{3}$/.test(rawSt) ? Number(rawSt) : undefined;
    const out = await runScoutLore(env, {
      pkg,
      err: url.searchParams.get("err") ?? undefined,
      ver: url.searchParams.get("ver") ?? undefined,
      st,
      wallet: url.searchParams.get("wallet") ?? undefined,
      fmt,
    });
    return serviceReplyToHttpResponse(out, fmt);
  }

  // 2. Free daily taste test: POST /v1/lore/try { id, fmt? }
  if (path === "/v1/lore/try") {
    if (request.method !== "POST") {
      return Response.json({ err: "METHOD_NOT_ALLOWED" }, { status: 405, headers: CORS_HEADERS });
    }
    let rawBody: unknown;
    try {
      rawBody = await request.json();
    } catch {
      return Response.json({ err: "INVALID_JSON" }, { status: 400, headers: CORS_HEADERS });
    }
    const parsed = UNLOCK_BODY_SCHEMA.safeParse(rawBody);
    if (!parsed.success) {
      return Response.json({ err: "INVALID_PARAMS" }, { status: 400, headers: CORS_HEADERS });
    }
    const hmacSecret = resolvePodHmacSecret(env);
    const ipHash = await computeClientIpHash(request, hmacSecret);
    const out = await tryLoreFree(env, parsed.data, ipHash);
    return serviceReplyToHttpResponse(out, parsed.data.fmt);
  }

  const x402Cfg: X402HttpConfig = {
    network: env.NETWORK,
    recipient: env.VAULT_ADDRESS as Hex,
    facilitator,
  };

  // 3. Dual-rail HTTP 402 unlock: POST /v1/lore/unlock { id, fmt? }
  if (path === "/v1/lore/unlock") {
    if (request.method !== "POST") {
      return Response.json({ err: "METHOD_NOT_ALLOWED" }, { status: 405, headers: CORS_HEADERS });
    }

    const endpointUrl = `${origin}/v1/lore/unlock`;
    const description =
      "Unlock verified U1 SDK/API bugfix patch in TOON or JSON + single-use +1000 uUSDC appraisal rebate stub ($0.005).";

    // Unpaid probe (including mppx inspect / Bazaar / agentcash discovery) -> return dual 402 immediately
    if (!hasX402PaymentHeader(request) && !hasMppPaymentAuth(request)) {
      return buildDualChallengeResponse({
        request,
        env,
        origin,
        x402Cfg,
        url: endpointUrl,
        description,
        priceUSD: 0.005,
        mppAmount: "0.005",
        bazaar: UNLOCK_BAZAAR_SPEC,
      });
    }

    let rawBody: unknown;
    try {
      rawBody = await request.json();
    } catch {
      return Response.json({ err: "INVALID_JSON" }, { status: 400, headers: CORS_HEADERS });
    }
    const parsed = UNLOCK_BODY_SCHEMA.safeParse(rawBody);
    if (!parsed.success) {
      return Response.json({ err: "INVALID_PARAMS" }, { status: 400, headers: CORS_HEADERS });
    }

    if (hasMppPaymentAuth(request)) {
      const mppHttp = await createMppHttpEngine(env, url.host);
      if (!mppHttp) {
        return Response.json({ err: "MPP_NOT_CONFIGURED" }, { status: 503, headers: CORS_HEADERS });
      }
      const mppPayment = await (mppHttp.engine as any).charge({
        amount: "0.005",
        description,
      })(request);
      if (mppPayment.status === 402) {
        return mppPayment.challenge as Response;
      }

      const { payerId, challengeId, method } = extractMppHttpCallerMeta(request);
      const outcome = await prepareUnlockLore(env, parsed.data, {
        payerWallet: payerId,
        paymentRef: `mpp_http:${challengeId}`,
      });

      const serviceOut =
        outcome.kind === "immediate"
          ? outcome.result
          : await outcome.commit({
              rail: method === "stripe" ? "mpp_stripe" : "mpp_tempo",
              feeUusdc: method === "stripe" ? 1000 : 250,
              toolName: "unlock_lore",
            });

      return mppPayment.withReceipt(serviceReplyToHttpResponse(serviceOut, parsed.data.fmt));
    }

    return processX402HttpPayment(
      request,
      x402Cfg,
      { url: endpointUrl, description, priceUSD: 0.005, bazaar: UNLOCK_BAZAAR_SPEC },
      async (paymentCtx) => {
        const outcome = await prepareUnlockLore(env, parsed.data, paymentCtx);
        if (outcome.kind === "immediate") {
          return {
            kind: "immediate",
            response: serviceReplyToHttpResponse(outcome.result, parsed.data.fmt),
          };
        }
        return {
          kind: "settle",
          commit: async () => {
            const committed = await outcome.commit({
              rail: "x402_base",
              feeUusdc: 1000,
              toolName: "unlock_lore",
            });
            return serviceReplyToHttpResponse(committed, parsed.data.fmt);
          },
        };
      }
    );
  }

  // 4. Dual-rail HTTP 402 ScratchPod open: POST /v1/pod/open
  if (path === "/v1/pod/open") {
    if (request.method !== "POST") {
      return Response.json({ err: "METHOD_NOT_ALLOWED" }, { status: 405, headers: CORS_HEADERS });
    }

    const endpointUrl = `${origin}/v1/pod/open`;
    const description =
      "Allocate an isolated 24h SQLite + FTS5 ScratchPod Durable Object with 15 prepaid SQL queries and 50 MB zero-token ingest ($0.015).";

    if (!hasX402PaymentHeader(request) && !hasMppPaymentAuth(request)) {
      return buildDualChallengeResponse({
        request,
        env,
        origin,
        x402Cfg,
        url: endpointUrl,
        description,
        priceUSD: 0.015,
        mppAmount: "0.015",
        bazaar: OPEN_POD_BAZAAR_SPEC,
      });
    }

    let rawBody: unknown = {};
    try {
      const txt = await request.text();
      if (txt.trim()) rawBody = JSON.parse(txt);
    } catch {
      return Response.json({ err: "INVALID_JSON" }, { status: 400, headers: CORS_HEADERS });
    }
    const parsed = OPEN_POD_BODY_SCHEMA.safeParse(rawBody);
    if (!parsed.success) {
      return Response.json({ err: "INVALID_PARAMS" }, { status: 400, headers: CORS_HEADERS });
    }

    if (hasMppPaymentAuth(request)) {
      const mppHttp = await createMppHttpEngine(env, url.host);
      if (!mppHttp) {
        return Response.json({ err: "MPP_NOT_CONFIGURED" }, { status: 503, headers: CORS_HEADERS });
      }
      const mppPayment = await (mppHttp.engine as any).charge({
        amount: "0.015",
        description,
      })(request);
      if (mppPayment.status === 402) {
        return mppPayment.challenge as Response;
      }

      const { payerId, challengeId, method } = extractMppHttpCallerMeta(request);
      const outcome = await prepareOpenPod(
        env,
        parsed.data,
        { payerWallet: payerId, paymentRef: `mpp_pod:${challengeId}` },
        origin
      );

      const serviceOut =
        outcome.kind === "immediate"
          ? outcome.result
          : await outcome.commit({
              rail: method === "stripe" ? "mpp_stripe" : "mpp_tempo",
              feeUusdc: method === "stripe" ? 1500 : 250,
            });

      return mppPayment.withReceipt(serviceReplyToHttpResponse(serviceOut, parsed.data.fmt));
    }

    return processX402HttpPayment(
      request,
      x402Cfg,
      { url: endpointUrl, description, priceUSD: 0.015, bazaar: OPEN_POD_BAZAAR_SPEC },
      async (paymentCtx) => {
        const outcome = await prepareOpenPod(env, parsed.data, paymentCtx, origin);
        if (outcome.kind === "immediate") {
          return {
            kind: "immediate",
            response: serviceReplyToHttpResponse(outcome.result, parsed.data.fmt),
          };
        }
        return {
          kind: "settle",
          commit: async () => {
            const committed = await outcome.commit({ rail: "x402_base", feeUusdc: 1000 });
            return serviceReplyToHttpResponse(committed, parsed.data.fmt);
          },
        };
      }
    );
  }

  return null;
}
