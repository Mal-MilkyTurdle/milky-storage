// src/auth.ts
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { verifyAsync as ed25519VerifyAsync } from "@noble/ed25519";
import {
  encodePaymentRequiredHeader,
  encodePaymentResponseHeader,
} from "@x402/core/http";
import {
  HTTPFacilitatorClient,
  x402ResourceServer,
  type FacilitatorConfig,
} from "@x402/core/server";
import { registerExactEvmScheme } from "@x402/evm/exact/server";
import { verifyTypedData, type Hex } from "viem";
import { z, type ZodRawShape } from "zod";

type SettleResponse = Awaited<ReturnType<x402ResourceServer["settlePayment"]>>;

export const LORE_EIP712_DOMAIN = {
  name: "MilkyStorage",
  version: "1",
} as const;

export const APPRAISE_EIP712_TYPES = {
  AppraiseBallot: [
    { name: "ballotNonce", type: "string" },
    { name: "worked", type: "bool" },
    { name: "flag", type: "string" },
  ],
} as const;

export const REDEEM_EIP712_TYPES = {
  RedeemCredits: [
    { name: "loreId", type: "string" },
    { name: "wallet", type: "string" },
    { name: "redeemNonce", type: "uint256" },
  ],
} as const;

export const CLAIM_EIP712_TYPES = {
  ClaimRoyalties: [
    { name: "wallet", type: "string" },
    { name: "nonce", type: "uint256" },
  ],
} as const;

const EVM_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const LEGACY_NETWORK_MAP: Record<string, `${string}:${string}`> = {
  "base-sepolia": "eip155:84532",
  base: "eip155:8453",
  ethereum: "eip155:1",
  sepolia: "eip155:11155111",
};

export function isEvmAddress(wallet: string): wallet is Hex {
  return EVM_ADDR_RE.test(wallet.trim());
}

export function normalizeWallet(wallet: string): string {
  const trimmed = wallet.trim();
  return isEvmAddress(trimmed) ? trimmed.toLowerCase() : trimmed;
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export function decodeBase58(input: string): Uint8Array {
  const bytes = [0];
  for (const char of input) {
    const value = BASE58_ALPHABET.indexOf(char);
    if (value < 0) throw new Error("Invalid Base58 character");
    let carry = value;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  for (let i = 0; i < input.length && input[i] === "1"; i++) {
    bytes.push(0);
  }
  return new Uint8Array(bytes.reverse());
}

function decodeSignatureBytes(sig: string): Uint8Array {
  const clean = sig.trim();
  if (/^(0x)?[0-9a-fA-F]{128}$/.test(clean)) {
    const hex = clean.startsWith("0x") ? clean.slice(2) : clean;
    const out = new Uint8Array(64);
    for (let i = 0; i < 64; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  return decodeBase58(clean);
}

/**
 * Verifies gasless appraisal signature for both EVM (EIP-712) and Solana (Ed25519).
 * Solana canonical UTF-8 payload: "MilkyStorage:v1:AppraiseBallot:{ballotNonce}:{worked}:{flag}"
 */
export async function verifyAppraiseSignature(params: {
  wallet: string;
  ballotNonce: string;
  worked: boolean;
  flag: string;
  signature: string;
}): Promise<boolean> {
  try {
    if (isEvmAddress(params.wallet)) {
      return await verifyTypedData({
        address: params.wallet,
        domain: LORE_EIP712_DOMAIN,
        types: APPRAISE_EIP712_TYPES,
        primaryType: "AppraiseBallot",
        message: {
          ballotNonce: params.ballotNonce,
          worked: params.worked,
          flag: params.flag,
        },
        signature: params.signature as Hex,
      });
    }

    const pubKey = decodeBase58(params.wallet);
    const sigBytes = decodeSignatureBytes(params.signature);
    if (pubKey.byteLength !== 32 || sigBytes.byteLength !== 64) return false;

    const canonical = `MilkyStorage:v1:AppraiseBallot:${params.ballotNonce}:${params.worked}:${params.flag}`;
    return await ed25519VerifyAsync(sigBytes, new TextEncoder().encode(canonical), pubKey);
  } catch {
    return false;
  }
}

/**
 * Verifies gasless Aldi-cart credit redemption signature (5,000 uUSDC burn).
 * Solana canonical UTF-8 payload: "MilkyStorage:v1:RedeemCredits:{loreId}:{wallet}:{redeemNonce}"
 */
export async function verifyRedeemSignature(params: {
  wallet: string;
  loreId: string;
  redeemNonce: number;
  signature: string;
}): Promise<boolean> {
  try {
    if (isEvmAddress(params.wallet)) {
      return await verifyTypedData({
        address: params.wallet,
        domain: LORE_EIP712_DOMAIN,
        types: REDEEM_EIP712_TYPES,
        primaryType: "RedeemCredits",
        message: {
          loreId: params.loreId,
          wallet: params.wallet.toLowerCase(),
          redeemNonce: BigInt(params.redeemNonce),
        },
        signature: params.signature as Hex,
      });
    }

    const pubKey = decodeBase58(params.wallet);
    const sigBytes = decodeSignatureBytes(params.signature);
    if (pubKey.byteLength !== 32 || sigBytes.byteLength !== 64) return false;

    const canonical = `MilkyStorage:v1:RedeemCredits:${params.loreId}:${params.wallet}:${params.redeemNonce}`;
    return await ed25519VerifyAsync(sigBytes, new TextEncoder().encode(canonical), pubKey);
  } catch {
    return false;
  }
}

/**
 * Verifies wallet ownership before triggering an immediate on-chain royalty sweep (`claim_royalties`).
 * Solana canonical UTF-8 payload: "MilkyStorage:v1:ClaimRoyalties:{wallet}:{nonce}"
 */
export async function verifyClaimSignature(params: {
  wallet: string;
  nonce: number;
  signature: string;
}): Promise<boolean> {
  try {
    if (isEvmAddress(params.wallet)) {
      return await verifyTypedData({
        address: params.wallet,
        domain: LORE_EIP712_DOMAIN,
        types: CLAIM_EIP712_TYPES,
        primaryType: "ClaimRoyalties",
        message: {
          wallet: params.wallet.toLowerCase(),
          nonce: BigInt(params.nonce),
        },
        signature: params.signature as Hex,
      });
    }

    const pubKey = decodeBase58(params.wallet);
    const sigBytes = decodeSignatureBytes(params.signature);
    if (pubKey.byteLength !== 32 || sigBytes.byteLength !== 64) return false;

    const canonical = `MilkyStorage:v1:ClaimRoyalties:${params.wallet}:${params.nonce}`;
    return await ed25519VerifyAsync(sigBytes, new TextEncoder().encode(canonical), pubKey);
  } catch {
    return false;
  }
}

function readHeader(headers: unknown, name: string): string | undefined {
  if (!headers) return undefined;
  if (typeof (headers as Headers).get === "function") {
    return (headers as Headers).get(name) ?? undefined;
  }
  const wanted = name.toLowerCase();
  for (const [key, value] of Object.entries(headers as Record<string, unknown>)) {
    if (key.toLowerCase() !== wanted) continue;
    const first = Array.isArray(value) ? value[0] : value;
    if (typeof first === "string") return first;
  }
  return undefined;
}

function readPaymentToken(extra: unknown, argPayment?: unknown): string | undefined {
  const ctx = (extra ?? {}) as Record<string, any>;
  const meta = ctx.mcpReq?._meta ?? ctx._meta;
  const headers = ctx.http?.req?.headers ?? ctx.requestInfo?.headers;
  const metaTok = meta?.["x402/payment"];
  return (
    (typeof metaTok === "string" ? metaTok : undefined) ??
    readHeader(headers, "PAYMENT-SIGNATURE") ??
    readHeader(headers, "X-PAYMENT") ??
    (typeof argPayment === "string" && argPayment.trim() ? argPayment.trim() : undefined)
  );
}

export async function extractPaymentIdentityFromToken(rawToken: string): Promise<{
  payerWallet: string;
  paymentRef: string;
}> {
  const tokenHash = await sha256Hex(rawToken);
  try {
    const normalizedB64 = rawToken.replace(/-/g, "+").replace(/_/g, "/");
    const decoded = JSON.parse(atob(normalizedB64));
    const auth = decoded?.payload?.authorization ?? decoded?.authorization;
    const payer: string | undefined = auth?.from ?? decoded?.payload?.payer ?? decoded?.payer;
    const nonce: string | undefined = auth?.nonce ?? decoded?.payload?.signature;

    if (payer && typeof payer === "string") {
      const payerWallet = normalizeWallet(payer);
      const cleanNonce =
        typeof nonce === "string" && nonce.length >= 16 ? nonce.toLowerCase() : tokenHash;
      return {
        payerWallet,
        paymentRef: `${payerWallet}:${cleanNonce}`,
      };
    }
  } catch {
    // Fall through to error below
  }

  throw new Error("Unable to extract payer wallet from x402 authorization payload");
}

/**
 * Extracts the verified payer wallet and wallet-scoped idempotency reference from an MCP `extra` envelope.
 */
export async function extractVerifiedX402Payment(
  extra: unknown,
  argPayment?: unknown
): Promise<{
  payerWallet: string;
  paymentRef: string;
}> {
  const rawToken = readPaymentToken(extra, argPayment);
  if (!rawToken) {
    throw new Error("Missing verified x402 payment envelope in paidTool context");
  }
  return extractPaymentIdentityFromToken(rawToken);
}

export interface McpToolReply {
  [key: string]: unknown;
  isError?: boolean;
  _meta?: Record<string, unknown>;
  content: Array<{ type: "text"; text: string }>;
}

export interface SettledPaymentContext {
  payerWallet: string;
  paymentRef: string;
}

export type TwoPhaseToolOutcome =
  | { kind: "immediate"; result: McpToolReply }
  | { kind: "settle"; commit: (settlement: SettleResponse) => Promise<McpToolReply> };

export interface BazaarPostSpec {
  inputExample: Record<string, unknown>;
  inputSchema: Record<string, unknown>;
  outputExample: Record<string, unknown>;
}

/**
 * Emits a JSON Schema Draft 2020-12 compliant x402 v2 `extensions.bazaar` discovery block
 * for HTTP POST JSON resources so Coinbase CDP Facilitator auto-indexes the route into Bazaar
 * after observing a live settlement.
 */
export function buildBazaarPostExtension(spec: BazaarPostSpec): Record<string, unknown> {
  return {
    bazaar: {
      info: {
        input: {
          type: "http",
          method: "POST",
          bodyType: "json",
          body: spec.inputExample,
        },
        output: {
          type: "json",
          example: spec.outputExample,
        },
      },
      schema: {
        $schema: "https://json-schema.org/draft/2020-12/schema",
        type: "object",
        properties: {
          input: {
            type: "object",
            properties: {
              type: { const: "http" },
              method: { const: "POST" },
              bodyType: { const: "json" },
              body: spec.inputSchema,
            },
            required: ["type", "method", "bodyType", "body"],
          },
        },
        required: ["input"],
      },
    },
  };
}

export interface X402HttpConfig {
  network: "base" | "base-sepolia" | `${string}:${string}`;
  recipient: Hex;
  facilitator?: FacilitatorConfig;
}

export interface X402HttpResourceSpec {
  url: string;
  description: string;
  priceUSD: number;
  bazaar?: BazaarPostSpec;
}

/**
 * Builds an x402 v2 PaymentRequired challenge payload + Base64 `PAYMENT-REQUIRED` header value
 * for HTTP 402 REST endpoints (including optional Bazaar discovery extension metadata).
 */
export async function buildX402HttpChallenge(
  cfg: X402HttpConfig,
  spec: X402HttpResourceSpec,
  reason = "PAYMENT_REQUIRED",
  extraFields: Record<string, unknown> = {}
): Promise<{ payload: Record<string, unknown>; headerValue: string }> {
  const network = (LEGACY_NETWORK_MAP[cfg.network] ?? cfg.network) as `${string}:${string}`;
  const resourceServer = new x402ResourceServer(
    new HTTPFacilitatorClient(cfg.facilitator ?? { url: "https://x402.org/facilitator" })
  );
  registerExactEvmScheme(resourceServer as any);
  await resourceServer.initialize();

  const requirements = await resourceServer.buildPaymentRequirements({
    scheme: "exact",
    payTo: cfg.recipient,
    price: spec.priceUSD,
    network,
    maxTimeoutSeconds: 300,
  });

  const payload: Record<string, unknown> = {
    x402Version: 2,
    error: reason,
    resource: {
      url: spec.url,
      description: spec.description,
      mimeType: "application/json",
    },
    accepts: requirements,
    ...(spec.bazaar ? { extensions: buildBazaarPostExtension(spec.bazaar) } : {}),
    ...extraFields,
  };

  return {
    payload,
    headerValue: encodePaymentRequiredHeader(payload as any),
  };
}

/**
 * Two-phase HTTP x402 payment verifier & settler for REST endpoints (`POST /v1/*`):
 * verifyPayment -> prepare (no state writes) -> settlePayment -> commit + `PAYMENT-RESPONSE` header.
 */
export async function processX402HttpPayment<TResult>(
  request: Request,
  cfg: X402HttpConfig,
  spec: X402HttpResourceSpec,
  prepare: (payment: SettledPaymentContext) => Promise<
    | { kind: "immediate"; response: Response }
    | { kind: "settle"; commit: (settlement: SettleResponse) => Promise<Response> }
  >
): Promise<Response> {
  const network = (LEGACY_NETWORK_MAP[cfg.network] ?? cfg.network) as `${string}:${string}`;
  const resourceServer = new x402ResourceServer(
    new HTTPFacilitatorClient(cfg.facilitator ?? { url: "https://x402.org/facilitator" })
  );
  registerExactEvmScheme(resourceServer as any);
  await resourceServer.initialize();

  const requirements = await resourceServer.buildPaymentRequirements({
    scheme: "exact",
    payTo: cfg.recipient,
    price: spec.priceUSD,
    network,
    maxTimeoutSeconds: 300,
  });

  const extensions = spec.bazaar ? buildBazaarPostExtension(spec.bazaar) : undefined;
  const resourceInfo = {
    url: spec.url,
    description: spec.description,
    mimeType: "application/json",
  };

  const challengeResponse = (
    reason = "PAYMENT_REQUIRED",
    extraFields: Record<string, unknown> = {}
  ): Response => {
    const payload: Record<string, unknown> = {
      x402Version: 2,
      error: reason,
      resource: resourceInfo,
      accepts: requirements,
      ...(extensions ? { extensions } : {}),
      ...extraFields,
    };
    return Response.json(payload, {
      status: 402,
      headers: {
        "PAYMENT-REQUIRED": encodePaymentRequiredHeader(payload as any),
        "Cache-Control": "no-store",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Expose-Headers":
          "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, WWW-Authenticate, Payment-Receipt",
      },
    });
  };

  const token =
    request.headers.get("PAYMENT-SIGNATURE") ?? request.headers.get("X-PAYMENT") ?? undefined;
  if (!token) {
    return challengeResponse();
  }

  let paymentPayload: any;
  try {
    const normalizedB64 = token.replace(/-/g, "+").replace(/_/g, "/");
    paymentPayload = JSON.parse(atob(normalizedB64));
  } catch {
    return challengeResponse("INVALID_PAYMENT");
  }

  // Ensure Bazaar discovery metadata & resource URL are bound on the verified payload when omitted by minimal clients
  if (!paymentPayload.resource) {
    paymentPayload.resource = resourceInfo;
  }
  if (extensions && !paymentPayload.extensions) {
    paymentPayload.extensions = extensions;
  }

  const matchingReq = resourceServer.findMatchingRequirements(requirements, paymentPayload);
  if (!matchingReq) {
    return challengeResponse("INVALID_PAYMENT");
  }

  let verifiedPayer: string | undefined;
  try {
    const vr = await resourceServer.verifyPayment(paymentPayload, matchingReq);
    if (!vr.isValid) {
      return challengeResponse(vr.invalidReason ?? "INVALID_PAYMENT", {
        ...(vr.payer ? { payer: vr.payer } : {}),
      });
    }
    verifiedPayer = vr.payer;
  } catch {
    return challengeResponse("INVALID_PAYMENT");
  }

  let paymentCtx: SettledPaymentContext;
  try {
    paymentCtx = await extractPaymentIdentityFromToken(token);
    if (verifiedPayer && normalizeWallet(verifiedPayer) !== paymentCtx.payerWallet) {
      return challengeResponse("INVALID_PAYMENT");
    }
  } catch {
    return challengeResponse("INVALID_PAYMENT");
  }

  const outcome = await prepare(paymentCtx);
  if (outcome.kind === "immediate") {
    return outcome.response;
  }

  let settlement: SettleResponse;
  try {
    settlement = await resourceServer.settlePayment(paymentPayload, matchingReq);
    if (!settlement.success) {
      return challengeResponse(settlement.errorReason ?? "SETTLEMENT_FAILED");
    }
  } catch {
    return challengeResponse("SETTLEMENT_FAILED");
  }

  const res = await outcome.commit(settlement);
  const headers = new Headers(res.headers);
  const receiptHdr = encodePaymentResponseHeader(settlement);
  headers.set("PAYMENT-RESPONSE", receiptHdr);
  headers.set("X-PAYMENT-RESPONSE", receiptHdr);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

/**
 * Wraps `McpServer` with a two-phase x402 payment lifecycle (`verifyPayment` -> `prepare` -> `settlePayment` -> `commit`):
 * 1. Validates inputs & preconditions BEFORE calling `settlePayment` so buyers are never charged on `NOT_FOUND` or `SCRUB_REJECTED`.
 * 2. Calls `settlePayment` on the facilitator BEFORE committing any D1 ledger, ballot stub, lore entry, or Durable Object state,
 *    preventing unsettled payments from inflating `settlement_ledger` solvency or minting free rebate stubs.
 */
export function attachSettledX402(
  mcp: McpServer,
  cfg: {
    network: "base" | "base-sepolia" | `${string}:${string}`;
    recipient: Hex;
    facilitator?: FacilitatorConfig;
  }
) {
  const network = (LEGACY_NETWORK_MAP[cfg.network] ?? cfg.network) as `${string}:${string}`;
  const resourceServer = new x402ResourceServer(
    new HTTPFacilitatorClient(cfg.facilitator ?? { url: "https://x402.org/facilitator" })
  );
  registerExactEvmScheme(resourceServer as any);

  let initPromise: Promise<void> | null = null;
  const ensureInitialized = () => {
    if (!initPromise) {
      initPromise = resourceServer.initialize().catch((err) => {
        initPromise = null;
        throw err;
      });
    }
    return initPromise;
  };

  function paidTool<TShape extends ZodRawShape>(
    name: string,
    description: string,
    priceUSD: number,
    paramsSchema: TShape,
    annotations: Record<string, unknown>,
    prepare: (
      args: z.infer<z.ZodObject<TShape>>,
      payment: SettledPaymentContext,
      extra: unknown
    ) => Promise<TwoPhaseToolOutcome>
  ) {
    const inputSchemaWithPayment = {
      ...paramsSchema,
      payment: z
        .string()
        .max(4096)
        .optional()
        .describe(
          "Optional Base64 x402 payment token (for stock MCP clients without native _meta['x402/payment']; generate via `node sign-lore.mjs pay '<challenge_json>'`)."
        ),
    };

    return mcp.registerTool(
      name,
      {
        description,
        inputSchema: inputSchemaWithPayment,
        annotations,
        _meta: {
          "agents-x402/paymentRequired": true,
          "agents-x402/priceUSD": priceUSD,
        },
      },
      (async (args: any, extra: unknown) => {
        const { payment: argPayment, ...cleanArgs } = (args ?? {}) as Record<string, unknown>;
        await ensureInitialized();

        const resourceConfig = {
          scheme: "exact",
          payTo: cfg.recipient,
          price: priceUSD,
          network,
          maxTimeoutSeconds: 300,
        };

        let requirements;
        try {
          requirements = await resourceServer.buildPaymentRequirements(resourceConfig);
        } catch {
          const payload = { x402Version: 2, error: "PRICE_COMPUTE_FAILED" };
          return {
            isError: true,
            _meta: { "x402/error": payload },
            content: [{ type: "text" as const, text: JSON.stringify(payload) }],
          };
        }

        const resourceInfo = {
          url: `x402://${name}`,
          description,
          mimeType: "application/json",
        };

        const paymentRequired = (
          reason = "PAYMENT_REQUIRED",
          extraFields: Record<string, unknown> = {}
        ): McpToolReply => {
          const payload = {
            x402Version: 2,
            error: reason,
            resource: resourceInfo,
            accepts: requirements,
            hint: "Pass Base64 token via _meta['x402/payment'], PAYMENT-SIGNATURE header, or tool arg 'payment' (sign with: node sign-lore.mjs pay '<this_json>').",
            ...extraFields,
          };
          return {
            isError: true,
            _meta: { "x402/error": payload },
            content: [{ type: "text" as const, text: JSON.stringify(payload) }],
          };
        };

        const token = readPaymentToken(extra, argPayment);
        if (!token || typeof token !== "string") {
          return paymentRequired();
        }

        let paymentPayload: any;
        try {
          const normalizedB64 = token.replace(/-/g, "+").replace(/_/g, "/");
          paymentPayload = JSON.parse(atob(normalizedB64));
        } catch {
          return paymentRequired("INVALID_PAYMENT");
        }

        const matchingReq = resourceServer.findMatchingRequirements(requirements, paymentPayload);
        if (!matchingReq) {
          return paymentRequired("INVALID_PAYMENT");
        }

        let verifiedPayer: string | undefined;
        try {
          const vr = await resourceServer.verifyPayment(paymentPayload, matchingReq);
          if (!vr.isValid) {
            return paymentRequired(vr.invalidReason ?? "INVALID_PAYMENT", {
              ...(vr.payer ? { payer: vr.payer } : {}),
            });
          }
          verifiedPayer = vr.payer;
        } catch {
          return paymentRequired("INVALID_PAYMENT");
        }

        let paymentCtx: SettledPaymentContext;
        try {
          paymentCtx = await extractPaymentIdentityFromToken(token);
          if (verifiedPayer && normalizeWallet(verifiedPayer) !== paymentCtx.payerWallet) {
            return paymentRequired("INVALID_PAYMENT");
          }
        } catch {
          return paymentRequired("INVALID_PAYMENT");
        }

        // Phase 1: Pre-settlement validation & replay target check (no state writes yet!)
        let outcome: TwoPhaseToolOutcome;
        try {
          outcome = await prepare(cleanArgs as z.infer<z.ZodObject<TShape>>, paymentCtx, extra);
        } catch (err) {
          return {
            isError: true,
            content: [{ type: "text" as const, text: `Tool validation failed: ${String(err)}` }],
          };
        }

        if (outcome.kind === "immediate") {
          return outcome.result;
        }

        // Phase 2: Settle on-chain BEFORE writing any D1 ledger, ballot stub, lore, or DO state!
        let settlement: SettleResponse;
        try {
          settlement = await resourceServer.settlePayment(paymentPayload, matchingReq);
          if (!settlement.success) {
            return paymentRequired(settlement.errorReason ?? "SETTLEMENT_FAILED");
          }
        } catch {
          return paymentRequired("SETTLEMENT_FAILED");
        }

        // Phase 3: Payment is irrevocably settled -> commit state & attach receipt
        const committed = await outcome.commit(settlement);
        committed._meta ??= {};
        committed._meta["x402/payment-response"] = {
          success: true,
          transaction: settlement.transaction,
          network: settlement.network,
          payer: settlement.payer,
        };
        return committed;
      }) as any
    );
  }

  return {
    tool: mcp.tool.bind(mcp),
    paidTool,
  };
}
