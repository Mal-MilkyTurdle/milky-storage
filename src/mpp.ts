// src/mpp.ts
import { Mppx, stripe, tempo, Transport } from "mppx/server";
import Stripe from "stripe";
import type { Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { createD1AtomicStore } from "./mpp-store";

export interface MppEnv {
  DB: D1Database;
  NETWORK: "base" | "base-sepolia";
  STRIPE_SECRET_KEY?: string;
  STRIPE_PROFILE_ID?: string;
  TEMPO_DEPOSIT_ADDRESS?: string;
  MPP_TEMPO_RECIPIENT?: string;
  MPP_SECRET_KEY?: string;
  MPP_SESSION_OPERATOR_KEY?: string;
}

export interface MppCapabilities {
  enabled: boolean;
  hasStripe: boolean;
  hasTempoCharge: boolean;
  hasSession: boolean;
}

/**
 * Single source of truth for MPP readiness shared by `src/mpp.ts`, `src/payment-manifest.ts`,
 * and `src/index.ts` so `/.well-known/mpp`, `/openapi.json`, and registered tools can never drift.
 */
export function getMppCapabilities(
  env: Pick<
    MppEnv,
    | "STRIPE_SECRET_KEY"
    | "STRIPE_PROFILE_ID"
    | "TEMPO_DEPOSIT_ADDRESS"
    | "MPP_TEMPO_RECIPIENT"
    | "MPP_SECRET_KEY"
    | "MPP_SESSION_OPERATOR_KEY"
  >
): MppCapabilities {
  const hasSecret = Boolean(env.MPP_SECRET_KEY);
  const tempoAddr = env.TEMPO_DEPOSIT_ADDRESS || env.MPP_TEMPO_RECIPIENT;
  const hasStripe = Boolean(hasSecret && env.STRIPE_SECRET_KEY && env.STRIPE_PROFILE_ID);
  const hasTempoCharge = Boolean(hasSecret && tempoAddr);
  const hasSession = Boolean(hasTempoCharge && env.MPP_SESSION_OPERATOR_KEY);
  return {
    enabled: hasStripe || hasTempoCharge,
    hasStripe,
    hasTempoCharge,
    hasSession,
  };
}

function buildMppMethods(env: MppEnv) {
  const caps = getMppCapabilities(env);
  if (!caps.enabled || !env.MPP_SECRET_KEY) {
    return null;
  }

  const tempoAddress = env.TEMPO_DEPOSIT_ADDRESS || env.MPP_TEMPO_RECIPIENT;
  const store = createD1AtomicStore(env.DB);

  if (caps.hasStripe && env.STRIPE_SECRET_KEY && env.STRIPE_PROFILE_ID) {
    const livemode = !env.STRIPE_SECRET_KEY.includes("_test_");
    const stripeClient = new Stripe(env.STRIPE_SECRET_KEY);

    const stripePayments = stripe.create({
      client: stripeClient as any,
      networkId: env.STRIPE_PROFILE_ID,
      livemode,
      hostedFeePayer: livemode,
      store,
      ...(tempoAddress ? { depositAddresses: { tempo: tempoAddress } } : {}),
    });

    if (tempoAddress && env.MPP_SESSION_OPERATOR_KEY) {
      const operator = privateKeyToAccount(env.MPP_SESSION_OPERATOR_KEY as Hex);
      const methods = stripePayments.defaultMethods().additional({
        tempo: {
          session: {
            account: operator,
            operator: operator.address,
            settlementSchedule: { amount: "0.01" },
          },
        },
      });
      return { methods, secretKey: env.MPP_SECRET_KEY, ...caps };
    }

    return {
      methods: stripePayments.defaultMethods(tempoAddress ? undefined : { exclude: ["tempo"] }),
      secretKey: env.MPP_SECRET_KEY,
      ...caps,
    };
  }

  // Standalone Tempo MPP path (works even before Stripe SPT secrets are provisioned)
  if (!tempoAddress) return null;
  const testnet = env.NETWORK === "base-sepolia";
  const operator = env.MPP_SESSION_OPERATOR_KEY
    ? privateKeyToAccount(env.MPP_SESSION_OPERATOR_KEY as Hex)
    : undefined;

  const tempoMethods = operator
    ? tempo.common({
        recipient: tempoAddress as Hex,
        testnet,
        store,
        account: operator,
        operator: operator.address,
        settlementSchedule: { amount: "0.01" },
      } as any)
    : tempo.charge({
        recipient: tempoAddress as Hex,
        testnet,
        store,
      } as any);

  return {
    methods: [tempoMethods] as any,
    secretKey: env.MPP_SECRET_KEY,
    ...caps,
  };
}

export async function createMppMcpEngine(env: MppEnv) {
  const cfg = buildMppMethods(env);
  if (!cfg) return null;

  return {
    hasStripe: cfg.hasStripe,
    hasTempoCharge: cfg.hasTempoCharge,
    hasSession: cfg.hasSession,
    engine: Mppx.create({
      secretKey: cfg.secretKey,
      methods: cfg.methods,
      transport: Transport.mcpSdk(),
    }),
  };
}

export async function createMppHttpEngine(env: MppEnv, realm: string) {
  const cfg = buildMppMethods(env);
  if (!cfg) return null;

  return {
    hasStripe: cfg.hasStripe,
    hasTempoCharge: cfg.hasTempoCharge,
    hasSession: cfg.hasSession,
    engine: Mppx.create({
      secretKey: cfg.secretKey,
      realm,
      methods: cfg.methods,
      transport: Transport.http(),
    }),
  };
}

function normalizeMppCredential(cred: any): {
  payerId: string;
  challengeId: string;
  method: string;
} {
  const rawChallengeId = cred?.challenge?.id;
  if (typeof rawChallengeId !== "string" || rawChallengeId.trim().length < 8) {
    throw new Error("ERR_MISSING_MPP_CHALLENGE_ID");
  }

  const rawSource: string =
    typeof cred?.source === "string" && cred.source.trim() ? cred.source.trim() : "mpp:anonymous";
  const evmMatch = rawSource.match(/0x[0-9a-fA-F]{40}/);

  return {
    payerId: evmMatch ? evmMatch[0].toLowerCase() : rawSource,
    challengeId: rawChallengeId.trim(),
    method: typeof cred?.challenge?.method === "string" ? cred.challenge.method : "tempo",
  };
}

/**
 * Extracts verified MPP caller identity & deterministic challenge ID from MCP `_meta`.
 * Fails closed (`ERR_MISSING_MPP_CHALLENGE_ID`) if `challenge.id` is absent so duplicate
 * protection in `settlement_ledger` can never degrade to a random UUID.
 */
export function extractMppCallerMeta(extra: unknown): {
  payerId: string;
  challengeId: string;
  method: string;
} {
  const cred = (extra as any)?._meta?.["org.paymentauth/credential"];
  return normalizeMppCredential(cred);
}

/**
 * Extracts verified MPP caller identity & deterministic challenge ID from an HTTP `Authorization: Payment ...` request.
 */
export function extractMppHttpCallerMeta(request: Request): {
  payerId: string;
  challengeId: string;
  method: string;
} {
  const cred = Transport.http().getCredential(request);
  return normalizeMppCredential(cred);
}
