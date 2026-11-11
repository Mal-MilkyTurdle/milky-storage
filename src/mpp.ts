// src/mpp.ts
import { Mppx, stripe, Transport } from "mppx/server";
import Stripe from "stripe";
import type { Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { createD1AtomicStore } from "./mpp-store";

export interface MppEnv {
  DB: D1Database;
  STRIPE_SECRET_KEY?: string;
  STRIPE_PROFILE_ID?: string;
  TEMPO_DEPOSIT_ADDRESS?: string;
  MPP_TEMPO_RECIPIENT?: string;
  MPP_SECRET_KEY?: string;
  MPP_SESSION_OPERATOR_KEY?: string;
}

function buildStripeMethods(env: MppEnv) {
  if (!env.STRIPE_SECRET_KEY || !env.STRIPE_PROFILE_ID || !env.MPP_SECRET_KEY) {
    return null;
  }

  const tempoAddress = env.TEMPO_DEPOSIT_ADDRESS || env.MPP_TEMPO_RECIPIENT;
  const livemode = !env.STRIPE_SECRET_KEY.includes("_test_");
  const stripeClient = new Stripe(env.STRIPE_SECRET_KEY);
  const store = createD1AtomicStore(env.DB);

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
    return { methods, secretKey: env.MPP_SECRET_KEY, hasSession: true as const };
  }

  return {
    methods: stripePayments.defaultMethods(tempoAddress ? undefined : { exclude: ["tempo"] }),
    secretKey: env.MPP_SECRET_KEY,
    hasSession: false as const,
  };
}

export async function createMppMcpEngine(env: MppEnv) {
  const cfg = buildStripeMethods(env);
  if (!cfg) return null;

  return {
    hasSession: cfg.hasSession,
    engine: Mppx.create({
      secretKey: cfg.secretKey,
      methods: cfg.methods,
      transport: Transport.mcpSdk(),
    }),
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
    method: typeof cred?.challenge?.method === "string" ? cred.challenge.method : "stripe",
  };
}
