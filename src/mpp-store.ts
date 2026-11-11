// src/mpp-store.ts
import { Store } from "mppx/server";

/**
 * Creates a linearizable Cloudflare D1-backed Store.AtomicStore for mppx
 * replay protection (`tryClaim`) and Tempo session channel state (`update` CAS).
 */
export function createD1AtomicStore(db: D1Database): Store.AtomicStore {
  return Store.d1(db, {
    keyPrefix: "mpp:",
  });
}
