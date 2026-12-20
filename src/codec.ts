// src/codec.ts
const B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
export const SHORT_ID_RE = /^[0-9A-Za-z]{10}$/;

export const TIER = { UNPROVEN: 0, VERIFIED: 1, CROWN_CURATED: 2, QUARANTINED: 3 } as const;
export const TIER_SHORT = ["UP", "VF", "CC", "QT"] as const;

export const STAKE = { LOCKED: 0, UNLOCKED: 1, SLASHED: 2 } as const;
export const FLAG_CODE = { none: 0, outdated_semver: 1, broken_or_malicious: 2 } as const;

export const CAUSE_SHORT = [
  "UNDOC_PARAM",
  "PAGINATION_CAP",
  "RL_QUIRK",
  "SEMVER_REG",
  "HDR_TRAP",
  "TYPE_DESYNC",
] as const;

// Accepts either compact or legacy full cause tokens on input -> maps to 0..5
export const CAUSE_TO_CODE: Record<string, number> = {
  UNDOC_PARAM: 0,
  UNDOCUMENTED_PARAM: 0,
  PAGINATION_CAP: 1,
  SILENT_PAGINATION_CAP: 1,
  RL_QUIRK: 2,
  RATE_LIMIT_QUIRK: 2,
  SEMVER_REG: 3,
  SEMVER_REGRESSION: 3,
  HDR_TRAP: 4,
  HEADER_AUTH_TRAP: 4,
  TYPE_DESYNC: 5,
  SDK_TYPE_DESYNC: 5,
};

/** Compact single-letter-keyed object stored inside deflate-raw D1 BLOB */
export interface CompactLoreBlob {
  /** k: 0 = U1 patch, 1 = param_override, 2 = header_patch */
  k: 0 | 1 | 2;
  /** d: U1 compact patch payload when k === 0 */
  d?: string;
  /** g: target file glob when k === 0 */
  g?: string;
  /** m: key-value override map when k === 1 or k === 2 */
  m?: Record<string, string>;
  /** f: failing trigger params (omitted if empty) */
  f?: Record<string, string>;
  /** u: upstream provenance PR URL (harvester only) */
  u?: string;
}

/** Unbiased cryptographic Base62 ID (rejection-sampled at 248 = 62 * 4) */
export function genShortId(len = 10): string {
  let out = "";
  const buf = new Uint8Array(len * 2);
  while (out.length < len) {
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && out.length < len; i++) {
      if (buf[i] < 248) out += B62[buf[i] % 62];
    }
  }
  return out;
}

/** Compress CompactLoreBlob to ArrayBuffer for D1 BLOB binding */
export async function packBlob(data: CompactLoreBlob): Promise<ArrayBuffer> {
  const raw = new TextEncoder().encode(JSON.stringify(data));
  const cs = new CompressionStream("deflate-raw");
  const outPromise = new Response(cs.readable).arrayBuffer();
  const writer = cs.writable.getWriter();
  await writer.write(raw);
  await writer.close();
  return await outPromise;
}

/** Decompress D1 BLOB output (handles D1's number[] array, Uint8Array, or ArrayBuffer) */
export async function unpackBlob(raw: ArrayBuffer | Uint8Array | number[]): Promise<CompactLoreBlob> {
  const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  const ds = new DecompressionStream("deflate-raw");
  const textPromise = new Response(ds.readable).text();
  const writer = ds.writable.getWriter();
  await writer.write(bytes);
  await writer.close();
  return JSON.parse(await textPromise) as CompactLoreBlob;
}

/** Resolve or intern package/domain name to integer pkg_id */
export async function resolvePkgId(
  db: D1Database,
  rawPkg: string,
  createIfMissing = true
): Promise<number | null> {
  const pkg = rawPkg.toLowerCase().trim();
  const existing = await db
    .prepare(`SELECT pkg_id FROM pkg_dict WHERE pkg_name = ?1`)
    .bind(pkg)
    .first<{ pkg_id: number }>();
  if (existing) return existing.pkg_id;
  if (!createIfMissing) return null;

  await db.prepare(`INSERT OR IGNORE INTO pkg_dict (pkg_name) VALUES (?1)`).bind(pkg).run();
  const created = await db
    .prepare(`SELECT pkg_id FROM pkg_dict WHERE pkg_name = ?1`)
    .bind(pkg)
    .first<{ pkg_id: number }>();
  return created?.pkg_id ?? null;
}

function escapeToonCell(val: string | number | boolean | null | undefined): string {
  if (val === null || val === undefined) return "";
  const s = String(val);
  return /[,\n"]/.test(s) ? JSON.stringify(s) : s;
}

export function toonStruct(
  name: string,
  obj: Record<string, string | number | null | undefined>
): string {
  const keys = Object.keys(obj);
  const row = keys.map((k) => escapeToonCell(obj[k])).join(",");
  return `${name}{${keys.join(",")}}:\n  ${row}`;
}

export function toonTable<T extends Record<string, string | number | null | undefined>>(
  name: string,
  cols: Array<keyof T & string>,
  rows: T[]
): string {
  if (rows.length === 0) return `${name}[0]{${cols.join(",")}}:`;
  const lines = rows.map((r) => "  " + cols.map((c) => escapeToonCell(r[c])).join(","));
  return [`${name}[${rows.length}]{${cols.join(",")}}:`, ...lines].join("\n");
}

/** Expands compact @path U1 headers back to standard git apply headers when fmt="json" */
export function expandU1ToGitDiff(compactPatch: string): string {
  return compactPatch
    .split("\n")
    .map((line) => {
      if (line.startsWith("@new:")) {
        const p = line.slice(5);
        return `diff --git a/${p} b/${p}\n--- /dev/null\n+++ b/${p}`;
      }
      if (line.startsWith("@del:")) {
        const p = line.slice(5);
        return `diff --git a/${p} b/${p}\n--- a/${p}\n+++ /dev/null`;
      }
      if (line.startsWith("@") && !line.startsWith("@@")) {
        const p = line.slice(1);
        return `diff --git a/${p} b/${p}\n--- a/${p}\n+++ b/${p}`;
      }
      return line;
    })
    .join("\n");
}

const KNOWN_API_HOSTS: Record<string, string> = {
  "api.stripe.com": "stripe",
  "stripe.com": "stripe",
  "api.openai.com": "openai",
  "openai.com": "openai",
  "api.anthropic.com": "@anthropic-ai/sdk",
  "anthropic.com": "@anthropic-ai/sdk",
  "generativelanguage.googleapis.com": "@google/genai",
  "api.resend.com": "resend",
  "resend.com": "resend",
  "api.cloudflare.com": "wrangler",
  "workers.cloudflare.com": "wrangler",
  "supabase.co": "@supabase/supabase-js",
};

export function normalizeScoutPkg(rawPkg: string): string {
  let clean = rawPkg
    .trim()
    .toLowerCase()
    .replace(/^(npm|pypi):/i, "");

  if (clean.startsWith("http://") || clean.startsWith("https://")) {
    try {
      clean = new URL(clean).hostname.toLowerCase();
    } catch {
      // Keep raw string if URL parsing fails
    }
  } else if (
    !clean.startsWith("@") &&
    !clean.startsWith("github.com/") &&
    !clean.startsWith("golang.org/") &&
    /^[a-z0-9.-]+\.[a-z]{2,}(\/|$)/.test(clean)
  ) {
    clean = clean.split("/")[0];
  }

  if (KNOWN_API_HOSTS[clean]) {
    return KNOWN_API_HOSTS[clean];
  }
  if (clean.endsWith(".supabase.co")) {
    return "@supabase/supabase-js";
  }
  return clean;
}

export function buildScoutPkgPatterns(cleanPkg: string): {
  exact: string;
  stem: string;
  scopeLike: string;
  prefixLike: string;
} {
  if (cleanPkg === "ai" || cleanPkg.startsWith("@ai-sdk/") || cleanPkg.startsWith("ai-sdk-")) {
    return {
      exact: cleanPkg,
      stem: "ai",
      scopeLike: "@ai-sdk/%",
      prefixLike: "ai-sdk-%",
    };
  }

  if (
    cleanPkg === "wrangler" ||
    cleanPkg === "miniflare" ||
    cleanPkg.startsWith("@cloudflare/")
  ) {
    return {
      exact: cleanPkg,
      stem: cleanPkg === "wrangler" ? "miniflare" : "wrangler",
      scopeLike: "@cloudflare/%",
      prefixLike: "cloudflare-%",
    };
  }

  if (cleanPkg === "godot" || cleanPkg === "godotsharp" || cleanPkg === "godot-dotnet") {
    return {
      exact: cleanPkg,
      stem: "godot-dotnet",
      scopeLike: "@godot/%",
      prefixLike: "godot%",
    };
  }

  if (cleanPkg === "anthropic" || cleanPkg.startsWith("@anthropic-ai/")) {
    return {
      exact: cleanPkg,
      stem: cleanPkg === "anthropic" ? "@anthropic-ai/sdk" : "anthropic",
      scopeLike: "@anthropic-ai/%",
      prefixLike: "anthropic-%",
    };
  }

  if (cleanPkg.startsWith("@") && cleanPkg.includes("/")) {
    const scope = cleanPkg.slice(1, cleanPkg.indexOf("/"));
    return {
      exact: cleanPkg,
      stem: scope,
      scopeLike: `@${scope}/%`,
      prefixLike: `${scope}-%`,
    };
  }

  const dashIdx = cleanPkg.indexOf("-");
  const root = dashIdx > 0 ? cleanPkg.slice(0, dashIdx) : cleanPkg;
  return {
    exact: cleanPkg,
    stem: root,
    scopeLike: `@${root}/%`,
    prefixLike: `${root}-%`,
  };
}

const GENERIC_SUBTOKEN_SKIP = new Set([
  "error",
  "typeerror",
  "syntaxerror",
  "referenceerror",
  "rangeerror",
  "urierror",
  "evalerror",
  "aggregateerror",
  "valueerror",
  "attributeerror",
  "keyerror",
  "indexerror",
  "runtimeerror",
  "assertionerror",
  "exception",
  "baseexception",
]);

export function scoreScoutErrorMatch(storedToken: string, rawQuery: string): number {
  const trimmedQ = rawQuery.trim();
  if (!trimmedQ) return 1;

  const q = trimmedQ.toLowerCase();
  const parts = storedToken
    .toLowerCase()
    .split("|")
    .map((p) => p.trim())
    .filter(Boolean);

  if (parts.length === 0) return 0;

  const extractedTokens = new Set<string>();
  for (const m of trimmedQ.matchAll(/\b(?:err_[a-z0-9_]{2,}|[a-z0-9_]+(?:error|exception)|ts\d{4,5})\b/gi)) {
    const tok = m[0].toLowerCase();
    if (tok.length >= 4 && !GENERIC_SUBTOKEN_SKIP.has(tok)) extractedTokens.add(tok);
  }
  for (const m of trimmedQ.matchAll(/\bE[A-Z]{3,12}\b/g)) {
    const tok = m[0].toLowerCase();
    if (tok.length >= 4) extractedTokens.add(tok);
  }

  let best = 0;
  for (const part of parts) {
    if (part === q) {
      best = Math.max(best, 100);
    } else if (q.length >= 2 && part.includes(q)) {
      best = Math.max(best, 85);
    } else if (part.length >= 4 && q.includes(part)) {
      best = Math.max(best, 80);
    } else {
      for (const tok of extractedTokens) {
        if (part.includes(tok)) {
          best = Math.max(best, 65);
        }
      }
    }
  }
  return best;
}

export interface PatchPreviewSummary {
  kind: "patch" | "params" | "headers";
  file: string;
  added: number;
  removed: number;
  kvCount: number;
  delta: string;
  prUrl?: string;
}

/**
 * Computes safe, non-spoilery preview metadata for an unpaid `scout_lore` row or `/lore/*` page.
 * Surfaces target file glob, diff line counts (`+add/-del`), and optional upstream PR URL without
 * leaking the actual patch lines or override values.
 */
export function summarizePatchPreview(blob: CompactLoreBlob): PatchPreviewSummary {
  if (blob.k === 0) {
    let added = 0;
    let removed = 0;
    let firstFile = blob.g?.trim() || "";
    for (const line of (blob.d ?? "").split("\n")) {
      if (line.startsWith("@") && !line.startsWith("@@")) {
        if (!firstFile || firstFile === "*") firstFile = line.slice(1).trim();
      } else if (line.startsWith("+") && !line.startsWith("+++")) {
        added++;
      } else if (line.startsWith("-") && !line.startsWith("---")) {
        removed++;
      }
    }
    return {
      kind: "patch",
      file: (firstFile || "*").slice(0, 72),
      added,
      removed,
      kvCount: 0,
      delta: `+${added}/-${removed}`,
      ...(blob.u ? { prUrl: blob.u } : {}),
    };
  }

  const kvCount = Object.keys(blob.m ?? {}).length;
  const kind = blob.k === 1 ? "params" : "headers";
  return {
    kind,
    file: kind,
    added: 0,
    removed: 0,
    kvCount,
    delta: `${kvCount}kv`,
    ...(blob.u ? { prUrl: blob.u } : {}),
  };
}
