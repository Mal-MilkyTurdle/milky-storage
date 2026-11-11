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
