// src/scratch-pod.ts
import { DurableObject } from "cloudflare:workers";
import { sha256Hex } from "./auth";
import { toonStruct, toonTable } from "./codec";

export interface ScratchPodEnv {
  SCRATCH_POD: DurableObjectNamespace<ScratchPod>;
  VAULT_ADDRESS: string;
  POD_HMAC_SECRET?: string;
  MAX_POD_ROWS?: string;
}

export interface PodTableSummary {
  name: string;
  rowCount: number;
  columns: Array<{ name: string; type: string }>;
  ftsTable: string | null;
  hasRawJson: boolean;
}

export interface PodMeta {
  podId: string;
  ownerWallet: string;
  writeCapHash: string;
  readCapHash: string;
  writeUsed: boolean;
  publicBounty: boolean;
  fuelLeft: number;
  expiresAtMs: number;
  bytesIngested: number;
  maxRows: number;
  tables: PodTableSummary[];
}

export type IngestFormat = "auto" | "ndjson" | "json" | "csv" | "tsv";

export interface IngestResult {
  podId: string;
  table: string;
  rowsWritten: number;
  bytesIngested: number;
  columns: string[];
  ftsTable: string | null;
}

export interface QueryPodResult {
  toon: string;
  json: {
    pod: string;
    fuel_left: number;
    scanned: number;
    ttl_s: number;
    truncated_at?: number;
    columns: string[];
    rows: Array<Array<string | number | null>>;
  };
  rowsRead: number;
  royaltyOwnerWallet: string | null;
}

export const POD_CAP_RE = /^[A-Za-z0-9_-]{22}$/;
export const MAX_RETURN_ROWS = 200;
export const MAX_SCAN_ROWS_FUSE = 250_000;
export const MAX_POD_BYTES = 50 * 1024 * 1024; // 50 MB decompressed cap per pod
export const MAX_SINGLE_JSON_ROW_BYTES = 1024 * 1024; // 1 MB per streamed JSON item
export const MAX_FALLBACK_JSON_OBJ_BYTES = 4 * 1024 * 1024; // 4 MB max for non-array single JSON object
export const DEFAULT_MAX_POD_ROWS = 25_000; // Safe default for Workers Free (100k writes/day); raise via MAX_POD_ROWS=250000 on Paid

const FORBIDDEN_SQL_WORDS = new Set([
  "INSERT",
  "UPDATE",
  "DELETE",
  "DROP",
  "ALTER",
  "CREATE",
  "REPLACE",
  "TRUNCATE",
  "VACUUM",
  "ATTACH",
  "DETACH",
  "PRAGMA",
  "REINDEX",
  "SAVEPOINT",
  "RELEASE",
  "ROLLBACK",
  "BEGIN",
  "COMMIT",
  "TRANSACTION",
  "RECURSIVE",
  "LOAD_EXTENSION",
  "RANDOMBLOB",
  "ZEROBLOB",
]);

const ENVELOPE_ARRAY_KEYS = new Set([
  "data",
  "results",
  "items",
  "records",
  "events",
  "rows",
  "entries",
]);

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Resolves the dedicated ScratchPod capability HMAC secret.
 * Fails closed (`ERR_POD_HMAC_SECRET_NOT_CONFIGURED`) if unset or shorter than 32 chars —
 * never falls back to hot wallet keys (`DISPENSER_PK`) or public `VAULT_ADDRESS`.
 */
export function resolvePodHmacSecret(env: { POD_HMAC_SECRET?: string }): string {
  const secret = env.POD_HMAC_SECRET?.trim();
  if (!secret || secret.length < 32) {
    throw new Error("ERR_POD_HMAC_SECRET_NOT_CONFIGURED");
  }
  return secret;
}

/**
 * Mints a compact 22-char (128-bit) stateless HMAC capability token (`w` or `r`)
 * verified at the Worker edge BEFORE waking or allocating any Durable Object.
 */
export async function mintPodCap(
  secret: string,
  podId: string,
  scope: "w" | "r"
): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    enc.encode(`MilkyStorage:v1:pod:${scope}:${podId}`)
  );
  return toBase64Url(new Uint8Array(sig, 0, 16));
}

export async function verifyPodCap(
  secret: string,
  podId: string,
  scope: "w" | "r",
  candidate: string
): Promise<boolean> {
  if (!POD_CAP_RE.test(candidate)) return false;
  const expected = await mintPodCap(secret, podId, scope);
  if (expected.length !== candidate.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected.charCodeAt(i) ^ candidate.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * SSRF validator for the server-to-server `src_url` Pull Lane.
 * Enforces HTTPS-only on port 443 and blocks IP literals, loopback, link-local,
 * RFC1918/internal domains, cloud metadata hosts, and self-referential loops.
 */
export function assertSafePullUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("ERR_BAD_SRC_URL");
  }

  if (parsed.protocol !== "https:") {
    throw new Error("ERR_SRC_URL_HTTPS_REQUIRED");
  }
  if (parsed.username || parsed.password) {
    throw new Error("ERR_SRC_URL_CREDENTIALS_BLOCKED");
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    throw new Error("ERR_SRC_URL_PORT_BLOCKED");
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) {
    throw new Error("ERR_SRC_URL_PRIVATE_HOST");
  }
  if (
    host.startsWith("[") ||
    host.includes(":") ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ||
    /^(0x[0-9a-f]+|\d+)$/i.test(host)
  ) {
    throw new Error("ERR_SRC_URL_IP_LITERAL_BLOCKED");
  }
  if (!host.includes(".")) {
    throw new Error("ERR_SRC_URL_PRIVATE_HOST");
  }

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".arpa") ||
    host.endsWith(".onion") ||
    host.endsWith(".lan") ||
    host.endsWith(".home") ||
    host.endsWith(".corp") ||
    host === "milkycache.dev" ||
    host.endsWith(".milkycache.dev")
  ) {
    throw new Error("ERR_SRC_URL_PRIVATE_HOST");
  }

  return parsed;
}

export async function fetchSafePullStream(rawUrl: string): Promise<{
  body: ReadableStream<Uint8Array>;
  contentType: string;
  finalUrl: string;
}> {
  let current = assertSafePullUrl(rawUrl);

  for (let hop = 0; hop <= 2; hop++) {
    const res = await fetch(current.toString(), {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(15_000),
      headers: {
        "User-Agent": "MilkyStorage-ScratchPod/1.1 (+https://milkycache.dev/llms.txt)",
        Accept: "application/x-ndjson, application/json, text/csv, text/plain, */*",
      },
    });

    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("Location");
      if (!loc || hop === 2) {
        throw new Error("ERR_SRC_URL_TOO_MANY_REDIRECTS");
      }
      current = assertSafePullUrl(new URL(loc, current).toString());
      continue;
    }

    if (!res.ok || !res.body) {
      throw new Error(`ERR_SRC_URL_HTTP_${res.status}`);
    }

    const declaredLen = Number(res.headers.get("Content-Length") ?? "0");
    if (declaredLen > MAX_POD_BYTES) {
      await res.body.cancel().catch(() => {});
      throw new Error("ERR_POD_50MB_CAP_EXCEEDED");
    }

    return {
      body: res.body,
      contentType: res.headers.get("Content-Type") ?? "",
      finalUrl: current.toString(),
    };
  }

  throw new Error("ERR_SRC_URL_TOO_MANY_REDIRECTS");
}

function peekNextSignificantSqlChar(sql: string, fromIdx: number): string {
  let k = fromIdx;
  const n = sql.length;
  while (k < n) {
    const c = sql[k];
    const nxt = sql[k + 1];
    if (/\s/.test(c)) {
      k++;
      continue;
    }
    if (c === "-" && nxt === "-") {
      k += 2;
      while (k < n && sql[k] !== "\n" && sql[k] !== "\r") k++;
      continue;
    }
    if (c === "/" && nxt === "*") {
      const end = sql.indexOf("*/", k + 2);
      if (end === -1) return "";
      k = end + 2;
      continue;
    }
    return c;
  }
  return "";
}

/**
 * Quote-aware SQL lexer & read-only statement validator.
 * Allows `;` and comment sequences inside `'string'` / `"identifier"` literals,
 * permits scalar `replace(str, a, b)` calls while blocking `REPLACE INTO` / `OR REPLACE`,
 * and strictly blocks multi-statement `;`, mutations, PRAGMAs, and `WITH RECURSIVE` CPU bombs.
 */
export function assertReadOnlySql(rawSql: string): string {
  const n = rawSql.length;
  if (!n || n > 8192) {
    throw new Error("ERR_SQL_LENGTH_INVALID");
  }

  let cleaned = "";
  let i = 0;
  let seenTopLevelSemicolon = false;
  const words: string[] = [];

  while (i < n) {
    const ch = rawSql[i];
    const next = rawSql[i + 1];

    // 1. Line comment: -- ... \n
    if (ch === "-" && next === "-") {
      i += 2;
      while (i < n && rawSql[i] !== "\n" && rawSql[i] !== "\r") i++;
      cleaned += " ";
      continue;
    }

    // 2. Block comment: /* ... */
    if (ch === "/" && next === "*") {
      const closeIdx = rawSql.indexOf("*/", i + 2);
      if (closeIdx === -1) throw new Error("ERR_UNCLOSED_SQL_COMMENT");
      i = closeIdx + 2;
      cleaned += " ";
      continue;
    }

    // If a top-level ';' was already encountered, only whitespace/comments may follow
    if (seenTopLevelSemicolon) {
      if (/\s/.test(ch)) {
        i++;
        continue;
      }
      throw new Error("ERR_MULTI_STATEMENT_BLOCKED");
    }

    // 3. Single-quoted string literal ('...' with '' escape)
    if (ch === "'") {
      cleaned += ch;
      i++;
      let closed = false;
      while (i < n) {
        const c = rawSql[i];
        cleaned += c;
        i++;
        if (c === "'") {
          if (rawSql[i] === "'") {
            cleaned += "'";
            i++;
          } else {
            closed = true;
            break;
          }
        }
      }
      if (!closed) throw new Error("ERR_UNCLOSED_SQL_QUOTE");
      continue;
    }

    // 4. Double-quoted or backtick identifier ("..." / `...`)
    if (ch === '"' || ch === "`") {
      const quote = ch;
      cleaned += ch;
      i++;
      let closed = false;
      while (i < n) {
        const c = rawSql[i];
        cleaned += c;
        i++;
        if (c === quote) {
          if (rawSql[i] === quote) {
            cleaned += quote;
            i++;
          } else {
            closed = true;
            break;
          }
        }
      }
      if (!closed) throw new Error("ERR_UNCLOSED_SQL_QUOTE");
      continue;
    }

    // 5. Bracketed identifier ([...])
    if (ch === "[") {
      const closeBracket = rawSql.indexOf("]", i + 1);
      if (closeBracket === -1) throw new Error("ERR_UNCLOSED_SQL_QUOTE");
      cleaned += rawSql.slice(i, closeBracket + 1);
      i = closeBracket + 1;
      continue;
    }

    // 6. Top-level semicolon
    if (ch === ";") {
      seenTopLevelSemicolon = true;
      i++;
      continue;
    }

    // 7. Unquoted identifier / keyword token
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      i++;
      while (i < n && /[A-Za-z0-9_$]/.test(rawSql[i])) i++;
      const word = rawSql.slice(start, i);
      const upper = word.toUpperCase();
      // Distinguish scalar function `replace(x, y, z)` from DML `REPLACE INTO` / `OR REPLACE`
      if (upper === "REPLACE" && words.length > 0 && peekNextSignificantSqlChar(rawSql, i) === "(") {
        words.push("SCALAR_REPLACE_FN");
      } else {
        words.push(upper);
      }
      cleaned += word;
      continue;
    }

    cleaned += ch;
    i++;
  }

  const trimmed = cleaned.trim();
  if (!trimmed || words.length === 0) {
    throw new Error("ERR_EMPTY_SQL");
  }

  const first = words[0];
  if (first !== "SELECT" && first !== "WITH" && first !== "EXPLAIN") {
    throw new Error("ERR_READ_ONLY_POD");
  }

  for (const w of words) {
    if (w === "RECURSIVE") {
      throw new Error("ERR_RECURSIVE_CTE_BLOCKED");
    }
    if (FORBIDDEN_SQL_WORDS.has(w)) {
      throw new Error("ERR_READ_ONLY_POD");
    }
  }

  return trimmed;
}

function escapeToonCell(v: SqlStorageValue): string {
  if (v === null || v === undefined) return "";
  if (v instanceof ArrayBuffer) return `<blob:${v.byteLength}B>`;
  const s = String(v);
  return /[,\n\r"]/.test(s) ? JSON.stringify(s) : s;
}

function toJsonCell(v: SqlStorageValue): string | number | null {
  if (v === null || v === undefined) return null;
  if (v instanceof ArrayBuffer) return `<blob:${v.byteLength}B>`;
  return v;
}

function sanitizeIdent(raw: string, fallback: string): string {
  let clean = raw
    .trim()
    .replace(/[^a-zA-Z0-9_]/g, "_")
    .replace(/_+/g, "_")
    .replace(/^_+|_+$/g, "");
  if (!clean) clean = fallback;
  if (/^\d/.test(clean)) clean = `c_${clean}`;
  if (/^(sqlite_|_cf_)/i.test(clean)) clean = `u_${clean}`;
  return clean.slice(0, 56);
}

function sanitizeColumnList(rawNames: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (let idx = 0; idx < rawNames.length && out.length < 95; idx++) {
    const base = sanitizeIdent(rawNames[idx], `col_${idx + 1}`);
    let candidate = base;
    let suffix = 2;
    while (seen.has(candidate.toLowerCase()) || candidate.toLowerCase() === "_raw") {
      candidate = `${base.slice(0, 50)}_${suffix++}`;
    }
    seen.add(candidate.toLowerCase());
    out.push(candidate);
  }
  return out;
}

function coerceCsvScalar(raw: string): string | number | null {
  if (raw === "") return null;
  if (/^-?(0|[1-9]\d*)(\.\d+)?$/.test(raw)) {
    const n = Number(raw);
    if (Number.isSafeInteger(n) || (!Number.isInteger(n) && Number.isFinite(n))) {
      return n;
    }
  }
  return raw;
}

/**
 * Streaming RFC-4180 CSV/TSV parser yielding one string[] row at a time.
 */
function createCsvRowParser(delimiter: "," | "\t", onRow: (fields: string[]) => void) {
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  let afterClosingQuote = false;

  const pushChunk = (chunk: string) => {
    for (let i = 0; i < chunk.length; i++) {
      const ch = chunk[i];

      if (inQuotes) {
        if (ch === '"') {
          if (chunk[i + 1] === '"') {
            field += '"';
            i++;
          } else {
            inQuotes = false;
            afterClosingQuote = true;
          }
        } else {
          field += ch;
        }
        continue;
      }

      if (afterClosingQuote) {
        if (ch === " " || ch === "\t") {
          if (ch !== delimiter) continue;
        }
        afterClosingQuote = false;
      }

      if (ch === '"' && field.length === 0) {
        inQuotes = true;
        continue;
      }

      if (ch === delimiter) {
        row.push(field);
        field = "";
        continue;
      }

      if (ch === "\r") continue;

      if (ch === "\n") {
        row.push(field);
        field = "";
        if (row.length > 1 || (row.length === 1 && row[0] !== "")) {
          onRow(row);
        }
        row = [];
        continue;
      }

      field += ch;
    }
  };

  const finish = () => {
    if (inQuotes) throw new Error("ERR_CSV_UNCLOSED_QUOTE");
    if (field.length > 0 || row.length > 0) {
      row.push(field);
      field = "";
      if (row.length > 1 || (row.length === 1 && row[0] !== "")) {
        onRow(row);
      }
      row = [];
    }
  };

  return { pushChunk, finish };
}

/**
 * Bounded-memory streaming JSON array & envelope parser (`[...]` or `{"data": [...]}`).
 * Extracts and parses one JSON array item at a time (`<= 1 MB` per row) instead of
 * buffering up to 50 MB of JSON text in Worker/DO isolate memory.
 */
function createStreamingJsonParser(
  onItem: (item: unknown, rawItemJson?: string) => void,
  errCode = "ERR_MALFORMED_JSON"
) {
  type Mode =
    | "INIT"
    | "ARRAY_WAIT_ITEM_OR_END"
    | "ARRAY_IN_ITEM"
    | "ARRAY_AFTER_ITEM"
    | "ARRAY_DONE"
    | "OBJ_STREAM"
    | "OBJ_DONE";

  let mode: Mode = "INIT";

  // Shared string/escape tracking
  let inString = false;
  let escapeNext = false;

  // Root or envelope array item state
  let itemBuf = "";
  let itemDepth = 0;
  let insideEnvelopeArray = false;

  // Root object (`{...}`) state for detecting `{"data": [...]}` envelopes without buffering 50 MB
  let objDepth = 0;
  let objFallbackBuf: string | null = "";
  let streamedEnvelopeItems = false;
  let objExpectingKey = false;
  let objCapturingKey = false;
  let objKeyBuf = "";
  let objLastKey = "";
  let objAfterColon = false;

  const emitArrayItem = () => {
    const trimmed = itemBuf.trim();
    itemBuf = "";
    if (!trimmed) throw new Error(errCode);
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error(errCode);
    }
    onItem(parsed, trimmed);
  };

  const appendObjFallback = (ch: string) => {
    if (objFallbackBuf === null) return;
    objFallbackBuf += ch;
    if (objFallbackBuf.length > MAX_FALLBACK_JSON_OBJ_BYTES) {
      throw new Error("ERR_JSON_OBJECT_EXCEEDS_4MB_USE_NDJSON_OR_ARRAY");
    }
  };

  const pushChunk = (chunk: string) => {
    for (let i = 0; i < chunk.length; i++) {
      const ch = chunk[i];

      if (mode === "INIT") {
        if (/\s/.test(ch)) continue;
        if (ch === "[") {
          mode = "ARRAY_WAIT_ITEM_OR_END";
          continue;
        }
        if (ch === "{") {
          mode = "OBJ_STREAM";
          objDepth = 1;
          objExpectingKey = true;
          appendObjFallback(ch);
          continue;
        }
        throw new Error("ERR_INVALID_JSON_ROOT");
      }

      if (mode === "ARRAY_DONE" || mode === "OBJ_DONE") {
        if (/\s/.test(ch)) continue;
        throw new Error(errCode);
      }

      if (mode === "ARRAY_WAIT_ITEM_OR_END") {
        if (/\s/.test(ch)) continue;
        if (ch === "]") {
          if (insideEnvelopeArray) {
            insideEnvelopeArray = false;
            mode = "OBJ_STREAM";
          } else {
            mode = "ARRAY_DONE";
          }
          continue;
        }
        if (ch === ",") throw new Error(errCode);
        mode = "ARRAY_IN_ITEM";
        itemBuf = "";
        itemDepth = 0;
        inString = false;
        escapeNext = false;
        i--; // Re-process `ch` as start of item
        continue;
      }

      if (mode === "ARRAY_IN_ITEM") {
        if (inString) {
          itemBuf += ch;
          if (itemBuf.length > MAX_SINGLE_JSON_ROW_BYTES) {
            throw new Error("ERR_JSON_ROW_EXCEEDS_1MB");
          }
          if (escapeNext) {
            escapeNext = false;
          } else if (ch === "\\") {
            escapeNext = true;
          } else if (ch === '"') {
            inString = false;
          }
          continue;
        }

        if (itemDepth === 0 && (ch === "," || ch === "]")) {
          emitArrayItem();
          if (ch === ",") {
            mode = "ARRAY_IN_ITEM_NEXT" as any;
            // Require another item after comma (disallow trailing comma `,]`)
            mode = "ARRAY_AFTER_COMMA" as any;
          } else if (insideEnvelopeArray) {
            insideEnvelopeArray = false;
            mode = "OBJ_STREAM";
          } else {
            mode = "ARRAY_DONE";
          }
          continue;
        }

        itemBuf += ch;
        if (itemBuf.length > MAX_SINGLE_JSON_ROW_BYTES) {
          throw new Error("ERR_JSON_ROW_EXCEEDS_1MB");
        }

        if (ch === '"') {
          inString = true;
        } else if (ch === "{" || ch === "[") {
          itemDepth++;
        } else if (ch === "}" || ch === "]") {
          itemDepth--;
          if (itemDepth < 0) throw new Error(errCode);
        }
        continue;
      }

      if ((mode as string) === "ARRAY_AFTER_COMMA") {
        if (/\s/.test(ch)) continue;
        if (ch === "]" || ch === ",") throw new Error(errCode);
        mode = "ARRAY_IN_ITEM";
        itemBuf = "";
        itemDepth = 0;
        inString = false;
        escapeNext = false;
        i--;
        continue;
      }

      if (mode === "ARRAY_AFTER_ITEM") {
        if (/\s/.test(ch)) continue;
        if (ch === ",") {
          mode = "ARRAY_AFTER_COMMA" as any;
          continue;
        }
        if (ch === "]") {
          if (insideEnvelopeArray) {
            insideEnvelopeArray = false;
            mode = "OBJ_STREAM";
          } else {
            mode = "ARRAY_DONE";
          }
          continue;
        }
        throw new Error(errCode);
      }

      // mode === "OBJ_STREAM"
      if (inString) {
        appendObjFallback(ch);
        if (escapeNext) {
          if (objCapturingKey) objKeyBuf += ch;
          escapeNext = false;
        } else if (ch === "\\") {
          if (objCapturingKey) objKeyBuf += ch;
          escapeNext = true;
        } else if (ch === '"') {
          inString = false;
          if (objCapturingKey) {
            objCapturingKey = false;
            try {
              objLastKey = JSON.parse(`"${objKeyBuf}"`);
            } catch {
              objLastKey = objKeyBuf;
            }
            objKeyBuf = "";
          }
        } else if (objCapturingKey) {
          if (objKeyBuf.length < 128) objKeyBuf += ch;
        }
        continue;
      }

      if (/\s/.test(ch)) {
        appendObjFallback(ch);
        continue;
      }

      if (ch === '"') {
        inString = true;
        objAfterColon = false;
        appendObjFallback(ch);
        if (objDepth === 1 && objExpectingKey) {
          objCapturingKey = true;
          objKeyBuf = "";
          objExpectingKey = false;
        }
        continue;
      }

      if (objDepth === 1 && ch === ":") {
        objAfterColon = true;
        appendObjFallback(ch);
        continue;
      }

      if (
        objDepth === 1 &&
        objAfterColon &&
        ch === "[" &&
        !streamedEnvelopeItems &&
        ENVELOPE_ARRAY_KEYS.has(objLastKey)
      ) {
        // Switch into zero-buffering streaming mode for the envelope's primary data array!
        objAfterColon = false;
        streamedEnvelopeItems = true;
        objFallbackBuf = null; // Free any buffered prefix memory immediately
        insideEnvelopeArray = true;
        mode = "ARRAY_WAIT_ITEM_OR_END";
        continue;
      }

      objAfterColon = false;
      appendObjFallback(ch);

      if (ch === "{" || ch === "[") {
        objDepth++;
      } else if (ch === "}" || ch === "]") {
        objDepth--;
        if (objDepth < 0) throw new Error(errCode);
        if (objDepth === 0) {
          if (ch !== "}") throw new Error(errCode);
          mode = "OBJ_DONE";
        }
      } else if (ch === "," && objDepth === 1) {
        objExpectingKey = true;
      }
    }
  };

  const finish = () => {
    if (mode === "ARRAY_DONE") return;
    if (mode === "OBJ_DONE") {
      if (!streamedEnvelopeItems && objFallbackBuf !== null) {
        let parsed: unknown;
        try {
          parsed = JSON.parse(objFallbackBuf);
        } catch {
          throw new Error(errCode);
        }
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error(errCode);
        }
        onItem(parsed, objFallbackBuf);
        objFallbackBuf = null;
      }
      return;
    }
    throw new Error(errCode);
  };

  return { pushChunk, finish };
}

/**
 * Peeks the first 2 bytes of an incoming byte stream:
 * - Automatically decompresses GZIP if magic header `0x1f 0x8b` is present.
 * - Enforces a strict compressed/raw input byte ceiling (`MAX_POD_BYTES`).
 */
async function unwrapOptionalGzipStream(
  input: ReadableStream<Uint8Array>
): Promise<ReadableStream<Uint8Array>> {
  const reader = input.getReader();
  const initialChunks: Uint8Array[] = [];
  let initialLen = 0;

  while (initialLen < 2) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value && value.byteLength > 0) {
      initialChunks.push(value);
      initialLen += value.byteLength;
    }
  }

  let firstByte = -1;
  let secondByte = -1;
  if (initialLen >= 2) {
    firstByte = initialChunks[0][0];
    secondByte = initialChunks[0].byteLength >= 2 ? initialChunks[0][1] : initialChunks[1][0];
  }

  let seenRawBytes = initialLen;
  const reconstructed = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const c of initialChunks) controller.enqueue(c);
    },
    async pull(controller) {
      const { done, value } = await reader.read();
      if (done) {
        controller.close();
        return;
      }
      if (value) {
        seenRawBytes += value.byteLength;
        if (seenRawBytes > MAX_POD_BYTES) {
          await reader.cancel().catch(() => {});
          controller.error(new Error("ERR_POD_50MB_CAP_EXCEEDED"));
          return;
        }
        controller.enqueue(value);
      }
    },
    async cancel(reason) {
      await reader.cancel(reason).catch(() => {});
    },
  });

  const isGzip = firstByte === 0x1f && secondByte === 0x8b;
  return isGzip ? reconstructed.pipeThrough(new DecompressionStream("gzip")) : reconstructed;
}

export class ScratchPod extends DurableObject<ScratchPodEnv> {
  private sql: SqlStorage;

  constructor(ctx: DurableObjectState, env: ScratchPodEnv) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
  }

  /** Called once by `open_pod` after x402 / MPP settlement succeeds */
  async initPod(meta: PodMeta): Promise<void> {
    this.ctx.storage.kv.put("meta", meta);
    await this.ctx.storage.setAlarm(meta.expiresAtMs);
  }

  async getPodMeta(): Promise<PodMeta | null> {
    const meta = this.ctx.storage.kv.get<PodMeta>("meta");
    if (!meta || Date.now() >= meta.expiresAtMs) return null;
    return meta;
  }

  /**
   * Native HTTP stream receiver inside the Durable Object (`PUT /ingest`) so
   * multi-megabyte uploads stream zero-copy without RPC buffer serialization.
   */
  async fetch(request: Request): Promise<Response> {
    if (request.method !== "PUT" && request.method !== "POST") {
      return Response.json({ err: "METHOD_NOT_ALLOWED" }, { status: 405 });
    }
    if (!request.body) {
      return Response.json({ err: "ERR_EMPTY_BODY" }, { status: 400 });
    }

    const url = new URL(request.url);
    const writeCapHash = request.headers.get("x-pod-write-cap-hash") ?? "";
    const tableName = url.searchParams.get("table") ?? "records";
    const fmtParam = (url.searchParams.get("fmt") ?? "auto").toLowerCase() as IngestFormat;
    const ftsParam = url.searchParams.get("fts") ?? "";
    const ftsCols = ftsParam
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 5);

    try {
      const result = await this.ingestStream({
        tableName,
        body: request.body,
        format: ["auto", "ndjson", "json", "csv", "tsv"].includes(fmtParam) ? fmtParam : "auto",
        writeCapHash,
        ftsCols,
      });
      return Response.json({ ok: 1, ...result }, { status: 200 });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "ERR_INGEST_FAILED";
      const status =
        msg === "ERR_POD_EXPIRED"
          ? 410
          : msg === "ERR_BAD_WRITE_CAP"
            ? 403
            : msg.includes("CAP_EXCEEDED") || msg.includes("ROW_CAP") || msg.includes("EXCEEDS_")
              ? 413
              : 400;
      return Response.json({ err: msg }, { status });
    }
  }

  /**
   * Streams NDJSON, JSON array/envelope, or CSV/TSV into batched SQLite transactions
   * with optional external-content FTS5 full-text indexing.
   */
  async ingestStream(opts: {
    tableName: string;
    body: ReadableStream<Uint8Array>;
    format: IngestFormat;
    writeCapHash: string;
    ftsCols?: string[];
  }): Promise<IngestResult> {
    const meta = this.ctx.storage.kv.get<PodMeta>("meta");
    if (!meta || Date.now() >= meta.expiresAtMs) throw new Error("ERR_POD_EXPIRED");
    if (meta.writeCapHash !== opts.writeCapHash || meta.writeUsed) {
      throw new Error("ERR_BAD_WRITE_CAP");
    }

    const safeTable = sanitizeIdent(opts.tableName, "records");
    const maxRows = Math.min(MAX_SCAN_ROWS_FUSE, Math.max(1, meta.maxRows || DEFAULT_MAX_POD_ROWS));

    const byteStream = await unwrapOptionalGzipStream(opts.body);
    const reader = byteStream.pipeThrough(new TextDecoderStream()).getReader();

    let totalDecompressedBytes = 0;
    let rawColumns = null as string[] | null;
    let safeColumns = null as string[] | null;
    let colTypes: string[] = [];
    let hasRawJson = false;
    let insertSql = "";
    let totalRows = 0;
    let batch: Array<Array<string | number | null>> = [];

    const ensureTableCreated = (keys: string[], withRawJson: boolean) => {
      if (safeColumns) return;
      rawColumns = keys.slice(0, 95);
      safeColumns = sanitizeColumnList(rawColumns);
      if (safeColumns.length === 0) throw new Error("ERR_EMPTY_SCHEMA");
      colTypes = safeColumns.map(() => "ANY");
      hasRawJson = withRawJson;

      const colDefs = safeColumns.map((c) => `"${c}"`).join(", ");
      const ddl = withRawJson
        ? `CREATE TABLE IF NOT EXISTS "${safeTable}" (${colDefs}, "_raw" TEXT)`
        : `CREATE TABLE IF NOT EXISTS "${safeTable}" (${colDefs})`;
      this.sql.exec(ddl);

      const placeholders = safeColumns
        .map(() => "?")
        .concat(withRawJson ? ["?"] : [])
        .join(", ");
      insertSql = `INSERT INTO "${safeTable}" VALUES (${placeholders})`;
    };

    const flushBatch = () => {
      if (!safeColumns || batch.length === 0) return;
      this.ctx.storage.transactionSync(() => {
        for (const vals of batch) {
          this.sql.exec(insertSql, ...vals);
        }
      });
      totalRows += batch.length;
      batch = [];
    };

    const recordInferredType = (idx: number, val: string | number | null) => {
      if (val === null || colTypes[idx] !== "ANY") return;
      colTypes[idx] = typeof val === "number" ? (Number.isInteger(val) ? "INT" : "REAL") : "TEXT";
    };

    const pushJsonObject = (obj: Record<string, unknown>, rawJsonLine?: string) => {
      if (totalRows + batch.length >= maxRows) {
        throw new Error(`ERR_POD_ROW_CAP_EXCEEDED:${maxRows}`);
      }
      if (!rawColumns) {
        ensureTableCreated(Object.keys(obj), true);
      }
      const vals: Array<string | number | null> = rawColumns!.map((k, idx) => {
        const v = obj[k];
        if (v === null || v === undefined) return null;
        if (typeof v === "boolean") {
          recordInferredType(idx, 1);
          return v ? 1 : 0;
        }
        if (typeof v === "number") {
          const cleanNum = Number.isFinite(v) ? v : null;
          recordInferredType(idx, cleanNum);
          return cleanNum;
        }
        if (typeof v === "object") {
          recordInferredType(idx, "{}");
          return JSON.stringify(v);
        }
        const s = String(v);
        recordInferredType(idx, s);
        return s;
      });
      vals.push(rawJsonLine ?? JSON.stringify(obj));
      batch.push(vals);
      if (batch.length >= 250) flushBatch();
    };

    const pushJsonItem = (item: unknown, rawItemJson?: string) => {
      if (item && typeof item === "object" && !Array.isArray(item)) {
        pushJsonObject(item as Record<string, unknown>, rawItemJson);
      } else {
        pushJsonObject({ value: item }, rawItemJson);
      }
    };

    // Peek first non-empty text chunk to auto-detect format
    let firstText = "";
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        totalDecompressedBytes += value.length;
        if (totalDecompressedBytes > MAX_POD_BYTES) {
          await reader.cancel().catch(() => {});
          throw new Error("ERR_POD_50MB_CAP_EXCEEDED");
        }
        firstText += value;
        if (firstText.trimStart().length > 0) break;
      }
    }

    const trimmedStart = firstText.trimStart();
    if (!trimmedStart) {
      throw new Error("ERR_EMPTY_DATASET");
    }

    let resolvedFmt: Exclude<IngestFormat, "auto">;
    if (opts.format !== "auto") {
      resolvedFmt = opts.format;
    } else if (trimmedStart.startsWith("[")) {
      resolvedFmt = "json";
    } else if (trimmedStart.startsWith("{")) {
      resolvedFmt = "ndjson";
    } else {
      const firstLine = trimmedStart.split(/\r?\n/, 1)[0] ?? "";
      const tabs = (firstLine.match(/\t/g) ?? []).length;
      const commas = (firstLine.match(/,/g) ?? []).length;
      resolvedFmt = tabs > commas ? "tsv" : "csv";
    }

    if (resolvedFmt === "json") {
      const jsonStream = createStreamingJsonParser(pushJsonItem, "ERR_MALFORMED_JSON");
      jsonStream.pushChunk(firstText);
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          totalDecompressedBytes += value.length;
          if (totalDecompressedBytes > MAX_POD_BYTES) {
            await reader.cancel().catch(() => {});
            throw new Error("ERR_POD_50MB_CAP_EXCEEDED");
          }
          jsonStream.pushChunk(value);
        }
      }
      jsonStream.finish();
    } else if (resolvedFmt === "ndjson") {
      let lineBuf = firstText;
      let switchedToMultiLineJson = false;
      let multiLineSeed = "";
      let parsedLinesCount = 0;
      let singleParsedObj: Record<string, unknown> | null = null;

      const handleNdjsonLine = (rawLine: string): boolean => {
        const t = rawLine.trim();
        if (!t) return true;
        try {
          const obj = JSON.parse(t);
          if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
            if (parsedLinesCount === 0) return false;
            pushJsonObject({ value: obj }, t);
          } else {
            if (parsedLinesCount === 0) {
              singleParsedObj = obj as Record<string, unknown>;
            } else {
              if (singleParsedObj) {
                pushJsonObject(singleParsedObj);
                singleParsedObj = null;
              }
              pushJsonObject(obj as Record<string, unknown>, t);
            }
          }
          parsedLinesCount++;
          return true;
        } catch {
          return false;
        }
      };

      while (true) {
        const lines = lineBuf.split("\n");
        lineBuf = lines.pop() ?? "";
        for (let idx = 0; idx < lines.length; idx++) {
          const ok = handleNdjsonLine(lines[idx]);
          if (!ok) {
            if (parsedLinesCount === 0 && opts.format === "auto") {
              switchedToMultiLineJson = true;
              multiLineSeed = [...lines.slice(idx), lineBuf].join("\n");
              lineBuf = "";
              break;
            }
            throw new Error("ERR_MALFORMED_NDJSON_LINE");
          }
        }
        if (switchedToMultiLineJson) break;

        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          totalDecompressedBytes += value.length;
          if (totalDecompressedBytes > MAX_POD_BYTES) {
            await reader.cancel().catch(() => {});
            throw new Error("ERR_POD_50MB_CAP_EXCEEDED");
          }
          lineBuf += value;
        }
      }

      if (switchedToMultiLineJson) {
        const jsonStream = createStreamingJsonParser(pushJsonItem, "ERR_MALFORMED_NDJSON_LINE");
        jsonStream.pushChunk(multiLineSeed);
        multiLineSeed = "";
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) {
            totalDecompressedBytes += value.length;
            if (totalDecompressedBytes > MAX_POD_BYTES) {
              await reader.cancel().catch(() => {});
              throw new Error("ERR_POD_50MB_CAP_EXCEEDED");
            }
            jsonStream.pushChunk(value);
          }
        }
        jsonStream.finish();
      } else {
        if (lineBuf.trim()) {
          if (!handleNdjsonLine(lineBuf)) {
            if (parsedLinesCount === 0 && opts.format === "auto") {
              const jsonStream = createStreamingJsonParser(
                pushJsonItem,
                "ERR_MALFORMED_NDJSON_LINE"
              );
              jsonStream.pushChunk(lineBuf);
              jsonStream.finish();
            } else {
              throw new Error("ERR_MALFORMED_NDJSON_LINE");
            }
          }
        }
        if (singleParsedObj) {
          const keys = Object.keys(singleParsedObj);
          const envKey =
            keys.length <= 4
              ? keys.find(
                  (k) => ENVELOPE_ARRAY_KEYS.has(k) && Array.isArray(singleParsedObj![k])
                )
              : undefined;
          if (envKey && opts.format === "auto") {
            for (const item of singleParsedObj[envKey] as unknown[]) {
              pushJsonItem(item);
            }
          } else {
            pushJsonObject(singleParsedObj);
          }
          singleParsedObj = null;
        }
      }
    } else {
      // Streaming RFC-4180 CSV or TSV
      const delimiter = resolvedFmt === "tsv" ? "\t" : ",";
      let seenHeader = false;
      const csvParser = createCsvRowParser(delimiter, (fields) => {
        if (!seenHeader) {
          seenHeader = true;
          ensureTableCreated(fields, false);
          return;
        }
        if (totalRows + batch.length >= maxRows) {
          throw new Error(`ERR_POD_ROW_CAP_EXCEEDED:${maxRows}`);
        }
        const vals = safeColumns!.map((_, idx) => {
          const coerced = coerceCsvScalar(fields[idx] ?? "");
          recordInferredType(idx, coerced);
          return coerced;
        });
        batch.push(vals);
        if (batch.length >= 250) flushBatch();
      });

      csvParser.pushChunk(firstText);
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          totalDecompressedBytes += value.length;
          if (totalDecompressedBytes > MAX_POD_BYTES) {
            await reader.cancel().catch(() => {});
            throw new Error("ERR_POD_50MB_CAP_EXCEEDED");
          }
          csvParser.pushChunk(value);
        }
      }
      csvParser.finish();
    }

    flushBatch();

    if (!safeColumns || totalRows === 0) {
      throw new Error("ERR_NO_ROWS_INGESTED");
    }

    // Optional external-content FTS5 full-text search index
    let ftsTable: string | null = null;
    if (opts.ftsCols && opts.ftsCols.length > 0) {
      const colLookup = new Map(safeColumns.map((c) => [c.toLowerCase(), c]));
      const matchedFtsCols = opts.ftsCols
        .map((raw) => colLookup.get(sanitizeIdent(raw, "").toLowerCase()))
        .filter((c): c is string => Boolean(c));

      if (matchedFtsCols.length > 0) {
        const candidateFts = `${safeTable}_fts`;
        const ftsColsSql = matchedFtsCols.join(", ");
        try {
          this.sql.exec(
            `CREATE VIRTUAL TABLE IF NOT EXISTS "${candidateFts}" USING fts5(${ftsColsSql}, content='${safeTable}', content_rowid='rowid')`
          );
          this.sql.exec(`INSERT INTO "${candidateFts}"("${candidateFts}") VALUES('rebuild')`);
          ftsTable = candidateFts;
        } catch {
          ftsTable = null;
        }
      }
    }

    this.sql.exec("PRAGMA optimize");

    const summary: PodTableSummary = {
      name: safeTable,
      rowCount: totalRows,
      columns: safeColumns.map((name, idx) => ({
        name,
        type: colTypes[idx] === "ANY" ? "TEXT" : colTypes[idx],
      })),
      ftsTable,
      hasRawJson,
    };

    meta.writeUsed = true;
    meta.bytesIngested = totalDecompressedBytes;
    meta.tables = [summary];
    this.ctx.storage.kv.put("meta", meta);

    return {
      podId: meta.podId,
      table: safeTable,
      rowsWritten: totalRows,
      bytesIngested: totalDecompressedBytes,
      columns: safeColumns,
      ftsTable,
    };
  }

  /**
   * Free schema, row count, FTS5, and 2-row sample inspection (`$0.00` w/ `read_cap` or on `public_bounty` pods).
   */
  async peekPod(readCapHash?: string): Promise<{
    toon: string;
    json: {
      pod: {
        id: string;
        fuel_left: number;
        ttl_s: number;
        bytes: number;
        ready: boolean;
        public_bounty: boolean;
      };
      tables: PodTableSummary[];
      sample: { columns: string[]; rows: Array<Array<string | number | null>> };
    };
  }> {
    const meta = this.ctx.storage.kv.get<PodMeta>("meta");
    if (!meta || Date.now() >= meta.expiresAtMs) throw new Error("ERR_POD_EXPIRED");
    if (!meta.publicBounty && meta.readCapHash !== readCapHash) {
      throw new Error("ERR_BAD_READ_CAP");
    }

    const ttlSec = Math.max(0, Math.floor((meta.expiresAtMs - Date.now()) / 1000));
    const tableRows = meta.tables.map((t) => ({
      name: t.name,
      rows: t.rowCount,
      fts: t.ftsTable ?? "-",
      raw_json: t.hasRawJson ? 1 : 0,
      cols: t.columns.map((c) => `${c.name}:${c.type}`).join("|"),
    }));

    let sampleCols: string[] = [];
    let sampleTuples: Array<Array<string | number | null>> = [];
    let sampleToon = "";

    if (meta.tables.length > 0) {
      const primary = meta.tables[0];
      sampleCols = primary.columns.slice(0, 12).map((c) => c.name);
      if (sampleCols.length > 0) {
        const selectCols = sampleCols.map((c) => `"${c}"`).join(", ");
        const cur = this.sql.exec(`SELECT ${selectCols} FROM "${primary.name}" LIMIT 2`);
        const toonSampleLines: string[] = [];
        for (const tuple of cur.raw()) {
          sampleTuples.push(tuple.map(toJsonCell));
          toonSampleLines.push("  " + tuple.map(escapeToonCell).join(","));
        }
        sampleToon = [
          `sample[${toonSampleLines.length}]{${sampleCols.join(",")}}:`,
          ...toonSampleLines,
        ].join("\n");
      }
    }

    const toon = [
      toonStruct("pod", {
        id: meta.podId,
        fuel_left: meta.fuelLeft,
        ttl_s: ttlSec,
        bytes: meta.bytesIngested,
        ready: meta.writeUsed ? 1 : 0,
        bounty: meta.publicBounty ? 1 : 0,
      }),
      toonTable("tables", ["name", "rows", "fts", "raw_json", "cols"], tableRows),
      ...(sampleToon ? [sampleToon] : []),
    ].join("\n");

    return {
      toon,
      json: {
        pod: {
          id: meta.podId,
          fuel_left: meta.fuelLeft,
          ttl_s: ttlSec,
          bytes: meta.bytesIngested,
          ready: meta.writeUsed,
          public_bounty: meta.publicBounty,
        },
        tables: meta.tables,
        sample: { columns: sampleCols, rows: sampleTuples },
      },
    };
  }

  /**
   * Executes a single read-only `SELECT` / `WITH` / `EXPLAIN` query:
   * - Avoids `PRAGMA query_only` (rejected with `SQLITE_AUTH` by `workerd`'s Durable Object SQLite authorizer).
   * - Runs `EXPLAIN QUERY PLAN` BEFORE deducting fuel to catch SQL typos and block unindexed Cartesian cross-joins.
   * - Enforces `cursor.rowsWritten === 0` inside `transactionSync` + a 250k-row `rowsRead` fuse (both per-row and post-step).
   */
  async queryPod(
    rawSql: string,
    params: Array<string | number | null>,
    auth: { readCapHash?: string; paidViaMppSession?: boolean; limit?: number }
  ): Promise<QueryPodResult> {
    const meta = this.ctx.storage.kv.get<PodMeta>("meta");
    if (!meta || Date.now() >= meta.expiresAtMs) throw new Error("ERR_POD_EXPIRED");

    const hasValidCap = Boolean(auth.readCapHash && auth.readCapHash === meta.readCapHash);

    if (auth.paidViaMppSession) {
      if (!hasValidCap && !meta.publicBounty) {
        throw new Error("ERR_BAD_READ_CAP");
      }
    } else {
      if (!hasValidCap) throw new Error("ERR_BAD_READ_CAP");
      if (meta.fuelLeft <= 0) throw new Error("ERR_NO_FUEL_CALL_REFUEL_POD");
    }

    // 1. Validate read-only SQL syntax & pre-check query plan BEFORE burning fuel
    const safeSql = assertReadOnlySql(rawSql);
    const maxOut = Math.min(MAX_RETURN_ROWS, Math.max(1, auth.limit ?? MAX_RETURN_ROWS));

    if (!safeSql.toUpperCase().startsWith("EXPLAIN")) {
      const planCur = this.sql.exec(`EXPLAIN QUERY PLAN ${safeSql}`, ...params);
      const tableCounts = new Map(meta.tables.map((t) => [t.name.toLowerCase(), t.rowCount]));
      const fallbackRows = meta.tables[0]?.rowCount ?? 1000;
      let fullTableScans = 0;
      let estimatedScanProduct = 1;

      for (const planTuple of planCur.raw()) {
        const detail = String(planTuple[planTuple.length - 1] ?? "");
        if (
          /^SCAN\b/i.test(detail) &&
          !/^SCAN\s+CONSTANT\s+ROW/i.test(detail) &&
          !/VIRTUAL\s+TABLE\s+INDEX/i.test(detail)
        ) {
          fullTableScans++;
          const tblMatch = detail.match(/^SCAN\s+(?:TABLE\s+)?(?:"([^"]+)"|([A-Za-z0-9_]+))/i);
          const tblName = (tblMatch?.[1] ?? tblMatch?.[2] ?? "").toLowerCase();
          const estRows = Math.max(1, tableCounts.get(tblName) ?? fallbackRows);
          estimatedScanProduct *= estRows;
        }
      }

      if (
        fullTableScans >= 2 &&
        (estimatedScanProduct > MAX_SCAN_ROWS_FUSE || fullTableScans >= 3)
      ) {
        throw new Error(`ERR_CROSS_JOIN_SCAN_BLOCKED:${estimatedScanProduct}`);
      }
    }

    // 2. Statement compiled & plan passed -> commit 1 fuel burn now
    if (!auth.paidViaMppSession) {
      meta.fuelLeft -= 1;
      this.ctx.storage.kv.put("meta", meta);
    }

    // 3. Execute inside `transactionSync` so any unexpected write or fuse trip rolls back cleanly
    const execOut = this.ctx.storage.transactionSync(() => {
      const cursor = this.sql.exec(safeSql, ...params);
      if (cursor.rowsWritten > 0) {
        throw new Error("ERR_READ_ONLY_POD");
      }

      const cols = cursor.columnNames;
      const outToonRows: string[] = [];
      const outJsonRows: Array<Array<string | number | null>> = [];
      let truncated = 0;

      for (const rowTuple of cursor.raw()) {
        if (cursor.rowsRead > MAX_SCAN_ROWS_FUSE) {
          throw new Error(`ERR_SCAN_FUSE_250K_EXCEEDED:${cursor.rowsRead}`);
        }
        if (outToonRows.length >= maxOut) {
          truncated = 1;
          break;
        }
        outToonRows.push("  " + rowTuple.map(escapeToonCell).join(","));
        outJsonRows.push(rowTuple.map(toJsonCell));
      }

      // Post-iteration check catches 0-row filter/aggregate queries that scanned >250k rows in C++
      if (cursor.rowsRead > MAX_SCAN_ROWS_FUSE) {
        throw new Error(`ERR_SCAN_FUSE_250K_EXCEEDED:${cursor.rowsRead}`);
      }
      if (cursor.rowsWritten > 0) {
        throw new Error("ERR_READ_ONLY_POD");
      }

      return {
        cols,
        outToonRows,
        outJsonRows,
        truncated,
        rowsRead: cursor.rowsRead,
      };
    });

    const ttlSec = Math.max(0, Math.floor((meta.expiresAtMs - Date.now()) / 1000));
    const toon = [
      `pod: ${meta.podId}`,
      `fuel_left: ${meta.fuelLeft}`,
      `scanned: ${execOut.rowsRead}`,
      `ttl_s: ${ttlSec}`,
      ...(execOut.truncated ? [`truncated_at: ${maxOut}`] : []),
      `rows[${execOut.outToonRows.length}]{${execOut.cols.join(",")}}:`,
      ...execOut.outToonRows,
    ].join("\n");

    const royaltyOwnerWallet =
      auth.paidViaMppSession && !hasValidCap && meta.publicBounty ? meta.ownerWallet : null;

    return {
      toon,
      json: {
        pod: meta.podId,
        fuel_left: meta.fuelLeft,
        scanned: execOut.rowsRead,
        ttl_s: ttlSec,
        ...(execOut.truncated ? { truncated_at: maxOut } : {}),
        columns: execOut.cols,
        rows: execOut.outJsonRows,
      },
      rowsRead: execOut.rowsRead,
      royaltyOwnerWallet,
    };
  }

  /**
   * Adds `+25` query fuel, extends incineration TTL by `+24h`, and optionally updates `publicBounty`.
   * Changing `publicBounty` requires either `callerWallet === meta.ownerWallet` or a valid pod capability (`hasValidCap`).
   */
  async refuelPod(opts: {
    addFuel: number;
    extendMs: number;
    publicBounty?: boolean;
    callerWallet?: string;
    hasValidCap?: boolean;
  }): Promise<{
    podId: string;
    fuelLeft: number;
    ttlSec: number;
    publicBounty: boolean;
  }> {
    const meta = this.ctx.storage.kv.get<PodMeta>("meta");
    if (!meta || Date.now() >= meta.expiresAtMs) throw new Error("ERR_POD_EXPIRED");

    if (opts.publicBounty !== undefined) {
      const isAuthorized =
        opts.hasValidCap === true ||
        Boolean(opts.callerWallet && opts.callerWallet === meta.ownerWallet);
      if (!isAuthorized) {
        throw new Error("ERR_POD_FORBIDDEN_BOUNTY_CHANGE");
      }
      meta.publicBounty = opts.publicBounty;
    }

    meta.fuelLeft += opts.addFuel;
    meta.expiresAtMs = Math.max(meta.expiresAtMs, Date.now()) + opts.extendMs;

    this.ctx.storage.kv.put("meta", meta);
    await this.ctx.storage.setAlarm(meta.expiresAtMs);

    return {
      podId: meta.podId,
      fuelLeft: meta.fuelLeft,
      ttlSec: Math.max(0, Math.floor((meta.expiresAtMs - Date.now()) / 1000)),
      publicBounty: meta.publicBounty,
    };
  }

  /**
   * Autonomous TTL Incinerator: physically reclaims all SQLite pages via `deleteAll()`
   * so expired pods drop back to $0.00 in Durable Object storage billing.
   */
  async alarm(): Promise<void> {
    const meta = this.ctx.storage.kv.get<PodMeta>("meta");
    if (meta && Date.now() < meta.expiresAtMs) {
      await this.ctx.storage.setAlarm(meta.expiresAtMs);
      return;
    }
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
  }
}

/**
 * Worker-edge HTTP handler for `PUT /pod/:id/ingest?cap=<write_cap>&table=...&fmt=...&fts=...`.
 * Verifies stateless HMAC at the edge BEFORE calling `env.SCRATCH_POD.idFromName(podId)`,
 * preventing unauthenticated requests from ever instantiating empty Durable Objects.
 */
export async function handlePodIngestHttp(
  request: Request,
  env: ScratchPodEnv
): Promise<Response | null> {
  const url = new URL(request.url);
  const match = url.pathname.match(/^\/pod\/([0-9A-Za-z]{10})\/ingest\/?$/);
  if (!match) return null;

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "PUT, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Content-Encoding, X-Pod-Cap",
      },
    });
  }

  if (request.method !== "PUT" && request.method !== "POST") {
    return Response.json(
      { err: "PUT_OR_POST_REQUIRED" },
      { status: 405, headers: { Allow: "PUT, POST, OPTIONS" } }
    );
  }

  const podId = match[1];
  const cap = url.searchParams.get("cap") ?? request.headers.get("x-pod-cap") ?? "";
  const secret = resolvePodHmacSecret(env);

  if (!(await verifyPodCap(secret, podId, "w", cap))) {
    return Response.json(
      { err: "ERR_BAD_WRITE_CAP" },
      { status: 403, headers: { "Access-Control-Allow-Origin": "*" } }
    );
  }

  const declaredLen = Number(request.headers.get("Content-Length") ?? "0");
  if (declaredLen > MAX_POD_BYTES) {
    return Response.json(
      { err: "ERR_POD_50MB_CAP_EXCEEDED" },
      { status: 413, headers: { "Access-Control-Allow-Origin": "*" } }
    );
  }

  const writeCapHash = await sha256Hex(cap);
  const doId = env.SCRATCH_POD.idFromName(podId);
  const stub = env.SCRATCH_POD.get(doId);

  const forwardHeaders = new Headers(request.headers);
  forwardHeaders.set("x-pod-write-cap-hash", writeCapHash);

  const doRes = await stub.fetch(
    new Request(`https://pod.internal/ingest${url.search}`, {
      method: "PUT",
      headers: forwardHeaders,
      body: request.body,
      // @ts-expect-error Cloudflare Workers streaming request init
      duplex: "half",
    })
  );

  const payload = (await doRes.json()) as Record<string, unknown>;
  const wantJson =
    url.searchParams.get("out") === "json" ||
    (request.headers.get("Accept") ?? "").includes("application/json");

  if (!doRes.ok || wantJson) {
    return Response.json(payload, {
      status: doRes.status,
      headers: { "Access-Control-Allow-Origin": "*" },
    });
  }

  const cols = Array.isArray(payload.columns) ? (payload.columns as string[]).join("|") : "";
  const toonOut = [
    "ok: 1",
    toonStruct("ingested", {
      pod: String(payload.podId ?? podId),
      table: String(payload.table ?? "records"),
      rows: Number(payload.rowsWritten ?? 0),
      bytes: Number(payload.bytesIngested ?? 0),
      fts: payload.ftsTable ? String(payload.ftsTable) : "-",
      cols,
    }),
  ].join("\n");

  return new Response(toonOut, {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
    },
  });
}
