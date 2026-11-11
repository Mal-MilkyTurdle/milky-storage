// test/scratch-pod.test.ts
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it, vi } from "vitest";
import { sha256Hex } from "../src/auth";
import {
  assertReadOnlySql,
  assertSafePullUrl,
  handlePodIngestHttp,
  mintPodCap,
  POD_CAP_RE,
  resolvePodHmacSecret,
  ScratchPod,
  verifyPodCap,
  type PodMeta,
  type ScratchPodEnv,
} from "../src/scratch-pod";

/**
 * Wraps Node 22's real C SQLite engine (`node:sqlite` `DatabaseSync(':memory:')`)
 * in Cloudflare's `DurableObjectState` + `SqlStorage` interface so Vitest exercises
 * actual SQLite compilation, JSON1, FTS5, and `PRAGMA query_only = ON` behavior.
 */
function createSqliteDoHarness() {
  let db = new DatabaseSync(":memory:");
  const kvMap = new Map<string, unknown>();
  const ddlLog: string[] = [];
  let scheduledAlarm: number | null = null;
  let deleteAllCalled = 0;

  const sqlStorage: SqlStorage = {
    exec<T extends Record<string, SqlStorageValue>>(
      query: string,
      ...bindings: unknown[]
    ): SqlStorageCursor<T> {
      const trimmed = query.trim();
      const upper = trimmed.toUpperCase();

      if (upper.startsWith("PRAGMA ") || upper.startsWith("CREATE ") || upper.startsWith("DROP ")) {
        if (upper.startsWith("PRAGMA QUERY_ONLY")) {
          // Matches real workerd Durable Object SQLite authorizer behavior
          throw new Error("not authorized: SQLITE_AUTH");
        }
        ddlLog.push(trimmed);
        db.exec(trimmed);
        return {
          columnNames: [],
          rowsRead: 0,
          rowsWritten: 0,
          toArray: () => [],
          one: () => {
            throw new Error("Empty cursor");
          },
          next: () => ({ done: true, value: undefined }),
          *raw<U extends SqlStorageValue[]>() {},
        } as unknown as SqlStorageCursor<T>;
      }

      const stmt = db.prepare(trimmed);
      if (upper.startsWith("SELECT") || upper.startsWith("WITH") || upper.startsWith("EXPLAIN")) {
        const rows = stmt.all(...(bindings as Array<string | number | null>)) as T[];
        const cols = rows.length > 0 ? Object.keys(rows[0]) : [];
        let rowsRead = 0;
        return {
          columnNames: cols,
          get rowsRead() {
            return rowsRead;
          },
          rowsWritten: 0,
          toArray: () => {
            rowsRead = rows.length;
            return rows;
          },
          one: () => {
            rowsRead = 1;
            return rows[0];
          },
          next: () => ({ done: true, value: undefined }),
          *raw<U extends SqlStorageValue[]>() {
            for (const r of rows) {
              rowsRead++;
              yield cols.map((c) => r[c] as SqlStorageValue) as U;
            }
          },
        } as unknown as SqlStorageCursor<T>;
      }

      const res = stmt.run(...(bindings as Array<string | number | null>));
      return {
        columnNames: [],
        rowsRead: 0,
        rowsWritten: Number(res.changes ?? 0),
        toArray: () => [],
        one: () => {
          throw new Error("Empty cursor");
        },
        next: () => ({ done: true, value: undefined }),
        *raw<U extends SqlStorageValue[]>() {},
      } as unknown as SqlStorageCursor<T>;
    },
    databaseSize: 4096,
    Cursor: Object as unknown as typeof SqlStorageCursor,
    Statement: Object as unknown as typeof SqlStorageStatement,
  };

  const ctx = {
    storage: {
      sql: sqlStorage,
      kv: {
        get: <T>(k: string) => {
          const v = kvMap.get(k);
          return v === undefined ? undefined : (structuredClone(v) as T);
        },
        put: <T>(k: string, v: T) => {
          kvMap.set(k, structuredClone(v));
        },
        delete: (k: string) => kvMap.delete(k),
      },
      transactionSync: <T>(fn: () => T): T => {
        db.exec("SAVEPOINT _cf_tx");
        try {
          const out = fn();
          db.exec("RELEASE _cf_tx");
          return out;
        } catch (err) {
          db.exec("ROLLBACK TO _cf_tx");
          db.exec("RELEASE _cf_tx");
          throw err;
        }
      },
      setAlarm: vi.fn(async (ts: number) => {
        scheduledAlarm = ts;
      }),
      deleteAlarm: vi.fn(async () => {
        scheduledAlarm = null;
      }),
      deleteAll: vi.fn(async () => {
        deleteAllCalled++;
        kvMap.clear();
        db.close();
        db = new DatabaseSync(":memory:");
      }),
    },
  } as unknown as DurableObjectState;

  const env = {
    VAULT_ADDRESS: "0x54990501ac52a35aCD598107C2b052A21d5e35B3",
    POD_HMAC_SECRET: "unit-test-hmac-secret-key-32bytes",
  } as unknown as ScratchPodEnv;

  return {
    pod: new ScratchPod(ctx, env),
    getDdlLog: () => ddlLog,
    getScheduledAlarm: () => scheduledAlarm,
    getDeleteAllCount: () => deleteAllCalled,
    close: () => db.close(),
  };
}

async function gzipText(text: string): Promise<ReadableStream<Uint8Array>> {
  const raw = new ReadableStream<Uint8Array>({
    start(c) {
      c.enqueue(new TextEncoder().encode(text));
      c.close();
    },
  });
  return raw.pipeThrough(new CompressionStream("gzip"));
}

function textStream(text: string): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(c) {
      c.enqueue(new TextEncoder().encode(text));
      c.close();
    },
  });
}

describe("Aisle 2 edge defenses: HMAC capabilities, SSRF guard & quote-aware SQL lexer", () => {
  it("fails closed when POD_HMAC_SECRET is missing or shorter than 32 chars (never falls back to VAULT_ADDRESS)", () => {
    expect(() =>
      resolvePodHmacSecret({
        VAULT_ADDRESS: "0x54990501ac52a35aCD598107C2b052A21d5e35B3",
      } as ScratchPodEnv)
    ).toThrow("ERR_POD_HMAC_SECRET_NOT_CONFIGURED");

    expect(() =>
      resolvePodHmacSecret({
        VAULT_ADDRESS: "0x54990501ac52a35aCD598107C2b052A21d5e35B3",
        POD_HMAC_SECRET: "too-short-secret",
      } as ScratchPodEnv)
    ).toThrow("ERR_POD_HMAC_SECRET_NOT_CONFIGURED");

    expect(
      resolvePodHmacSecret({
        VAULT_ADDRESS: "0x54990501ac52a35aCD598107C2b052A21d5e35B3",
        POD_HMAC_SECRET: "0123456789abcdef0123456789abcdef",
      } as ScratchPodEnv)
    ).toBe("0123456789abcdef0123456789abcdef");
  });

  it("mints 22-char scope-bound HMAC capabilities and rejects bad caps before waking DO", async () => {
    const secret = "super-secret-pod-key-at-least-32-chars!";
    const podId = "p8x2k9m4Lz";

    const wCap = await mintPodCap(secret, podId, "w");
    const rCap = await mintPodCap(secret, podId, "r");

    expect(wCap).toMatch(POD_CAP_RE);
    expect(rCap).toMatch(POD_CAP_RE);
    expect(wCap).not.toBe(rCap);

    expect(await verifyPodCap(secret, podId, "w", wCap)).toBe(true);
    expect(await verifyPodCap(secret, podId, "r", wCap)).toBe(false);
    expect(await verifyPodCap(secret, "oThErPoD99", "w", wCap)).toBe(false);

    const idFromNameSpy = vi.fn();
    const env = {
      VAULT_ADDRESS: "0x54990501ac52a35aCD598107C2b052A21d5e35B3",
      POD_HMAC_SECRET: secret,
      SCRATCH_POD: { idFromName: idFromNameSpy } as unknown as DurableObjectNamespace<ScratchPod>,
    };

    const res = await handlePodIngestHttp(
      new Request(`https://milkycache.dev/pod/${podId}/ingest?cap=${rCap}`, {
        method: "PUT",
        body: '{"a":1}\n',
      }),
      env
    );

    expect(res?.status).toBe(403);
    expect(idFromNameSpy).not.toHaveBeenCalled();
  });

  it("blocks SSRF targets on src_url while allowing public HTTPS presigned URLs", () => {
    expect(
      assertSafePullUrl("https://my-bucket.s3.us-east-1.amazonaws.com/dump.ndjson.gz?X-Amz-Signature=abc")
        .hostname
    ).toBe("my-bucket.s3.us-east-1.amazonaws.com");

    expect(() => assertSafePullUrl("http://example.com/dump.csv")).toThrow("HTTPS_REQUIRED");
    expect(() => assertSafePullUrl("https://169.254.169.254/latest/meta-data/")).toThrow(
      "IP_LITERAL_BLOCKED"
    );
    expect(() => assertSafePullUrl("https://127.0.0.1/secret")).toThrow("IP_LITERAL_BLOCKED");
    expect(() => assertSafePullUrl("https://[::1]/secret")).toThrow("IP_LITERAL_BLOCKED");
    expect(() => assertSafePullUrl("https://metadata.google.internal/computeMetadata/v1/")).toThrow(
      "PRIVATE_HOST"
    );
    expect(() => assertSafePullUrl("https://milkycache.dev/stats")).toThrow("PRIVATE_HOST");
    expect(() => assertSafePullUrl("https://example.com:8443/dump.json")).toThrow("PORT_BLOCKED");
    expect(() => assertSafePullUrl("https://user:pass@example.com/dump.json")).toThrow(
      "CREDENTIALS_BLOCKED"
    );
  });

  it("allows ';' and '--' inside string literals while blocking multi-statements, mutations & recursive CTEs", () => {
    const valid = assertReadOnlySql(
      `-- comment header\nSELECT event_type, COUNT(*) AS cnt FROM records WHERE ua LIKE '%Mozilla; --%' /* inline */ GROUP BY 1;`
    );
    expect(valid).toContain("LIKE '%Mozilla; --%'");

    expect(() => assertReadOnlySql("SELECT 1; SELECT 2")).toThrow("ERR_MULTI_STATEMENT_BLOCKED");
    expect(() => assertReadOnlySql("DELETE FROM records")).toThrow("ERR_READ_ONLY_POD");
    expect(() =>
      assertReadOnlySql("WITH t AS (SELECT 1) INSERT INTO records VALUES (1)")
    ).toThrow("ERR_READ_ONLY_POD");
    expect(() =>
      assertReadOnlySql(
        "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt) SELECT sum(x) FROM cnt"
      )
    ).toThrow("ERR_RECURSIVE_CTE_BLOCKED");
    expect(() => assertReadOnlySql("SELECT randomblob(100000000)")).toThrow("ERR_READ_ONLY_POD");

    // Scalar replace(str, a, b) is allowed, while REPLACE INTO / OR REPLACE is blocked
    expect(assertReadOnlySql("SELECT replace(msg, 'timeout', 'ok') AS msg FROM webhooks")).toContain(
      "replace(msg"
    );
    expect(() => assertReadOnlySql("REPLACE INTO webhooks VALUES (1)")).toThrow("ERR_READ_ONLY_POD");
    expect(() => assertReadOnlySql("INSERT OR REPLACE INTO webhooks VALUES (1)")).toThrow(
      "ERR_READ_ONLY_POD"
    );
  });
});

describe("ScratchPod Durable Object (real node:sqlite engine)", () => {
  it("streams gzipped NDJSON + FTS5, serves TOON peek/query, protects fuel on SQL typos, refuels & incinerates on alarm", async () => {
    const h = createSqliteDoHarness();
    try {
      const podId = "p8x2k9m4Lz";
      const wHash = await sha256Hex("write-secret");
      const rHash = await sha256Hex("read-secret");
      const now = Date.now();

      const meta: PodMeta = {
        podId,
        ownerWallet: "0x1111111111111111111111111111111111111111",
        writeCapHash: wHash,
        readCapHash: rHash,
        writeUsed: false,
        publicBounty: false,
        fuelLeft: 15,
        expiresAtMs: now + 86_400_000,
        bytesIngested: 0,
        maxRows: 25_000,
        tables: [],
      };

      await h.pod.initPod(meta);
      expect(h.getScheduledAlarm()).toBe(meta.expiresAtMs);

      const ndjson = [
        JSON.stringify({
          event_type: "invoice.payment_failed",
          status: 502,
          msg: "upstream gateway timeout",
          meta: { region: "us-east" },
        }),
        JSON.stringify({
          event_type: "checkout.session.completed",
          status: 200,
          msg: "card settled cleanly",
          meta: { region: "eu-west" },
        }),
        JSON.stringify({
          event_type: "invoice.payment_failed",
          status: 502,
          msg: "gateway socket hangup timeout",
          meta: { region: "us-east" },
        }),
      ].join("\n");

      const gzStream = await gzipText(ndjson);
      const ingestRes = await h.pod.fetch(
        new Request("https://pod.internal/ingest?table=webhooks&fts=msg", {
          method: "PUT",
          headers: { "x-pod-write-cap-hash": wHash },
          body: gzStream,
          // @ts-expect-error duplex stream in Node fetch
          duplex: "half",
        })
      );

      expect(ingestRes.status).toBe(200);
      const ingestBody = (await ingestRes.json()) as { rowsWritten: number; ftsTable: string | null };
      expect(ingestBody.rowsWritten).toBe(3);
      expect(
        h
          .getDdlLog()
          .some((s) =>
            s.includes(
              `CREATE VIRTUAL TABLE IF NOT EXISTS "webhooks_fts" USING fts5(msg, content='webhooks', content_rowid='rowid')`
            )
          )
      ).toBe(true);

      // Single-use write_cap must reject replay
      const replayRes = await h.pod.fetch(
        new Request("https://pod.internal/ingest?table=webhooks", {
          method: "PUT",
          headers: { "x-pod-write-cap-hash": wHash },
          body: textStream('{"a":1}\n'),
          // @ts-expect-error duplex stream
          duplex: "half",
        })
      );
      expect(replayRes.status).toBe(403);

      // Free peekPod ($0.00, 0 fuel spent)
      const peek = await h.pod.peekPod(rHash);
      expect(peek.toon).toContain("webhooks,3,");
      expect(peek.toon).toContain("sample[2]{event_type,status,msg,meta}:");

      // Column typo in SQL must NOT burn prepaid fuel!
      await expect(
        h.pod.queryPod("SELECT nonexistent_col FROM webhooks", [], { readCapHash: rHash })
      ).rejects.toThrow();
      const afterTypo = await h.pod.getPodMeta();
      expect(afterTypo?.fuelLeft).toBe(15);

      // Aggregation + JSON1 extraction burns 1 fuel -> fuelLeft = 14
      const q1 = await h.pod.queryPod(
        `SELECT event_type, json_extract(_raw, '$.meta.region') AS region, COUNT(*) AS cnt
         FROM webhooks GROUP BY 1, 2 ORDER BY cnt DESC`,
        [],
        { readCapHash: rHash }
      );
      expect(q1.json.fuel_left).toBe(14);
      expect(q1.toon).toContain("rows[2]{event_type,region,cnt}:");
      expect(q1.toon).toContain("invoice.payment_failed,us-east,2");

      // Parameterized json_each / LIKE filter query -> fuelLeft = 13
      const q2 = await h.pod.queryPod(
        `SELECT rowid, msg FROM webhooks WHERE msg LIKE ? ORDER BY rowid`,
        ["%timeout%"],
        { readCapHash: rHash }
      );
      expect(q2.json.fuel_left).toBe(13);
      expect(q2.json.rows.length).toBe(2);

      // Unauthenticated third-party wallet MUST NOT be able to flip publicBounty = true
      await expect(
        h.pod.refuelPod({
          addFuel: 25,
          extendMs: 86_400_000,
          publicBounty: true,
          callerWallet: "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        })
      ).rejects.toThrow("ERR_POD_FORBIDDEN_BOUNTY_CHANGE");

      // Owner wallet (or valid cap) CAN refuel +25 & flip publicBounty = true -> fuelLeft = 38
      const refueled = await h.pod.refuelPod({
        addFuel: 25,
        extendMs: 86_400_000,
        publicBounty: true,
        callerWallet: meta.ownerWallet,
      });
      expect(refueled.fuelLeft).toBe(38);
      expect(refueled.publicBounty).toBe(true);

      // Capless peek + outside MPP session query on public_bounty pod
      const publicPeek = await h.pod.peekPod(undefined);
      expect(publicPeek.toon).toContain("webhooks");

      const bountyQuery = await h.pod.queryPod("SELECT COUNT(*) AS n FROM webhooks", [], {
        paidViaMppSession: true,
      });
      expect(bountyQuery.json.fuel_left).toBe(38); // MPP session does not burn pod's prepaid fuel
      expect(bountyQuery.royaltyOwnerWallet).toBe("0x1111111111111111111111111111111111111111");

      // Alarm before expiry reschedules without wiping
      await h.pod.alarm();
      expect(h.getDeleteAllCount()).toBe(0);

      // Force expiry -> alarm physically wipes DO via deleteAll()
      await h.pod.initPod({ ...meta, expiresAtMs: Date.now() - 1000 });
      await h.pod.alarm();
      expect(h.getDeleteAllCount()).toBe(1);
    } finally {
      h.close();
    }
  });

  it("auto-detects RFC-4180 CSV (quoted commas, newlines & leading-zero IDs) and pretty JSON envelopes", async () => {
    const h1 = createSqliteDoHarness();
    const h2 = createSqliteDoHarness();
    try {
      const wHash = await sha256Hex("w1");
      const rHash = await sha256Hex("r1");
      const baseMeta: PodMeta = {
        podId: "cSvTeSt123",
        ownerWallet: "0x2222222222222222222222222222222222222222",
        writeCapHash: wHash,
        readCapHash: rHash,
        writeUsed: false,
        publicBounty: false,
        fuelLeft: 5,
        expiresAtMs: Date.now() + 3600_000,
        bytesIngested: 0,
        maxRows: 1000,
        tables: [],
      };

      await h1.pod.initPod(baseMeta);
      const csvText = [
        "zip_code,amount,note",
        '02138,49.95,"hello, ""world"""',
        '94107,120,"line1\nline2"',
      ].join("\n");

      const csvIngest = await h1.pod.ingestStream({
        tableName: "orders",
        body: textStream(csvText),
        format: "auto",
        writeCapHash: wHash,
      });
      expect(csvIngest.rowsWritten).toBe(2);

      const csvRes = await h1.pod.queryPod(
        "SELECT zip_code, amount, note FROM orders ORDER BY amount DESC",
        [],
        { readCapHash: rHash }
      );
      // Leading zero preserved on "02138" (TEXT), numeric coercion applied on 94107 / 120 / 49.95
      expect(csvRes.json.rows[0]).toEqual([94107, 120, "line1\nline2"]);
      expect(csvRes.json.rows[1]).toEqual(["02138", 49.95, 'hello, "world"']);

      // Pretty-printed JSON envelope {"data": [...]} streamed in tiny 7-byte chunks + cross-join scan guard
      await h2.pod.initPod({ ...baseMeta, podId: "jSnTeSt456" });
      const prettyJson = JSON.stringify(
        {
          meta: { nested: [1, 2, { label: "}] tricky string" }] },
          data: [
            { id: "evt_1", ms: 42 },
            { id: "evt_2", ms: 99 },
          ],
        },
        null,
        2
      );
      const chunkedStream = new ReadableStream<Uint8Array>({
        start(c) {
          const bytes = new TextEncoder().encode(prettyJson);
          for (let i = 0; i < bytes.length; i += 7) {
            c.enqueue(bytes.subarray(i, i + 7));
          }
          c.close();
        },
      });
      const jsonIngest = await h2.pod.ingestStream({
        tableName: "events",
        body: chunkedStream,
        format: "auto",
        writeCapHash: wHash,
      });
      expect(jsonIngest.rowsWritten).toBe(2);

      // Scalar replace() works in real SQLite query execution
      const repRes = await h2.pod.queryPod(
        "SELECT replace(id, 'evt_', 'item_') AS clean_id FROM events ORDER BY ms",
        [],
        { readCapHash: rHash }
      );
      expect(repRes.json.rows).toEqual([["item_1"], ["item_2"]]);

      // Unindexed Cartesian cross-join aggregate is blocked BEFORE sqlite3_step() and burns 0 fuel
      await expect(
        h2.pod.queryPod("SELECT COUNT(*) FROM events a, events b, events c", [], {
          readCapHash: rHash,
        })
      ).rejects.toThrow("ERR_CROSS_JOIN_SCAN_BLOCKED");
      const metaAfterCross = await h2.pod.getPodMeta();
      expect(metaAfterCross?.fuelLeft).toBe(4);
    } finally {
      h1.close();
      h2.close();
    }
  });
});
