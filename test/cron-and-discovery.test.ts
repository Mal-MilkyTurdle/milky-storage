// test/cron-and-discovery.test.ts
import { describe, expect, it, vi } from "vitest";
import { TIER } from "../src/codec";
import { runBounceAndWilsonScorer } from "../src/cron";
import { handleDiscoveryRoutes } from "../src/discovery";

function stubCtx(): ExecutionContext {
  return {
    waitUntil: vi.fn(),
    passThroughOnException: vi.fn(),
  } as unknown as ExecutionContext;
}

describe("discovery: front-door GET / route & zero-D1 HTML homepage", () => {
  it("serves 200 OK terminal HTML homepage on GET / without touching D1", async () => {
    const prepareSpy = vi.fn();
    const env = {
      DB: { prepare: prepareSpy } as unknown as D1Database,
      VAULT_ADDRESS: "0x54990501ac52a35aCD598107C2b052A21d5e35B3",
      NETWORK: "base-sepolia" as const,
      MCP_SERVER_NAME: "dev.milkycache/milky-storage",
    };

    const res = await handleDiscoveryRoutes(
      new Request("https://milkycache.dev/", { headers: { Accept: "*/*" } }),
      env,
      stubCtx()
    );

    expect(res).not.toBeNull();
    expect(res!.status).toBe(200);
    expect(res!.headers.get("Content-Type")).toContain("text/html");
    const html = await res!.text();
    expect(html).toContain("https://milkycache.dev/mcp");
    expect(html).toContain("/llms.txt");
    expect(prepareSpy).not.toHaveBeenCalled();
  });

  it("serves /llms.txt directly on GET / when agent sends Accept: text/markdown", async () => {
    const allSpy = vi.fn().mockResolvedValue({ results: [] });
    const bindSpy = vi.fn().mockReturnValue({ all: allSpy });
    const prepareSpy = vi.fn().mockReturnValue({ bind: bindSpy });

    const env = {
      DB: { prepare: prepareSpy } as unknown as D1Database,
      VAULT_ADDRESS: "0x54990501ac52a35aCD598107C2b052A21d5e35B3",
      NETWORK: "base-sepolia" as const,
      MCP_SERVER_NAME: "dev.milkycache/milky-storage",
    };

    const res = await handleDiscoveryRoutes(
      new Request("https://milkycache.dev/", { headers: { Accept: "text/markdown" } }),
      env,
      stubCtx()
    );

    expect(res).not.toBeNull();
    expect(res!.status).toBe(200);
    expect(res!.headers.get("Content-Type")).toContain("text/plain");
    const body = await res!.text();
    expect(body).toContain("https://milkycache.dev/mcp");
    expect(body).toContain("https://milkycache.dev/drop/mcp");
  });
});

describe("cron: dirty = 1 zero-idle-write Wilson scorer", () => {
  it("skips lore_entries writes when dirty = 1 query returns 0 rows, and clears dirty = 0 when scoring", async () => {
    const executedSql: Array<{ sql: string; args: unknown[] }> = [];
    let dirtyRows: Array<{
      lore_id: string;
      author_wallet: string;
      up_weight: number;
      down_weight: number;
      pogo_bounces: number;
      crown_tier: number;
    }> = [];

    const mockDb = {
      prepare(sql: string) {
        return {
          bind(...args: unknown[]) {
            const stmt = {
              sql,
              args,
              async all() {
                executedSql.push({ sql, args });
                if (sql.includes("FROM ballot_stubs")) return { results: [] };
                if (sql.includes("FROM lore_entries")) return { results: dirtyRows };
                return { results: [] };
              },
            };
            return stmt;
          },
        };
      },
      async batch(stmts: Array<{ sql: string; args: unknown[] }>) {
        for (const s of stmts) executedSql.push({ sql: s.sql, args: s.args });
        return [];
      },
    } as unknown as D1Database;

    const env = {
      DB: mockDb,
      VAULT_ADDRESS: "0x54990501ac52a35aCD598107C2b052A21d5e35B3",
      NETWORK: "base-sepolia" as const,
    };

    // Idle tick: 0 dirty rows -> 0 UPDATE lore_entries statements
    const idleRes = await runBounceAndWilsonScorer(env);
    expect(idleRes).toEqual({ expiredBallotsSwept: 0, entriesScored: 0 });
    expect(executedSql.some((s) => s.sql.includes("WHERE dirty = 1 AND crown_tier != ?1"))).toBe(
      true
    );
    expect(executedSql.some((s) => s.sql.includes("UPDATE lore_entries"))).toBe(false);

    // Active tick: 1 dirty row -> scored and reset dirty = 0
    executedSql.length = 0;
    dirtyRows = [
      {
        lore_id: "AbCdEf1234",
        author_wallet: "0x1111111111111111111111111111111111111111",
        up_weight: 12,
        down_weight: 0,
        pogo_bounces: 0,
        crown_tier: TIER.UNPROVEN,
      },
    ];

    const activeRes = await runBounceAndWilsonScorer(env);
    expect(activeRes.entriesScored).toBe(1);
    const updateStmt = executedSql.find((s) => s.sql.includes("UPDATE lore_entries"));
    expect(updateStmt).toBeDefined();
    expect(updateStmt!.sql).toContain("dirty = 0");
    expect(updateStmt!.args[2]).toBe("AbCdEf1234");
  });
});
