// test/cron-and-discovery.test.ts
import { validate as validateMppDiscovery } from "mppx/discovery";
import { generatePrivateKey } from "viem/accounts";
import { describe, expect, it, vi } from "vitest";
import { packBlob, summarizePatchPreview, TIER } from "../src/codec";
import { runBounceAndWilsonScorer } from "../src/cron";
import { handleDiscoveryRoutes } from "../src/discovery";
import { createMppHttpEngine, createMppMcpEngine, getMppCapabilities } from "../src/mpp";
import { buildOpenApiDocument, buildWellKnownMpp, buildWellKnownX402 } from "../src/payment-manifest";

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
    expect(body).toContain("POST https://milkycache.dev/v1/lore/unlock");
  });

  it("validates OpenAPI 3.1 x-payment-info with mppx/discovery and keeps standalone Tempo MPP in sync", async () => {
    const tempoEnv = {
      DB: {} as D1Database,
      VAULT_ADDRESS: "0x54990501ac52a35aCD598107C2b052A21d5e35B3",
      NETWORK: "base" as const,
      MPP_SECRET_KEY: "test-mpp-secret-key-at-least-32-chars!!",
      MPP_TEMPO_RECIPIENT: "0x54990501ac52a35aCD598107C2b052A21d5e35B3",
      MPP_SESSION_OPERATOR_KEY: generatePrivateKey(),
    };

    // Standalone Tempo MPP initializes WITHOUT Stripe secrets
    const caps = getMppCapabilities(tempoEnv);
    expect(caps).toEqual({
      enabled: true,
      hasStripe: false,
      hasTempoCharge: true,
      hasSession: true,
    });
    const mcpMpp = await createMppMcpEngine(tempoEnv);
    expect(mcpMpp).not.toBeNull();
    expect(mcpMpp!.hasSession).toBe(true);
    expect(mcpMpp!.hasTempoCharge).toBe(true);

    const httpMpp = await createMppHttpEngine(tempoEnv, "milkycache.dev");
    expect(httpMpp).not.toBeNull();

    // Manifest stays aligned with capabilities
    const wellKnownMpp = buildWellKnownMpp("https://milkycache.dev", "milkycache.dev", tempoEnv);
    expect(wellKnownMpp.supported_methods).toEqual(["tempo", "x402"]);
    expect(wellKnownMpp.endpoints.some((e) => e.path === "/v1/lore/unlock")).toBe(true);
    expect(wellKnownMpp.endpoints.some((e) => e.mcp_tool === "unlock_lore_session")).toBe(true);

    // Without MPP_SECRET_KEY, manifest MUST NOT advertise unregistered Tempo tools
    const noSecretMpp = buildWellKnownMpp("https://milkycache.dev", "milkycache.dev", {
      ...tempoEnv,
      MPP_SECRET_KEY: undefined,
    });
    expect(noSecretMpp.supported_methods).toEqual(["x402"]);
    expect(noSecretMpp.endpoints.some((e) => e.mcp_tool === "unlock_lore_session")).toBe(false);

    // OpenAPI 3.1 passes official mppx/discovery validator with 0 errors and 0 warnings
    const openApi = buildOpenApiDocument("https://milkycache.dev", tempoEnv);
    const issues = validateMppDiscovery(openApi);
    expect(issues).toEqual([]);

    const wellKnownX402 = buildWellKnownX402("https://milkycache.dev", tempoEnv);
    expect(wellKnownX402.resources.some((r) => r.endpoint === "/v1/lore/unlock")).toBe(true);
    expect(wellKnownX402.resources.some((r) => r.endpoint === "/v1/pod/open")).toBe(true);
  });

  it("renders safe target-file & diff-delta preview on /lore/* without leaking patch lines", async () => {
    const secretFixLine = "const SECRET_WORKAROUND_LINE = 'never-leak-on-unpaid-page';";
    const blob = await packBlob({
      k: 0,
      g: "src/errors/transaction.ts",
      d: `@src/errors/transaction.ts\n@@ -10,2 +10,3 @@\n const a = 1;\n-const b = 2;\n+${secretFixLine}\n+const c = 3;`,
      u: "https://github.com/wevm/viem/pull/9999",
    });

    const summary = summarizePatchPreview({
      k: 0,
      g: "src/errors/transaction.ts",
      d: `@src/errors/transaction.ts\n@@ -10,2 +10,3 @@\n const a = 1;\n-const b = 2;\n+${secretFixLine}\n+const c = 3;`,
      u: "https://github.com/wevm/viem/pull/9999",
    });
    expect(summary).toEqual({
      kind: "patch",
      file: "src/errors/transaction.ts",
      added: 2,
      removed: 1,
      kvCount: 0,
      delta: "+2/-1",
      prUrl: "https://github.com/wevm/viem/pull/9999",
    });

    const mockDb = {
      prepare() {
        return {
          bind() {
            return {
              async all() {
                return {
                  results: [
                    {
                      lore_id: "YsvQq5HJ0h",
                      crown_tier: TIER.VERIFIED,
                      wilson_score: 0.65,
                      semver_range: ">=2.0.0",
                      http_status: null,
                      error_token: "InsufficientFundsError",
                      root_cause: 5,
                      votes: 3,
                      created_at: 1797700000,
                      remediation_blob: blob,
                    },
                  ],
                };
              },
            };
          },
        };
      },
    } as unknown as D1Database;

    const env = {
      DB: mockDb,
      VAULT_ADDRESS: "0x54990501ac52a35aCD598107C2b052A21d5e35B3",
      NETWORK: "base" as const,
    };

    const res = await handleDiscoveryRoutes(
      new Request("https://milkycache.dev/lore/viem/InsufficientFundsError.md"),
      env,
      stubCtx()
    );
    expect(res).not.toBeNull();
    expect(res!.status).toBe(200);
    const md = await res!.text();
    expect(md).toContain("src/errors/transaction.ts");
    expect(md).toContain("+2/-1");
    expect(md).toContain("try_lore");
    expect(md).not.toContain(secretFixLine);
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
