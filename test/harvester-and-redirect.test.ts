// test/harvester-and-redirect.test.ts
import { describe, expect, it } from "vitest";
import {
  buildBatchedRepoSearchGql,
  HARVEST_PAGE_SIZE,
  nextHarvestCursor,
} from "../src/harvester";
import worker from "../src/index";

const NOW = new Date("2026-11-11T12:00:00.123Z");

describe("harvester: ascending updatedAt cursor drains the backlog instead of skipping it", () => {
  it("searches oldest-updated first from the repo cursor, with a full page per repo", () => {
    const { query, variables } = buildBatchedRepoSearchGql([
      {
        repo: "cloudflare/workers-sdk",
        default_pkg: "wrangler",
        ecosystem: "npm",
        last_harvested_at: "2026-10-05T08:00:00Z",
      },
    ]);
    expect(variables.q0).toContain("updated:>=2026-10-05T08:00:00Z");
    expect(variables.q0).toContain("sort:updated-asc");
    expect(variables.q0).toContain("is:merged");
    expect(query).toContain(`first: ${HARVEST_PAGE_SIZE}`);
    expect(query).toContain("updatedAt");
  });

  it("steps to the newest updatedAt on a full page, so the next tick fetches the next page", () => {
    const page = Array.from({ length: HARVEST_PAGE_SIZE }, (_, i) =>
      new Date(Date.parse("2026-10-02T00:00:00Z") + i * 3_600_000).toISOString()
    );
    expect(nextHarvestCursor("2026-10-01T00:00:00Z", page, NOW)).toBe("2026-10-03T00:00:00Z");
  });

  it("jumps to 30 minutes before now once a short page shows the repo is drained", () => {
    expect(nextHarvestCursor("2026-10-01T00:00:00Z", ["2026-10-02T00:00:00Z"], NOW)).toBe(
      "2026-11-11T11:30:00Z"
    );
    expect(nextHarvestCursor("2026-10-01T00:00:00Z", [], NOW)).toBe("2026-11-11T11:30:00Z");
  });

  it("never moves backwards and never stalls on a full page of identical timestamps", () => {
    expect(nextHarvestCursor("2026-11-11T11:45:00Z", [], NOW)).toBe("2026-11-11T11:45:00Z");
    const stuck = Array.from({ length: HARVEST_PAGE_SIZE }, () => "2026-10-02T00:00:00Z");
    expect(nextHarvestCursor("2026-10-02T00:00:00Z", stuck, NOW)).toBe("2026-10-02T00:00:01Z");
  });
});

describe("www host redirects to the apex domain", () => {
  const env = { POD_HMAC_SECRET: "test-secret-test-secret-test-secret" } as any;
  const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;

  it("301s GET requests, keeping path and query", async () => {
    const res = await worker.fetch(
      new Request("https://www.milkycache.dev/lore/stripe/400_bad_request?fmt=toon"),
      env,
      ctx
    );
    expect(res.status).toBe(301);
    expect(res.headers.get("Location")).toBe(
      "https://milkycache.dev/lore/stripe/400_bad_request?fmt=toon"
    );
  });

  it("308s POST requests so MCP calls keep their method and body", async () => {
    const res = await worker.fetch(
      new Request("https://www.milkycache.dev/mcp", { method: "POST", body: "{}" }),
      env,
      ctx
    );
    expect(res.status).toBe(308);
    expect(res.headers.get("Location")).toBe("https://milkycache.dev/mcp");
  });

  it("serves the apex host directly", async () => {
    const res = await worker.fetch(new Request("https://milkycache.dev/health"), env, ctx);
    expect(res.status).toBe(200);
  });
});
