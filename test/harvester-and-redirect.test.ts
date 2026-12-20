// test/harvester-and-redirect.test.ts
import { describe, expect, it } from "vitest";
import {
  buildBatchedRepoSearchGql,
  buildLoreRecord,
  HARVEST_PAGE_SIZE,
  isErrorTokenGrounded,
  nextHarvestCursor,
  patchMatchesPathPrefix,
  truncateErrorToken,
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

describe("harvester: only sells error tokens a caller could search for, and always the real diff", () => {
  const evidence = [
    "[wrangler] Keep colons in `wrangler tail --header` filter values",
    "Throws ERR_STREAM_PREMATURE_CLOSE or a 429 when the body is read twice.",
    "@src/tail/filters.ts\n-const [k, q] = header.split(':', 2);",
  ].join("\n");

  it("accepts tokens that appear verbatim in the PR text or diff, case-insensitively", () => {
    expect(isErrorTokenGrounded("ERR_STREAM_PREMATURE_CLOSE", evidence)).toBe(true);
    expect(isErrorTokenGrounded("err_stream_premature_close | 429", evidence)).toBe(true);
    expect(isErrorTokenGrounded("wrangler tail --header", evidence)).toBe(true);
  });

  it("rejects invented codes, category names, bare generic error classes, and empty tokens", () => {
    expect(isErrorTokenGrounded("ERR_BODY_CONSUMED", evidence)).toBe(false);
    expect(isErrorTokenGrounded("UNDOCUMENTED_PARAM", evidence)).toBe(false);
    expect(isErrorTokenGrounded("ERR_STREAM_PREMATURE_CLOSE|ERR_INVENTED", evidence)).toBe(false);
    expect(isErrorTokenGrounded("  ", evidence)).toBe(false);

    const genericEvidence = "Error TypeError ValueError ApiError undefined E HTTP 400 -32602 529 ESC[32m";
    expect(isErrorTokenGrounded("Error", genericEvidence)).toBe(false);
    expect(isErrorTokenGrounded("TypeError", genericEvidence)).toBe(false);
    expect(isErrorTokenGrounded("ValueError", genericEvidence)).toBe(false);
    expect(isErrorTokenGrounded("ApiError", genericEvidence)).toBe(false);
    expect(isErrorTokenGrounded("undefined", genericEvidence)).toBe(false);
    expect(isErrorTokenGrounded("E", genericEvidence)).toBe(false);
    expect(isErrorTokenGrounded("HTTP 400", genericEvidence)).toBe(false);
    expect(isErrorTokenGrounded("-32602", genericEvidence)).toBe(false);
    expect(isErrorTokenGrounded("529", genericEvidence)).toBe(false);
    expect(isErrorTokenGrounded("ESC[32m", genericEvidence)).toBe(false);
  });

  it("truncates long error messages on word boundaries and enforces repo path_prefix filters", () => {
    const longMsg =
      "Nonce provided for the transaction is lower than the current nonce of the account";
    const cut = truncateErrorToken(longMsg, 80);
    expect(cut.length).toBeLessThanOrEqual(80);
    expect(cut).toBe("Nonce provided for the transaction is lower than the current nonce of the");
    expect(cut.endsWith("accoun")).toBe(false);

    const cppPatch = "@servers/audio/audio_stream_wav.cpp\n@@ -1,1 +1,1 @@\n-old\n+new";
    const monoPatch = "@modules/mono/glue/godot_sharp.cs\n@@ -1,1 +1,1 @@\n-old\n+new";
    expect(patchMatchesPathPrefix(cppPatch, "modules/mono/")).toBe(false);
    expect(patchMatchesPathPrefix(monoPatch, "modules/mono/")).toBe(true);
    expect(patchMatchesPathPrefix(cppPatch, null)).toBe(true);
  });

  it("stores the scrubbed diff even when the classifier proposes an override", () => {
    const rec = buildLoreRecord(
      {
        should_ingest: true,
        domain_or_pkg: "wrangler",
        semver_range: "",
        http_status: null,
        error_token: " wrangler tail --header ",
        root_cause: "UNDOCUMENTED_PARAM",
        failing_params: [{ key: "header", value: "Origin:https://a.example:8443" }],
        remediation_kind: "param_override",
        override_entries: [{ key: "header", value: "made up by the model" }],
      },
      { cleanPatch: "@src/tail/filters.ts\n-old\n+new", targetFileGlob: "src/tail/filters.ts" },
      "https://github.com/cloudflare/workers-sdk/pull/15959",
      "wrangler"
    );
    expect(rec.blob.k).toBe(0);
    expect(rec.blob.d).toContain("+new");
    expect(rec.blob.m).toBeUndefined();
    expect(rec.blob.f).toEqual({ header: "Origin:https://a.example:8443" });
    expect(rec.errorToken).toBe("wrangler tail --header");
    expect(rec.semverRange).toBe("*");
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
