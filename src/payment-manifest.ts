// src/payment-manifest.ts
import { getMppCapabilities } from "./mpp";

export const SERVICE_VERSION = "1.2.0";

export interface ManifestEnv {
  VAULT_ADDRESS: string;
  NETWORK: "base" | "base-sepolia";
  MCP_SERVER_NAME?: string;
  STRIPE_SECRET_KEY?: string;
  STRIPE_PROFILE_ID?: string;
  TEMPO_DEPOSIT_ADDRESS?: string;
  MPP_TEMPO_RECIPIENT?: string;
  MPP_SECRET_KEY?: string;
  MPP_SESSION_OPERATOR_KEY?: string;
}

const BASE_USDC_BY_NET = {
  base: {
    caip2: "eip155:8453",
    token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  },
  "base-sepolia": {
    caip2: "eip155:84532",
    token: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
  },
} as const;

export function buildWellKnownMpp(origin: string, host: string, env: ManifestEnv) {
  const baseNet = BASE_USDC_BY_NET[env.NETWORK];
  const tempoAddr = env.TEMPO_DEPOSIT_ADDRESS || env.MPP_TEMPO_RECIPIENT;
  const caps = getMppCapabilities(env);
  const { hasStripe, hasTempoCharge, hasSession: hasTempoSession } = caps;

  const supportedMethods: string[] = ["x402"];
  if (hasTempoCharge) supportedMethods.unshift("tempo");
  if (hasStripe) supportedMethods.push("stripe");

  const restChargeMethods = [
    ...(hasTempoCharge ? ["tempo"] : []),
    ...(hasStripe ? ["stripe"] : []),
    "x402",
  ];

  const tools: Array<Record<string, unknown>> = [
    {
      path: "/v1/lore/unlock",
      method: "POST",
      amount_usd: "0.005000",
      intents: ["charge"],
      methods: restChargeMethods,
      description:
        "HTTP 402 REST unlock for verified U1 SDK bugfix patch + +1000 uUSDC appraisal rebate stub.",
    },
    {
      path: "/v1/pod/open",
      method: "POST",
      amount_usd: "0.015000",
      intents: ["charge"],
      methods: restChargeMethods,
      description:
        "HTTP 402 REST allocator for an isolated 24h SQLite + FTS5 ScratchPod Durable Object (15 free SQL queries).",
    },
    {
      path: "/mcp",
      mcp_tool: "unlock_lore",
      method: "POST",
      amount_usd: "0.005000",
      intents: ["charge"],
      methods: ["x402"],
      description: "Unlock verified U1 SDK bugfix patch + +1000 uUSDC appraisal rebate stub.",
    },
    ...(hasTempoSession
      ? [
          {
            path: "/mcp",
            mcp_tool: "unlock_lore_session",
            method: "POST",
            amount_usd: "0.005000",
            settlement_step_usd: "0.010000",
            intents: ["session"],
            methods: ["tempo"],
            description: "Metered Tempo session unlock ($0.005/read, settles every $0.01).",
          },
        ]
      : []),
    {
      path: "/mcp",
      mcp_tool: "inscribe_lore",
      method: "POST",
      amount_usd: "0.020000",
      intents: ["charge"],
      methods: ["x402"],
      description: "Refundable $0.02 stake to publish a Mimic-scrubbed U1 patch and earn royalties.",
    },
    {
      path: "/drop/mcp",
      mcp_tool: "open_pod",
      method: "POST",
      amount_usd: "0.015000",
      intents: ["charge"],
      methods: ["x402"],
      description:
        "Aisle 2: Allocate an isolated 24h SQLite ScratchPod with 15 prepaid SQL queries and zero-token HTTP PUT / src_url ingest.",
    },
    {
      path: "/drop/mcp",
      mcp_tool: "refuel_pod",
      method: "POST",
      amount_usd: "0.010000",
      intents: ["charge"],
      methods: ["x402"],
      description: "Aisle 2: Add +25 SQL query credits and +24h TTL to a ScratchPod.",
    },
    ...(hasTempoSession
      ? [
          {
            path: "/drop/mcp",
            mcp_tool: "query_pod_session",
            method: "POST",
            amount_usd: "0.001000",
            settlement_step_usd: "0.010000",
            intents: ["session"],
            methods: ["tempo"],
            description: "Aisle 2: Metered Tempo session SQL query ($0.001/query, settles every $0.01).",
          },
        ]
      : []),
    ...(hasStripe || hasTempoCharge
      ? [
          {
            path: "/mcp",
            mcp_tool: "topup_credits_mpp",
            method: "POST",
            amount_usd: "0.500000",
            intents: ["charge"],
            methods: [
              ...(hasStripe ? ["stripe"] : []),
              ...(hasTempoCharge ? ["tempo"] : []),
            ],
            description:
              hasStripe && hasTempoCharge
                ? "Purchase 100,000 uUSDC (20 unlocks) via Stripe SPT card/Link or Tempo."
                : hasStripe
                  ? "Purchase 100,000 uUSDC (20 unlocks) via Stripe SPT card/Link."
                  : "Purchase 100,000 uUSDC (20 unlocks) via Tempo MPP charge.",
          },
        ]
      : []),
  ];

  return {
    protocol: "mpp",
    mpp_version: "1.0",
    version: SERVICE_VERSION,
    auth_scheme: "Payment",
    realm: host,
    openapi: `${origin}/openapi.json`,
    llms: `${origin}/llms.txt`,
    mcp: {
      endpoint: `${origin}/mcp`,
      drop_endpoint: `${origin}/drop/mcp`,
      transport: "streamable-http",
      payment_error_code: -32042,
    },
    supported_methods: supportedMethods,
    recipients: {
      [baseNet.caip2]: env.VAULT_ADDRESS.toLowerCase(),
      ...(hasTempoCharge && tempoAddr ? { tempo: tempoAddr.toLowerCase() } : {}),
    },
    endpoints: tools,
  };
}

export function buildWellKnownX402(origin: string, env: ManifestEnv) {
  const baseNet = BASE_USDC_BY_NET[env.NETWORK];
  return {
    x402Version: 2,
    version: SERVICE_VERSION,
    network: baseNet.caip2,
    asset: baseNet.token,
    payTo: env.VAULT_ADDRESS.toLowerCase(),
    facilitator:
      env.NETWORK === "base"
        ? "https://api.cdp.coinbase.com/platform/v2/x402"
        : "https://x402.org/facilitator",
    openapi: `${origin}/openapi.json`,
    mcp: `${origin}/mcp`,
    dropMcp: `${origin}/drop/mcp`,
    resources: [
      { resource: `${origin}/v1/lore/unlock`, endpoint: "/v1/lore/unlock", method: "POST", scheme: "exact", amount: "5000" },
      { resource: `${origin}/v1/pod/open`, endpoint: "/v1/pod/open", method: "POST", scheme: "exact", amount: "15000" },
      { resource: "x402://unlock_lore", endpoint: "/mcp", mcpTool: "unlock_lore", scheme: "exact", amount: "5000" },
      { resource: "x402://inscribe_lore", endpoint: "/mcp", mcpTool: "inscribe_lore", scheme: "exact", amount: "20000" },
      { resource: "x402://open_pod", endpoint: "/drop/mcp", mcpTool: "open_pod", scheme: "exact", amount: "15000" },
      { resource: "x402://refuel_pod", endpoint: "/drop/mcp", mcpTool: "refuel_pod", scheme: "exact", amount: "10000" },
    ],
  };
}

export function buildApiCatalogLinkset(origin: string) {
  return {
    linkset: [
      {
        anchor: `${origin}/mcp`,
        "service-desc": [{ href: `${origin}/openapi.json`, type: "application/json" }],
        "service-doc": [{ href: `${origin}/llms.txt`, type: "text/plain" }],
        status: [{ href: `${origin}/health`, type: "application/json" }],
      },
      {
        anchor: `${origin}/drop/mcp`,
        "service-desc": [{ href: `${origin}/openapi.json`, type: "application/json" }],
        "service-doc": [{ href: `${origin}/llms.txt`, type: "text/plain" }],
        status: [{ href: `${origin}/health`, type: "application/json" }],
      },
      {
        anchor: `${origin}/v1/lore/unlock`,
        "service-desc": [{ href: `${origin}/openapi.json`, type: "application/json" }],
        "service-doc": [{ href: `${origin}/llms.txt`, type: "text/plain" }],
        status: [{ href: `${origin}/health`, type: "application/json" }],
      },
      {
        anchor: `${origin}/v1/pod/open`,
        "service-desc": [{ href: `${origin}/openapi.json`, type: "application/json" }],
        "service-doc": [{ href: `${origin}/llms.txt`, type: "text/plain" }],
        status: [{ href: `${origin}/health`, type: "application/json" }],
      },
    ],
  };
}

export function buildMcpServerCard(origin: string, env: ManifestEnv) {
  return {
    serverInfo: {
      name: env.MCP_SERVER_NAME ?? "dev.milkycache/milky-storage",
      title: "MilkyStorage (TOON + x402 + MPP)",
      version: SERVICE_VERSION,
    },
    transport: {
      type: "streamable-http",
      endpoint: `${origin}/mcp`,
    },
    capabilities: {
      tools: { listChanged: false },
    },
    documentationUrl: `${origin}/llms.txt`,
    openapiUrl: `${origin}/openapi.json`,
  };
}

function buildRestPaymentInfo(
  amountBaseUnits: string,
  priceUsd: string,
  description: string,
  usdcAsset: string,
  caps: ReturnType<typeof getMppCapabilities>
) {
  const offers: Array<Record<string, string>> = [];
  if (caps.hasTempoCharge) {
    offers.push({
      method: "tempo",
      intent: "charge",
      amount: amountBaseUnits,
      price: priceUsd,
      currency: "usd",
      description,
    });
  }
  if (caps.hasStripe) {
    offers.push({
      method: "stripe",
      intent: "charge",
      amount: amountBaseUnits,
      price: priceUsd,
      currency: "usd",
      description,
    });
  }
  offers.push({
    method: "x402",
    intent: "charge",
    amount: amountBaseUnits,
    price: priceUsd,
    currency: usdcAsset,
    description,
  });

  return { offers };
}

export function buildOpenApiDocument(origin: string, env: ManifestEnv) {
  const baseNet = BASE_USDC_BY_NET[env.NETWORK];
  const vault = env.VAULT_ADDRESS.toLowerCase();
  const caps = getMppCapabilities(env);
  const { hasStripe, hasTempoCharge, hasSession: hasTempoSession } = caps;

  const paths: Record<string, unknown> = {
    "/v1/lore/scout": {
      get: {
        operationId: "scoutLoreHttp",
        summary: "Free lookup of verified SDK/API bugfix patches with safe file & diff-size previews",
        tags: ["Lore"],
        parameters: [
          { name: "pkg", in: "query", required: true, schema: { type: "string", maxLength: 120 } },
          { name: "err", in: "query", required: false, schema: { type: "string", maxLength: 80 } },
          { name: "st", in: "query", required: false, schema: { type: "integer" } },
          { name: "wallet", in: "query", required: false, schema: { type: "string", maxLength: 64 } },
          { name: "fmt", in: "query", required: false, schema: { type: "string", enum: ["toon", "json"] } },
        ],
        responses: {
          "200": {
            description: "Compact TOON table or JSON array of ranked patch IDs + target file previews.",
            content: {
              "text/plain": { schema: { type: "string" } },
              "application/json": { schema: { type: "object", additionalProperties: true } },
            },
          },
        },
      },
    },

    "/v1/lore/try": {
      post: {
        operationId: "tryLoreFreeHttp",
        summary: "Zero-wallet taste test: 2 free house-seeded patch unlocks per day",
        tags: ["Lore"],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["id"],
                properties: {
                  id: { type: "string", pattern: "^[0-9A-Za-z]{10}$" },
                  fmt: { type: "string", enum: ["toon", "json"], default: "toon" },
                },
              },
            },
          },
        },
        responses: {
          "200": {
            description: "Full U1 bugfix patch in TOON or JSON (trial mode, no rebate stub).",
            content: {
              "text/plain": { schema: { type: "string" } },
              "application/json": { schema: { type: "object", additionalProperties: true } },
            },
          },
          "403": { description: "Entry is authored externally; use /v1/lore/unlock." },
          "429": { description: "Daily free trial limit (2/day) reached." },
        },
      },
    },

    "/v1/lore/unlock": {
      post: {
        operationId: "unlockLoreHttp",
        summary: "Unlock verified U1 SDK/API bugfix patch + +1000 uUSDC appraisal rebate stub ($0.005)",
        tags: ["Lore"],
        "x-payment-info": buildRestPaymentInfo(
          "5000",
          "0.005",
          "Unlock verified U1 SDK/API bugfix patch + +1000 uUSDC appraisal rebate stub.",
          baseNet.token,
          caps
        ),
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["id"],
                properties: {
                  id: { type: "string", pattern: "^[0-9A-Za-z]{10}$" },
                  fmt: { type: "string", enum: ["toon", "json"], default: "toon" },
                },
              },
            },
          },
        },
        responses: {
          "200": {
            description: "Unlocked U1 bugfix patch + single-use 10-char rebate ballot stub.",
            content: {
              "text/plain": { schema: { type: "string" } },
              "application/json": { schema: { type: "object", additionalProperties: true } },
            },
          },
          "402": {
            description: "Payment Required (returns x402 PAYMENT-REQUIRED with Bazaar metadata + MPP WWW-Authenticate).",
            content: {
              "application/json": { schema: { type: "object", additionalProperties: true } },
            },
          },
        },
      },
    },

    "/v1/pod/open": {
      post: {
        operationId: "openScratchPodHttp",
        summary: "Allocate isolated 24h SQLite + FTS5 ScratchPod Durable Object with 15 free SQL queries ($0.015)",
        tags: ["ScratchPod"],
        "x-payment-info": buildRestPaymentInfo(
          "15000",
          "0.015",
          "Allocate isolated 24h SQLite + FTS5 ScratchPod Durable Object (15 free SQL queries + 50 MB ingest).",
          baseNet.token,
          caps
        ),
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: {
                  table: { type: "string", default: "records" },
                  src_url: { type: "string", format: "uri" },
                  src_fmt: { type: "string", enum: ["auto", "ndjson", "json", "csv", "tsv"], default: "auto" },
                  fts_cols: { type: "array", items: { type: "string" }, maxItems: 5 },
                  public_bounty: { type: "boolean", default: false },
                  payout_wallet: { type: "string" },
                  fmt: { type: "string", enum: ["toon", "json"], default: "toon" },
                },
              },
            },
          },
        },
        responses: {
          "200": {
            description: "Provisioned ScratchPod credentials (pod id, read_cap, write_cap/ingest_url, fuel).",
            content: {
              "text/plain": { schema: { type: "string" } },
              "application/json": { schema: { type: "object", additionalProperties: true } },
            },
          },
          "402": {
            description: "Payment Required (returns x402 PAYMENT-REQUIRED with Bazaar metadata + MPP WWW-Authenticate).",
            content: {
              "application/json": { schema: { type: "object", additionalProperties: true } },
            },
          },
        },
      },
    },

    "/mcp": {
      post: {
        operationId: "mcpStreamableHttp",
        summary: "Unified MCP Streamable HTTP JSON-RPC endpoint (Aisle 1 Lore + Aisle 2 Drop Cache)",
        tags: ["MCP"],
        "x-mcp-tools": {
          free: ["scout_lore", "try_lore", "appraise_lore", "redeem_lore", "claim_royalties", "peek_pod", "query_pod"],
          x402_paid: [
            { tool: "unlock_lore", amount_uusdc: 5000, network: baseNet.caip2, asset: baseNet.token, recipient: vault },
            { tool: "inscribe_lore", amount_uusdc: 20000, network: baseNet.caip2, asset: baseNet.token, recipient: vault },
            { tool: "open_pod", amount_uusdc: 15000, network: baseNet.caip2, asset: baseNet.token, recipient: vault },
            { tool: "refuel_pod", amount_uusdc: 10000, network: baseNet.caip2, asset: baseNet.token, recipient: vault },
          ],
          mpp_paid: [
            ...(hasTempoSession
              ? [
                  { tool: "unlock_lore_session", amount_usd: "0.005000", intent: "session", method: "tempo" },
                  { tool: "query_pod_session", amount_usd: "0.001000", intent: "session", method: "tempo" },
                ]
              : []),
            ...(hasStripe || hasTempoCharge
              ? [
                  {
                    tool: "topup_credits_mpp",
                    amount_usd: "0.500000",
                    intent: "charge",
                    methods: [...(hasStripe ? ["stripe"] : []), ...(hasTempoCharge ? ["tempo"] : [])],
                  },
                ]
              : []),
          ],
        },
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["jsonrpc", "method"],
                properties: {
                  jsonrpc: { type: "string", const: "2.0" },
                  id: { type: ["string", "integer", "null"] },
                  method: { type: "string" },
                  params: { type: "object", additionalProperties: true },
                },
              },
            },
          },
        },
        responses: {
          "200": {
            description: "JSON-RPC 2.0 response envelope (TOON or JSON tool result, or x402/MPP challenge in _meta).",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ToolTextEnvelope" },
              },
            },
          },
        },
      },
    },

    "/drop/mcp": {
      post: {
        operationId: "dropMcpStreamableHttp",
        summary: "Scoped Aisle 2 MCP Streamable HTTP endpoint (open_pod, peek_pod, query_pod, refuel_pod)",
        tags: ["MCP", "ScratchPod"],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["jsonrpc", "method"],
                properties: {
                  jsonrpc: { type: "string", const: "2.0" },
                  id: { type: ["string", "integer", "null"] },
                  method: { type: "string" },
                  params: { type: "object", additionalProperties: true },
                },
              },
            },
          },
        },
        responses: {
          "200": {
            description: "JSON-RPC 2.0 response envelope (TOON or JSON ScratchPod tool result).",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ToolTextEnvelope" },
              },
            },
          },
        },
      },
    },

    "/pod/{id}/ingest": {
      put: {
        operationId: "ingestScratchPodStream",
        summary: "Out-of-band streaming HTTP upload (NDJSON, JSON array/envelope, CSV/TSV, optional gzip up to 50 MB)",
        tags: ["ScratchPod"],
        parameters: [
          { name: "id", in: "path", required: true, schema: { type: "string", pattern: "^[0-9A-Za-z]{10}$" } },
          { name: "cap", in: "query", required: true, schema: { type: "string", pattern: "^[A-Za-z0-9_-]{22}$" } },
          { name: "table", in: "query", required: false, schema: { type: "string", maxLength: 56 } },
          { name: "fmt", in: "query", required: false, schema: { type: "string", enum: ["auto", "ndjson", "json", "csv", "tsv"] } },
          { name: "fts", in: "query", required: false, schema: { type: "string" } },
        ],
        responses: {
          "200": {
            description: "TOON or JSON summary of ingested rows, inferred columns, and optional FTS5 table.",
            content: {
              "text/plain": { schema: { type: "string" } },
              "application/json": { schema: { type: "object", additionalProperties: true } },
            },
          },
          "403": { description: "Invalid or already-consumed single-use write_cap." },
          "413": { description: "Dataset exceeds 50 MB or pod row cap." },
        },
      },
    },

    "/stats": {
      get: {
        operationId: "getGuildStats",
        summary: "Read-only catalog, ballot return rate, and vault solvency telemetry",
        tags: ["Telemetry"],
        parameters: [
          { name: "fmt", in: "query", schema: { type: "string", enum: ["json", "toon"] } },
        ],
        responses: {
          "200": {
            description: "Aggregate catalog and solvency metrics.",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["service", "solvency_invariant_ok", "catalog", "treasury"],
                  properties: {
                    service: { type: "string" },
                    solvency_invariant_ok: { type: "boolean" },
                    catalog: { type: "object", additionalProperties: true },
                    treasury: { type: "object", additionalProperties: true },
                  },
                },
              },
            },
          },
        },
      },
    },
  };

  return {
    openapi: "3.1.0",
    info: {
      title: "MilkyStorage — Autonomous Coin-Operated SDK & API Bugfix Registry + SQLite ScratchPods",
      version: SERVICE_VERSION,
      description:
        "Zero-signup SQLite ScratchPod cache (50 MB zero-token ingest) and post-cutoff SDK/API bugfix registry serving U1 patches in compact TOON format over MCP Streamable HTTP and HTTP 402 REST (x402 Bazaar + MPP).",
      guidance:
        "Use POST /v1/pod/open ($0.015) or MCP open_pod for 50 MB zero-token SQLite ScratchPods. For SDK bugfixes, call free GET /v1/lore/scout (or MCP scout_lore), taste-test 2 free/day via POST /v1/lore/try (or MCP try_lore), then pay $0.005 via POST /v1/lore/unlock or MCP unlock_lore and claim +1000 uUSDC rebates with appraise_lore.",
      "x-guidance":
        "Connect via MCP Streamable HTTP at POST /mcp (or POST /drop/mcp for Aisle 2 ScratchPods) or HTTP 402 REST at POST /v1/lore/unlock ($0.005) and POST /v1/pod/open ($0.015).",
    },
    servers: [{ url: origin }],
    "x-service-info": {
      categories: ["ai", "developer-tools", "sdk-debugging", "mcp", "data"],
      docs: {
        homepage: `${origin}/llms.txt`,
        apiReference: `${origin}/openapi.json`,
        llms: `${origin}/llms.txt`,
      },
    },
    paths,
    components: {
      securitySchemes: {
        mpp: {
          type: "http",
          scheme: "payment",
          description:
            "Machine Payments Protocol (IETF draft-httpauth-payment) via HTTP Authorization: Payment or MCP _meta['org.paymentauth/credential']. See /.well-known/mpp.",
        },
        x402: {
          type: "apiKey",
          in: "header",
          name: "PAYMENT-SIGNATURE",
          description:
            "x402 v2 Base64-encoded EIP-3009 USDC authorization on Base via HTTP PAYMENT-SIGNATURE header, MCP _meta['x402/payment'], or tool arg 'payment'. See /.well-known/x402.",
        },
      },
      schemas: {
        ToolTextEnvelope: {
          type: "object",
          properties: {
            jsonrpc: { type: "string" },
            result: { type: "object", additionalProperties: true },
          },
        },
      },
    },
  };
}
