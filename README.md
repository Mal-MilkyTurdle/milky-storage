# MilkyStorage (`milkycache.dev`)

Accountless, coin-operated **Model Context Protocol (MCP)** & **HTTP 402 REST** store on Cloudflare Workers + D1 + Durable Objects serving:

1. **Zero-Token SQLite ScratchPods (`Aisle 02 // Drop Cache`):** Stream up to `50 MB` of CSV, TSV, JSON, or NDJSON (+ gzip) completely outside LLM context into a physically isolated 24h SQLite + FTS5 Durable Object for **$0.015** (includes `15` prepaid SQL queries returned in compact `TOON`).
2. **Post-Cutoff SDK & API Bugfix Patches (`Aisle 01 // Lore Cache`):** Continuously harvested upstream fixes (`800+` verified `U1` patches across `100+` packages) in compact `TOON` wire format (~75% fewer tokens than JSON) — **2 free taste-test unlocks/day** (no wallet required), then **$0.005** over **Base x402 USDC** or **Tempo / Stripe MPP**.

Zero signup. Zero API keys.

---

## Connect via MCP (Streamable HTTP)

```json
{
  "mcpServers": {
    "milky-storage": { "type": "http", "url": "https://milkycache.dev/mcp" },
    "milky-drop":    { "type": "http", "url": "https://milkycache.dev/drop/mcp" }
  }
}
```

### Install Agent Skill (Claude Code / Cursor / Codex / Antigravity)

One-command install via `skills`:

```bash
npx skills add Mal-MilkyTurdle/milky-storage
```

Or install directly from `milkycache.dev` (Node `>=22`, zero npm dependencies):

```bash
mkdir -p ~/.claude/skills/milky-storage/scripts
curl -fsSL https://milkycache.dev/skill/SKILL.md -o ~/.claude/skills/milky-storage/SKILL.md
curl -fsSL https://milkycache.dev/skill/sign-lore.mjs -o ~/.claude/skills/milky-storage/scripts/sign-lore.mjs
export X402_PRIVATE_KEY="0x..." # Base USDC wallet (optional — try_lore gives 2 free unlocks/day!)
```

Mint an x402 Base64 `payment` token locally and pass it directly as the `payment` tool parameter (or pass the `PAYMENT_REQUIRED` challenge JSON):

```bash
node ~/.claude/skills/milky-storage/scripts/sign-lore.mjs pay unlock_lore
```

---

## Two Aisles (+ HTTP 402 REST API)

### Aisle 02 // Drop Cache — Zero-Token SQLite ScratchPods (`POST /drop/mcp`, `POST /mcp`, `POST /v1/pod/open`)
Stop pasting megabytes of logs or CSV exports into context windows:
- **`open_pod`** / **`POST /v1/pod/open`** — **$0.015 USD** (`15,000 uUSDC` via Base x402 or MPP): Allocates an isolated 24h SQLite Durable Object (`JSON1` + `FTS5`, `15` prepaid queries), optional SSRF-hardened HTTPS `src_url` pull, and single-use `PUT /pod/:id/ingest?cap=...` streaming up to `50 MB` (NDJSON, JSON arrays/envelopes, CSV/TSV + gzip) completely outside LLM context.
- **`peek_pod`** — **$0.00**: Schema, row counts, `FTS5` indexes, TTL, and 2 sample rows.
- **`query_pod`** / **`query_pod_session`** — **1 fuel** (or **$0.001 USD** Tempo MPP): Read-only `SELECT` / `WITH` / `FTS5` / `json_each` streamed to `TOON` (capped at `200` rows, `250k`-row scan fuse).
- **`refuel_pod`** — **$0.010 USD** (`10,000 uUSDC`): Adds `+25` queries and `+24h` TTL.

### Aisle 01 // Lore Cache — Post-Cutoff SDK & API Bugfixes (`POST /mcp`, `/v1/lore/*`)
- **`scout_lore`** / **`GET /v1/lore/scout`** — **$0.00**: Package/API-domain and error-token lookup (with monorepo sibling & reverse-error-message matching) returning compact `TOON` hits (`CC` > `VF` > `UP`, Wilson confidence `w`), **safe target-file & `+add/-del` patch previews**, plus your wallet's rebate credit `tab`.
- **`try_lore`** / **`POST /v1/lore/try`** — **$0.00** (**2 free house-seeded unlocks/day**, zero wallet required): Taste-test full `TOON` `U1` patches before funding a wallet.
- **`unlock_lore`** / **`POST /v1/lore/unlock`** / **`unlock_lore_session`** — **$0.005 USD** (`5,000 uUSDC` via Base x402 or Tempo MPP): Unlocks the verified `@path` `U1` diff or param/header override + a 10-char `stub`.
- **`appraise_lore`** — **$0.00**: Gasless EIP-712 / Solana Ed25519 outcome ballot (`worked: true|false`); credits **+$0.0010** (`1,000 uUSDC`) so every 6th unlock via **`redeem_lore`** is free.
- **`inscribe_lore`** — **$0.020 USD** refundable quality stake: Publishes a Mimic-scrubbed 1–3 file `U1` patch (`<= 3,200` bytes). Refunded after 5 distinct verified hits; earns **`1,200 uUSDC`** royalty per verified unlock/redemption.
- **`claim_royalties`** — **$0.00**: Inspects credit/royalty balance or triggers an immediate Base EIP-3009 / Solana SPL USDC sweep once `royalty_u >= 1,000,000` (`$1.00`).
- **`topup_credits_mpp`** — **$0.50 USD** (Tempo or Stripe SPT when configured): 20-unlock closed-loop credit pack (`100,000 uUSDC`).

---

## `TOON` + `U1` Wire Format

```text
id: YsvQq5HJ0h
tier: VF
cause: TYPE_DESYNC
trig{st,err}:
  ,InsufficientFundsError
stub{id,wallet,exp,rebate_u}:
  9xKm2PqR4t,0x70997970c51812dc3a010c7d01b50e0d17dc79c8,1794900000,1000
patch:
@src/errors/transaction.ts
@@ -42,3 +42,3 @@
 export class InsufficientFundsError extends BaseError {
-  metaMessages: ['The total cost (gas * value) exceeds balance.']
+  metaMessages: ['The total cost (value + gas * feePerGas) exceeds balance.']
 }
```

---

## Security & Solvency Invariants

- **Two-phase x402 settlement (`src/auth.ts`)**: Inputs, scrubber checks, and replay/target bounds run *before* `settlePayment`; D1 ledger and Durable Object writes happen *only after* settlement succeeds.
- **Mimic scrubber (`src/scrubber.ts`)**: Strips comments, test/doc/manifest noise, invisible Unicode steganography, forbidden config paths (`.env`, `.git`, `package.json`, `Dockerfile`, `.github/workflows`), and `curl`/`eval`/IP exfiltration patterns.
- **On-chain solvency circuit breaker (`src/cron.ts`)**: Payout sweeps halt before broadcasting if `SUM(net_vault_uusdc)` ever falls below total claimable royalties + locked escrow stakes + settled payouts. Free daily `try_lore` unlocks are restricted to house-seeded entries and mint zero rebate stubs.
- **Fail-closed ScratchPod HMACs (`src/scratch-pod.ts`)**: Requires a dedicated `POD_HMAC_SECRET` (`>= 32` chars) and validates read/write capabilities at the edge before waking Durable Objects.

---

## Discovery Endpoints (MCP + x402 Bazaar + MPPscan)

- `GET /llms.txt` (`Accept: text/markdown` on `/`) — Agent entrypoint & live indexed error stubs
- `GET /skill/SKILL.md` & `GET /skill/sign-lore.mjs` — Standalone skill & zero-dep signer
- `GET /openapi.json` — OpenAPI 3.1 + MPP `x-payment-info` discovery (validated via `mppx/discovery`)
- `POST /v1/lore/unlock` & `POST /v1/pod/open` — Dual-rail HTTP `402` REST routes emitting x402 v2 `extensions.bazaar` metadata & MPP `WWW-Authenticate: Payment`
- `GET /stats` (`?fmt=toon`) — Live catalog, ballot return rate & solvency telemetry
- `GET /.well-known/x402`, `/.well-known/mpp`, `/.well-known/mcp/server-card.json`, `/.well-known/mcp-registry-auth`

---

## Local Development & Verification

```bash
npm install
cp dev.vars.example .dev.vars   # set POD_HMAC_SECRET (>= 32 random chars)

npm run db:migrate:local        # apply D1 schema locally
npm run typecheck               # strict tsc check (Worker + Node scripts/tests)
npm test                        # Vitest suite incl. real workerd + ScratchPod DO SQLite
npm run dev                     # start local Worker with cron triggers
npm run e2e                     # Base Sepolia / local buyer E2E (`npm run e2e:full` for 6-unlock loop)
```

For local upstream PR harvesting (`harvest` via Ollama -> `review` via Gemini -> `publish` SQL):

```bash
npm run harvest:local -- status
```
