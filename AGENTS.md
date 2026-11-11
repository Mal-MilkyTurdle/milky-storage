# MilkyStorage — Agent & Contributor Instructions

MilkyStorage (`milky-storage`) is a coin-operated, accountless MCP server on Cloudflare Workers + D1 serving verified `U1` SDK/API bugfix patches in `TOON` wire format over Base `x402` USDC and Stripe Machine Payments Protocol (`MPP`).

## Local Verification Commands
- Typecheck Worker + Node scripts/tests: `npm run typecheck`
- Run adversarial Vitest suite: `npm test`
- Apply D1 schema locally: `npm run db:migrate:local`
- Start local Worker with scheduled cron endpoints: `npm run dev`
- Run buyer E2E flow: `npm run e2e` (`npm run e2e:full` for 6-unlock credit redemption loop)

## Security & Treasury Invariants
- Never commit private keys, `.dev.vars`, `.keys/`, or `*.pem` files.
- `VAULT_ADDRESS` in `wrangler.jsonc` is a public cold recipient address only; `POD_HMAC_SECRET` (>= 32 chars) and hot keys (`DISPENSER_PK`, `SOLANA_DISPENSER_KEY`, `MPP_SECRET_KEY`, `STRIPE_SECRET_KEY`, `CDP_API_KEY_SECRET`, `GITHUB_TOKEN`, and `GEMINI_API_KEY`) must only live in Cloudflare Worker Secrets (`wrangler secret put`) or gitignored `.dev.vars`.
- All EIP-712 ballots and credit redemptions use domain `{ name: "MilkyStorage", version: "1" }`; Solana Ed25519 signatures use prefix `"MilkyStorage:v1:..."`.
