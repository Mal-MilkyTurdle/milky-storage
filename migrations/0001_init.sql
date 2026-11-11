-- migrations/0001_init.sql — MilkyStorage Consolidated V2 Binary + Base62 + MPP D1 Schema
-- Enums:
--   crown_tier:   0=UP (UNPROVEN), 1=VF (VERIFIED), 2=CC (CROWN_CURATED), 3=QT (QUARANTINED)
--   root_cause:   0=UNDOC_PARAM, 1=PAGINATION_CAP, 2=RL_QUIRK, 3=SEMVER_REG, 4=HDR_TRAP, 5=TYPE_DESYNC
--   stake_status: 0=LOCKED, 1=UNLOCKED, 2=SLASHED

CREATE TABLE pkg_dict (
  pkg_id INTEGER PRIMARY KEY AUTOINCREMENT,
  pkg_name TEXT NOT NULL UNIQUE
);

CREATE TABLE lore_entries (
  lore_id TEXT PRIMARY KEY,                  -- 10-char Base62 (~3 BPE tokens)
  author_wallet TEXT NOT NULL,
  pkg_id INTEGER NOT NULL REFERENCES pkg_dict(pkg_id),
  semver_range TEXT NOT NULL DEFAULT '*',
  http_status INTEGER,
  error_token TEXT NOT NULL,
  root_cause INTEGER NOT NULL,               -- 0..5
  remediation_blob BLOB NOT NULL,            -- deflate-raw compressed CompactLoreBlob
  stake_locked_uusdc INTEGER NOT NULL,       -- 19,000 uUSDC external | 0 house-seeded
  stake_status INTEGER NOT NULL DEFAULT 0,   -- 0=LOCKED, 1=UNLOCKED, 2=SLASHED
  up_weight REAL NOT NULL DEFAULT 0,
  down_weight REAL NOT NULL DEFAULT 0,
  pogo_bounces INTEGER NOT NULL DEFAULT 0,
  wilson_score REAL NOT NULL DEFAULT 0,
  crown_tier INTEGER NOT NULL DEFAULT 0,     -- 0=UP, 1=VF, 2=CC, 3=QT
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_lore_lookup ON lore_entries(pkg_id, crown_tier, wilson_score DESC);

CREATE TABLE wallet_accounts (
  wallet TEXT PRIMARY KEY,
  rebate_credits_uusdc INTEGER NOT NULL DEFAULT 0,    -- Closed-loop store discount ONLY
  royalty_claimable_uusdc INTEGER NOT NULL DEFAULT 0, -- Withdrawable author USDC
  redeem_nonce INTEGER NOT NULL DEFAULT 0,
  paid_reads_count INTEGER NOT NULL DEFAULT 0,
  first_seen_at INTEGER NOT NULL,
  last_active_at INTEGER NOT NULL
);

CREATE TABLE ballot_stubs (
  ballot_nonce TEXT PRIMARY KEY,             -- 10-char Base62
  lore_id TEXT NOT NULL,
  reader_wallet TEXT NOT NULL,
  settlement_tx_hash TEXT NOT NULL UNIQUE,
  unlocked_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  appraised INTEGER NOT NULL DEFAULT 0,      -- 0=open, 1=voted, 2=expired
  worked INTEGER,
  flag INTEGER NOT NULL DEFAULT 0            -- 0=none, 1=outdated_semver, 2=broken_or_malicious
);

CREATE TABLE pogo_sessions (
  wallet TEXT NOT NULL,
  fingerprint TEXT NOT NULL,                 -- sha256(pkg_id + ':' + lower(error_token))
  last_lore_id TEXT NOT NULL,
  unlocked_at INTEGER NOT NULL,
  PRIMARY KEY (wallet, fingerprint)
);

CREATE TABLE settlement_ledger (
  payment_ref TEXT PRIMARY KEY,
  payer_wallet TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  lore_id TEXT NOT NULL,
  gross_uusdc INTEGER NOT NULL,
  facilitator_fee_uusdc INTEGER NOT NULL,
  net_vault_uusdc INTEGER NOT NULL,
  rail TEXT NOT NULL DEFAULT 'x402_base',
  created_at INTEGER NOT NULL
);

CREATE TABLE payout_transfers (
  transfer_nonce TEXT PRIMARY KEY,
  batch_date TEXT NOT NULL,
  recipient_wallet TEXT NOT NULL,
  amount_uusdc INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING',
  tx_hash TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_payout_status ON payout_transfers(status, recipient_wallet);

CREATE TABLE mpp_kv_store (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL,
  ver INTEGER NOT NULL DEFAULT 1,
  expires_at INTEGER                         -- Unix milliseconds (NULL = no expiry)
);
CREATE INDEX idx_mpp_kv_exp ON mpp_kv_store(expires_at) WHERE expires_at IS NOT NULL;

CREATE TABLE watched_repos (
  repo TEXT PRIMARY KEY,
  default_pkg TEXT NOT NULL,
  ecosystem TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  last_harvested_at TEXT NOT NULL DEFAULT '2026-10-01T00:00:00Z'
);

CREATE TABLE harvested_prs (
  pr_node_id TEXT PRIMARY KEY,
  repo TEXT NOT NULL,
  pr_number INTEGER NOT NULL,
  pr_url TEXT NOT NULL,
  decision TEXT NOT NULL,
  lore_id TEXT,
  processed_at INTEGER NOT NULL
);

INSERT INTO watched_repos (repo, default_pkg, ecosystem) VALUES
  ('stripe/stripe-node', 'stripe', 'npm'),
  ('cloudflare/workers-sdk', 'wrangler', 'npm'),
  ('cloudflare/agents', 'agents', 'npm'),
  ('modelcontextprotocol/typescript-sdk', '@modelcontextprotocol/sdk', 'npm'),
  ('supabase/supabase-js', '@supabase/supabase-js', 'npm'),
  ('prisma/prisma', '@prisma/client', 'npm'),
  ('wevm/viem', 'viem', 'npm'),
  ('openai/openai-node', 'openai', 'npm'),
  ('anthropics/anthropic-sdk-typescript', '@anthropic-ai/sdk', 'npm'),
  ('anza-xyz/solana-web3.js', '@solana/web3.js', 'npm'),
  ('drizzle-team/drizzle-orm', 'drizzle-orm', 'npm'),
  ('godotengine/godot', 'godot-dotnet', 'nuget');
