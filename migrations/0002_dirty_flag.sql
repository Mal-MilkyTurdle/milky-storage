-- migrations/0002_dirty_flag.sql — Zero-idle-write dirty flag & targeted partial indexes
ALTER TABLE lore_entries ADD COLUMN dirty INTEGER NOT NULL DEFAULT 0;
CREATE INDEX idx_lore_dirty ON lore_entries(dirty) WHERE dirty = 1;
CREATE INDEX idx_ballot_open ON ballot_stubs(expires_at) WHERE appraised = 0;
CREATE INDEX idx_pogo_unlocked ON pogo_sessions(unlocked_at);
CREATE INDEX idx_wallet_stale_credits ON wallet_accounts(last_active_at) WHERE rebate_credits_uusdc > 0;
