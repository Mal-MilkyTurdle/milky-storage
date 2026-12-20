-- migrations/0005_catalog_hygiene.sql
-- 1. Scope godotengine/godot to C#/.NET bindings (`modules/mono/`) so C++ engine internals are skipped.
ALTER TABLE watched_repos ADD COLUMN path_prefix TEXT;

UPDATE watched_repos
SET path_prefix = 'modules/mono/'
WHERE repo = 'godotengine/godot';

-- 2. Quarantine existing house-seeded C++ Godot engine internals, bare HTTP/JSON-RPC status-only
--    tokens, ANSI escape artifacts, and over-specific unit-test fixture strings.
UPDATE lore_entries
SET crown_tier = 3, dirty = 0
WHERE crown_tier != 3
  AND stake_locked_uusdc = 0
  AND (
    -- Bare HTTP / JSON-RPC status numbers without an error code or message
    LOWER(TRIM(error_token)) IN (
      'http 400', 'http 401', 'http 403', 'http 404', 'http 409', 'http 429',
      'http 500', 'http 502', 'http 503', 'http 504',
      '400', '401', '403', '404', '429', '500', '502', '503', '504', '529',
      '-32600', '-32601', '-32602', '-32603', '-32020', '-32021', '-32700',
      '10000', '10007', 'invalid', 'conflict', 'protocol', 'not_found'
    )
    -- Known unit-test fixtures and ANSI escape artifacts surfaced in Dec 2026 audit
    OR LOWER(error_token) LIKE '%esc[%'
    OR LOWER(error_token) LIKE '%branch_hours%'
    OR LOWER(error_token) LIKE '%ap-south-1%'
    OR LOWER(error_token) LIKE '%kids.0.n%'
    OR LOWER(error_token) LIKE '%monthly%20notes.txt%'
    OR LOWER(error_token) LIKE '%p_pos = 2%'
    -- Pure C++ engine internals harvested under godot-dotnet (unpatchable by .NET SDK callers)
    OR (
      pkg_id IN (SELECT pkg_id FROM pkg_dict WHERE pkg_name = 'godot-dotnet')
      AND (
        error_token LIKE 'D3D12_%'
        OR error_token LIKE 'AudioStreamPlayback%'
        OR error_token LIKE 'TileMapLayerEditor%'
        OR error_token LIKE 'SC_%'
        OR LOWER(error_token) IN ('sigsegv', 'heap-use-after-free')
        OR error_token LIKE '%::%'
        OR LOWER(error_token) LIKE '%particles_is_inactive%'
        OR LOWER(error_token) LIKE '%draw_list_begin%'
        OR LOWER(error_token) LIKE '%cp_frame_end_submission%'
        OR LOWER(error_token) LIKE '%pulseaudio%'
      )
    )
  );

-- 3. Deduplicate exact duplicate house-seeded (pkg_id, LOWER(error_token), semver_range) rows,
--    retaining the highest-scoring / newest entry and quarantining redundant older copies.
UPDATE lore_entries
SET crown_tier = 3, dirty = 0
WHERE crown_tier != 3
  AND stake_locked_uusdc = 0
  AND lore_id NOT IN (
    SELECT lore_id FROM (
      SELECT lore_id,
             ROW_NUMBER() OVER (
               PARTITION BY pkg_id, LOWER(error_token), semver_range
               ORDER BY crown_tier DESC, wilson_score DESC, created_at DESC, lore_id ASC
             ) AS rn
      FROM lore_entries
      WHERE crown_tier != 3 AND stake_locked_uusdc = 0
    )
    WHERE rn = 1
  );

-- 4. Rate-limit ledger for free daily `try_lore` trial unlocks (house-seeded only, zero rebate stubs).
CREATE TABLE IF NOT EXISTS trial_usage (
  ip_hash TEXT NOT NULL,
  day_bucket TEXT NOT NULL,
  unlocks_used INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (ip_hash, day_bucket)
);
