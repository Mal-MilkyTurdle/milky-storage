-- migrations/0004_quarantine_generic_tokens.sql
-- Quarantine house-seeded generic/bare error tokens (`Error`, `TypeError`, `ValueError`, `<3` chars, etc.)
-- so `/llms.txt` and `scout_lore` only surface actionable, searchable error slugs.
UPDATE lore_entries
SET crown_tier = 3, dirty = 0
WHERE crown_tier != 3
  AND stake_locked_uusdc = 0
  AND (
    LENGTH(TRIM(error_token)) < 3
    OR LOWER(TRIM(error_token)) IN (
      'error', 'typeerror', 'syntaxerror', 'referenceerror', 'rangeerror',
      'urierror', 'evalerror', 'aggregateerror', 'valueerror', 'attributeerror',
      'keyerror', 'indexerror', 'runtimeerror', 'assertionerror', 'exception',
      'baseexception', 'apierror', 'usererror', 'openaierror',
      'null', 'undefined', 'true', 'false', 'nan', 'headers', 'cookie', 'request', 'response'
    )
  );
