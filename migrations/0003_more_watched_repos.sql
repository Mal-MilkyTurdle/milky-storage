-- migrations/0003_more_watched_repos.sql — widen the harvester's upstream catalogue.
-- New rows take the default last_harvested_at ('2026-10-01T00:00:00Z'), which the harvester
-- now reads as an ascending cursor over PR updatedAt, so each repo's backlog drains in order.

-- anza-xyz/solana-web3.js was renamed upstream; search results come back under the new name,
-- which no longer matched this row.
UPDATE watched_repos
SET repo = 'anza-xyz/kit', default_pkg = '@solana/kit'
WHERE repo = 'anza-xyz/solana-web3.js';

INSERT OR IGNORE INTO watched_repos (repo, default_pkg, ecosystem) VALUES
  ('vercel/ai', 'ai', 'npm'),
  ('honojs/hono', 'hono', 'npm'),
  ('colinhacks/zod', 'zod', 'npm'),
  ('langchain-ai/langchainjs', 'langchain', 'npm'),
  ('axios/axios', 'axios', 'npm'),
  ('nodejs/undici', 'undici', 'npm'),
  ('redis/node-redis', 'redis', 'npm'),
  ('mongodb/node-mongodb-native', 'mongodb', 'npm'),
  ('trpc/trpc', '@trpc/server', 'npm'),
  ('googleapis/js-genai', '@google/genai', 'npm'),
  ('openai/openai-agents-js', '@openai/agents', 'npm'),
  ('x402-foundation/x402', '@x402/core', 'npm'),
  ('upstash/redis-js', '@upstash/redis', 'npm'),
  ('resend/resend-node', 'resend', 'npm'),
  ('octokit/octokit.js', 'octokit', 'npm');
