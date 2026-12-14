-- 04-policies-without-role.sql
-- READ-ONLY. Only SELECTs from the Postgres system catalogs; it changes nothing.
--
-- Finds policies with no `to` clause. Such a policy applies to the role
-- `public`, which every role belongs to, including `anon` (visitors who are
-- not signed in). Supabase's RLS guide recommends always naming the role.
-- A condition such as `auth.uid() = user_id` still protects rows, but a
-- policy meant for signed-in users that also runs for anon is a common way
-- for "logged-in only" data to leak.
--
-- PASS: no rows, or every row has a condition that is safe for anon too.
-- FIX:  recreate the policy with `to authenticated` (or `to anon` if it is
--       genuinely for visitors).

select
  schemaname as schema,
  tablename as table_name,
  policyname as policy,
  cmd as command,
  qual as using_expr,
  with_check as with_check_expr,
  'REVIEW' as result
from pg_catalog.pg_policies
where roles = array['public']::name[]
  and schemaname not like 'pg\_%'
  and schemaname not in (
    '_timescaledb_cache', '_timescaledb_catalog', '_timescaledb_config', '_timescaledb_internal',
    'auth', 'cron', 'extensions', 'graphql', 'graphql_public', 'information_schema', 'net',
    'pgbouncer', 'pgmq', 'pgroonga', 'pgsodium', 'pgsodium_masks', 'pgtle', 'realtime', 'repack',
    'supabase_functions', 'supabase_migrations', 'tiger', 'topology', 'vault'
  )
order by 1, 2, 3;
