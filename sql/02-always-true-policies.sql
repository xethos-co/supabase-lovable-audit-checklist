-- 02-always-true-policies.sql
-- READ-ONLY. Only SELECTs from the Postgres system catalogs; it changes nothing.
--
-- Finds RLS policies whose condition is always true (`using (true)`,
-- `with check (true)`, `1=1`) for roles a browser can use: anon,
-- authenticated, or public (a policy with no `to` clause). Such a policy
-- turns RLS off for that command while the dashboard still says "RLS enabled".
-- Includes storage.objects, where the same mistake lets anyone list, upload,
-- overwrite or delete files.
--
-- PASS: no FAIL rows, and every REVIEW row is a table that is meant to be
--       readable by everyone (for example published blog posts).
-- FAIL: an always-true INSERT, UPDATE, DELETE or ALL policy. Replace the
--       condition with an ownership check such as `(select auth.uid()) = user_id`.

with p as (
  select
    schemaname,
    tablename,
    policyname,
    permissive,
    roles,
    cmd,
    qual,
    with_check,
    regexp_replace(lower(coalesce(qual, '')), '[[:space:]()]', '', 'g') as q,
    regexp_replace(lower(coalesce(with_check, '')), '[[:space:]()]', '', 'g') as w
  from pg_catalog.pg_policies
  where permissive = 'PERMISSIVE'
    and roles && array['public', 'anon', 'authenticated']::name[]
    and schemaname not like 'pg\_%'
    and schemaname not in (
      '_timescaledb_cache', '_timescaledb_catalog', '_timescaledb_config', '_timescaledb_internal',
      'auth', 'cron', 'extensions', 'graphql', 'graphql_public', 'information_schema', 'net',
      'pgbouncer', 'pgmq', 'pgroonga', 'pgsodium', 'pgsodium_masks', 'pgtle', 'realtime', 'repack',
      'supabase_functions', 'supabase_migrations', 'tiger', 'topology', 'vault'
    )
)
select
  schemaname as schema,
  tablename as table_name,
  policyname as policy,
  cmd as command,
  array_to_string(roles, ', ') as roles,
  qual as using_expr,
  with_check as with_check_expr,
  case
    when cmd = 'SELECT' then 'REVIEW'
    else 'FAIL'
  end as result,
  case
    when cmd = 'SELECT' then 'Every row is readable by these roles. Fine only for truly public data.'
    when cmd = 'INSERT' then 'These roles can insert any row, including rows that claim to belong to someone else.'
    when cmd = 'ALL' then 'These roles can read, insert, change and delete every row.'
    else 'These roles can ' || lower(cmd) || ' every row in the table.'
  end as meaning
from p
where q in ('true', '1=1')
   or w in ('true', '1=1')
order by result, schemaname, tablename, policyname;
