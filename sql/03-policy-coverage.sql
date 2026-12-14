-- 03-policy-coverage.sql
-- READ-ONLY. Only SELECTs from the Postgres system catalogs; it changes nothing.
--
-- One row per RLS-enabled table that the browser roles can reach, showing
-- which policies cover SELECT, INSERT, UPDATE and DELETE. With RLS on, a
-- command with no policy is denied, which is safe. What to look for:
--   * a command your app does from the browser with no policy (the feature
--     is broken, and the usual "fix" an AI builder reaches for is `using (true)`);
--   * a write command covered by a policy you did not expect, or one that
--     applies to `public` (no `to` clause) or `anon`;
--   * UPDATE covered but SELECT not (filtered updates silently match zero rows).
--
-- PASS: every covered command is one your app needs, for the roles it needs.
-- This query reports facts, not verdicts; read the `note` column.

with t as (
  select c.oid, n.nspname as schema, c.relname as table_name
  from pg_catalog.pg_class c
  join pg_catalog.pg_namespace n on n.oid = c.relnamespace
  where c.relkind in ('r', 'p')
    and c.relrowsecurity
    and n.nspname not like 'pg\_%'
    and n.nspname not in (
      '_timescaledb_cache', '_timescaledb_catalog', '_timescaledb_config', '_timescaledb_internal',
      'auth', 'cron', 'extensions', 'graphql', 'graphql_public', 'information_schema', 'net',
      'pgbouncer', 'pgmq', 'pgroonga', 'pgsodium', 'pgsodium_masks', 'pgtle', 'realtime', 'repack',
      'supabase_functions', 'supabase_migrations', 'tiger', 'topology', 'vault'
    )
    and (
      has_table_privilege('anon', c.oid, 'SELECT, INSERT, UPDATE, DELETE')
      or has_table_privilege('authenticated', c.oid, 'SELECT, INSERT, UPDATE, DELETE')
    )
),
p as (
  select
    t.schema,
    t.table_name,
    pol.cmd,
    pol.policyname || ' [' || array_to_string(pol.roles, ',') || ']'
      || case when pol.permissive = 'RESTRICTIVE' then ' (restrictive)' else '' end as label
  from t
  join pg_catalog.pg_policies pol
    on pol.schemaname = t.schema and pol.tablename = t.table_name
),
cov as (
  select
    t.schema,
    t.table_name,
    (select string_agg(label, '; ' order by label) from p where p.schema = t.schema and p.table_name = t.table_name and p.cmd in ('SELECT', 'ALL')) as select_policies,
    (select string_agg(label, '; ' order by label) from p where p.schema = t.schema and p.table_name = t.table_name and p.cmd in ('INSERT', 'ALL')) as insert_policies,
    (select string_agg(label, '; ' order by label) from p where p.schema = t.schema and p.table_name = t.table_name and p.cmd in ('UPDATE', 'ALL')) as update_policies,
    (select string_agg(label, '; ' order by label) from p where p.schema = t.schema and p.table_name = t.table_name and p.cmd in ('DELETE', 'ALL')) as delete_policies
  from t
)
select
  schema,
  table_name,
  coalesce(select_policies, '(none: denied)') as select_policies,
  coalesce(insert_policies, '(none: denied)') as insert_policies,
  coalesce(update_policies, '(none: denied)') as update_policies,
  coalesce(delete_policies, '(none: denied)') as delete_policies,
  case
    when coalesce(select_policies, insert_policies, update_policies, delete_policies) is null
      then 'No policies: the API can do nothing with this table. Fine for server-only tables.'
    when update_policies is not null and select_policies is null
      then 'UPDATE without SELECT: a filtered update, such as supabase-js .update().eq(), matches zero rows.'
    when concat_ws(' ', insert_policies, update_policies, delete_policies) ~ '\[[^]]*(public|anon)'
      then 'A write command is open to anon or to public (no TO clause). Confirm that is intended.'
    else 'Check each covered command is one the app needs.'
  end as note
from cov
order by schema, table_name;
