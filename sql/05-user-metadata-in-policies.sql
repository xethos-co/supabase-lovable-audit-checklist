-- 05-user-metadata-in-policies.sql
-- READ-ONLY. Only SELECTs from the Postgres system catalogs; it changes nothing.
--
-- Finds RLS policies, and functions in your own schemas, that read
-- `user_metadata` (raw_user_meta_data). Users can change their own
-- user_metadata with `supabase.auth.updateUser({ data: ... })`, so a check
-- such as `(auth.jwt() -> 'user_metadata' ->> 'role') = 'admin'` lets anyone
-- make themselves an admin. Keep roles in `app_metadata` (only the server can
-- write it) or in a table users cannot update.
--
-- PASS: no FAIL rows, and each REVIEW function does not decide permissions.
-- FAIL: a policy reads user_metadata.

select
  'policy' as kind,
  schemaname as schema,
  tablename || '.' || policyname as name,
  concat_ws(' | ', 'cmd: ' || cmd, 'using: ' || qual, 'with check: ' || with_check) as detail,
  'FAIL' as result
from pg_catalog.pg_policies
where (
    coalesce(qual, '') ~* '(user_metadata|raw_user_meta_data)'
    or coalesce(with_check, '') ~* '(user_metadata|raw_user_meta_data)'
  )
  and schemaname not in ('auth', 'pg_catalog', 'information_schema')

union all

select
  'function' as kind,
  n.nspname as schema,
  p.proname || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')' as name,
  case when p.prosecdef then 'security definer; ' else '' end
    || 'reads user_metadata. If a policy or a permission check calls it, treat it as a FAIL.' as detail,
  'REVIEW' as result
from pg_catalog.pg_proc p
join pg_catalog.pg_namespace n on n.oid = p.pronamespace
where p.prosrc ~* '(user_metadata|raw_user_meta_data)'
  and n.nspname not like 'pg\_%'
  and n.nspname not in (
    '_timescaledb_cache', '_timescaledb_catalog', '_timescaledb_config', '_timescaledb_internal',
    'auth', 'cron', 'extensions', 'graphql', 'graphql_public', 'information_schema', 'net',
    'pgbouncer', 'pgmq', 'pgroonga', 'pgsodium', 'pgsodium_masks', 'pgtle', 'realtime', 'repack',
    'storage', 'supabase_functions', 'supabase_migrations', 'tiger', 'topology', 'vault'
  )
order by result, schema, name;
