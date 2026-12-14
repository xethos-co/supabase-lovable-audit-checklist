-- 06-security-definer-functions.sql
-- READ-ONLY. Only SELECTs from the Postgres system catalogs; it changes nothing.
--
-- Lists `security definer` functions in your own schemas. They run with the
-- privileges of their owner (usually `postgres`), so they skip RLS on every
-- table they touch. Two things to check on each:
--   1. search_path is fixed. Without `set search_path = ''` a caller can
--      influence which objects the function resolves. Supabase's RLS guide:
--      set it to '' and schema-qualify every name inside the function.
--   2. Who can call it. Functions in an exposed schema are callable over
--      `/rest/v1/rpc/<name>`; Postgres grants EXECUTE to PUBLIC by default,
--      which includes anon.
--
-- PASS: no FAIL rows; every REVIEW row is a function you mean to expose to
--       those roles and that checks `auth.uid()` itself.
-- FIX:  `alter function <schema>.<name>(<args>) set search_path = '';`
--       `revoke execute on function <schema>.<name>(<args>) from public, anon;`

with f as (
  select
    n.nspname as schema,
    p.proname as name,
    pg_catalog.pg_get_function_identity_arguments(p.oid) as args,
    (select cfg from unnest(coalesce(p.proconfig, '{}'::text[])) as cfg where cfg like 'search_path=%' limit 1) as search_path,
    has_function_privilege('anon', p.oid, 'EXECUTE') as anon_can_execute,
    has_function_privilege('authenticated', p.oid, 'EXECUTE') as authenticated_can_execute
  from pg_catalog.pg_proc p
  join pg_catalog.pg_namespace n on n.oid = p.pronamespace
  left join pg_catalog.pg_depend dep
    on dep.objid = p.oid
   and dep.classid = 'pg_catalog.pg_proc'::regclass
   and dep.deptype = 'e'                -- skip functions owned by extensions
  where p.prosecdef
    and dep.objid is null
    and n.nspname not like 'pg\_%'
    and n.nspname not in (
      '_timescaledb_cache', '_timescaledb_catalog', '_timescaledb_config', '_timescaledb_internal',
      'auth', 'cron', 'extensions', 'graphql', 'graphql_public', 'information_schema', 'net',
      'pgbouncer', 'pgmq', 'pgroonga', 'pgsodium', 'pgsodium_masks', 'pgtle', 'realtime', 'repack',
      'storage', 'supabase_functions', 'supabase_migrations', 'tiger', 'topology', 'vault'
    )
)
select
  schema,
  name,
  args,
  coalesce(search_path, '(not set)') as search_path,
  anon_can_execute,
  authenticated_can_execute,
  case
    when search_path is null then 'FAIL'
    when anon_can_execute or authenticated_can_execute then 'REVIEW'
    else 'PASS'
  end as result,
  case
    when search_path is null then 'Set a fixed search_path (Supabase recommends '''').'
    when anon_can_execute then 'Callable without signing in. Revoke from public/anon unless it is meant to be public.'
    when authenticated_can_execute then 'Any signed-in user can call it. Confirm it checks auth.uid() before acting.'
    else 'Not callable by the browser roles.'
  end as meaning
from f
order by result, schema, name;
