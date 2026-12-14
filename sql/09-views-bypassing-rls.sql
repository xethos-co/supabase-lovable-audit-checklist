-- 09-views-bypassing-rls.sql
-- READ-ONLY. Only SELECTs from the Postgres system catalogs; it changes nothing.
--
-- A normal Postgres view runs with its OWNER's rights, so it ignores the RLS
-- of the tables beneath it for the caller. A materialized view has no RLS at
-- all. If anon or authenticated can read one, it can expose every row of the
-- tables behind it (a view over auth.users is the classic case).
--
-- PASS: no rows.
-- FIX:  Postgres 15+: `alter view <schema>.<view> set (security_invoker = true);`
--       Materialized views: revoke select from anon, authenticated, or move
--       them to a schema that is not exposed.

select
  n.nspname as schema,
  c.relname as view_name,
  case c.relkind when 'v' then 'view' else 'materialized view' end as kind,
  concat_ws(', ',
    case when has_table_privilege('anon', c.oid, 'SELECT') then 'anon' end,
    case when has_table_privilege('authenticated', c.oid, 'SELECT') then 'authenticated' end
  ) as readable_by,
  exists (
    select 1
    from pg_catalog.pg_depend d
    join pg_catalog.pg_rewrite r on r.oid = d.objid
    where r.ev_class = c.oid
      and d.refobjid = 'auth.users'::regclass
  ) as reads_auth_users,
  'FAIL' as result
from pg_catalog.pg_class c
join pg_catalog.pg_namespace n on n.oid = c.relnamespace
where c.relkind in ('v', 'm')
  and (
    c.relkind = 'm'
    or not coalesce(lower(c.reloptions::text)::text[] && array['security_invoker=1', 'security_invoker=true', 'security_invoker=yes', 'security_invoker=on'], false)
  )
  and (
    has_table_privilege('anon', c.oid, 'SELECT')
    or has_table_privilege('authenticated', c.oid, 'SELECT')
  )
  and (
    has_schema_privilege('anon', n.oid, 'USAGE')
    or has_schema_privilege('authenticated', n.oid, 'USAGE')
  )
  and n.nspname not like 'pg\_%'
  and n.nspname not in (
    '_timescaledb_cache', '_timescaledb_catalog', '_timescaledb_config', '_timescaledb_internal',
    'auth', 'cron', 'extensions', 'graphql', 'graphql_public', 'information_schema', 'net',
    'pgbouncer', 'pgmq', 'pgroonga', 'pgsodium', 'pgsodium_masks', 'pgtle', 'realtime', 'repack',
    'storage', 'supabase_functions', 'supabase_migrations', 'tiger', 'topology', 'vault'
  )
order by 1, 2;
