-- 07-browser-role-grants.sql
-- READ-ONLY. Only SELECTs from the Postgres system catalogs; it changes nothing.
--
-- Every table, view and function in your own schemas that the `anon` role
-- (visitors who are not signed in, i.e. anyone with your publishable/anon
-- key) holds privileges on, with the RLS state of tables next to it.
-- Grants decide what the API can attempt; RLS decides which rows. On older
-- projects Supabase granted everything in `public` to anon by default, so a
-- long list here is normal. What matters:
--   * a table with anon privileges and RLS off (FAIL, also in 01);
--   * a view or materialized view anon can read (views skip RLS unless they
--     are `security_invoker`; see 08);
--   * functions anon can execute that change data or reveal data.
--
-- PASS: every FAIL fixed; every REVIEW row is something visitors may use.
-- Change the role in the three has_*_privilege calls to 'authenticated' to
-- see what any signed-in user can reach.

with rel as (
  select
    case c.relkind when 'r' then 'table' when 'p' then 'table' when 'v' then 'view'
                   when 'm' then 'materialized view' when 'f' then 'foreign table' end as kind,
    n.nspname as schema,
    c.relname as name,
    c.relkind,
    c.relrowsecurity,
    c.reloptions,
    (select string_agg(priv, ', ' order by ord)
       from unnest(array['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) with ordinality as x(priv, ord)
      where has_table_privilege('anon', c.oid, priv)) as privileges
  from pg_catalog.pg_class c
  join pg_catalog.pg_namespace n on n.oid = c.relnamespace
  where c.relkind in ('r', 'p', 'v', 'm', 'f')
    and n.nspname not like 'pg\_%'
    and n.nspname not in (
      '_timescaledb_cache', '_timescaledb_catalog', '_timescaledb_config', '_timescaledb_internal',
      'auth', 'cron', 'extensions', 'graphql', 'graphql_public', 'information_schema', 'net',
      'pgbouncer', 'pgmq', 'pgroonga', 'pgsodium', 'pgsodium_masks', 'pgtle', 'realtime', 'repack',
      'storage', 'supabase_functions', 'supabase_migrations', 'tiger', 'topology', 'vault'
    )
    and has_schema_privilege('anon', n.oid, 'USAGE')
),
fn as (
  select
    'function' as kind,
    n.nspname as schema,
    p.proname || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')' as name,
    p.prosecdef
  from pg_catalog.pg_proc p
  join pg_catalog.pg_namespace n on n.oid = p.pronamespace
  left join pg_catalog.pg_depend dep
    on dep.objid = p.oid
   and dep.classid = 'pg_catalog.pg_proc'::regclass
   and dep.deptype = 'e'
  where dep.objid is null
    and p.prokind in ('f', 'p')
    and p.prorettype <> 'pg_catalog.trigger'::regtype
    and n.nspname not like 'pg\_%'
    and n.nspname not in (
      '_timescaledb_cache', '_timescaledb_catalog', '_timescaledb_config', '_timescaledb_internal',
      'auth', 'cron', 'extensions', 'graphql', 'graphql_public', 'information_schema', 'net',
      'pgbouncer', 'pgmq', 'pgroonga', 'pgsodium', 'pgsodium_masks', 'pgtle', 'realtime', 'repack',
      'storage', 'supabase_functions', 'supabase_migrations', 'tiger', 'topology', 'vault'
    )
    and has_schema_privilege('anon', n.oid, 'USAGE')
    and has_function_privilege('anon', p.oid, 'EXECUTE')
)
select
  kind,
  schema,
  name,
  privileges as anon_privileges,
  case when relkind in ('r', 'p') then relrowsecurity::text else 'n/a' end as rls_enabled,
  case
    when relkind in ('r', 'p') and not relrowsecurity then 'FAIL'
    when relkind = 'm' then 'FAIL'
    when relkind = 'v'
      and not coalesce(lower(reloptions::text)::text[] && array['security_invoker=1', 'security_invoker=true', 'security_invoker=yes', 'security_invoker=on'], false)
      and privileges like '%SELECT%' then 'REVIEW'
    when relkind in ('r', 'p', 'v') then 'INFO'   -- RLS-enabled tables, security_invoker views
    else 'REVIEW'
  end as result
from rel
where privileges is not null

union all

select
  kind,
  schema,
  name,
  'EXECUTE' || case when prosecdef then ' (security definer)' else '' end,
  'n/a',
  'REVIEW'
from fn
order by result, kind, schema, name;
