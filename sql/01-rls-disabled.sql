-- 01-rls-disabled.sql
-- READ-ONLY. Only SELECTs from the Postgres system catalogs; it changes nothing.
--
-- Finds tables that the browser roles (anon, authenticated) have privileges on
-- while Row Level Security is OFF. Through the Data API, such a table can be
-- read (and often written) by anyone holding your publishable/anon key.
--
-- PASS: no rows.
-- FAIL: any row. Fix with `alter table <schema>.<table> enable row level security;`
--       and then add policies (see the README, section 1).
-- Note: only schemas listed under Settings > Data API > Exposed schemas are
-- reachable over the API (`public` by default). Fix rows in other schemas anyway.

select
  n.nspname as schema,
  c.relname as table_name,
  concat_ws(', ',
    case when has_table_privilege('anon', c.oid, 'SELECT') then 'anon: read' end,
    case when has_table_privilege('anon', c.oid, 'INSERT, UPDATE, DELETE') then 'anon: write' end,
    case when has_table_privilege('authenticated', c.oid, 'SELECT') then 'authenticated: read' end,
    case when has_table_privilege('authenticated', c.oid, 'INSERT, UPDATE, DELETE') then 'authenticated: write' end
  ) as privileges_without_rls,
  'FAIL' as result
from pg_catalog.pg_class c
join pg_catalog.pg_namespace n on n.oid = c.relnamespace
where c.relkind in ('r', 'p')            -- tables and partitioned tables
  and not c.relrowsecurity               -- RLS is off
  and n.nspname not like 'pg\_%'
  and n.nspname not in (
    '_timescaledb_cache', '_timescaledb_catalog', '_timescaledb_config', '_timescaledb_internal',
    'auth', 'cron', 'extensions', 'graphql', 'graphql_public', 'information_schema', 'net',
    'pgbouncer', 'pgmq', 'pgroonga', 'pgsodium', 'pgsodium_masks', 'pgtle', 'realtime', 'repack',
    'storage', 'supabase_functions', 'supabase_migrations', 'tiger', 'topology', 'vault'
  )
  and (
    has_schema_privilege('anon', n.oid, 'USAGE')
    or has_schema_privilege('authenticated', n.oid, 'USAGE')
  )
  and (
    has_table_privilege('anon', c.oid, 'SELECT, INSERT, UPDATE, DELETE')
    or has_table_privilege('authenticated', c.oid, 'SELECT, INSERT, UPDATE, DELETE')
  )
order by 1, 2;
