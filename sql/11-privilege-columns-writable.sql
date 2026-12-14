-- 11-privilege-columns-writable.sql
-- READ-ONLY. Only SELECTs from the Postgres system catalogs; it changes nothing.
--
-- RLS works on rows, not columns. A typical policy "users can update their
-- own profile" also lets them update every column of that row, including
-- `role`, `is_admin`, `plan` or `credits`, straight from the browser:
--   supabase.from('profiles').update({ role: 'admin' }).eq('id', myId)
-- This lists columns with privilege-like names that signed-in users can
-- UPDATE (or INSERT) on tables where an UPDATE/INSERT policy applies to them.
--
-- PASS: no rows, or each row is protected some other way (a trigger that
--       rejects the change, or a column-level grant that excludes it).
-- FIX:  move the column to a table users cannot write, or
--       `revoke update (role) on public.profiles from authenticated;`
--       (a table-wide grant must be replaced by column grants for this to work).

with t as (
  select c.oid, n.nspname as schema, c.relname as table_name
  from pg_catalog.pg_class c
  join pg_catalog.pg_namespace n on n.oid = c.relnamespace
  where c.relkind in ('r', 'p')
    and n.nspname not like 'pg\_%'
    and n.nspname not in (
      '_timescaledb_cache', '_timescaledb_catalog', '_timescaledb_config', '_timescaledb_internal',
      'auth', 'cron', 'extensions', 'graphql', 'graphql_public', 'information_schema', 'net',
      'pgbouncer', 'pgmq', 'pgroonga', 'pgsodium', 'pgsodium_masks', 'pgtle', 'realtime', 'repack',
      'storage', 'supabase_functions', 'supabase_migrations', 'tiger', 'topology', 'vault'
    )
)
select
  t.schema,
  t.table_name,
  a.attname as column_name,
  concat_ws(', ',
    case when has_column_privilege('authenticated', t.oid, a.attnum, 'UPDATE') then 'UPDATE' end,
    case when has_column_privilege('authenticated', t.oid, a.attnum, 'INSERT') then 'INSERT' end
  ) as authenticated_can,
  (select string_agg(p.policyname || ' (' || p.cmd || ')', ', ')
     from pg_catalog.pg_policies p
    where p.schemaname = t.schema and p.tablename = t.table_name
      and p.cmd in ('UPDATE', 'INSERT', 'ALL')
      and p.roles && array['public', 'authenticated']::name[]) as write_policies,
  'REVIEW' as result
from t
join pg_catalog.pg_attribute a on a.attrelid = t.oid and a.attnum > 0 and not a.attisdropped
where a.attname ~* '^(role|roles|user_role|app_role|is_admin|admin|is_superuser|superuser|is_staff|staff|is_moderator|permissions?|plan|tier|subscription_(status|tier|plan)|is_paid|paid|is_premium|premium|is_pro|credits?|credit_balance|balance|tokens_remaining|quota|is_verified|verified|is_approved|approved|kyc_status|is_banned|banned)$'
  and (
    has_column_privilege('authenticated', t.oid, a.attnum, 'UPDATE')
    or has_column_privilege('authenticated', t.oid, a.attnum, 'INSERT')
  )
  and exists (
    select 1 from pg_catalog.pg_policies p
    where p.schemaname = t.schema and p.tablename = t.table_name
      and p.cmd in ('UPDATE', 'INSERT', 'ALL')
      and p.roles && array['public', 'authenticated']::name[]
  )
order by 1, 2, 3;
