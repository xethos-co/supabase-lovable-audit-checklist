-- 08-default-privileges.sql
-- READ-ONLY. Only SELECTs from the Postgres system catalogs; it changes nothing.
--
-- Shows what NEW tables, sequences and functions will grant to the browser
-- roles automatically. On many existing Supabase projects, every new table in
-- `public` is granted to anon and authenticated the moment it is created, so a
-- table added later without RLS is readable at once. Supabase documents this
-- under "Securing your API" (Data API setting "Automatically expose new tables").
--
-- PASS: no rows (new objects grant nothing until you grant access explicitly),
--       or you knowingly keep the defaults and 01 stays empty after every
--       migration.
-- Note: Postgres also lets PUBLIC execute new functions unless that default
-- was revoked; this query does not show that built-in default.

select
  case d.defaclobjtype
    when 'r' then 'tables'
    when 'S' then 'sequences'
    when 'f' then 'functions'
    when 'T' then 'types'
    when 'n' then 'schemas'
  end as object_type,
  d.defaclrole::regrole as created_by_role,
  coalesce(d.defaclnamespace::regnamespace::text, '(all schemas)') as in_schema,
  case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end as grantee,
  string_agg(a.privilege_type, ', ' order by a.privilege_type) as privileges,
  'INFO' as result
from pg_catalog.pg_default_acl d
cross join lateral aclexplode(d.defaclacl) as a
where a.grantee = 0
   or a.grantee in (
     select oid from pg_catalog.pg_roles where rolname in ('anon', 'authenticated')
   )
group by 1, 2, 3, 4
order by 3, 1, 2, 4;
