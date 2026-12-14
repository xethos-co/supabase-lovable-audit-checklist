-- 10-storage-buckets.sql
-- READ-ONLY. Only SELECTs from storage.buckets and the system catalogs; it changes nothing.
--
-- One row per Storage bucket: whether it is public, its upload limits, and
-- whether a policy on storage.objects lets a whole class of users list,
-- upload, change or delete EVERY file in it. A policy is counted as "broad"
-- when its condition is empty, always true, or only `bucket_id = '<bucket>'`.
--
--   public = true  -> anyone with a file's URL can download it, no sign-in.
--                     Fine for logos and avatars; wrong for invoices, IDs, exports.
--   anyone_can_*   -> anon or public (no `to` clause) policies.
--   any_user_can_* -> `to authenticated` policies: every signed-in user, not
--                     just the file's owner.
--
-- PASS: private buckets for anything personal; no anyone_can_* true; every
--       any_user_can_* true is deliberate (shared team files, say); a
--       file_size_limit and allowed_mime_types on buckets users upload to.
-- FIX:  scope policies to the owner, e.g.
--       `bucket_id = 'docs' and (select auth.uid())::text = (storage.foldername(name))[1]`

with pol as (
  select
    policyname,
    cmd,
    roles,
    regexp_replace(lower(coalesce(qual, '')), '[[:space:]()]|::text', '', 'g') as q,
    regexp_replace(lower(coalesce(with_check, qual, '')), '[[:space:]()]|::text', '', 'g') as w
  from pg_catalog.pg_policies
  where schemaname = 'storage'
    and tablename = 'objects'
    and permissive = 'PERMISSIVE'
),
b as (
  select
    bk.id,
    bk.name,
    bk.public,
    bk.file_size_limit,
    bk.allowed_mime_types,
    'bucket_id=''' || lower(bk.id) || '''' as scoped
  from storage.buckets bk
),
m as (
  select
    b.id,
    pol.policyname,
    pol.cmd,
    pol.roles && array['public', 'anon']::name[] as for_anyone,
    pol.roles && array['authenticated']::name[] as for_users,
    pol.q in ('true', '1=1', b.scoped) as broad_using,
    pol.w in ('true', '1=1', b.scoped) as broad_check
  from b
  cross join pol
)
select
  b.id as bucket,
  b.public,
  b.file_size_limit,
  b.allowed_mime_types,
  bool_or(m.for_anyone and m.broad_using and m.cmd in ('SELECT', 'ALL')) is true as anyone_can_list,
  bool_or(m.for_anyone and m.broad_check and m.cmd in ('INSERT', 'ALL')) is true as anyone_can_upload,
  bool_or(m.for_anyone and m.broad_using and m.cmd in ('UPDATE', 'DELETE', 'ALL')) is true as anyone_can_change_or_delete,
  bool_or(m.for_users and m.broad_using and m.cmd in ('SELECT', 'ALL')) is true as any_user_can_list,
  bool_or(m.for_users and m.broad_using and m.cmd in ('UPDATE', 'DELETE', 'ALL')) is true as any_user_can_change_or_delete,
  string_agg(distinct m.policyname, ', ') filter (where m.broad_using or m.broad_check) as broad_policies,
  case
    when bool_or(m.for_anyone and ((m.broad_check and m.cmd in ('INSERT', 'ALL')) or (m.broad_using and m.cmd in ('UPDATE', 'DELETE', 'ALL')))) then 'FAIL'
    when bool_or(m.for_anyone and m.broad_using and m.cmd in ('SELECT', 'ALL')) then 'FAIL'
    when b.public or bool_or((m.for_users) and (m.broad_using or m.broad_check)) then 'REVIEW'
    else 'PASS'
  end as result
from b
left join m on m.id = b.id
group by b.id, b.public, b.file_size_limit, b.allowed_mime_types
order by result, bucket;
