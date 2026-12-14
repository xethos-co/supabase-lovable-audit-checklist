# Read-only diagnostic queries

Paste one file at a time into the Supabase SQL Editor (Dashboard > SQL Editor > New query) and run it. On Lovable Cloud use More > Database > Manage > SQL editor.

Every file is a single `SELECT` against the Postgres system catalogs (and `storage.buckets` for file 10). None of them creates, changes or deletes anything. If you connect with `psql`, you can enforce that yourself:

```sql
begin transaction read only;
\i sql/01-rls-disabled.sql
rollback;
```

| File | Finds | Pass |
|---|---|---|
| [01-rls-disabled.sql](01-rls-disabled.sql) | Tables the browser roles can reach with RLS off | No rows |
| [02-always-true-policies.sql](02-always-true-policies.sql) | `using (true)` / `with check (true)` policies, including on `storage.objects` | No `FAIL` rows |
| [03-policy-coverage.sql](03-policy-coverage.sql) | Which policies cover SELECT, INSERT, UPDATE, DELETE on each table | Every covered command is intended |
| [04-policies-without-role.sql](04-policies-without-role.sql) | Policies with no `to` clause (they apply to anon too) | No rows, or each is safe for anon |
| [05-user-metadata-in-policies.sql](05-user-metadata-in-policies.sql) | Policies and functions that trust user-editable `user_metadata` | No `FAIL` rows |
| [06-security-definer-functions.sql](06-security-definer-functions.sql) | `security definer` functions without a fixed `search_path`, and who can call them | No `FAIL` rows |
| [07-browser-role-grants.sql](07-browser-role-grants.sql) | Everything `anon` holds privileges on | No `FAIL` rows; `REVIEW` rows intended |
| [08-default-privileges.sql](08-default-privileges.sql) | What new tables and functions grant to the browser roles automatically | Known and intended |
| [09-views-bypassing-rls.sql](09-views-bypassing-rls.sql) | Views and materialized views that skip RLS for the browser roles | No rows |
| [10-storage-buckets.sql](10-storage-buckets.sql) | Public buckets, missing upload limits, policies that open a whole bucket | No `FAIL` rows |
| [11-privilege-columns-writable.sql](11-privilege-columns-writable.sql) | `role`, `is_admin`, `plan`, `credits` and similar columns users can update on their own rows | No rows, or each is protected |

Results use three labels: `FAIL` (fix before launch), `REVIEW` (decide whether it is intended), `INFO` (context).

The queries skip Supabase's own schemas (`auth`, `storage` except where noted, `realtime`, `extensions`, `vault` and others), using the same exclusion list as Supabase's own linter, [splinter](https://github.com/supabase/splinter). They were tested against Postgres catalogs with roles and a `storage` schema set up the way Supabase sets them up. They complement Supabase's Security Advisor, which runs splinter's checks; run both.
