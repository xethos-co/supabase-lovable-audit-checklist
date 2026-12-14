# Supabase + Lovable pre-launch audit checklist

A practical security and production-readiness checklist for apps built with Lovable (or Bolt, v0, Cursor and other AI builders) on Supabase. It covers Row Level Security, API keys and secrets, auth settings, Storage buckets, Edge Functions, backups, monitoring, deploys, dependencies and data protection (POPIA/GDPR basics). Every item says **why it matters**, **how to check it**, and what **pass** and **fail** look like.

It comes with eleven **read-only** SQL queries you paste into the Supabase SQL Editor ([`sql/`](sql/)) and a script that checks your built or deployed front end for leaked secret keys ([`scripts/check-bundle-keys.sh`](scripts/check-bundle-keys.sh)).

Published by [Xethos](https://xethos.co), a software and technical-audit consultancy. MIT licensed.

## The 10-minute pass

Do these five steps first. They catch the problems that most often leak data in AI-built Supabase apps.

1. **Run Supabase's Security Advisor.** Dashboard > Advisors > Security Advisor. Fix every error. ([docs](https://supabase.com/docs/guides/database/database-advisors))
2. **Paste four queries into the SQL Editor**, one at a time: [`01-rls-disabled.sql`](sql/01-rls-disabled.sql), [`02-always-true-policies.sql`](sql/02-always-true-policies.sql), [`10-storage-buckets.sql`](sql/10-storage-buckets.sql), [`11-privilege-columns-writable.sql`](sql/11-privilege-columns-writable.sql). Any `FAIL` row is a launch blocker.
3. **Check your live site for secret keys:** `scripts/check-bundle-keys.sh https://your-app.example`. It must say `PASS`.
4. **Open Authentication settings** and walk items 3.1 to 3.5 below.
5. **Open Database > Backups** and confirm you could restore yesterday's data (item 6.1).

Then work through the full list when you have an hour.

**On Lovable Cloud** (Lovable's built-in backend, which runs on Supabase but does not appear in your Supabase dashboard; [how to tell which you have](https://supabase.com/docs/guides/troubleshooting/identify-lovable-cloud-or-supabase-backend)), the SQL runs in Lovable's SQL editor (More > Database > Manage > SQL editor), and Lovable's Security view (More > Security) replaces the Security Advisor. Dashboard paths below are for a Supabase project you own.

## Why this exists

A Supabase front end talks to the database directly with a public key. The only thing between a visitor and your tables is Row Level Security (RLS). AI builders generate working apps fast, and "working" is not the same as "locked down": a table with RLS off, or a policy of `using (true)`, works perfectly in a demo and is readable by anyone in production.

This is a documented failure, not a hypothetical. [CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757) (CVSS 3.1 base score 9.3, assigned by the CNA) describes insufficient RLS policies in Lovable-generated sites through 2025-04-15 that let unauthenticated attackers read or write arbitrary tables. Lovable disputes the record, on the basis that each customer is responsible for protecting their app's data. That dispute is the point of this checklist: whoever is responsible, the owner of the app has to check. The researcher's write-up: [mattpalmer.io/posts/CVE-2025-48757](https://mattpalmer.io/posts/CVE-2025-48757/).

Lovable now runs security checks before publishing ([Lovable security overview](https://docs.lovable.dev/features/security)) and says itself that they "can't guarantee that your app is secure". Use them, and use this list as the second pass.

## How to use the list

- Each item has an id (`1.3`) so you can track it in an issue or spreadsheet.
- **Pass** and **Fail** are concrete. If you cannot tell which applies, treat it as fail until you can.
- Items marked **(SQL)** have a query in [`sql/`](sql/). Every query is a plain `SELECT` against the system catalogs; none writes anything. See [`sql/README.md`](sql/README.md).

---

## 1. Supabase Row Level Security

Supabase's guide: [Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security).

### 1.1 RLS is on for every table the browser can reach (SQL 01)
- **Why:** with RLS off, anyone holding your public anon/publishable key (which is in your front end by design) can read and usually write the whole table through the Data API.
- **Check:** run [`sql/01-rls-disabled.sql`](sql/01-rls-disabled.sql). To see it as an attacker would, query a table with only the public key:
  `curl "https://<project-ref>.supabase.co/rest/v1/<table>?select=*&limit=5" -H "apikey: <publishable-or-anon-key>"`
- **Pass:** the query returns no rows, and the curl returns `[]` or only rows meant to be public.
- **Fail:** any row; or the curl returns private data.

### 1.2 No policy is "always true" for writes (SQL 02)
- **Why:** `using (true)` or `with check (true)` on INSERT, UPDATE, DELETE or ALL switches RLS off for that command while the dashboard still shows "RLS enabled". It is the most common "fix" an AI assistant applies when a feature fails with a permission error.
- **Check:** run [`sql/02-always-true-policies.sql`](sql/02-always-true-policies.sql).
- **Pass:** no `FAIL` rows; each `REVIEW` row (an always-true SELECT) is a table that is genuinely public, such as published posts.
- **Fail:** any `FAIL` row, or a `REVIEW` row on a table holding personal or business data.

### 1.3 Each command has the policies the app needs, and no more (SQL 03)
- **Why:** with RLS on, a command with no policy is denied. That is safe, but a missing policy breaks a feature, and the broken feature is what invites a `true` policy later. Policies you did not intend (a DELETE you never use) are attack surface.
- **Check:** run [`sql/03-policy-coverage.sql`](sql/03-policy-coverage.sql) and read the `note` column.
- **Pass:** every covered command is one your app performs from the browser, for the role that performs it.
- **Fail:** a write command open to `anon` or `public` that visitors should not have; a delete policy nobody asked for.

### 1.4 Policies name their role (SQL 04)
- **Why:** a policy with no `to` clause applies to `public`, which includes `anon`. Supabase recommends always naming the role.
- **Check:** run [`sql/04-policies-without-role.sql`](sql/04-policies-without-role.sql).
- **Pass:** no rows, or each row's condition is safe for signed-out visitors.
- **Fail:** a policy meant for signed-in users that has no `to authenticated`.

### 1.5 Policies check ownership, not just sign-in
- **Why:** `to authenticated using (true)` means "any signed-up user can read every row", and anyone can sign up. Multi-tenant data needs `(select auth.uid()) = user_id` or a membership check.
- **Check:** in each policy on a table with personal or customer data, find the column that ties the row to a user or organisation.
- **Pass:** every such policy compares that column with `auth.uid()` (or a membership table keyed on it).
- **Fail:** a policy on private data whose only condition is the role.

### 1.6 Roles and admin flags do not come from `user_metadata` (SQL 05)
- **Why:** users can edit their own `user_metadata` from the browser (`supabase.auth.updateUser({ data })`). A policy or signup trigger that trusts `user_metadata.role` lets anyone become an admin.
- **Check:** run [`sql/05-user-metadata-in-policies.sql`](sql/05-user-metadata-in-policies.sql). For each `REVIEW` function (often the `handle_new_user` signup trigger), confirm it copies only display data such as a name, never a role or plan.
- **Pass:** no `FAIL` rows; roles live in `app_metadata` or in a table users cannot write.
- **Fail:** any policy row, or a trigger that copies a role from signup metadata.

### 1.7 Users cannot edit their own role, plan or credits (SQL 11)
- **Why:** RLS controls rows, not columns. "Users can update their own profile" also lets them run `update({ role: 'admin', credits: 99999 })` on that row.
- **Check:** run [`sql/11-privilege-columns-writable.sql`](sql/11-privilege-columns-writable.sql). Then, signed in as a normal user in the browser console, try to update the column.
- **Pass:** no rows, or the update is rejected (column-level grants, a trigger, or the column lives in a table only the server writes).
- **Fail:** the update succeeds.

### 1.8 Views and materialized views do not bypass RLS (SQL 09)
- **Why:** an ordinary view runs with its owner's rights and ignores RLS on the tables beneath it; a materialized view has no RLS at all. A view over `auth.users` exposed to `anon` leaks every user's email.
- **Check:** run [`sql/09-views-bypassing-rls.sql`](sql/09-views-bypassing-rls.sql).
- **Pass:** no rows (views use `security_invoker = true`; materialized views are not readable by `anon`/`authenticated`).
- **Fail:** any row.

### 1.9 `security definer` functions are locked down (SQL 06)
- **Why:** they run as their owner and skip RLS. Any function in an exposed schema is callable at `/rest/v1/rpc/<name>`, and Postgres lets `PUBLIC` (including `anon`) execute new functions by default. Without a fixed `search_path`, a caller can influence what the function resolves.
- **Check:** run [`sql/06-security-definer-functions.sql`](sql/06-security-definer-functions.sql).
- **Pass:** no `FAIL` rows; every `REVIEW` function is meant to be called by that role and checks `auth.uid()` itself.
- **Fail:** a function without `search_path`, or one that changes or returns data for any caller.

### 1.10 Browser-role grants are deliberate, and new tables are not exposed by surprise (SQL 07, 08)
- **Why:** on many existing projects, every new table in `public` is granted to `anon` and `authenticated` the moment it is created, so a table added later without RLS is readable at once ([Securing your API](https://supabase.com/docs/guides/api/securing-your-api)).
- **Check:** run [`sql/07-browser-role-grants.sql`](sql/07-browser-role-grants.sql) and [`sql/08-default-privileges.sql`](sql/08-default-privileges.sql). In Settings > Data API, check "Automatically expose new tables" and the list of exposed schemas.
- **Pass:** no `FAIL` rows in 07; either 08 returns no rows, or you re-run 01 after every migration.
- **Fail:** grants you cannot explain; tables in exposed schemas that the front end never uses and still has privileges on.

### 1.11 Realtime does not leak what RLS hides
- **Why:** Supabase's production checklist notes that RLS does not filter Postgres Changes `DELETE` events, and replicated tables need RLS too.
- **Check:** Database > Publications: list the tables in `supabase_realtime`.
- **Pass:** only tables the app subscribes to, all with RLS; sensitive change events use Broadcast with [Realtime Authorization](https://supabase.com/docs/guides/realtime/authorization).
- **Fail:** a table with private data in the publication that the app does not need.

### 1.12 You have tested RLS as two different users
- **Why:** policies that look right can still let user A read user B's rows.
- **Check:** create two test accounts. Signed in as A, request B's record by id from the browser console (`supabase.from('orders').select().eq('id', '<B's id>')`) and try to update and delete it.
- **Pass:** empty results and zero affected rows for every attempt.
- **Fail:** any of B's data comes back or changes.

## 2. Keys and secrets

Supabase's guide: [API keys](https://supabase.com/docs/guides/api/api-keys).

### 2.1 Only the public key is in the front end
- **Why:** the `anon` key (legacy JWT) and the `sb_publishable_...` key are designed to be public; RLS limits them. The `service_role` key (legacy JWT) and `sb_secret_...` keys bypass RLS completely. Anyone who finds one in your JavaScript owns your database.
- **Check:** `scripts/check-bundle-keys.sh ./dist` on a local build and `scripts/check-bundle-keys.sh https://your-app.example` on the live site. Also search your repo: `git grep -nE 'service_role|sb_secret_'`.
- **Pass:** the script says `PASS`, and the grep only finds server-side code (Edge Functions, backend).
- **Fail:** any `FAIL` line. Rotate the key at once (Settings > API Keys), then move its use to an Edge Function.

### 2.2 No other secret keys ship to the browser
- **Why:** third-party secrets (OpenAI, Stripe secret keys, email APIs) in front-end code are public. In Vite apps (Lovable generates Vite + React), every `VITE_` variable is compiled into the bundle ([Vite env docs](https://vite.dev/guide/env-and-mode)). Lovable: "Secrets stored in frontend code are visible to users and should be considered compromised" ([best practices](https://docs.lovable.dev/tips-tricks/security-best-practices)).
- **Check:** list every `VITE_` variable and every key-shaped string in `src/`. Search the built bundle for known prefixes (`sk_live_`, `sk-`, `rk_live_`).
- **Pass:** only public identifiers (Supabase URL, publishable/anon key, Stripe publishable key, analytics ids) are in the front end; the rest live in [Lovable Secrets](https://docs.lovable.dev/features/secrets) or [Edge Function secrets](https://supabase.com/docs/guides/functions/secrets).
- **Fail:** any secret key in front-end code or a `VITE_` variable.

### 2.3 No secrets in git history
- **Why:** deleting a key from the latest commit leaves it in history, and Lovable's GitHub sync pushes every change.
- **Check:** run a secret scanner over the full history, for example `gitleaks git` or `trufflehog git file://.`; enable GitHub secret scanning on the repo.
- **Pass:** no live secrets found, or every finding has been rotated.
- **Fail:** a secret that is still valid.

### 2.4 Legacy keys have a migration plan
- **Why:** Supabase states it is deprecating the legacy `anon` and `service_role` keys in early 2027 ([API keys](https://supabase.com/docs/guides/api/api-keys)). New secret keys can be revoked one at a time; the legacy pair cannot.
- **Check:** Settings > API Keys: which key types are in use.
- **Pass:** publishable and secret keys in use, or a dated plan to switch.
- **Fail:** no one knows which keys the app and its functions use.

## 3. Auth settings

Supabase's guides: [Production security checklist](https://supabase.com/docs/guides/security/production-checklist), [Password security](https://supabase.com/docs/guides/auth/password-security), [Redirect URLs](https://supabase.com/docs/guides/auth/redirect-urls).

### 3.1 Site URL and redirect URLs point at production
- **Why:** the Site URL is the fallback for confirmation and password-reset links. Broad wildcards in the redirect allow list let a crafted link send users, and their tokens, somewhere else.
- **Check:** Authentication > URL Configuration.
- **Pass:** Site URL is your production domain (not `localhost`); production redirect entries are exact URLs; wildcards only for preview or local hosts you control.
- **Fail:** `localhost` as Site URL, or a `**` wildcard covering domains you do not own.

### 3.2 Email confirmation is on, OTP expiry is one hour or less
- **Why:** without confirmation, anyone can sign up as any email address. Supabase recommends OTP expiry of 3600 seconds or lower; it also shortens magic-link, recovery and invite links.
- **Check:** Authentication > Sign In / Providers (confirm email) and the email provider's OTP expiry.
- **Pass:** confirmation on; expiry at most 3600.
- **Fail:** confirmation off on an app where the email address grants access to anything.

### 3.3 Passwords: a real minimum and leaked-password protection
- **Why:** short and breached passwords fall to credential stuffing. Supabase can reject passwords found in known breaches (HaveIBeenPwned) on Pro plans and above, and advises against minimums under 8 characters.
- **Check:** Authentication > Sign In / Providers > Email (password settings).
- **Pass:** minimum length of at least 8 (longer is better); leaked-password protection on if your plan has it.
- **Fail:** default minimum with no other control.

### 3.4 Bots are slowed down: CAPTCHA and rate limits
- **Why:** open sign-up, sign-in and reset endpoints get scripted. Supabase recommends CAPTCHA on all three ([CAPTCHA](https://supabase.com/docs/guides/auth/auth-captcha)).
- **Check:** Authentication > Attack Protection and Authentication > Rate Limits.
- **Pass:** CAPTCHA on public sign-up and sign-in; rate limits reviewed.
- **Fail:** open sign-up with neither.

### 3.5 Custom SMTP for auth email
- **Why:** the built-in sender is for testing; Supabase's default email-sending limit is 2 emails per hour, and mail from your own domain is less likely to be filtered as spam ([custom SMTP](https://supabase.com/docs/guides/auth/auth-smtp)).
- **Check:** Authentication > Emails > SMTP Settings.
- **Pass:** your own SMTP provider, sending from your domain, with link tracking off.
- **Fail:** the built-in sender in production.

### 3.6 Unused sign-in methods are off
- **Why:** every enabled provider, anonymous sign-ins and test phone numbers are ways in.
- **Check:** Authentication > Sign In / Providers.
- **Pass:** only the providers the app offers; anonymous sign-ins off unless used; no test phone numbers.
- **Fail:** providers or test numbers nobody remembers enabling.

### 3.7 Admin and team accounts use MFA
- **Why:** one phished password on a Supabase owner or an in-app admin account exposes everything.
- **Check:** your Supabase organisation members and their MFA status (Pro and above can enforce MFA for the organisation); MFA for your app's admin users ([Auth MFA](https://supabase.com/docs/guides/auth/auth-mfa)); the same for Lovable and GitHub accounts.
- **Pass:** MFA on every account with production access; more than one owner on the Supabase organisation.
- **Fail:** a single owner, or an owner without MFA.

## 4. Storage bucket policies

Supabase's guides: [Bucket fundamentals](https://supabase.com/docs/guides/storage/buckets/fundamentals), [Storage access control](https://supabase.com/docs/guides/storage/security/access-control).

### 4.1 Private files are in private buckets (SQL 10)
- **Why:** in a public bucket, anyone with a file's URL can download it without signing in. Fine for logos and avatars; not for invoices, ID documents or exports.
- **Check:** run [`sql/10-storage-buckets.sql`](sql/10-storage-buckets.sql) and look at the `public` column.
- **Pass:** every public bucket holds only content you would put on your homepage.
- **Fail:** a public bucket with personal or customer files.

### 4.2 No policy lets everyone list, upload, change or delete every file (SQL 10)
- **Why:** policies on `storage.objects` are RLS policies. One that checks only `bucket_id = 'x'` lets every visitor (or every signed-in user) list, overwrite or delete every file in that bucket. Public buckets do not need a SELECT policy for URL downloads, and a broad one lets clients list all files.
- **Check:** the `anyone_can_*` and `any_user_can_*` columns of SQL 10.
- **Pass:** all `anyone_can_*` false; each `any_user_can_*` true is deliberate (shared team files, say); per-user files are scoped, for example `(select auth.uid())::text = (storage.foldername(name))[1]`.
- **Fail:** `result` is `FAIL`.

### 4.3 Upload limits are set
- **Why:** without a size and type limit, a user can upload a 5 GB video or an HTML file served from your domain.
- **Check:** `file_size_limit` and `allowed_mime_types` in SQL 10.
- **Pass:** both set on every bucket users upload to.
- **Fail:** null on a user-upload bucket.

## 5. Edge Functions

Supabase's guide: [Securing Edge Functions](https://supabase.com/docs/guides/functions/auth).

### 5.1 User-facing functions verify the caller
- **Why:** an Edge Function is a public URL. `verify_jwt = true` (the default) makes the platform check the JWT; turning it off leaves your code as the only check. Lovable: "server-side execution alone does not make the operation private".
- **Check:** `supabase/config.toml` for `verify_jwt = false`; in each function, where the user is identified.
- **Pass:** every function either keeps `verify_jwt` on and reads the user from the verified token, or is a webhook/cron function that checks a signature or secret key.
- **Fail:** a function with `verify_jwt = false` and no other check, or one that trusts a `user_id` sent in the request body.

### 5.2 The service-role client is filtered by the caller
- **Why:** a client created with the secret/service-role key bypasses RLS. An unfiltered query returns every user's rows.
- **Check:** search functions for the service-role or secret key and read each query that uses that client.
- **Pass:** user data is read with a client that carries the user's JWT (RLS applies), or every admin-client query filters by the verified user id.
- **Fail:** an admin-client query whose filter comes from request input.

### 5.3 Webhooks verify signatures
- **Why:** anyone can POST a fake "payment succeeded" event to your Stripe webhook URL.
- **Check:** each webhook handler.
- **Pass:** the provider's signature is verified (for Stripe, `constructEvent` with the endpoint secret) before anything changes.
- **Fail:** the body is trusted as-is.

### 5.4 Input is validated and expensive calls are limited
- **Why:** functions that call paid APIs (LLMs, SMS, email) are a cost-abuse target, and unvalidated input reaches your database and third parties.
- **Check:** each function's handling of the request body; any per-user limit on paid calls.
- **Pass:** schema validation (for example zod) on every input; per-user quotas or rate limits on paid calls.
- **Fail:** a public function that forwards arbitrary input to a paid API.

### 5.5 Secrets come from the environment, CORS is scoped where it matters
- **Why:** hard-coded keys end up in git; a wildcard CORS origin on a function that acts on cookies or sensitive data widens who can call it from a browser.
- **Check:** grep functions for key-shaped strings; read their `Access-Control-Allow-Origin`.
- **Pass:** all keys via `Deno.env.get` from [function secrets](https://supabase.com/docs/guides/functions/secrets); privileged functions allow only your app's origins.
- **Fail:** a key in source.

## 6. Backups and point-in-time recovery

Supabase's guide: [Database backups](https://supabase.com/docs/guides/platform/backups).

### 6.1 You know your backup and have restored it once
- **Why:** Pro projects get daily backups kept 7 days (Team 14, Enterprise up to 30). Free-plan backups cannot be downloaded, and Supabase recommends Free projects export their own with `supabase db dump`. A backup you have never restored is a hope.
- **Check:** Database > Backups; restore a backup into a new project, or load a `supabase db dump` into a local database, and open the app against it.
- **Pass:** a dated restore test with the time it took.
- **Fail:** no backups, or no restore ever attempted.

### 6.2 Recovery point matches what you can afford to lose
- **Why:** daily backups mean up to a day of lost orders. Point-in-time recovery (an add-on on Pro and above) narrows the worst case to about two minutes.
- **Check:** whether PITR is enabled and its retention.
- **Pass:** a written answer to "how much data can we lose?" and a setting that meets it.
- **Fail:** taking payments or customer records on daily backups without having decided that is acceptable.

### 6.3 Storage files have their own backup
- **Why:** database backups include file metadata, not the files themselves. A restore does not bring back deleted objects.
- **Check:** where copies of important Storage files live.
- **Pass:** a scheduled copy of critical buckets to separate storage, encrypted.
- **Fail:** the bucket is the only copy of customer documents.

### 6.4 The project will not pause or vanish
- **Why:** Free-plan projects with low activity over 7 days may be paused. A project owned by a single personal account is lost if that account is.
- **Check:** plan and organisation owners.
- **Pass:** a paid plan for production; the organisation owned by the business, with two owners.
- **Fail:** a production app on a paused-eligible Free project, or owned by one freelancer's personal account.

## 7. Monitoring and error tracking

### 7.1 Front-end and function errors reach a person
- **Why:** without error tracking, users find your bugs and you hear about them last.
- **Check:** whether an error tracker (Sentry or similar) is installed in the front end and Edge Functions, and who gets the alert.
- **Pass:** errors are captured with release versions and alert a named person or channel.
- **Fail:** errors only in users' browser consoles.

### 7.2 Someone looks at database, auth and function logs
- **Why:** a spike of 401s, failed sign-ins or slow queries is the first sign of abuse or an outage ([Supabase logs](https://supabase.com/docs/guides/telemetry/logs)).
- **Check:** Logs & Analytics in the dashboard; Reports for API and database load.
- **Pass:** a weekly look, or alerts, on auth failures, 5xx rates and slow queries.
- **Fail:** nobody has opened the logs since launch.

### 7.3 Uptime is checked from outside
- **Why:** you want to know the site is down before a customer emails.
- **Check:** an external uptime monitor on the app URL and one key API path.
- **Pass:** checks every few minutes with alerts to a phone.
- **Fail:** none.

### 7.4 Spend and usage have limits
- **Why:** a leaked key or a looping function can run up compute, egress or third-party API bills.
- **Check:** Supabase usage and spend cap settings; budgets or caps on paid APIs your functions call.
- **Pass:** caps or alerts on every metered service.
- **Fail:** uncapped paid APIs reachable from public functions.

### 7.5 People can report a security problem
- **Why:** researchers who find a hole need somewhere to send it.
- **Check:** `https://your-app.example/.well-known/security.txt` ([RFC 9116](https://www.rfc-editor.org/rfc/rfc9116)) or a security contact on the site.
- **Pass:** a monitored contact address.
- **Fail:** none.

## 8. Deploys and environments

### 8.1 Production data is separate from development
- **Why:** building and testing against the production database means test code, AI-generated migrations and preview links touch real customer data.
- **Check:** how many Supabase projects (or [branches](https://supabase.com/docs/guides/deployment/branching)) the app uses, and which one previews use.
- **Pass:** a separate development or staging project; production keys only in production.
- **Fail:** one project for everything once real users are on it.

### 8.2 Schema changes are in version control
- **Why:** changes made by clicking in the dashboard cannot be reviewed, repeated or rolled back.
- **Check:** whether the repo (for example via [Lovable's GitHub sync](https://docs.lovable.dev/integrations/github)) has a `supabase/migrations` folder that matches production.
- **Pass:** every schema and policy change is a migration in git.
- **Fail:** production differs from the migrations, or there are none.

### 8.3 You can roll back a bad release
- **Why:** a broken deploy on launch day needs a known way back.
- **Check:** how to restore the previous front-end version (Lovable version history, or your host's previous deployment) and how to reverse a migration.
- **Pass:** a written rollback step someone has done once.
- **Fail:** "we would ask the AI to fix it".

### 8.4 The live app is on HTTPS, your domain, and only where you meant
- **Why:** previews and internal tools published publicly leak features and data.
- **Check:** the published URL, custom domain and TLS; Lovable project visibility for internal tools ([best practices](https://docs.lovable.dev/tips-tricks/security-best-practices)).
- **Pass:** production on your domain over HTTPS; internal tools not publicly published.
- **Fail:** an internal admin tool reachable by anyone with the link.

## 9. Dependency risk

### 9.1 Known vulnerabilities are fixed or accepted
- **Why:** AI builders add packages freely; some carry known CVEs.
- **Check:** `npm audit --omit=dev` (or your package manager's equivalent), Lovable's dependency findings in the [Security view](https://docs.lovable.dev/features/security-view), and [Dependabot](https://docs.github.com/en/code-security/dependabot) alerts.
- **Pass:** no high or critical advisories in production dependencies, or each one has a written reason.
- **Fail:** critical advisories nobody has looked at.

### 9.2 Every package is real, maintained and needed
- **Why:** AI assistants sometimes suggest package names that do not exist or are look-alikes, which attackers register ("slopsquatting"). Unused packages are risk with no benefit.
- **Check:** for each direct dependency, its npm page: publisher, weekly downloads, last release, repository link.
- **Pass:** every package is the well-known one you meant, and used.
- **Fail:** an unfamiliar package you cannot account for.

### 9.3 The lockfile is committed and updates are routine
- **Why:** without a lockfile, each build can pull different code; without updates, fixes never arrive.
- **Check:** `package-lock.json`, `pnpm-lock.yaml` or `bun.lockb` in git; Dependabot or Renovate enabled.
- **Pass:** both.
- **Fail:** neither.

## 10. Data protection (POPIA and GDPR basics)

Not legal advice; it is the minimum a small team can check itself. POPIA: [Protection of Personal Information Act](https://www.gov.za/documents/protection-personal-information-act), [Information Regulator](https://inforegulator.org.za/). GDPR: [Regulation (EU) 2016/679](https://eur-lex.europa.eu/eli/reg/2016/679/oj).

### 10.1 You know what personal data you hold and where
- **Why:** you cannot protect, export or delete what you have not listed.
- **Check:** a one-page data map: each table and bucket with personal data, why you hold it, who can see it, which region the Supabase project is in, and which processors (hosting, email, analytics, AI APIs) receive it.
- **Pass:** the map exists and matches the schema.
- **Fail:** no one can say which tables hold personal data.

### 10.2 Processors are covered by agreements
- **Why:** GDPR Article 28 and POPIA (sections 20 and 21) require contracts with those who process personal data for you.
- **Check:** a data processing agreement with each processor (Supabase publishes one: [supabase.com/legal/dpa](https://supabase.com/legal/dpa)); cross-border transfer basis if data leaves South Africa or the EU.
- **Pass:** an agreement on file for each processor in the data map.
- **Fail:** personal data sent to services with no agreement.

### 10.3 Users can see, export and delete their data
- **Why:** both laws give people rights of access and deletion. Deleting an `auth.users` row does not delete rows in your tables or files in Storage unless you built that.
- **Check:** delete a test user and look for their rows (foreign keys with `on delete cascade`, or a deletion function) and their files.
- **Pass:** a working deletion path, including Storage, and a way to export a user's data.
- **Fail:** orphaned personal data after deletion.

### 10.4 A privacy notice says what the app actually does
- **Why:** the notice must match reality, including analytics and AI features that send user content to third parties.
- **Check:** compare the notice with the data map.
- **Pass:** every processor and purpose in the map is in the notice.
- **Fail:** no notice, or one copied from a template that does not match.

### 10.5 You have a breach plan and the POPIA registration
- **Why:** POPIA section 22 requires notifying the Information Regulator and affected people as soon as reasonably possible after a compromise; GDPR Article 33 sets 72 hours for notifying the supervisory authority where it applies. POPIA also requires an Information Officer, registered with the Information Regulator.
- **Check:** who decides, who notifies, and how; Information Officer registration if you process South Africans' personal information.
- **Pass:** a short written plan with names, and registration done where it applies.
- **Fail:** none.

### 10.6 You keep only what you need, for as long as you need it
- **Why:** data you do not hold cannot leak. Both laws require minimisation and limited retention.
- **Check:** for each personal-data table, whether every column is used, and how long rows are kept.
- **Pass:** a retention rule per table, enforced (a scheduled cleanup job, for example).
- **Fail:** "we keep everything forever".

---

## References

- CVE-2025-48757: [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-48757), [CVE.org](https://www.cve.org/CVERecord?id=CVE-2025-48757), [researcher write-up](https://mattpalmer.io/posts/CVE-2025-48757/), [researcher's follow-up statement](https://mattpalmer.io/posts/statement-on-CVE-2025-48757/)
- Supabase: [Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security), [Securing your API](https://supabase.com/docs/guides/api/securing-your-api), [API keys](https://supabase.com/docs/guides/api/api-keys), [Production security checklist](https://supabase.com/docs/guides/security/production-checklist), [Production checklist](https://supabase.com/docs/guides/deployment/going-into-prod), [Security Advisor and database lints](https://supabase.com/docs/guides/database/database-advisors) ([lint source: supabase/splinter](https://github.com/supabase/splinter))
- Lovable: [Security overview](https://docs.lovable.dev/features/security), [Security best practices](https://docs.lovable.dev/tips-tricks/security-best-practices), [Security view](https://docs.lovable.dev/features/security-view), [Database access](https://docs.lovable.dev/features/database-access), [Secrets](https://docs.lovable.dev/features/secrets), [Lovable Cloud](https://docs.lovable.dev/features/cloud), [Supabase integration](https://docs.lovable.dev/integrations/supabase)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)

Links were checked in December 2026, and dashboard paths follow Supabase's and Lovable's docs at that date. Both change quickly; if a path has moved, the item still applies. Corrections are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE). Copyright (c) 2026 Xethos.

---

Need a second pair of eyes? Xethos runs production-readiness reviews: https://xethos.co
