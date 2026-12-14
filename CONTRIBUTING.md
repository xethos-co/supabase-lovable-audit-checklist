# Contributing

Corrections and additions are welcome, especially when Supabase or Lovable change a default, a setting or a dashboard path.

- **Open an issue** for a wrong fact, a dead link or a check that gives a false result. Include the Postgres version (`select version();`) for query problems.
- **Pull requests** should keep the format: every checklist item has *Why*, *Check*, *Pass* and *Fail*, and every claim about Supabase or Lovable links to their docs.
- **SQL must stay read-only.** Queries in `sql/` may only `SELECT`. No `create`, `alter`, `insert`, `update`, `delete`, `grant`, `revoke` or functions with side effects, not even as a "fix" at the end. Put fixes in comments.
- **Test queries** before submitting: run them in a read-only transaction (`begin transaction read only; ... rollback;`) on a project that has the problem and one that does not.
- **Scripts** must run on macOS's bash 3.2 and on Linux, and pass `shellcheck`.
- No marketing copy, no statistics without a source.

By contributing you agree that your contribution is licensed under the MIT License of this repository.

To report a security problem in this repository itself, open an issue without exploit details and ask for a contact.
