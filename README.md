# rls-migration-check

Replay a folder of Postgres migrations and flag public tables left without row level security, always-true write policies, and risky grants.

[![Checks](https://github.com/bde-labs/rls-migration-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/rls-migration-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

```sh
# Run once without installing
uvx --from git+https://github.com/bde-labs/rls-migration-check rls-migration-check DIR

# Or install the command
pipx install git+https://github.com/bde-labs/rls-migration-check

# Or run from a clone
git clone https://github.com/bde-labs/rls-migration-check.git && cd rls-migration-check
python3 -B -m rls_migration_check samples/clean
bash check    # unit tests plus the sample runs
```

A clean sample (exit 0):

```console
$ python3 -B -m rls_migration_check samples/clean
summary: 0 findings
```

A sample with findings (exit 1):

```console
$ python3 -B -m rls_migration_check samples/rls-off
rls-off 001_init.sql:1 notes
summary: 1 findings
```

## Details

Offline stdlib Python 3.9 tool. Point it at a folder of public-schema SQL
migrations. It replays understood statements in filename order and reports
five last-state-wins checks:

- `rls-off` — a tracked `public` table does not have row level security enabled
- `policy-true` — a write policy (`INSERT`/`UPDATE`/`DELETE`/`ALL`) on a
  tracked table has `USING` or `WITH CHECK` that normalizes to `true`,
  `1=1`, or `'a'='a'`. An omitted `USING` or `WITH CHECK` is not
  `true`: PostgreSQL adds no condition for it, so a policy with no
  clause for a command allows nothing. An omitted `WITH CHECK` reuses
  `USING`, so a true `USING` is reported for new rows too.
- `no-search-path` — a `SECURITY DEFINER` function has no pinned `search_path`
- `still-callable` — a `SECURITY DEFINER` function is still executable by
  `PUBLIC`, `anon`, or `authenticated`
- `anon-write-grant` — `anon` or `PUBLIC` still has `INSERT`, `UPDATE`,
  `DELETE`, `TRUNCATE`, or `ALL` on a tracked table

## Usage

```bash
python3 -B -m rls_migration_check <migrations-dir>
# or
bash check
```

`bash check` runs the unit tests, then the CLI on `samples/clean` (exit 0),
`samples/rls-off` (exit 1) and `samples/empty` (exit 2).

Exit `0` when the folder is clean, `1` when there is at least one finding,
`2` on usage or input errors (`error:` on stderr, empty stdout).

Each finding is one line:

```
<check-id> <file>:<line> <object>
```

followed by `summary: <n> findings`. Table objects are the table name.
Function objects are `name()` or `name(normalized-args)`.

## Limits

This reads committed `.sql` text only. It never connects to a database.
Changes made in a dashboard and never committed are invisible. A clean result does not prove the live project is safe. Supabase advisors
(`supabase db advisors`) check the live catalog, not these files.
Statements the tool does not understand are ignored. Only schema `public`
is in scope. `ALTER DEFAULT PRIVILEGES` is not modelled.
`auth.role() = 'authenticated'` and self-escalation policies are out of
scope (they need intent the SQL cannot show). Nested folders and
symlinked `.sql` files are not read. This is not a first (GuardLayer's
scanner and splinter exist) and copies no code from them.

The tool reads only non-recursive regular files named *.sql in the given
directory. Each file must be valid UTF-8 and at most 1 MiB.

Supported statements (others are ignored):

- `CREATE [UNLOGGED] TABLE` / `DROP TABLE [IF EXISTS] [ONLY] name [CASCADE | RESTRICT]` (single `public` table, column list form). A `DROP TABLE` with a list or other trailing text is ignored, so the table stays tracked.
- `ALTER TABLE ... ENABLE/DISABLE ROW LEVEL SECURITY`
- `CREATE/ALTER/DROP POLICY`, including `ALTER POLICY ... RENAME TO ...`
- `GRANT/REVOKE` of write or `ALL` privileges on a single table, or
  `ON ALL TABLES IN SCHEMA public`, to/from `PUBLIC` or `anon`
- `GRANT/REVOKE` of `EXECUTE` or `ALL` on one or more functions to/from
  `PUBLIC`, `anon`, or `authenticated`
- `CREATE/DROP/ALTER FUNCTION` for `SECURITY DEFINER` functions, including
  `ALTER FUNCTION ... SET search_path` and lists of `DROP FUNCTION` targets

`CREATE TABLE AS`, `INHERITS`, partitions (`PARTITION BY` and `PARTITION OF`), other schemas, role lists that
are not the tracked roles, and multi-table `GRANT`/`DROP` lists are
ignored. `GRANT ... ON ALL TABLES` applies only to tables already created,
not to tables created later.

A `DROP FUNCTION`, `ALTER FUNCTION`, or `REVOKE` on a function that omits
the argument list applies to every overload of that name. After
`CREATE FUNCTION`, `PUBLIC` has the default execute grant. Revoking that
grant removes inherited access; separately granted roles retain access.
Function identity is the lowercase name
plus the identity argument types with whitespace collapsed (no type parser):
argument names, `IN`/`INOUT`/`VARIADIC` modes, defaults, and `OUT` arguments
are dropped, so `f(x integer DEFAULT 1)` matches `f(integer)`. Type aliases
are not resolved, so `f(int)` and `f(integer)` are different signatures.
If a function was referenced without a signature and later statements name a
specific overload, the tool reports `ambiguous-function`. It cannot determine
whether the statements refer to the same overload without a database catalog.

## Contributing

Bug reports and false-positive or false-negative cases are welcome. Open an issue at https://github.com/bde-labs/rls-migration-check/issues. For questions and ideas, use https://github.com/bde-labs/rls-migration-check/discussions. Please use synthetic samples only.
