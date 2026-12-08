# Database inspection

When an application under debug talks to a database, the schema, its
relationships, and the table health stats are often the fastest route to an
explanation — a missing index behind a slow screen, dead-tuple bloat behind
growing latency, a foreign key that explains a cascade of deletes. `spectra
db` connects directly with credentials you already have and reads that
picture without disturbing the running workload.

PostgreSQL is supported via [pgx](https://github.com/jackc/pgx),
MySQL/MariaDB via [go-sql-driver](https://github.com/go-sql-driver/mysql),
SQLite via [modernc.org/sqlite](https://gitlab.com/cznic/sqlite) —
spectra's own storage driver, so SQLite support adds no dependency — and
MongoDB via the
[official driver](https://github.com/mongodb/mongo-go-driver), and
Redis/Valkey via [go-redis](https://github.com/redis/go-redis). All five
sit behind the same engine-neutral report types in `internal/dbinspect`.
The engine is inferred from the DSN: `postgres://` / `postgresql://` URLs
and libpq keyword form select postgres, `mysql://` URLs and
go-sql-driver's `user:pass@tcp(host:port)/db` form select mysql,
`sqlite://` URLs, `file:` URIs, or a bare path ending in `.db` /
`.sqlite` / `.sqlite3` select sqlite, `mongodb://` / `mongodb+srv://`
URIs select mongodb, and `redis://` / `rediss://` URLs select redis.

`mongodb+srv://` finds its seeds with a DNS SRV query for `_mongodb._tcp.<host>` and reads
`authSource` / `replicaSet` from the host's single TXT record (URI options win); TLS is on unless
the URI says otherwise. The queries go to the nameservers in `/etc/resolv.conf`.

MySQL DSN parameters: `tls`, `allowCleartextPasswords` and `allowNativePasswords` act as in
go-sql-driver. `charset`, `collation`, `time_zone` and `sql_mode` are sent as quoted session
`SET`s after the session is forced read-only. A parameter that could weaken the read-only session
(`transaction_read_only`, `tx_read_only`, anything with `read_only`, `transaction_*`, `autocommit`)
fails the connection. Any other unknown parameter is ignored with a warning on stderr.

## Non-disruptive by construction

Every inspection opens one short-lived connection with a session forced
read-only and bounded, so no query — even a mistaken one — can write or
stall the server.

PostgreSQL sessions set at startup:

| Parameter | Value | Effect |
|---|---|---|
| `default_transaction_read_only` | `on` | every transaction is read-only |
| `statement_timeout` | 5s | no query can run away |
| `lock_timeout` | 2s | never queues behind DDL or long writers |
| `idle_in_transaction_session_timeout` | 5s | can't pin vacuum horizon |
| `application_name` | `spectra-dbinspect` | identifiable in `pg_stat_activity` |

One 10 s deadline bounds a whole inspection — the connect and every query
after it share it, rather than each step getting its own.

PostgreSQL TLS follows libpq's `sslmode` (the DSN key, or `PGSSLMODE`):
`disable`, `allow`/`prefer` (the default; TLS when the server offers it,
unverified), `require` (encrypted, certificate not checked), `verify-ca`
(chain checked, host name not) and `verify-full` (both). `sslrootcert`
(or `PGSSLROOTCERT`) names the CA file; with it `require` checks the chain
like `verify-ca`, and `sslrootcert=system` is `verify-full` on the OS trust
store. `sslsni=0` turns off server-name indication. Client certificates
(`sslcert`/`sslkey`) are not supported and are refused.

MySQL/MariaDB sessions run `SET SESSION TRANSACTION READ ONLY` immediately
after connecting — if the server refuses, spectra refuses to inspect it —
then bound waits best-effort (`max_execution_time` on MySQL,
`max_statement_time` on MariaDB, `innodb_lock_wait_timeout` on both). The
connection pool is capped at one connection so those session settings
govern every query.

SQLite files open with `mode=ro` (refuses writes at the file layer), the
`query_only` pragma (refuses them at the statement layer), and a 2s busy
timeout so inspection fails fast rather than holding locks against the
application that owns the file.

MongoDB has no session read-only mode, so the guarantee is by
construction: spectra only ever issues read commands (`buildInfo`,
`listDatabases`, `dbStats`, `serverStatus`, `listCollections`,
`listIndexes`, `collStats`, bounded `find`). Reads prefer secondaries so
inspection stays off the primary, timeouts are short, the pool is one
connection, and the session is identifiable by `appName`.

Redis/Valkey likewise: only read commands are issued — `INFO`,
`CONFIG GET`, incremental `SCAN` (never `KEYS`, which blocks the server),
`TYPE`, `TTL`, and bounded per-type value reads (never `SMEMBERS` or
`HGETALL`, which are unbounded on large keys). Timeouts are short, the
pool is one connection, and the client is identifiable by name in
`CLIENT LIST`.

Structural reads use only the engine's catalog (`pg_catalog` and
`pg_stat_*` on postgres, `information_schema` on mysql, `sqlite_schema`
and pragma functions on sqlite, the `list*`/`*Stats` commands on
mongodb). Row counts are estimates (`reltuples`/`n_live_tup`,
`table_rows`, `sqlite_stat1`, `collStats.count`) — spectra never issues
`COUNT(*)` or any other full scan. Every caller-supplied filter is a bind
parameter; the one place an identifier is interpolated (row sampling on
the SQL engines) resolves the name through the catalog first
(`to_regclass` against `pg_class`, `information_schema.TABLES`, or
`sqlite_schema`) and quote-escapes the catalog's own spelling.

## Discovering that an app uses a database

`spectra db discover` combines three signals:

- **Live sockets** — active connections whose remote port is a well-known
  database port (5432/5433/6432 postgres, 3306/3307 mysql,
  27017–27019 mongodb, 6379/6380 redis), from the same `lsof` collector
  that backs `spectra network connections`, with PID and command
  attribution.
- **Connection env vars** — a fixed allowlist (`DATABASE_URL`,
  `POSTGRES_URL`, `PGHOST`, `PGUSER`, `PGPASSWORD`, ...), never the full
  environment. Passwords and URL credentials are redacted before they reach
  output or logs, including `password=` in libpq keyword form (bare or
  single-quoted) and the password of go-sql-driver's native MySQL DSN
  (`user:password@tcp(host:3306)/db`, split the way the driver does, so the
  password may hold `@`, `:` or `/`). A DSN is not classified as one form:
  the URL userinfo and secret query keys, every `password=` pair, and the
  native split each run when their pattern appears. A `jdbc:` prefix is
  peeled and the rest redacted as its own DSN, including the `;key=value`
  properties some JDBC URLs carry. A URL's userinfo runs to the last `@`
  before the first `/`, with `#` and `?` as ordinary characters as in libpq
  (which stops at the first `@`; the last one masks at least as much), so a
  password holding `#` or `?` is masked. A DSN whose credentials cannot be bounded (a native DSN that
  names a driver network with `@tcp(`/`@unix(`, a user name holding `#` or
  `?`, a `mysql://a?x=b@tcp(db)/o` whose password starts with `//`, a
  `;` property list holding `@`) is shown as `[redacted]` whole. A final
  safety net percent-decodes and lowercases the result and redacts the whole
  DSN when it still holds `password`, `passwd`, `pwd`, `secret` or `token`
  anywhere not followed by `=[redacted]` or `:[redacted]`, or any `@` not
  right behind `[redacted]`. It favours safety over diagnostics, so a
  user-only URL (`postgres://app@db/orders`), `host=db user=a@b.c` or a host
  named `token-db` is hidden whole. The same net covers env values that are
  not a recognised DSN form (`scott/s3cret@h:1521/svc`). In a URL query a
  `;` after a secret value fails closed, since pgx and libpq read it as part
  of the value. Parse
  errors name the redacted DSN with a fixed reason (`invalid DSN`,
  `invalid URL`) rather than the driver's text, which can quote the whole
  DSN or leave part of a password unmasked.
- **Open SQLite files** — regular-file handles whose path ends in a
  database suffix (`.db`, `.sqlite`, `.sqlite3`), from one host-wide
  `lsof` pass, with WAL/SHM/journal sidecars folded into their database
  path and PID+command attribution.

## CLI

```bash
spectra db discover
spectra db overview
spectra db schema --schema public
spectra db relations
spectra db stats
spectra db sample --limit 20 billing.invoices
```

Connection strings resolve from `--dsn`, then `SPECTRA_DB_DSN`, then
`DATABASE_URL`, then the standard libpq `PG*` env vars. Both URL and
keyword DSN forms work. Every subcommand takes `--json`.

On mongodb the relational vocabulary maps naturally: databases play the
role of schemas and collections of tables. Collections have no fixed
columns, so `schema` reports each collection's kind and index
specifications, and `relations` is honestly empty — MongoDB has no
foreign keys, and application-level references are not discoverable from
the catalog.

MongoDB TLS follows mongo-go-driver v2.10.1: `tls=true` verifies the server against the
system roots, or against `tlsCAFile` for a private CA, and `tlsCertificateKeyFile` supplies a
client certificate. `tlsAllowInvalidCertificates` and `sslAllowInvalidCertificates` are not
recognised and do not turn off verification; trust a self-signed server through `tlsCAFile`.
Only `tlsInsecure` or `sslInsecure` skips verification.

On redis, logical databases (db0..db15) play the role of schemas and
generalized key patterns of tables: `schema` runs a bounded `SCAN` sample
(up to 1000 keys) and buckets keys into templates like `session:*` with
the observed type and in-sample count. `relations` is honestly empty, and
`sample` takes a key or `MATCH` pattern instead of a table name,
returning key/type/TTL/bounded-value rows.

- `overview` — server version, database size, connection usage, and table
  counts per schema.
- `schema` — every user relation with columns (type, nullability, default,
  primary key) and indexes; on mongodb, collections with their index
  specifications.
- `relations` — foreign keys with column lists and delete/update actions,
  for reconstructing the data model.
- `stats` — per-table health, largest tables first. On postgres this is
  `pg_stat_user_tables`: sequential vs index scans, live/dead row
  estimates, total size, last (auto)vacuum and analyze. On mysql it is
  `information_schema.TABLES` row and size estimates — scan counters need
  `performance_schema` and are left zero. On sqlite, row estimates come
  from `sqlite_stat1` (present after `ANALYZE`) and sizes from the
  `dbstat` virtual table when the build ships it. On redis, the per-db
  keyspace counters from `INFO`.
- `sample` — up to N rows (default 10, capped at 500) from one table.

## Row data is sensitive

Schema and stats are structural. Row samples are not: they can contain
customer PII and secrets. `sample` is therefore treated like a heap dump —
it is recorded in the artifact manifest at `very-high` sensitivity, and the
MCP operations refuse it without
`{"confirm_sensitive": true}`, subject to the same
[artifact policy](../operations/artifacts.md) as `jvm.heap_dump`.

## MCP

The local MCP server exposes the same operations on the `db` tool
(`operation: discover | overview | schema | relations | stats | sample`),
so a local agent can go from "this process holds a socket to 10.0.0.5:5432"
to a schema map in two calls.

## See also

- [Live data sources](live-data-sources.md) — where database inspection
  sits among the other collectors.
- [Network endpoints](network-endpoints.md) — the socket attribution that
  feeds discovery.
- [Artifacts](../operations/artifacts.md) — sensitivity policy that gates
  row sampling.
