# Caddy Log Analyzer

A Rust application for analyzing Caddy JSON access logs and rotated `.log.gz` archives. It combines a terminal dashboard, a script-friendly CLI, forensic heuristics, live following, and offline HTML/CSV/JSONL exports.

## Highlights

- Reads strict UTF-8 JSON logs and gzip streams, including concatenated gzip members. JSON and DEFLATE handling use maintained ecosystem libraries.
- Processes log sources concurrently and merges records by timestamp.
- Interactive terminal cockpit plus non-interactive CLI modes.
- Filters by time, service, status, path, user, IP, and user agent.
- Tracks suspicious IP activity across runs and can generate a firewall blocklist.
- Produces offline HTML reports and CSV/JSON Lines exports.
- Includes parser, decompressor, filtering, terminal, and forensic regression tests.
- Uses established Rust crates where they improve correctness and maintainability; dependencies are kept deliberate and audited.

## Requirements

- Linux/Unix (terminal handling and file metadata use Unix APIs).
- Rust 1.85 or newer.

## Build and test

```sh
cargo build --locked --release
cargo test --locked
```

The executable is `target/release/caddy-analyze`. Use `caddy-analyze --version` to print its version and `caddy-analyze --help` for all options.

For a standalone build without Cargo:

```sh
rustc -O --edition 2021 -o caddy-analyze caddy-analyzer.rs
```

## Quick start

Start the interactive cockpit:

```sh
./target/release/caddy-analyze
```

Analyze the last seven days:

```sh
caddy-analyze --mode 3 --since 7d
```

Show recent errors:

```sh
caddy-analyze --mode 4 --status err --since 24h
```

Follow logs live:

```sh
caddy-analyze --follow
```

Use a custom log directory:

```sh
CADDY_LOG_DIRS=/var/log/caddy caddy-analyze --mode 3
```

Generate an offline report and machine-readable exports:

```sh
caddy-analyze --mode 3 --since 7d --html report.html \
  --export-csv requests.csv --export-json requests.jsonl
```

Run the built-in self-test against the configured log directories:

```sh
caddy-analyze --selftest
```

Run `caddy-analyze --help` for the complete option reference.

## Configuration

| Setting | Purpose |
| --- | --- |
| `CADDY_LOG_DIRS` | Colon-separated list of log directories. |
| `CADDY_ALL_ENTRIES` | Include non-access entries when set to a non-empty value. |
| `CADDY_THREAT_DB` | Optional persistent IP-reputation database. |
| `NO_COLOR` | Disable ANSI colors when set. |
| `FORCE_COLOR` | Force ANSI colors when set (unless `NO_COLOR` is set). |
| `COLUMNS` | Terminal width fallback. |

Default log directories: `/opt/docker/caddy/log:/opt/docker/caddy/not-cs-log`.

## Source layout

The executable entry point remains `caddy-analyzer.rs` to preserve the direct-`rustc` build. Independent, reusable subsystems live under `src/`:

- `src/json.rs` — bounded JSON parser and JSON value representation.
- `src/time.rs` — UTC timestamp parsing, conversion, and formatting.
- `src/gzip.rs` — streaming gzip/DEFLATE decoder with CRC32 and concatenated-member support.
- `src/terminal.rs` — terminal input, rendering primitives, and reusable interactive widgets.

The main file owns the application pipeline, Caddy record model, aggregation, forensic analysis, exports, CLI, and screen composition. Parsing, time handling, compression, and terminal mechanics now have separate module boundaries. The remaining pipeline is intentionally kept together until its data interfaces can be separated and tested independently; splitting tightly coupled internals mechanically would make the program harder to maintain rather than easier.

## Privacy and operational safety

Log data can contain client IP addresses, request paths, usernames, hostnames, and user-agent strings. Treat input logs and generated exports as sensitive operational data.

- Generated CSV, JSONL, HTML, threat-database, blocklist, and self-test report files are written with owner-only permissions where supported.
- Threat databases and exports should still be stored on encrypted or otherwise access-controlled storage.
- Review every generated blocklist before applying it to a firewall. Heuristic scores can include legitimate clients.
- Do not commit real production logs, reports, threat databases, or blocklists to this repository.
- The self-test report is designed to omit request-level identifiers, but inspect it before sharing.

See [SECURITY.md](SECURITY.md) for reporting and handling guidance.

## Development

```sh
cargo test --locked
cargo build --locked --release
```

CI builds and tests on the declared minimum Rust version (1.70) and current stable Rust. See [CONTRIBUTING.md](CONTRIBUTING.md) for the change workflow.
