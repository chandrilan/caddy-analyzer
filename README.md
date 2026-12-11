# Caddy Analyzer

A Rust application for analyzing Caddy JSON logs and rotated `.log.gz` archives. It combines a terminal dashboard, a script-friendly CLI, forensic heuristics, live following, and offline HTML/CSV/JSONL exports.

## v1.0 · Zielbild

Caddy Analyzer is an operator-focused tool for investigating Caddy traffic and service behavior. The interactive Log Explorer opens the last 24 hours by default, combines all services or narrows to one, includes entries with and without HTTP requests, keeps successful and noisy access events visible, supports search and error filtering, and can follow current log files live. Select an entry to inspect its original JSON line. The viewer bounds its memory use and reports when older rows fall outside its buffer.

## Log Explorer

Run `caddy-analyze --logs` or select **Log-Explorer** in the cockpit. The default is the last 24 hours; choose all services or one service, then select 1 hour, 24 hours, 7 days, 30 days, or the full available history.

- `↑` / `↓`: move through entries; `PgUp` / `PgDn`: move by a page.
- `/`: search method, path, IP, user, user agent, status, logger, or message.
- `e`: show HTTP errors and warning/error-level operational events.
- `Enter`: inspect the complete original JSON line; the detail view is independently scrollable.
- `l`: start or pause live following of current log files.
- `q`: return to the service/period selection.

The viewer retains up to 20,000 recent entries and up to 32 MiB of original JSON lines in memory. If the raw-detail budget fills, older rows remain visible but their original JSON detail may be discarded. If the row buffer fills, the interface reports how many older entries are outside the buffer. Malformed JSON and non-request operational events are counted separately.

## Highlights

- Reads Caddy JSON access logs and operational events, plus gzip streams including concatenated gzip members. JSON parsing rejects malformed JSON and trailing data. JSON and DEFLATE handling use maintained ecosystem libraries.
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

## Quick start

Start the interactive cockpit:

```sh
./target/release/caddy-analyze
```

Analyze the last seven days:

```sh
caddy-analyze --mode 3 --since 7d
```

Open the interactive 24-hour Log Explorer (all services or one service, search, scroll, full JSON details, live follow):

```sh
caddy-analyze --logs
```

Show recent errors in non-interactive mode:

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

The executable entry point is `src/main.rs`. Independent subsystems live under `src/`:

- `src/json.rs` — strict JSON parsing through `serde_json`, adapted to the analyzer's compact value model.
- `src/time.rs` — UTC timestamp parsing, conversion, and formatting.
- `src/files.rs` — owner-only and atomic writes for sensitive reports and local state.
- `src/gzip.rs` — streaming, checksum-validating multi-member gzip decoder through `flate2`.
- `src/terminal.rs` — terminal input, rendering primitives, and reusable interactive widgets.

`src/main.rs` composes the application pipeline, Caddy record model, aggregation, forensic analysis, exports, CLI, and screens. JSON, gzip, time, and terminal primitives are isolated behind small module interfaces. The remaining analysis pipeline is intentionally kept cohesive until its data contracts can be extracted without creating unnecessary indirection.

## Releases

Pushing a version tag (for example, `v1.0.0`) builds release binaries for Linux and macOS and publishes compressed archives with SHA-256 checksums in GitHub Releases.

```sh
git tag v1.0.0
git push origin v1.0.0
```

## Privacy and operational safety

Log data can contain client IP addresses, request paths, usernames, hostnames, and user-agent strings. Treat input logs and generated exports as sensitive operational data.

- Generated CSV, JSONL, HTML, threat-database, blocklist, and self-test report files are written with owner-only permissions where supported.
- Threat databases and exports should still be stored on encrypted or otherwise access-controlled storage.
- Review every generated blocklist before applying it to a firewall. Heuristic scores can include legitimate clients.
- Do not commit real production logs, reports, threat databases, or blocklists to this repository.
- The self-test report is designed to omit request-level identifiers, but inspect it before sharing.

See [SECURITY.md](SECURITY.md) for reporting and handling guidance.

## License

Caddy Analyzer is distributed under **GNU GPL v3.0 only**. See [LICENSE](LICENSE) for the complete terms. The software is provided without warranty.

## Development

```sh
cargo test --locked
cargo build --locked --release
```

CI builds and tests on the declared minimum Rust version (1.85) and current stable Rust, on Linux and macOS. See [CONTRIBUTING.md](CONTRIBUTING.md) for the change workflow.
