# Caddy Log Analyzer

A dependency-free Rust tool for analyzing Caddy JSON access logs, including rotated `.log.gz` archives.

## Requirements

- Linux/Unix (the program uses Unix file metadata APIs)
- Rust 1.70 or newer (only the standard library is used)

## Build

```sh
cargo build --release
```

The executable is created at `target/release/caddy-analyze`.

You can also compile the single source file directly:

```sh
rustc -O --edition 2021 -o caddy-analyze caddy-analyzer.rs
```

## Usage

Run without arguments in a terminal to open the interactive interface:

```sh
./target/release/caddy-analyze
```

For the complete CLI reference, run `caddy-analyze --help`.

Examples:

```sh
# Dashboard for the last seven days
caddy-analyze --mode 3 --since 7d

# Show recent errors
caddy-analyze --mode 4 --status err --since 24h

# Follow logs live
caddy-analyze --follow

# Read logs from custom directories
CADDY_LOG_DIRS=/var/log/caddy caddy-analyze --mode 3

# Run the built-in parser/decoder self-test
caddy-analyze --selftest
```

## Configuration

- `CADDY_LOG_DIRS`: colon-separated log directories.
- `CADDY_ALL_ENTRIES`: include non-access log entries.
- `CADDY_THREAT_DB`: optional path to the persistent threat database.
- `NO_COLOR` / `FORCE_COLOR`: control ANSI color output.

See `--help` for all filters, export formats, security options, and modes.

## Tests

```sh
cargo test
```

The project intentionally has no third-party crate dependencies.
