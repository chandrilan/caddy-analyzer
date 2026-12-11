# Changelog

## 1.0.0

- Introduces a dedicated interactive Log Explorer, defaulting to the last 24 hours.
- Supports all services or a single service, multiple time windows, chronological scrolling, search, HTTP/log-level error filtering, full JSON detail inspection, and live following.
- Includes Caddy operational JSON events that do not contain an HTTP request, rather than silently dropping them from the explorer.
- Reports malformed JSON and non-request event counts; keeps successful responses, HTTP 207, and rclone entries visible by default.
- Bounds worker queues, retained rows, and raw-detail memory to keep multi-service investigations predictable.
- Uses maintained `serde_json` and `flate2` crates for JSON and gzip handling.
- Adds Rust 1.85 MSRV checks, Linux/macOS build-test-Clippy CI, RustSec dependency auditing, and Linux/macOS release packaging with SHA-256 checksums.
- Sets the package version to 1.0.0 and licenses the project under GNU GPL-3.0-only.
