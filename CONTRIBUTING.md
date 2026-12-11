# Contributing

## Development environment

- Linux/Unix
- Rust 1.70 or newer
- No third-party Rust dependencies

## Validate changes

Run the same checks as CI:

```sh
cargo build --locked --release
cargo test --locked
```

Add regression tests for parser, decoder, filtering, aggregation, forensic, or terminal behavior changes.

## Design guidelines

- Keep the runtime dependency-free unless a dependency has a clear, documented benefit.
- Keep parsing bounded and fail closed on malformed input.
- Do not log raw request data in diagnostics or self-test output.
- Treat IP addresses, paths, usernames, and user-agent values as sensitive.
- Keep CLI behavior and the direct `rustc` build working.
- Prefer small, isolated modules with explicit interfaces over moving tightly coupled code mechanically.

## Change workflow

Changes are committed directly to `main` for this repository. Keep commits focused and run the test suite before committing.
