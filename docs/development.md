# Development

## Toolchain

- Rust Edition 2021.
- Minimum Supported Rust Version (MSRV): **1.85**.
- Cargo mit dem eingecheckten `Cargo.lock`.
- Linux/Unix als primäre Laufzeitumgebung; CI kompiliert und testet zusätzlich auf macOS.

## Reproduzierbarer lokaler Ablauf

```sh
cargo fmt --all -- --check
cargo build --locked --release
cargo test --locked --all-targets
cargo clippy --locked --all-targets --all-features -- -D warnings
```

Für die MSRV-Prüfung:

```sh
rustup toolchain install 1.85.0
cargo +1.85.0 build --locked --release
cargo +1.85.0 test --locked --all-targets
```

## CI-Pipeline

### Rust CI (`.github/workflows/ci.yml`)

- Läuft bei Push auf `main`, Pull Requests und manuellem Start.
- Linux und macOS: rustfmt-Check, Release-Build, Tests für alle Targets und Clippy mit `-D warnings`.
- Separater Build- und Testjob mit Rust 1.85.0.
- Berechtigungen sind auf `contents: read` begrenzt.

### Dependency Audit (`.github/workflows/audit.yml`)

- Läuft bei Push, Pull Request, manuell und wöchentlich.
- Führt `cargo audit --deny warnings` gegen die gesperrten Abhängigkeiten aus.

### Release (`.github/workflows/release.yml`)

- Wird durch Tags nach Muster `v*` ausgelöst.
- Baut Linux- und macOS-Binaries im Release-Modus.
- Packt Binary, `LICENSE` und `README.md` als tar.gz und erzeugt SHA-256-Prüfsummen.
- Veröffentlicht die Artefakte als GitHub Release.

Beispiel für einen Release-Tag:

```sh
git tag v1.0.1
git push origin v1.0.1
```

Vor dem Tag muss die Paketversion in `Cargo.toml` passend erhöht und `Cargo.lock` aktualisiert sein.

## Architektur- und Stilregeln

1. Standardformate mit gepflegten Bibliotheken parsen; keine selbstgeschriebenen JSON- oder DEFLATE-Parser hinzufügen.
2. Eingaben begrenzen und bei ungültigem Input geschlossen fehlschlagen.
3. Log-Inhalte nicht in Diagnosemeldungen, Panics oder CI-Logs ausgeben.
4. IPs, Pfade, Usernamen und User-Agents als sensible Daten behandeln.
5. Parser-, Decoder-, Filter-, Aggregations-, Forensik- und UI-Änderungen mit Regressionstests absichern.
6. CLI-Verhalten und `cargo build --locked` erhalten.
7. Module entlang stabiler Schnittstellen extrahieren, nicht mechanisch anhand der Zeilenzahl.

## Teststrategie

Die Tests in `src/main.rs` und `src/json.rs` decken u. a. ab:

- CLI-Modus und Eingabevalidierung.
- Nicht-Request-Caddy-Ereignisse im Explorer.
- Suche, Fehlerfilter und Detailansicht.
- JSON-Grammatik, UTF-8, zusätzliche Daten und Tiefenbegrenzung.
- UTC-Datumsarithmetik und ISO-Zeitstempel.
- gzip-Varianten, große Daten und verkettete gzip-Member.
- Terminal-Key-Parsing, ANSI-Breiten und Steuerzeichen-Sanitizing.
- CSV-/HTML-Escaping und private/atomare Dateien.
- sensible Content-Type-Erfassung, Forensik und Anomalie-Scores.

Neue Tests möglichst deterministisch, lokal und ohne echte Produktionslogs schreiben. Für Fixtures ausschließlich synthetische oder anonymisierte Daten verwenden.

## Beitragsablauf

Das Repository verwendet laut `CONTRIBUTING.md` direkte, fokussierte Commits auf `main`. Änderungen klein halten, Tests ausführen und Commit-Nachrichten nach Zweck formulieren. Bei externer Zusammenarbeit vorab die aktuelle Projektkonvention und Branch-Regeln prüfen.
