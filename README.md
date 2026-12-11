# Caddy Analyzer

**Caddy-Logs analysieren. Dienste verstehen. Auffälligkeiten forensisch einordnen.**

Caddy Analyzer ist ein lokales Rust-CLI mit interaktivem Terminal-Cockpit für strukturierte Caddy-v2-JSON-Logs. Es verarbeitet aktive `.log`-Dateien und rotierte `.log.gz`-Archive, führt mehrere Quellen zeitlich zusammen und bietet Dashboard, Log-Explorer, Live-Follow, Filter, Forensik sowie HTML-, CSV- und JSONL-Exporte.

> **Projektstatus:** Version 1.0.0 · Rust 2021 · MSRV 1.85 · Linux/Unix · GPL-3.0-only

## Was das Programm kann

- **Mehrere Dienste und Log-Verzeichnisse:** automatische Erkennung von `.log` und `.log.gz`; optionale Dienst-Auswahl.
- **Caddy-JSON:** HTTP-Access-Records und – im Log-Explorer – operative Ereignisse ohne `request`-Objekt.
- **Analyse:** Requests, Statuscodes, Methoden, Pfade, Clients, User-Agents, Datenvolumen, Laufzeiten, Zeitverläufe und Heatmaps.
- **Forensik:** Scanner-Indikatoren, sensible Pfade mit erfolgreichen Antworten, Login-Fehlerserien mit anschließendem Erfolg und statistische Verkehrsanomalien.
- **Bedrohungs-Gedächtnis:** persistente IP-Scores über mehrere Läufe und eine prüfbare Text-Blockliste.
- **Interaktion:** Cockpit, Historienansicht, Live-Stream mit Rotationserkennung und dedizierter Log-Explorer.
- **Automatisierung:** CLI-Modi, Zeit- und Inhaltsfilter, CSV-/JSON-Lines-Exporte, eigenständige HTML-Berichte und Selbsttest.
- **Begrenzte Ressourcen:** begrenzte Worker-Kanäle, Zeilenlänge, Schlüsselanzahl, Log-Explorer-Zeilen und Rohdaten-Speicher.

## Schnellstart

### Voraussetzungen

- Rust **1.85 oder neuer** und Cargo.
- Linux/Unix; die Dateiverarbeitung nutzt Unix-Dateimetadaten. Für interaktive Ansichten wird ein echtes Terminal benötigt.
- Caddy-Logs im strukturierten JSON-Format, eine JSON-Zeile pro Ereignis.

### Bauen und prüfen

```sh
git clone https://github.com/F-logging2030/caddy-analyzer.git
cd caddy-analyzer
cargo build --locked --release
cargo test --locked
```

Das Programm liegt anschließend unter `target/release/caddy-analyze`.

### Erste Analyse

Standardmäßig sucht das Programm in:

```text
/opt/docker/caddy/log
/opt/docker/caddy/not-cs-log
```

```sh
# Interaktives Cockpit (ohne Argumente in einem interaktiven Terminal)
./target/release/caddy-analyze

# Dashboard der letzten 24 Stunden
./target/release/caddy-analyze --mode 3 --since 24h

# Dashboard der letzten sieben Tage für einen Dienst
./target/release/caddy-analyze --mode 3 --since 7d --app nextcloud

# Interaktiver Log-Explorer
./target/release/caddy-analyze --logs

# Live-Ausgabe der aktuellen Dateien
./target/release/caddy-analyze --follow

# HTML-Bericht und maschinenlesbare Exporte
./target/release/caddy-analyze --mode 3 --since 7d \
  --html report.html --export-csv requests.csv --export-json requests.jsonl
```

Anderes Log-Verzeichnis:

```sh
CADDY_LOG_DIRS=/var/log/caddy ./target/release/caddy-analyze --mode 3
# oder explizit:
./target/release/caddy-analyze --mode 3 --dirs /var/log/caddy:/srv/caddy/logs
```

## Releases und Downloads

Ein Push eines Versions-Tags im Format `v*` startet automatisch den Release-Workflow:

```sh
git tag v1.0.1
git push origin v1.0.1
```

GitHub Actions prüft Formatierung, baut das Projekt, führt Tests und Clippy aus und erstellt anschließend Release-Archive für die verfügbaren Linux- und macOS-Runner. Der veröffentlichte GitHub Release enthält die ausführbare Datei `caddy-analyze`, Lizenz und README im jeweiligen Archiv, SHA-256-Prüfsummen sowie eine SPDX-JSON-SBOM (Software Bill of Materials). Schlägt eine Qualitätsprüfung oder ein Build fehl, wird kein Release veröffentlicht.

Die fertigen Downloads stehen unter [GitHub Releases](https://github.com/F-logging2030/caddy-analyzer/releases). Die tatsächliche CPU-Architektur eines Builds ist im Asset-Namen angegeben.

## Dokumentation

| Thema | Dokument |
| --- | --- |
| Systemdesign, Datenfluss, Module und Grenzen | [Architektur](docs/architecture.md) |
| Cockpit, Log-Explorer und tägliche Bedienung | [Bedienung](docs/user-guide.md) |
| Vollständige CLI-Optionen und Beispiele | [CLI-Referenz](docs/cli-reference.md) |
| Build, Tests, CI und Beiträge | [Development](docs/development.md) |
| Betrieb, Datenschutz und Forensik richtig interpretieren | [Betrieb & Sicherheit](docs/operations-security.md) |
| Fehlerbilder und Diagnose | [Troubleshooting](docs/troubleshooting.md) |

## Wichtige Hinweise

- Zeitangaben und Zeitfilter werden als **UTC** interpretiert.
- Standardfilter blenden rclone-User-Agents und HTTP 207 aus. Mit `--keep-rclone` und `--keep-207` werden sie wieder aufgenommen.
- Der normale Analysepfad betrachtet standardmäßig Access-Logs. `--all-entries` bzw. `CADDY_ALL_ENTRIES` erweitert ihn. Der Log-Explorer schließt operative Nicht-Request-Ereignisse standardmäßig ein.
- Forensische Treffer sind **Heuristiken, keine Beweise**. Insbesondere IP-Blocklisten vor dem Einsatz prüfen.
- Logs und Exporte können IP-Adressen, Benutzernamen, Pfade und User-Agents enthalten. Ausgabe-Dateien werden auf Unix mit restriktiven Rechten angelegt; sichere Ablage bleibt Betreiberverantwortung.
- Das Programm sendet keine Log-Inhalte an einen Remote-Dienst.

## Lizenz

GNU General Public License v3.0 only. Siehe [LICENSE](LICENSE).
