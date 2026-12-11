# Architektur

## 1. Überblick

Caddy Analyzer ist ein einzelnes Rust-Binary mit bewusst kleinen Infrastrukturmodulen und einer derzeit noch kohärenten Analyse-/Anwendungsschicht in `src/main.rs`. Es gibt keinen Server, keine Datenbankpflicht und keine Netzwerkübertragung von Log-Inhalten.

```text
Dateisystem
  ├─ aktive *.log
  └─ rotierte *.log.gz
        │
        ▼
Discovery / Dienstgruppierung
        │
        ▼
Worker je Quelle ── begrenzter Sync-Kanal (512 Nachrichten)
  ├─ bounded line reader (4 MiB)
  ├─ gzip MultiGzDecoder bei *.gz
  ├─ striktes JSON-Parsing
  ├─ Caddy-Record-Mapping + Sanitizing
  └─ Filter / optionaler Forensik-Tap
        │
        ▼
Stream-Puffer je Quelle
        │
        ▼
Timestamp-k-way-merge
        │
        ├─ Aggregation / Dashboard
        ├─ Forensik
        ├─ Threat-DB / Blockliste
        ├─ CSV / JSONL
        └─ HTML-Report
```

Der interaktive Log-Explorer verwendet denselben Discovery-, Parser- und Tailer-Unterbau, hält zusätzlich Originalzeilen für die Detailansicht und akzeptiert operative Ereignisse ohne HTTP-Request.

## 2. Quellcode-Aufteilung

| Datei | Verantwortung |
| --- | --- |
| `src/main.rs` | CLI, Anwendungskomposition, Caddy-Datensatz, Discovery, Worker, Merge, Filter, Aggregation, Forensik, Exporte, Live-Modus, Cockpit und Log-Explorer |
| `src/json.rs` | Adapter um `serde_json`; kompakte interne `Json`-Enum und Diagnose-Offset |
| `src/gzip.rs` | Alias auf `flate2::read::MultiGzDecoder` für gzip inkl. verketteter Member |
| `src/time.rs` | UTC-Zeitstempel, ISO-8601-ähnliches Parsing, Zeiträume und Formatierung |
| `src/files.rs` | Owner-only-Dateien und atomarer Austausch sensibler Dateien |
| `src/terminal.rs` | Terminal-Raw-Mode, Key-Parser, ANSI-Layout und wiederverwendbare Widgets |

Die Anwendungsschicht bleibt in `main.rs`, weil Datenmodell, Aggregation, Forensik und UI eng miteinander gekoppelt sind. Eine Aufteilung sollte an stabilen Datenverträgen ansetzen – nicht nur an Dateigröße.

## 3. Datenmodell und Parsing

Jede Eingabezeile ist ein eigenständiges JSON-Dokument. `serde_json::from_slice` lehnt ungültiges JSON, ungültiges UTF-8 und zusätzliche Daten nach dem JSON-Wert ab. Der Adapter überführt den Wert in die interne `Json`-Enum.

HTTP-Records werden aus den Caddy-Feldern gelesen:

- `ts`: Unix-Zeitstempel als Zahl oder ISO-Zeitstempel als String.
- `request.method`, `request.uri`, `request.client_ip` (Fallback `remote_ip`).
- `request.headers.User-Agent`.
- `status`, `size`, `bytes_read`, `duration`, `user_id`.
- `resp_headers.Content-Type` wird nur für ausgewählte sensible Pfade bei Status 200/206 und positiver Antwortgröße übernommen.

Fehlende oder nicht passende optionale Felder werden mit neutralen Werten dargestellt. Nicht-Request-Ereignisse werden im Log-Explorer über `level`, `logger`, `msg` bzw. `message` zusammengefasst.

### Eingabe-Sanitizing

Client-kontrollierte Werte (Methode, URI, IP und User-Agent) werden vor Anzeige und Export von ASCII-Steuerzeichen bereinigt. Prozentdekodierte URI-Anteile werden erneut bereinigt, damit kodierte Steuerzeichen keine Terminal-Escape-Sequenzen einschleusen. Der Original-JSON-Text im Explorer bleibt eine Detailansicht der Eingabe und ist deshalb als nicht vertrauenswürdige Log-Daten zu behandeln.

## 4. Dateierkennung und Zeitordnung

- Es werden nur Dateien mit Endung `.log` und `.log.gz` berücksichtigt.
- Der Dienstname wird aus dem Dateinamen abgeleitet. Ein Suffix der Form `-YYYY-MM-DDT...` wird als Rotationszeitstempel erkannt und entfernt.
- Archive werden optional zusammen mit der aktuellen Datei ausgewählt; `--no-archives` deaktiviert Archive.
- Für `--since` werden Dateien mit einem Änderungszeitpunkt vor dem Cutoff übersprungen.
- Jede Dienstgruppe erhält eine Quell-ID. Pro Dienst läuft ein Worker über dessen Dateien.
- Die Worker liefern Records über begrenzte synchrone Kanäle. Der Hauptthread hält je Stream höchstens einen vorgemerkten Record und führt die Streams nach Timestamp zusammen.

**Wichtige Datenannahme:** Der Merge setzt voraus, dass die Dateien innerhalb einer Dienstgruppe in chronologischer Reihenfolge verarbeitet werden und die Records in jeder Datei zeitlich sortiert sind. Bei rückwärts geschriebenen, unsortierten oder falsch benannten Logs ist die globale Reihenfolge nicht garantiert. Die Zeitstempel werden nicht nachträglich vollständig sortiert.

## 5. Filter- und Analysepipeline

Der CLI-Filter wird pro Record angewendet: Zeitraum, rclone-Ausblendung, HTTP-207-Ausblendung, Status, Pfad, User-Agent, User und IP. Der Forensik-Tap kann zusätzlich Records erhalten, die nur wegen der Anzeige-Defaults ausgeblendet wurden; das verhindert beispielsweise, dass ein ausgeblendeter WebDAV-Erfolg eine Login-Serie künstlich offen lässt.

Die Statistik aggregiert Requests, Status-/Methodenverteilungen, Quellen, Clients, Bytes, Laufzeiten und zeitliche Verteilungen. Für tiefergehende Ansichten werden Endpunkte normalisiert und IP-Profile gebildet. Schlüsselanzahlen sind durch eine zentrale Obergrenze von 300.000 begrenzt.

## 6. Forensik und Bedrohungs-Gedächtnis

Die Forensik kombiniert mehrere voneinander unabhängige Indikatoren:

1. Scanner-Pfade und typische automatisierte User-Agents.
2. Erfolgreiche Antworten auf sensible Pfade (z. B. `.env`, `.git`, `.ssh`, Datenbank-Backups und Traversal-Muster).
3. Login-Fehlerserien, auf die ein erfolgreicher Request folgt (eigene Schwellen für generische 401-Serien und WordPress-Login).
4. Stundenbasierte Verkehrsanomalien auf Basis robuster Median-/MAD-Baselines.

Die persistente Threat-DB speichert Zähler je IP und einen Zeit-Watermark. Bereits eingerechnete Log-Zeilen werden beim nächsten Lauf anhand dieses Watermarks nicht erneut addiert. Der Score ist eine gewichtete Heuristik:

```text
3 × Scanner-Treffer
+ 2 × WordPress-Login-Fehler
+ 1 × 401-Fehler
+ 1 × sonstige auffällige Fehler
+ 5 × Watchdog-Alarme
```

Die Blockliste enthält nur IPs ab dem konfigurierten Mindestscore. Das ist keine automatische Firewall-Integration: Das Programm schreibt eine Datei, die vor einer separaten Anwendung geprüft werden muss.

## 7. Nebenläufigkeit und Speichergrenzen

| Grenze | Wert / Verhalten |
| --- | --- |
| Maximale JSONL-Zeilenlänge | 4 MiB; größere Zeilen werden begrenzt und scheitern in der Regel am JSON-Parser |
| Worker-Kanal | 512 Nachrichten |
| Aggregations-Schlüssel | maximal 300.000 unterschiedliche Schlüssel pro begrenzter Map |
| Explorer-Zeilen | 20.000 jüngste Einträge |
| Explorer-Rohdetails | insgesamt 32 MiB; ältere Rohdetails können vor den sichtbaren Zeilen verworfen werden |
| Explorer-Feldlängen | Methode 32 B, URI 2.048 B, IP/User 128 B, UA 512 B, Content-Type 128 B |

Der Explorer meldet, wenn ältere Records aus dem Zeilenpuffer herausfallen. Wenn nur das Rohdatenbudget erschöpft ist, kann eine Zeile sichtbar bleiben, obwohl ihr vollständiger Original-JSON-Text nicht mehr verfügbar ist.

## 8. Abhängigkeiten

Direkte Runtime-Abhängigkeiten:

- `serde_json`: standardkonformes JSON-Parsing.
- `flate2` mit `rust_backend`: gzip-/DEFLATE-Decodierung ohne native zlib-Abhängigkeit.

Der Rest verwendet die Rust-Standardbibliothek. Die konkrete, reproduzierbare transitive Abhängigkeitsauflösung liegt in `Cargo.lock`.
