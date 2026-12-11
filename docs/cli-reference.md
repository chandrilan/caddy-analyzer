# CLI-Referenz

## Aufruf

```text
caddy-analyze [OPTIONEN]
```

Ohne Argumente startet bei interaktivem stdin/stdout das Cockpit bzw. das interaktive Menü. Der nicht-interaktive Standardmodus ist Dashboard (Modus 3).

## Modus und Auswahl

| Option | Bedeutung |
| --- | --- |
| `-m, --mode <1-5>` | 1 Historie, 2 Live, 3 Dashboard, 4 Zeilen, 5 Log-Explorer |
| `--logs` | Kurzform für Modus 5 |
| `-f, --follow` | Kurzform für Modus 2 |
| `-a, --app <name|all>` | Dienstname als Teilstring oder alle Dienste |
| `--no-archives` | rotierte `.log.gz`-Archive ignorieren |
| `--dirs <p1:p2>` | Log-Verzeichnisse, mit Doppelpunkt getrennt |
| `--since <zeit>` | Zeitfilter; Beispiele unten |

## Filter

| Option | Bedeutung |
| --- | --- |
| `-s, --status <err|codes>` | `err` für 4xx/5xx oder kommaseparierte Statuscodes |
| `-p, --path <cal|files|text>` | Kalender, DAV-Dateien oder URI-Teilstring |
| `-u, --ua <text>` | User-Agent-Teilstring; `|` trennt ODER-Alternativen |
| `--user <text>` | Teilstring in User-ID oder URI |
| `--ip <adresse>` | exakter IP-Vergleich |
| `--keep-rclone` | rclone-User-Agents nicht standardmäßig ausblenden |
| `--keep-207` | HTTP 207 nicht standardmäßig ausblenden |
| `--all-entries` | auch operative Nicht-Access-Records im Analysepfad berücksichtigen, soweit ein Request-Objekt vorhanden ist |

## Ausgabe und Interaktion

| Option | Bedeutung |
| --- | --- |
| `-n, --limit <n>` | Modus 1: Zahl der jüngsten Zeilen; 0 = alle; Standard 200 |
| `-w, --width <80-130>` | Dashboard-Breite; Standard 120, alternativ `COLUMNS` |
| `-i, --interactive` | interaktives Menü erzwingen |
| `--html <datei>` | eigenständigen HTML-Report schreiben |
| `--export-csv <datei>` | passende Records als CSV exportieren |
| `--export-json <datei>` | passende Records als JSON Lines exportieren |
| `-V, --version` | Version ausgeben |
| `-h, --help` | Hilfe ausgeben |

## Forensik und Watchdog

| Option | Bedeutung |
| --- | --- |
| `--threat-db <datei>` | persistente IP-Reputationsdatenbank |
| `--blocklist <datei>` | Text-Blockliste anhand der Threat-Scores schreiben |
| `--blocklist-min-score <n>` | Mindestscore; Standard 10 |
| `--watchdog <n>` | Live-Alarmgrenze je IP; Standard 5, 0 deaktiviert |
| `--watchdog-window <sek>` | Watchdog-Zeitfenster; Standard 60 Sekunden |

Der Score der persistenten Datenbank gewichtet Scanner-Treffer mit 3, WordPress-Login-Fehler mit 2, 401er und sonstige auffällige Fehler mit 1 sowie Watchdog-Alarme mit 5. Die Blockliste ist ein Export-Artefakt, keine Firewall-Aktion.

Threat-DB und Blockliste sind für Modi 1 und 3 vorgesehen; CSV/JSON-Export funktioniert zusätzlich in Modus 4. HTML, Threat-DB und Blockliste werden nicht in Modus 4 erzeugt. Der Watchdog gehört zum Live-Modus.

## Selbsttest

| Option | Bedeutung |
| --- | --- |
| `--selftest` | Parser/Decoder gegen gefundene Logs und Systemwerkzeuge prüfen; schreibt `caddy-selftest-report.txt` |
| `--no-python` | Python-Gegenprobe im Selbsttest abschalten |
| `--dirs <p1:p2>` | Verzeichnisse für den Selbsttest festlegen |

Der Selbsttest-Bericht ist auf Zahlen und Strukturangaben ausgelegt und soll keine IPs, Pfade, User-Agents, Benutzer, Hostnamen oder Dateinamen enthalten. Vor Weitergabe dennoch prüfen.

## Zeitformat

Alle Zeitangaben sind UTC.

| Eingabe | Bedeutung |
| --- | --- |
| `24h` | letzte 24 Stunden |
| `7d` | letzte 7 Tage |
| `30d` | letzte 30 Tage |
| `2w` | letzte 2 Wochen |
| `12` | letzte 12 Stunden (ohne Einheit = Stunden) |
| `2026-12-01` | ab diesem UTC-Datum |
| `2026-12-01 12:30` | ab diesem UTC-Zeitpunkt |
| `2026-12-01T12:30:00+02:00` | Zeitstempel mit Offset |

Numerische relative Werte müssen größer als null sein. Unterstützte relative Einheiten sind Stunden (`h`), Tage (`d`) und Wochen (`w`).

## Umgebungsvariablen

| Variable | Standard / Verhalten |
| --- | --- |
| `CADDY_LOG_DIRS` | `/opt/docker/caddy/log:/opt/docker/caddy/not-cs-log` |
| `CADDY_ALL_ENTRIES` | Nicht leer: Standard-Access-Only-Filter deaktivieren |
| `CADDY_THREAT_DB` | Standardpfad für Threat-DB, falls gesetzt |
| `NO_COLOR` | Nicht leer: ANSI-Farben abschalten |
| `FORCE_COLOR` | Nicht leer: Farben erzwingen, sofern `NO_COLOR` nicht gesetzt ist |
| `COLUMNS` | Fallback für Dashboard-Breite |

## Beispiele

```sh
# Dashboard, sieben Tage, ein Dienst
caddy-analyze -m 3 --since 7d --app nextcloud

# HTTP-Fehler der letzten 24 Stunden
caddy-analyze -m 4 --status err --since 24h

# Browser oder App-Client
caddy-analyze -m 3 --ua 'Mozilla|DavClnt' --since 7d

# Nur eine IP
caddy-analyze -m 4 --ip 203.0.113.10 --since 30d

# Reports und Exporte
caddy-analyze -m 3 --since 7d --html report.html \
  --export-csv requests.csv --export-json requests.jsonl

# Threat-DB und Blocklisten-Kandidaten
caddy-analyze -m 3 --since 30d \
  --threat-db ~/.local/state/caddy/threats.json \
  --blocklist candidates.txt --blocklist-min-score 10

# Live-Überwachung mit Watchdog
caddy-analyze --follow --watchdog 5 --watchdog-window 60

# Eigene Log-Verzeichnisse
CADDY_LOG_DIRS=/var/log/caddy caddy-analyze --mode 3
```

Unbekannte Optionen oder ungültige Werte werden als CLI-Fehler gemeldet; `--help` zeigt die eingebaute Hilfe.
