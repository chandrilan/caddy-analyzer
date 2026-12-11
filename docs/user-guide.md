# Bedienungsanleitung

## 1. Start und Oberflächen

Ohne Argumente startet das Programm in einem interaktiven Terminal das Cockpit. Für Automatisierung ist der nicht-interaktive CLI-Modus vorgesehen.

```sh
caddy-analyze                 # Cockpit / interaktives Menü
caddy-analyze --logs          # Log-Explorer
caddy-analyze --mode 3        # Dashboard im CLI
caddy-analyze --help          # Optionen
```

### Cockpit

Das Cockpit ist die interaktive Arbeitsoberfläche für eine Dienst- und Zeitraum-Auswahl. Es stellt Analyse-Sitzungen und thematische Ansichten bereit, darunter Angreifer-/IP-Profile, Performance, Dienste im Zeitverlauf, Benutzer und Vergleichsansichten. Die verfügbaren Ansichten hängen von der geladenen Datenbasis ab.

Typische Bedienung: Dienst(e) und Zeitraum wählen, mit den Pfeiltasten bzw. den angezeigten Tasten zwischen Ansichten wechseln, innerhalb der Ansichten scrollen und mit `q` zurückgehen. `?` zeigt kontextbezogene Hilfe, sofern die jeweilige Ansicht sie anbietet.

### Log-Explorer

`caddy-analyze --logs` bzw. `--mode 5` öffnet den eigenständigen Explorer.

1. Dienst wählen: alle Dienste oder einen einzelnen Dienst.
2. Zeitraum wählen: letzte Stunde, 24 Stunden, 7 Tage, 30 Tage oder gesamte verfügbare Historie.
3. Einträge chronologisch durchsuchen; HTTP- und operative Ereignisse sind eingeschlossen.
4. Mit `/` eine Suche beginnen. Gesucht wird in Methode, URI, IP, User, User-Agent, Status, Logger und Meldung.
5. Mit `e` zwischen allen Einträgen und HTTP-Fehlern bzw. WARN-/ERROR-Level-Ereignissen umschalten.
6. Mit `Enter` die vollständige gespeicherte Original-JSON-Zeile öffnen.
7. Mit `l` Live-Follow der aktuellen `.log`-Dateien starten oder pausieren.
8. Mit `q` zum vorherigen Menü zurückkehren.

| Taste | Aktion |
| --- | --- |
| `↑` / `↓`, `j` / `k` | Eintrag hoch/runter |
| `PgUp` / `PgDn` | Seitenweise blättern |
| `Home` / `End` | Anfang / Ende |
| `/` | Suche bearbeiten |
| `Enter` | JSON-Detailansicht |
| `e` | Fehlerfilter umschalten |
| `l` | Live-Follow pausieren/starten |
| `Esc` | Suche abbrechen bzw. zurück |
| `q` | Explorer verlassen |

Der Explorer hält bis zu 20.000 jüngste Records und bis zu 32 MiB Original-JSON im Speicher. Bei großen Datenmengen zeigt er an, wie viele ältere Einträge nicht mehr im Zeilenpuffer liegen. Rohdetails können unabhängig davon früher verworfen werden.

## 2. Analyse-Modi

| Modus | Aufruf | Ergebnis |
| --- | --- | --- |
| 1 – Historie | `--mode 1` | Dashboard und die letzten N passenden Zeilen |
| 2 – Live | `--mode 2` oder `--follow` | fortlaufende Ausgabe neuer Zeilen aus aktiven Logs |
| 3 – Dashboard | `--mode 3` | aggregierte Statistik und automatische Forensik; Standardmodus der CLI |
| 4 – Zeilen | `--mode 4` | passende Records chronologisch als Tabelle, ohne Dashboard |
| 5 – Explorer | `--logs` oder `--mode 5` | interaktive Suche, Details und Live-Follow |

Modus 1 zeigt standardmäßig die letzten 200 passenden Zeilen. Mit `--limit 0` werden alle passenden Zeilen ausgegeben. Modus 4 gibt alle passenden Zeilen aus und eignet sich für Pipes.

## 3. Häufige Workflows

### Fehler der letzten 24 Stunden untersuchen

```sh
caddy-analyze --mode 3 --status err --since 24h
```

### Einen Dienst isolieren

```sh
caddy-analyze --mode 3 --app nextcloud --since 7d
```

`--app` ist eine nicht case-sensitive Teilstringsuche; `all` wählt alle gefundenen Dienste.

### Einzelne IP untersuchen

```sh
caddy-analyze --mode 4 --ip 203.0.113.10 --since 7d
```

### WebDAV-Datei- oder Kalenderverkehr

```sh
caddy-analyze --mode 3 --path files --since 24h
caddy-analyze --mode 3 --path cal --since 24h
```

### Report für ein Incident-Ticket erzeugen

```sh
umask 077
caddy-analyze --mode 3 --since 7d \
  --html incident.html \
  --export-csv incident.csv \
  --export-json incident.jsonl
```

### Automatisierter Exit-Code

Derzeit ist der CLI-Exit-Code primär für Argument-/Startfehler vorgesehen. Die Forensik erzeugt Hinweise und Scores, aber keinen allgemeinen „Incident gefunden“-Exit-Code. Für Automatisierung Exporte oder Report-Inhalte explizit auswerten.

## 4. Live-Betrieb

`--follow` beobachtet ausschließlich aktuelle `.log`-Dateien. Neue Daten werden zeilenweise verarbeitet. Der Tailer erkennt Rotation über Inode-Wechsel oder Dateiverkleinerung, verwirft unvollständige Zeilenreste der alten Datei und öffnet die neue Datei erneut.

Der Startpunkt ist das Dateiende: Bereits vorhandene Zeilen werden beim Start des Live-Modus nicht rückwirkend ausgegeben. Für eine initiale Bestandsaufnahme zuerst einen Analysemodus oder den Log-Explorer verwenden.

## 5. Filter richtig verstehen

- `--status err`: Statuscode ab 400.
- `--status 401` oder `--status 200,204`: explizite Codes.
- `--path cal`: Kalender-/DAV-Pfade.
- `--path files`: Nextcloud-DAV-Dateipfade.
- Andere `--path`-Werte werden als URI-Teilstring verwendet.
- `--ua 'Firefox|Chrome'`: User-Agent enthält mindestens eine Alternative.
- `--user`: Teilstring in erkanntem User oder URI.
- `--ip`: exakter IP-String.
- `--since`: UTC-Zeitgrenze.

Die normalen Analysemodi blenden rclone und HTTP 207 standardmäßig aus. Bei WebDAV- oder Sync-Analysen sind `--keep-rclone` und `--keep-207` oft sinnvoll. Der Log-Explorer zeigt diese Einträge standardmäßig.

## 6. Datenquellen konfigurieren

`CADDY_LOG_DIRS` enthält eine durch Doppelpunkt getrennte Liste von Verzeichnissen. Alternativ dient `--dirs` dazu, Verzeichnisse für einen Lauf festzulegen. In jedem Verzeichnis werden passende `.log`- und `.log.gz`-Dateien automatisch erkannt.

Dateinamen sollten dem üblichen Muster entsprechen, etwa:

```text
nextcloud-access.log
nextcloud-access-2026-12-10T00-00-00.log.gz
caddy.log
caddy-2026-12-10T00-00-00.log.gz
```

Der Teil vor dem erkannten Zeitstempel ist der Dienstname. Die Erkennung ist dateinamenbasiert; beliebige Archivnamen werden nicht automatisch einer Dienstgruppe zugeordnet.
