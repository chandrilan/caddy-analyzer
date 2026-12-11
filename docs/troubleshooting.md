# Troubleshooting

## Keine Log-Dateien gefunden

**Symptom:** `Keine Log-Dateien gefunden in: ...`

1. Effektive Verzeichnisse prüfen: `echo "$CADDY_LOG_DIRS"`.
2. Mit `--dirs /absoluter/pfad` explizit testen.
3. Sicherstellen, dass Dateien auf `.log` oder `.log.gz` enden.
4. Leserechte für den ausführenden Benutzer prüfen.
5. Dateinamen kontrollieren: Für Dienstgruppen sollten rotierte Dateien den Zeitstempel im erwarteten `-YYYY-MM-DDT...`-Muster tragen.

Nicht lesbare Verzeichnisse können bei der Discovery übersprungen werden; Worker-Lesefehler werden als Warnung gemeldet.

## Ein Dienst oder Archiv fehlt

- `--app` ist eine Teilstringsuche. Mit `--app all` alle Gruppen wählen.
- `--no-archives` schließt `.log.gz`-Dateien aus.
- Ein gesetzter `--since`-Wert überspringt Dateien, deren Dateisystem-mtime älter als der Cutoff ist. Bei nachträglich kopierten Archiven kann die mtime vom Log-Zeitstempel abweichen.
- Der Dienstname wird aus dem Dateinamen abgeleitet; abweichende Archiv-Namensschemata können getrennte Gruppen erzeugen.

## Dashboard zeigt weniger Requests als erwartet

Die normalen Analysemodi blenden rclone und HTTP 207 standardmäßig aus. Teste:

```sh
caddy-analyze --mode 3 --keep-rclone --keep-207 --since 7d
```

Der Standardpfad wertet Access-Logs aus. Für operative Caddy-Ereignisse den Log-Explorer nutzen oder `--all-entries` aktivieren. Beachte: Der Analyseparser benötigt für einen normalen HTTP-Record weiterhin ein `request`-Objekt.

## Explorer zeigt nicht die gesamte Historie

Der Explorer hält maximal 20.000 jüngste Records. Ältere Zeilen werden aus dem Ring-/Deque-artigen Puffer entfernt und die Anzahl wird in der Oberfläche angezeigt. Das Budget für vollständige Roh-JSON-Details beträgt separat 32 MiB; eine sichtbare Zeile kann daher ihre Rohdetailansicht verlieren, bevor sie selbst aus dem Zeilenpuffer fällt.

Für vollständige Verarbeitung ohne interaktiven Speicherpuffer Modus 4 oder CSV-/JSONL-Export verwenden.

## Live-Follow zeigt keine alten Zeilen

Der Live-Modus startet am Dateiende und zeigt nur neue Daten. Für bereits vorhandene Daten zuerst Modus 1/3/4 oder den Log-Explorer verwenden.

Live-Follow beobachtet aktuelle `.log`-Dateien, nicht nur Archive. Prüfe, ob Caddy tatsächlich in die erwartete Datei schreibt und ob Rotation die aktive Datei ersetzt.

## gzip- oder JSON-Warnungen

- Jede Zeile muss ein vollständiges JSON-Dokument sein.
- JSON-Objekte dürfen keine zusätzlichen Werte oder Text nach dem Objekt enthalten.
- Eine Zeile über 4 MiB wird begrenzt; das resultierende JSON kann dadurch ungültig sein.
- gzip-Archive müssen intakt sein. Bei beschädigten Archiven Lesefehler/Warnungen beachten.
- Verkettete gzip-Member werden unterstützt.

Für die Diagnose:

```sh
gzip -t /pfad/zum/archiv.log.gz
head -n 3 /pfad/zur/datei.log
caddy-analyze --selftest --dirs /pfad/zum/logverzeichnis
```

Der Selbsttest kann standardmäßig eine Python-Gegenprobe verwenden. Mit `--no-python` wird sie abgeschaltet.

## Interaktive Oberfläche startet nicht

- Ein echtes TTY ist erforderlich; eine reine Pipe oder ein Cron-Job ist kein interaktives Terminal.
- Unter Linux prüfen, ob `/dev/tty` geöffnet werden kann und `stty` verfügbar ist.
- Bei SSH-/Container-Sitzungen ein Pseudo-TTY zuweisen.
- Für Skripte und CI nicht-interaktive Modi (`--mode 3` oder `--mode 4`) verwenden.

Die Dateiverarbeitung verwendet Unix-spezifische Metadaten. Obwohl CI auf macOS baut und testet, ist die interaktive Terminalsteuerung plattformabhängig.

## HTML-/CSV-/JSONL-Datei kann nicht geschrieben werden

- Zielverzeichnis muss existieren bzw. erstellbar sein.
- Ausführender Benutzer benötigt Schreibrechte.
- Ausreichend freien Speicherplatz prüfen.
- Für sensible Ausgaben einen privaten Pfad verwenden.
- Exportdateien enthalten unter Umständen IPs, Pfade, Benutzernamen und User-Agents.

## Blockliste enthält unerwartete IPs

Der Score ist eine Heuristik und addiert Beobachtungen über mehrere Läufe. Prüfe die zugrunde liegenden Logzeilen, den Watermark der Threat-DB, die Score-Gewichte und den Mindestscore. Ein hoher Score ist kein Beweis für Bösartigkeit. Blocklisten vor dem Einsatz immer manuell prüfen.

## Weitere Diagnose

```sh
caddy-analyze --version
caddy-analyze --help
cargo test --locked
cargo clippy --locked --all-targets --all-features -- -D warnings
```

Bei einem reproduzierbaren Fehler nur anonymisierte Beispiele veröffentlichen. Keine produktiven Logs, IPs, Tokens, Benutzernamen oder internen Hostnamen in öffentliche Issues kopieren. Siehe [SECURITY.md](../SECURITY.md).
