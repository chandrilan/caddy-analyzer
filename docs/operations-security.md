# Betrieb, Datenschutz und Sicherheit

## 1. Datenfluss und Privatsphäre

Caddy Analyzer arbeitet lokal mit Dateien, die der Betreiber bereitstellt. Es gibt keinen Upload von Log-Inhalten an einen Dienst und keine eingebaute HTTP-API.

Logs können folgende personenbezogene oder betriebsinterne Informationen enthalten:

- Client-IP-Adressen und Proxy-IP-Header.
- Request-URI inklusive Pfad und Query-String.
- Benutzer-IDs und DAV-Benutzernamen.
- User-Agent, Hostnamen, interne Dienstnamen.
- Zeitstempel, Statuscodes und Datenvolumen.

Behandle Quelllogs, Reports, CSV-/JSONL-Exporte, Threat-DB und Blocklisten deshalb als vertrauliche Betriebsdaten.

## 2. Dateirechte und atomare Schreibvorgänge

Auf Unix-Systemen legt `src/files.rs` sensible Ausgabedateien mit Modus `0600` an. Beim atomaren Austausch wird eine temporäre Datei im Zielverzeichnis erzeugt, geschrieben, synchronisiert und anschließend umbenannt. Das reduziert das Risiko teilweise geschriebener oder zwischenzeitlich offen lesbarer Dateien.

Das ersetzt keine Zugriffskontrolle auf Verzeichnisse, Verschlüsselung, Backups oder sichere Übertragung. Für Reports in gemeinsam genutzten Verzeichnissen geeignete ACLs und Aufbewahrungsfristen konfigurieren.

Empfehlung für Incident-Exporte:

```sh
umask 077
mkdir -p ~/private/caddy-investigations
chmod 700 ~/private/caddy-investigations
caddy-analyze --mode 3 --since 24h \
  --html ~/private/caddy-investigations/report.html \
  --export-csv ~/private/caddy-investigations/requests.csv
```

## 3. Eingabe- und Terminal-Sicherheit

Request-Felder sind clientkontrolliert und daher nicht vertrauenswürdig. Das Programm ersetzt Steuerzeichen in angezeigten und exportierten Feldern; auch nach Prozentdekodierung wird erneut bereinigt. Damit wird insbesondere Terminal-Escape-Injection erschwert.

Die Explorer-Detailansicht hält die Original-JSON-Zeile für die forensische Prüfung vor. Diese Rohdaten sind nicht als bereinigter Präsentationstext zu verstehen. Beim Kopieren, Weiterleiten oder Einbetten in andere Systeme weiterhin wie bei beliebigen untrusted logs vorgehen.

## 4. Parser- und Ressourcenhärtung

- JSON wird durch `serde_json` strikt geparst; nachgestellte Daten werden nicht akzeptiert.
- Zeilen werden auf 4 MiB begrenzt.
- gzip wird durch `flate2` mit Rust-Backend dekodiert; `MultiGzDecoder` unterstützt verkettete gzip-Member und prüft gzip-Prüfsummen.
- Worker-Kommunikation ist begrenzt.
- Aggregations-Maps und Explorer-Puffer haben explizite Obergrenzen.
- Keine `unsafe`-Blöcke: `#![forbid(unsafe_code)]`.

## 5. Forensik richtig interpretieren

Erkennungen sind Indikatoren zur Priorisierung einer manuellen Untersuchung. Sie belegen für sich allein weder einen erfolgreichen Angriff noch eine Kompromittierung.

### Sensible Pfade

Der Analyzer markiert Antworten auf typische sensible Ressourcen wie `.env`, `.git`, `.aws`, `.ssh`, `wp-config`, `/etc/passwd`, phpMyAdmin, Traversal-Sequenzen und Datenbank-Backups. Erfolgreiche HTTP-Statuscodes 200/206 und positive Antwortgröße erhöhen die Relevanz. Content-Type-Informationen werden zur Einordnung von Catch-all-/Soft-404-Verhalten genutzt.

Ein Treffer kann trotzdem eine harmlose SPA-Fallback-Antwort oder eine generische 404-Seite sein. Prüfe Status, Größe, Content-Type, Pfad, Quellkonfiguration und – wenn vorhanden – den tatsächlichen Inhalt auf Serverseite.

### Login-Fehlerserien

Mehrere 401-Antworten oder WordPress-Login-Fehler mit anschließendem Erfolg werden als mögliche Einbruchsindikatoren markiert. NAT, falsch konfigurierte Clients, Passwortmanager oder wiederholte legitime Anmeldungen können ähnliche Muster erzeugen.

### Verkehrsanomalien

Stundenwerte werden mit robusten Median-/MAD-Baselines verglichen. Ein Peak ist ein statistischer Ausreißer, nicht automatisch ein Angriff. Deployments, Cronjobs, Backups, Crawler und Lasttests können legitime Ursachen sein.

### IP-Reputation und Blockliste

Threat-Scores summieren gewichtete Ereigniszähler über mehrere Läufe. Ein Watermark verhindert, dass dieselben älteren Logzeilen bei wiederholten Analysen erneut zählen. Die Datenbank ist eine lokale JSON-Datei und sollte wie ein sicherheitsrelevanter Zustand geschützt und gesichert werden.

**Blocklisten niemals ungeprüft automatisiert anwenden.** Vor der Übernahme IPs, Zeitfenster, NAT-/Proxy-Topologie, interne Netze, False Positives und betroffene Dienste kontrollieren. Caddy Analyzer führt selbst keine Firewall-Regel aus.

## 6. Betriebsempfehlungen

- Dedizierten, lesenden Zugriff auf die Caddy-Logverzeichnisse verwenden.
- Rotationsschema mit Dienstname und Zeitstempel beibehalten.
- Archivaufbewahrung und Speicherplatz überwachen.
- Exporte nur in zugriffsbeschränkte Verzeichnisse schreiben und zeitnah löschen.
- Threat-DB und Blocklisten versionieren bzw. sichern, aber niemals ins Repository committen.
- Bei Incidents die Original-Logs unverändert und mit nachvollziehbarer Zeitbasis sichern.
- Uhrzeit/Zeitzone der Caddy-Hosts prüfen; Analyzer-Zeitfilter arbeiten in UTC.
