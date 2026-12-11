#!/usr/bin/env rust
// ============================================================================
// Caddy Log Analyzer v5.4 (Rust)
// ----------------------------------------------------------------------------
// Neufassung des Python-Skripts "Caddy Log Analyzer v4.1" in Rust.
//
// Eigenschaften:
//   * Keine Abhängigkeiten, keine Cargo-Pakete - nur die Rust-Standard-
//     bibliothek. Enthält einen eigenen JSON-Parser und einen eigenen
//     GZip/DEFLATE-Dekompressor (streaming, CRC32-geprüft, Multi-Member).
//   * Deutlich schneller: Dateien werden pro Quelle in eigenen Threads
//     geparst und zeitlich verschmolzen (k-Wege-Merge über Timestamps).
//   * Zwei Bedienoberflächen:
//       - interaktives Menü (wie bisher) beim Start ohne Argumente
//       - vollständige Kommandozeile für Skripte/CRON (--help zeigt alles)
//   * Modi:
//       1) Historie: Zeilen-Tabelle (letzte N) + Dashboard
//       2) Live-Stream (wie tail -F, mit Rotationserkennung)
//       3) Nur Dashboard/Statistik
//       4) Nur Zeilen (komplette Historie alt -> neu)
//
// Bauen:
//   rustc -O --edition 2021 -o caddy-analyze caddy-analyzer.rs
//   (oder als Cargo-Projekt: src/main.rs + minimales Cargo.toml)
//
// Umgebungsvariablen (Kompatibilität zum Python-Skript):
//   CADDY_LOG_DIRS      Log-Ordner, Trenner ':'  (Standard s. u.)
//   CADDY_ALL_ENTRIES   gesetzt: auch Nicht-Access-Einträge auswerten
//   NO_COLOR / FORCE_COLOR, COLUMNS
//
// Log-Ordner (Standard): /opt/docker/caddy/log:/opt/docker/caddy/not-cs-log
// ============================================================================

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::os::unix::fs::MetadataExt;
use std::sync::mpsc;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION: &str = "6.3";
const DEFAULT_DIRS: &str = "/opt/docker/caddy/log:/opt/docker/caddy/not-cs-log";

// ---------------------------------------------------------------------------
// Farben / Zeichen
// ---------------------------------------------------------------------------
const C_ACCENT: u32 = 39;
const C_OK: u32 = 41;
const C_INFO: u32 = 45;
const C_WARN: u32 = 214;
const C_BAD: u32 = 196;
const C_MUTED: u32 = 244;
const C_PURPLE: u32 = 135;

const BLOCKS: &str = " ▏▎▍▌▋▊▉█";
const SPARK: &str = "▁▂▃▄▅▆▇█";
const HEAT_COLORS: [u32; 9] = [236, 22, 28, 34, 112, 190, 220, 208, 196];
const HEAT_CHARS: [&str; 9] = ["  ", "░░", "░░", "▒▒", "▒▒", "▓▓", "▓▓", "██", "██"];
const WEEKDAYS: [&str; 7] = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"];

fn use_color() -> bool {
    static C: OnceLock<bool> = OnceLock::new();
    *C.get_or_init(|| {
        let forced = std::env::var("FORCE_COLOR")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        let off = std::env::var("NO_COLOR").map(|v| !v.is_empty()).unwrap_or(false);
        (io::stdout().is_terminal() || forced) && !off
    })
}

fn fg(n: u32) -> String {
    if use_color() {
        format!("\x1b[38;5;{}m", n)
    } else {
        String::new()
    }
}

fn bg(n: u32) -> String {
    if use_color() {
        format!("\x1b[48;5;{}m", n)
    } else {
        String::new()
    }
}

fn rst() -> &'static str {
    if use_color() { "\x1b[0m" } else { "" }
}

fn bold() -> &'static str {
    if use_color() { "\x1b[1m" } else { "" }
}

fn status_color(st: u16) -> String {
    if st >= 500 {
        fg(C_BAD)
    } else if st >= 400 {
        fg(C_WARN)
    } else if st == 207 {
        fg(226)
    } else if st >= 300 {
        fg(C_INFO)
    } else {
        fg(C_OK)
    }
}

// ---------------------------------------------------------------------------
// Format-Helfer
// ---------------------------------------------------------------------------
fn fmt_int(n: u64) -> String {
    let s = n.to_string();
    let len = s.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, c) in s.chars().enumerate() {
        out.push(c);
        let left = len - i - 1;
        if left > 0 && left % 3 == 0 {
            out.push('.');
        }
    }
    out
}

fn fmt_bytes(n: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0usize;
    while v >= 1024.0 && i < 4 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{:.0} {}", v, units[i])
    } else {
        format!("{:.1} {}", v, units[i])
    }
}

fn fmt_ms(sec: f64) -> String {
    if sec < 10.0 {
        format!("{:.0} ms", sec * 1000.0)
    } else if sec < 120.0 {
        format!("{:.1} s", sec)
    } else if sec < 7200.0 {
        format!("{:.1} min", sec / 60.0)
    } else {
        format!("{:.1} h", sec / 3600.0)
    }
}

fn cut(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else if n == 0 {
        "…".to_string()
    } else {
        let mut out: String = s.chars().take(n.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn disp(src: &str) -> &str {
    src.strip_suffix("-access").unwrap_or(src)
}

fn bar(value: u64, vmax: u64, width: usize) -> String {
    if vmax == 0 || value == 0 {
        return String::new();
    }
    let cells = value as f64 / vmax as f64 * width as f64;
    let full = cells.floor() as usize;
    let idx = ((cells - full as f64) * 8.0) as usize;
    let mut s = "█".repeat(full.min(width));
    if idx > 0 && full < width {
        if let Some(c) = BLOCKS.chars().nth(idx) {
            s.push(c);
        }
    }
    if s.is_empty() {
        "▏".to_string()
    } else {
        s
    }
}

fn spark(values: &[u64]) -> String {
    let m = values.iter().copied().max().unwrap_or(0);
    if m == 0 {
        return " ".repeat(values.len());
    }
    let mut out = String::with_capacity(values.len());
    for &v in values {
        if v == 0 {
            out.push(' ');
        } else {
            let idx = ((v as f64 / m as f64 * 7.999) as usize).min(7);
            if let Some(c) = SPARK.chars().nth(idx) {
                out.push(c);
            }
        }
    }
    out
}

fn pct(part: u64, whole: u64) -> String {
    if whole == 0 {
        "   -  ".to_string()
    } else {
        format!("{:5.1}%", part as f64 / whole as f64 * 100.0)
    }
}

fn percentile(sorted_vals: &[f64], p: f64) -> f64 {
    if sorted_vals.is_empty() {
        return 0.0;
    }
    let idx = (p * (sorted_vals.len() as f64 - 1.0) + 0.5) as usize;
    sorted_vals[idx.min(sorted_vals.len() - 1)]
}

// ---------------------------------------------------------------------------
// Zeit (alles UTC)
// ---------------------------------------------------------------------------
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn ts_parts(ts: f64) -> (i64, i64, i64, i64, i64, i64) {
    let total = if ts.is_finite() && ts >= 0.0 { ts.floor() as i64 } else { 0 };
    let days = total.div_euclid(86400);
    let rem = total.rem_euclid(86400);
    let (y, mo, d) = civil_from_days(days);
    (y, mo, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}

fn fmt_ts(ts: f64, secs: bool) -> String {
    let (y, mo, d, h, mi, s) = ts_parts(ts);
    if secs {
        format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, mo, d, h, mi, s)
    } else {
        format!("{:04}-{:02}-{:02} {:02}:{:02}", y, mo, d, h, mi)
    }
}

fn fmt_ts_iso(ts: f64) -> String {
    let (y, mo, d, h, mi, s) = ts_parts(ts);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, mo, d, h, mi, s)
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn parse_num_bytes(b: &[u8], i: usize, n: usize) -> Option<(i64, usize)> {
    if i + n > b.len() {
        return None;
    }
    let mut v: i64 = 0;
    for k in 0..n {
        let c = b[i + k];
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as i64;
    }
    Some((v, i + n))
}

/// Parst ISO-8601-ähnliche Zeitstempel: 2026-10-25[T| ]12:34[:56[.789]][Z|+02:00]
fn parse_iso_ts(s: &str) -> Option<f64> {
    let b = s.trim().as_bytes();
    let (y, i) = parse_num_bytes(b, 0, 4)?;
    if b.get(i) != Some(&b'-') {
        return None;
    }
    let (mo, i) = parse_num_bytes(b, i + 1, 2)?;
    let (d, i) = parse_num_bytes(b, i + 1, 2)?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    let mut secs = 0i64;
    let mut i = i;
    if i < b.len() && (b[i] == b'T' || b[i] == b' ') {
        let (h, j) = parse_num_bytes(b, i + 1, 2)?;
        if b.get(j) != Some(&b':') {
            return None;
        }
        let (mi, j) = parse_num_bytes(b, j + 1, 2)?;
        if h > 23 || mi > 59 {
            return None;
        }
        secs = h * 3600 + mi * 60;
        let mut j = j;
        if b.get(j) == Some(&b':') {
            let (s2, j2) = parse_num_bytes(b, j + 1, 2)?;
            if s2 > 60 {
                return None;
            }
            secs += s2;
            j = j2;
            if b.get(j) == Some(&b'.') {
                j += 1;
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
            }
        }
        i = j;
    }
    let mut off = 0i64;
    if i < b.len() {
        match b[i] {
            b'Z' | b'z' => {}
            b'+' | b'-' => {
                let sign = if b[i] == b'-' { -1 } else { 1 };
                let (oh, j) = parse_num_bytes(b, i + 1, 2)?;
                let mut om = 0i64;
                if b.get(j) == Some(&b':') {
                    let (m2, _) = parse_num_bytes(b, j + 1, 2)?;
                    om = m2;
                }
                off = sign * (oh * 3600 + om * 60);
            }
            _ => return None,
        }
    }
    Some((days_from_civil(y, mo, d) * 86400 + secs - off) as f64)
}

/// Zeitraum-Angabe: "24", "24h", "7d", "2w", "2026-10-01", "2026-10-01 12:00"
fn parse_since(spec: &str) -> Result<(f64, String), String> {
    let s = spec.trim();
    if s.is_empty() {
        return Err("leere Zeitangabe".to_string());
    }
    let lower = s.to_lowercase();
    let (num_part, mult) = if let Some(x) = lower.strip_suffix('h') {
        (x, 3600.0)
    } else if let Some(x) = lower.strip_suffix('d') {
        (x, 86400.0)
    } else if let Some(x) = lower.strip_suffix('w') {
        (x, 604800.0)
    } else {
        (lower.as_str(), 3600.0)
    };
    if let Ok(v) = num_part.parse::<f64>() {
        if v > 0.0 {
            let hours = v * mult / 3600.0;
            let label = if hours == 24.0 {
                "letzte 24 Std.".to_string()
            } else if mult == 3600.0 {
                format!("letzte {} Std.", v)
            } else if mult == 604800.0 {
                format!("letzte {} Tage", v * 7.0)
            } else {
                format!("letzte {} Tage", v)
            };
            return Ok((now() - hours * 3600.0, label));
        }
    }
    if let Some(ts) = parse_iso_ts(s) {
        return Ok((ts, format!("seit {}", fmt_ts(ts, false))));
    }
    Err(format!("unverständliche Zeitangabe '{}'", spec))
}

// ---------------------------------------------------------------------------
// Prozent-Dekodierung
// ---------------------------------------------------------------------------
fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Ersetzt Steuerzeichen (inkl. ESC = ANSI/Terminal-Escapes, CR/LF, TAB) durch
/// '·'. Diese Werte kommen direkt oder %-kodiert vom Client (URI, User-Agent,
/// IP laut Proxy-Headern) - ein Angreifer kann sie frei waehlen. Ohne diese
/// Saeuberung koennte eine praeparierte Anfrage (z. B. ein Scanner-Pfad mit
/// eingebetteter Escape-Sequenz) im Live-Modus oder Dashboard den Titel,
/// Cursor oder - je nach Terminal - mehr manipulieren ("Terminal-Escape-
/// Injection" durch Log-Daten). Wird an der Quelle (parse_line) UND nach dem
/// Dekodieren von %-Sequenzen (hier) angewendet, damit nichts durchrutscht.
fn sanitize(s: &str) -> String {
    if s.bytes().all(|b| b >= 0x20 && b != 0x7f) {
        return s.to_string();
    }
    s.chars()
        .map(|c| if (c as u32) < 0x20 || c as u32 == 0x7f { '·' } else { c })
        .collect()
}

fn unquote(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    sanitize(&String::from_utf8_lossy(&out))
}

// ---------------------------------------------------------------------------
// Minimaler JSON-Parser (DOM pro Zeile)
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        if let Json::Obj(pairs) = self {
            pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        } else {
            None
        }
    }

    fn as_str(&self) -> Option<&str> {
        if let Json::Str(s) = self {
            Some(s)
        } else {
            None
        }
    }

    fn as_f64(&self) -> Option<f64> {
        if let Json::Num(n) = self {
            Some(*n)
        } else {
            None
        }
    }

    fn display_string(&self) -> String {
        match self {
            Json::Str(s) => s.clone(),
            Json::Num(n) => {
                if n.fract() == 0.0 && n.abs() < 9e15 {
                    format!("{}", *n as i64)
                } else {
                    format!("{}", n)
                }
            }
            Json::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            _ => String::new(),
        }
    }
}

struct JParser<'a> {
    b: &'a [u8],
    i: usize,
    d: usize, // aktuelle Schachtelungstiefe
}

impl<'a> JParser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    /// Tiefenlimit: verhindert Stack-Ueberlauf bei absichtlich/zufaellig tief verschachtelten Zeilen.
    fn enter(&mut self) -> Result<(), ()> {
        self.d += 1;
        if self.d > 128 {
            Err(())
        } else {
            Ok(())
        }
    }

    fn lit(&mut self, s: &[u8]) -> Result<(), ()> {
        if self.b.len() - self.i < s.len() || &self.b[self.i..self.i + s.len()] != s {
            return Err(());
        }
        self.i += s.len();
        Ok(())
    }

    fn value(&mut self) -> Result<Json, ()> {
        self.ws();
        if self.i >= self.b.len() {
            return Err(());
        }
        match self.b[self.i] {
            b'{' => {
                self.enter()?;
                let r = self.object();
                self.d -= 1;
                r
            }
            b'[' => {
                self.enter()?;
                let r = self.array();
                self.d -= 1;
                r
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => {
                self.lit(b"true")?;
                Ok(Json::Bool(true))
            }
            b'f' => {
                self.lit(b"false")?;
                Ok(Json::Bool(false))
            }
            b'n' => {
                self.lit(b"null")?;
                Ok(Json::Null)
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(()),
        }
    }

    fn object(&mut self) -> Result<Json, ()> {
        self.i += 1;
        let mut pairs: Vec<(String, Json)> = Vec::new();
        self.ws();
        if self.i < self.b.len() && self.b[self.i] == b'}' {
            self.i += 1;
            return Ok(Json::Obj(pairs));
        }
        loop {
            self.ws();
            if self.i >= self.b.len() || self.b[self.i] != b'"' {
                return Err(());
            }
            let k = self.string()?;
            self.ws();
            if self.i >= self.b.len() || self.b[self.i] != b':' {
                return Err(());
            }
            self.i += 1;
            let v = self.value()?;
            pairs.push((k, v));
            self.ws();
            if self.i >= self.b.len() {
                return Err(());
            }
            match self.b[self.i] {
                b',' => {
                    self.i += 1;
                }
                b'}' => {
                    self.i += 1;
                    return Ok(Json::Obj(pairs));
                }
                _ => return Err(()),
            }
        }
    }

    fn array(&mut self) -> Result<Json, ()> {
        self.i += 1;
        let mut items: Vec<Json> = Vec::new();
        self.ws();
        if self.i < self.b.len() && self.b[self.i] == b']' {
            self.i += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            let v = self.value()?;
            items.push(v);
            self.ws();
            if self.i >= self.b.len() {
                return Err(());
            }
            match self.b[self.i] {
                b',' => {
                    self.i += 1;
                }
                b']' => {
                    self.i += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(()),
            }
        }
    }

    fn string(&mut self) -> Result<String, ()> {
        self.i += 1; // öffnendes Anführungszeichen
        let mut out: Vec<u8> = Vec::new();
        loop {
            if self.i >= self.b.len() {
                return Err(());
            }
            let c = self.b[self.i];
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(String::from_utf8_lossy(&out).into_owned());
                }
                b'\\' => {
                    self.i += 1;
                    if self.i >= self.b.len() {
                        return Err(());
                    }
                    let e = self.b[self.i];
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0C),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let cp = self.hex4()?;
                            let has_pair = self.i + 2 < self.b.len()
                                && self.b[self.i] == b'\\'
                                && self.b[self.i + 1] == b'u';
                            let ch = if (0xD800..0xDC00).contains(&cp) {
                                if has_pair {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if (0xDC00..0xE000).contains(&lo) {
                                        let c2 = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                        char::from_u32(c2).unwrap_or('\u{FFFD}')
                                    } else {
                                        '\u{FFFD}'
                                    }
                                } else {
                                    '\u{FFFD}'
                                }
                            } else if (0xDC00..0xE000).contains(&cp) {
                                '\u{FFFD}'
                            } else {
                                char::from_u32(cp).unwrap_or('\u{FFFD}')
                            };
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(()),
                    }
                }
                _ if c < 0x20 => return Err(()),
                _ => {
                    let start = self.i;
                    while self.i < self.b.len() {
                        let c = self.b[self.i];
                        if c == b'"' || c == b'\\' || c < 0x20 {
                            break;
                        }
                        self.i += 1;
                    }
                    out.extend_from_slice(&self.b[start..self.i]);
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, ()> {
        if self.i + 4 > self.b.len() {
            return Err(());
        }
        let mut v: u32 = 0;
        for k in 0..4 {
            let c = self.b[self.i + k];
            let d = match c {
                b'0'..=b'9' => (c - b'0') as u32,
                b'a'..=b'f' => (c - b'a' + 10) as u32,
                b'A'..=b'F' => (c - b'A' + 10) as u32,
                _ => return Err(()),
            };
            v = v * 16 + d;
        }
        self.i += 4;
        Ok(v)
    }

    fn number(&mut self) -> Result<Json, ()> {
        let start = self.i;
        if self.i < self.b.len() && self.b[self.i] == b'-' {
            self.i += 1;
        }
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        if self.i < self.b.len() && self.b[self.i] == b'.' {
            self.i += 1;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        if self.i < self.b.len() && (self.b[self.i] == b'e' || self.b[self.i] == b'E') {
            self.i += 1;
            if self.i < self.b.len() && (self.b[self.i] == b'+' || self.b[self.i] == b'-') {
                self.i += 1;
            }
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        if self.i == start {
            return Err(());
        }
        let txt = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| ())?;
        txt.parse::<f64>().map(Json::Num).map_err(|_| ())
    }
}

/// Wie json_parse, liefert bei Fehler die Byte-Position des Abbruchs (fuer den Selbsttest).
fn json_parse_diag(bytes: &[u8]) -> Result<(), usize> {
    let mut p = JParser { b: bytes, i: 0, d: 0 };
    match p.value() {
        Ok(_) => {
            p.ws();
            if p.i == p.b.len() { Ok(()) } else { Err(p.i) }
        }
        Err(_) => Err(p.i),
    }
}

fn json_parse(bytes: &[u8]) -> Result<Json, ()> {
    let mut p = JParser { b: bytes, i: 0, d: 0 };
    let v = p.value()?;
    p.ws();
    if p.i != p.b.len() {
        return Err(());
    }
    Ok(v)
}

// ---------------------------------------------------------------------------
// GZip / DEFLATE (streaming, CRC32-geprüft, Multi-Member)
// ---------------------------------------------------------------------------
const LENS: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LEXT: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTS: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DEXT: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
    13, 13,
];
const CLEN_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

fn gz_err(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn gz_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "gzip: unerwartetes Ende der Daten")
}

struct Huff {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huff {
    fn empty() -> Huff {
        Huff { counts: [0; 16], symbols: Vec::new() }
    }

    fn build(lengths: &[u8]) -> io::Result<Huff> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            counts[l as usize] += 1;
        }
        let mut offs = [0u16; 16];
        for i in 1..15 {
            offs[i + 1] = offs[i] + counts[i];
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        // Übersubscribed Codes sind korrupt; inkomplette erlaubt (puff-Semantik).
        let mut left: i32 = 1;
        for l in 1..16usize {
            left <<= 1;
            left -= counts[l] as i32;
            if left < 0 {
                return Err(gz_err("gzip: übersubscribierter Huffman-Code"));
            }
        }
        Ok(Huff { counts, symbols })
    }

    fn fixed() -> (Huff, Huff) {
        let mut lit = [0u8; 288];
        for i in 0..144usize {
            lit[i] = 8;
        }
        for i in 144..256usize {
            lit[i] = 9;
        }
        for i in 256..280usize {
            lit[i] = 7;
        }
        for i in 280..288usize {
            lit[i] = 8;
        }
        let dist = [5u8; 30];
        let l = Huff::build(&lit).unwrap_or_else(|_| Huff::empty());
        let d = Huff::build(&dist).unwrap_or_else(|_| Huff::empty());
        (l, d)
    }
}

/// Bit- und Byte-Eingabe für den Dekompressor (LSB-First, gepuffert).
struct BitIn<R> {
    inner: R,
    buf: Vec<u8>,
    pos: usize,
    bitbuf: u64,
    bitcnt: u32,
    eof: bool,
}

impl<R: Read> BitIn<R> {
    fn new(inner: R) -> BitIn<R> {
        BitIn { inner, buf: Vec::new(), pos: 0, bitbuf: 0, bitcnt: 0, eof: false }
    }

    fn fill(&mut self) -> io::Result<()> {
        if self.eof {
            return Ok(());
        }
        if self.pos > 0 {
            if self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            } else if self.pos > 65536 {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
        }
        let mut tmp = [0u8; 65536];
        let n = self.inner.read(&mut tmp)?;
        if n == 0 {
            self.eof = true;
        } else {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }

    fn avail(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn b(&self, i: usize) -> u8 {
        self.buf[self.pos + i]
    }

    fn skip(&mut self, n: usize) {
        self.pos += n;
    }

    fn need(&mut self, n: usize) -> io::Result<()> {
        while self.avail() < n {
            if self.eof {
                return Err(gz_eof());
            }
            self.fill()?;
        }
        Ok(())
    }

    fn bits(&mut self, n: u32) -> io::Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        while self.bitcnt < n {
            if self.pos < self.buf.len() {
                let byte = self.buf[self.pos];
                self.pos += 1;
                self.bitbuf |= (byte as u64) << self.bitcnt;
                self.bitcnt += 8;
            } else {
                if !self.eof {
                    self.fill()?;
                }
                if self.pos >= self.buf.len() {
                    return Err(gz_eof());
                }
            }
        }
        let mask = (1u64 << n) - 1;
        let v = (self.bitbuf & mask) as u32;
        self.bitbuf >>= n;
        self.bitcnt -= n;
        Ok(v)
    }

    fn has_gzip_magic(&self) -> bool {
        self.avail() >= 2 && self.b(0) == 0x1f && self.b(1) == 0x8b
    }
}

fn decode_sym<R: Read>(bi: &mut BitIn<R>, h: &Huff) -> io::Result<u16> {
    let mut code: i32 = 0;
    let mut first: i32 = 0;
    let mut index: i32 = 0;
    for len in 1..16usize {
        code |= bi.bits(1)? as i32;
        let count = h.counts[len] as i32;
        if code - first < count {
            let idx = (index + (code - first)) as usize;
            if idx < h.symbols.len() {
                return Ok(h.symbols[idx]);
            }
            return Err(gz_err("gzip: ungültiger Huffman-Code"));
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    Err(gz_err("gzip: ungültiger Huffman-Code"))
}

struct GzDecoder<R> {
    bi: BitIn<R>,
    st: GzSt,
    bfinal: bool,
    block: bool,                  // gerade in einem Huffman-Block (Symbole folgen, kein Header)
    lit: Huff,
    dist: Huff,
    copy: Option<(usize, usize)>, // (verbleibende Länge, Distanz)
    raw: Option<usize>,            // verbleibende Stored-Bytes
    win: VecDeque<u8>,             // Sliding-Window: History fuer Rueckverweise, fest auf 32768 Bytes gedeckelt
    out: VecDeque<u8>,             // Ausgabe-Puffer, von Read::read() entnommen (unabhaengig vom Fenster!)
    crc: u32,
    crc_table: [u32; 256],
    isize_: u64,
}

impl<R: Read> GzDecoder<R> {
    fn new(inner: R) -> GzDecoder<R> {
        let mut table = [0u32; 256];
        for n in 0..256usize {
            let mut c = n as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB88320 ^ (c >> 1) } else { c >> 1 };
            }
            table[n] = c;
        }
        GzDecoder {
            bi: BitIn::new(inner),
            st: GzSt::Header,
            bfinal: false,
            block: false,
            lit: Huff::empty(),
            dist: Huff::empty(),
            copy: None,
            raw: None,
            win: VecDeque::new(),
            out: VecDeque::new(),
            crc: 0xFFFFFFFF,
            crc_table: table,
            isize_: 0,
        }
    }
}

#[derive(PartialEq, Clone, Copy)]
enum GzSt {
    Header,
    Blocks,
    Trailer,
    Done,
}

impl<R: Read> GzDecoder<R> {
    fn crc_byte(&mut self, b: u8) {
        let idx = ((self.crc ^ b as u32) & 0xFF) as usize;
        self.crc = (self.crc >> 8) ^ self.crc_table[idx];
    }

    /// Gibt ein dekomprimiertes Byte aus: CRC aktualisieren, in die Ausgabe
    /// legen (fuer Read::read) UND im Sliding-Window behalten (fuer spaetere
    /// Rueckverweise). Die beiden duerfen NICHT dasselbe VecDeque sein, sonst
    /// verliert das Fenster seine Historie, sobald der Leser die Ausgabe
    /// abholt - das fuehrte vorher zu "ungueltige Distanz" bei jeder Datei
    /// über 64 KiB.
    fn emit(&mut self, byte: u8) {
        self.crc_byte(byte);
        self.isize_ += 1;
        self.win.push_back(byte);
        if self.win.len() > 32768 {
            self.win.pop_front();
        }
        self.out.push_back(byte);
    }

    fn pump(&mut self) -> io::Result<()> {
        match self.st {
            GzSt::Header => {
                self.bi.need(10)?;
                if self.bi.b(0) != 0x1f || self.bi.b(1) != 0x8b {
                    return Err(gz_err("gzip: keine gzip-Datei (Magie fehlt)"));
                }
                let cm = self.bi.b(2);
                let flg = self.bi.b(3);
                if cm != 8 {
                    return Err(gz_err("gzip: unbekannte Kompressionsmethode"));
                }
                self.bi.skip(10);
                if flg & 0x04 != 0 {
                    // FEXTRA
                    self.bi.need(2)?;
                    let xlen = self.bi.b(0) as usize | ((self.bi.b(1) as usize) << 8);
                    self.bi.skip(2);
                    self.bi.need(xlen)?;
                    self.bi.skip(xlen);
                }
                if flg & 0x08 != 0 {
                    // FNAME
                    loop {
                        self.bi.need(1)?;
                        let b = self.bi.b(0);
                        self.bi.skip(1);
                        if b == 0 {
                            break;
                        }
                    }
                }
                if flg & 0x10 != 0 {
                    // FCOMMENT
                    loop {
                        self.bi.need(1)?;
                        let b = self.bi.b(0);
                        self.bi.skip(1);
                        if b == 0 {
                            break;
                        }
                    }
                }
                if flg & 0x02 != 0 {
                    // FHCRC (wird ignoriert)
                    self.bi.need(2)?;
                    self.bi.skip(2);
                }
                self.crc = 0xFFFFFFFF;
                self.isize_ = 0;
                self.win.clear(); // jeder Member ist eigenstaendig (keine Rueckverweise ueber Member)
                self.copy = None;
                self.raw = None;
                self.bfinal = false;
                self.block = false;
                self.st = GzSt::Blocks;
                Ok(())
            }
            GzSt::Blocks => {
                let cap = 64 * 1024usize;
                while self.out.len() < cap {
                    if !self.step()? {
                        return Ok(());
                    }
                }
                Ok(())
            }
            GzSt::Trailer => {
                // Der Block-Strom endet i. d. R. mitten in einem Byte: Restbits
                // verwerfen, sonst werden sie dem naechsten Member als Bits
                // untergeschoben (Multi-Member-Archive).
                self.bi.bitbuf = 0;
                self.bi.bitcnt = 0;
                self.bi.need(8)?;
                let stored_crc = self.bi.b(0) as u32
                    | (self.bi.b(1) as u32) << 8
                    | (self.bi.b(2) as u32) << 16
                    | (self.bi.b(3) as u32) << 24;
                let stored_len = self.bi.b(4) as u32
                    | (self.bi.b(5) as u32) << 8
                    | (self.bi.b(6) as u32) << 16
                    | (self.bi.b(7) as u32) << 24;
                self.bi.skip(8);
                if (!self.crc) != stored_crc {
                    return Err(gz_err("gzip: CRC32-Fehler (Datei beschädigt?)"));
                }
                if (self.isize_ & 0xFFFF_FFFF) != stored_len as u64 {
                    return Err(gz_err("gzip: Längen-Fehler (Datei beschädigt?)"));
                }
                // Weiterer Member? (gzip-Dateien können mehrere Member enthalten)
                if self.bi.has_gzip_magic() {
                    self.st = GzSt::Header;
                } else if self.bi.avail() >= 2 || self.bi.eof {
                    // nachfolgende Daten sind kein gzip -> tolerant beenden
                    self.st = GzSt::Done;
                } else {
                    self.bi.fill()?;
                    if self.bi.has_gzip_magic() {
                        self.st = GzSt::Header;
                    } else {
                        self.st = GzSt::Done;
                    }
                }
                Ok(())
            }
            GzSt::Done => Ok(()),
        }
    }

    /// Ein Dekodier-Schritt. false = Member/Stream zu Ende (Zustand gewechselt).
    fn step(&mut self) -> io::Result<bool> {
        // laufende Stored-Bytes ausgeben
        if let Some(rem) = self.raw {
            if rem == 0 {
                self.raw = None;
                if self.bfinal {
                    // Letzter Block war ein Stored-Block: jetzt folgt der Trailer,
                    // kein neuer Block-Header.
                    self.st = GzSt::Trailer;
                    return Ok(false);
                }
            } else {
                if self.bi.avail() == 0 {
                    if self.bi.eof {
                        return Err(gz_eof());
                    }
                    self.bi.fill()?;
                    return Ok(true);
                }
                let n = rem.min(self.bi.avail()).min(4096);
                let start = self.bi.pos;
                for k in 0..n {
                    let byte = self.bi.buf[start + k];
                    self.emit(byte);
                }
                self.bi.skip(n);
                self.raw = Some(rem - n);
                return Ok(true);
            }
        }
        // laufende LZ-Kopie
        if let Some((mut rem, dist)) = self.copy {
            if rem == 0 {
                self.copy = None;
            } else {
                if dist > self.win.len() {
                    return Err(gz_err("gzip: ungültige Distanz"));
                }
                let n = rem.min(4096);
                for _ in 0..n {
                    // idx bei JEDER Iteration neu aus der aktuellen Fensterlaenge
                    // bestimmen: emit() kann das Fenster vorne kappen (Cap bei
                    // 32768 Byte), was alle Indizes um eins verschiebt. Das
                    // Fenster ist nie kuerzer als dist (s. Pruefung oben, und
                    // der Cap haelt stets >= min(gesamte Ausgabe, 32768) vor).
                    let idx = self.win.len() - dist;
                    let byte = self.win[idx];
                    self.emit(byte);
                }
                rem -= n;
                self.copy = if rem == 0 { None } else { Some((rem, dist)) };
                return Ok(true);
            }
        }
        // Mitten in einem Huffman-Block? Dann Symbole weiterlesen (kein neuer Header).
        if self.block {
            return self.decode_block();
        }
        // neues Block-Header-Symbol lesen
        let b = self.bi.bits(3)?;
        self.bfinal = (b & 1) != 0;
        let btype = (b >> 1) & 3;
        match btype {
            0 => {
                // Stored: an Byte-Grenze ausrichten
                let drop = self.bi.bitcnt % 8;
                self.bi.bitbuf >>= drop;
                self.bi.bitcnt -= drop;
                self.bi.need(4)?;
                let len = self.bi.b(0) as usize | ((self.bi.b(1) as usize) << 8);
                let nlen = self.bi.b(2) as usize | ((self.bi.b(3) as usize) << 8);
                self.bi.skip(4);
                if nlen != (!len & 0xFFFF) {
                    return Err(gz_err("gzip: Stored-Block-Länge ungültig"));
                }
                self.raw = Some(len);
                Ok(true)
            }
            1 => {
                let (lit, dist) = Huff::fixed();
                self.lit = lit;
                self.dist = dist;
                self.block = true;
                self.decode_block()
            }
            2 => {
                self.read_dynamic_tables()?;
                self.block = true;
                self.decode_block()
            }
            _ => Err(gz_err("gzip: ungültiger Block-Typ")),
        }
    }

    fn read_dynamic_tables(&mut self) -> io::Result<()> {
        let hlit = self.bi.bits(5)? as usize + 257;
        let hdist = self.bi.bits(5)? as usize + 1;
        let hclen = self.bi.bits(4)? as usize + 4;
        let mut clen = [0u8; 19];
        for i in 0..hclen {
            clen[CLEN_ORDER[i]] = self.bi.bits(3)? as u8;
        }
        let ch = Huff::build(&clen)?;
        let total = hlit + hdist;
        let mut lengths = vec![0u8; total];
        let mut i = 0usize;
        while i < total {
            let sym = decode_sym(&mut self.bi, &ch)?;
            match sym {
                0..=15 => {
                    lengths[i] = sym as u8;
                    i += 1;
                }
                16 => {
                    if i == 0 {
                        return Err(gz_err("gzip: Wiederholung ohne vorherige Länge"));
                    }
                    let prev = lengths[i - 1];
                    let rep = 3 + self.bi.bits(2)? as usize;
                    if i + rep > total {
                        return Err(gz_err("gzip: Code-Längen laufen über"));
                    }
                    for _ in 0..rep {
                        lengths[i] = prev;
                        i += 1;
                    }
                }
                17 => {
                    let rep = 3 + self.bi.bits(3)? as usize;
                    if i + rep > total {
                        return Err(gz_err("gzip: Code-Längen laufen über"));
                    }
                    i += rep;
                }
                18 => {
                    let rep = 11 + self.bi.bits(7)? as usize;
                    if i + rep > total {
                        return Err(gz_err("gzip: Code-Längen laufen über"));
                    }
                    i += rep;
                }
                _ => return Err(gz_err("gzip: ungültige Code-Länge")),
            }
        }
        self.lit = Huff::build(&lengths[..hlit])?;
        self.dist = Huff::build(&lengths[hlit..])?;
        Ok(())
    }

    fn decode_block(&mut self) -> io::Result<bool> {
        loop {
            let sym = decode_sym(&mut self.bi, &self.lit)?;
            if sym < 256 {
                let byte = sym as u8;
                self.emit(byte);
            } else if sym == 256 {
                self.block = false;
                if self.bfinal {
                    self.st = GzSt::Trailer;
                    return Ok(false);
                }
                return Ok(true); // nächster Block folgt
            } else {
                let li = sym as usize - 257;
                if li >= 29 {
                    return Err(gz_err("gzip: ungültiger Längen-Code"));
                }
                let len = LENS[li] as usize + self.bi.bits(LEXT[li] as u32)? as usize;
                let dsym = decode_sym(&mut self.bi, &self.dist)? as usize;
                if dsym >= 30 {
                    return Err(gz_err("gzip: ungültiger Distanz-Code"));
                }
                let dist = DISTS[dsym] as usize + self.bi.bits(DEXT[dsym] as u32)? as usize;
                if dist == 0 || dist > self.win.len() {
                    return Err(gz_err("gzip: ungültige Distanz"));
                }
                self.copy = Some((len, dist));
                return Ok(true);
            }
            if self.out.len() >= 64 * 1024 {
                return Ok(true);
            }
        }
    }
}

impl<R: Read> Read for GzDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.out.is_empty() {
                let n = buf.len().min(self.out.len());
                for k in 0..n {
                    buf[k] = self.out.pop_front().unwrap_or(0);
                }
                return Ok(n);
            }
            if self.st == GzSt::Done {
                return Ok(0);
            }
            self.pump()?;
        }
    }
}

// ---------------------------------------------------------------------------
// Datensatz + Zeilen-Parsing
// ---------------------------------------------------------------------------
struct Rec {
    ts: f64,
    src: u16,
    status: u16,
    method: String,
    uri: String,
    ip: String,
    user: String,
    ua: String,
    size: u64,
    bytes_in: u64,
    dur: f64,
    /// true = vom Filter aussortiert, wird nur der Forensik gezeigt (nicht den Statistiken)
    hidden: bool,
    /// Content-Type der Antwort (nur bei 2xx auf sensible Pfade erfasst, sonst leer)
    ctype: String,
}

#[derive(Default)]
struct Audit {
    lines: u64,
    json: u64,
    norequest: u64,
    nonaccess: u64,
    nonaccess_by_src: HashMap<u16, u64>,
}

impl Audit {
    fn merge(&mut self, other: Audit) {
        self.lines += other.lines;
        self.json += other.json;
        self.norequest += other.norequest;
        self.nonaccess += other.nonaccess;
        for (k, v) in other.nonaccess_by_src {
            *self.nonaccess_by_src.entry(k).or_insert(0) += v;
        }
    }
}

// Nutzername nur aus eindeutigen Nextcloud-DAV-Pfaden; öffentliche Shares
// (/public.php/dav/...) bleiben außen vor.
const DAV_SECTIONS: [&str; 7] = [
    "files",
    "calendars",
    "uploads",
    "trashbin",
    "versions",
    "addressbooks/users",
    "principals/users",
];

fn dav_user(uri: &str) -> Option<String> {
    let marker = "/remote.php/dav/";
    let idx = uri.find(marker)?;
    let rest = &uri[idx + marker.len()..];
    for &sec in DAV_SECTIONS.iter() {
        if let Some(after) = rest.strip_prefix(sec) {
            if let Some(seg_start) = after.strip_prefix('/') {
                let seg: &str = seg_start
                    .split(|c| c == '/' || c == '?' || c == '#')
                    .next()
                    .unwrap_or("");
                if !seg.is_empty() {
                    return Some(unquote(seg));
                }
            }
        }
    }
    None
}

fn opt_str(v: Option<&Json>) -> Option<&str> {
    v.and_then(|x| x.as_str()).filter(|s| !s.is_empty())
}

fn parse_line(line: &str, src: u16, access_only: bool, audit: &mut Audit) -> Option<Rec> {
    let j = match json_parse(line.as_bytes()) {
        Ok(v) => v,
        Err(_) => {
            audit.json += 1;
            return None;
        }
    };
    if !matches!(j, Json::Obj(_)) {
        audit.json += 1;
        return None;
    }
    let req = match j.get("request") {
        Some(v) if matches!(v, Json::Obj(_)) => v,
        _ => {
            audit.norequest += 1;
            return None;
        }
    };
    if access_only {
        if let Some(lg) = j.get("logger").and_then(|v| v.as_str()) {
            if !lg.contains("http.log.access") {
                audit.nonaccess += 1;
                *audit.nonaccess_by_src.entry(src).or_insert(0) += 1;
                return None;
            }
        }
    }

    let ts = match j.get("ts") {
        Some(Json::Num(n)) => *n,
        Some(Json::Str(s)) => parse_iso_ts(s).unwrap_or(0.0),
        _ => 0.0,
    };
    let status = match j.get("status") {
        Some(Json::Num(n)) if *n >= 0.0 && *n < 1000.0 && n.fract() == 0.0 => *n as u16,
        _ => 0,
    };
    // Alles unterhalb hier kommt wortwoertlich vom Client (Methode, Pfad, IP
    // laut Proxy-Header, User-Agent). sanitize() entfernt rohe Steuerzeichen
    // (siehe Kommentar dort) BEVOR diese Werte irgendwo angezeigt, exportiert
    // oder in eine Blockliste geschrieben werden - unabhaengig vom Format,
    // das sie spaeter (z. B. CSV/JSON) durchlaufen.
    let method = sanitize(opt_str(req.get("method")).unwrap_or("-"));
    let uri = sanitize(opt_str(req.get("uri")).unwrap_or(""));
    let ip = sanitize(
        opt_str(req.get("client_ip"))
            .or_else(|| opt_str(req.get("remote_ip")))
            .unwrap_or("-"),
    );

    let mut ua = String::new();
    if let Some(hdr) = req.get("headers") {
        if let Some(hv) = hdr.get("User-Agent") {
            match hv {
                Json::Arr(a) if !a.is_empty() => ua = a[0].display_string(),
                Json::Str(s) => ua = s.clone(),
                _ => {}
            }
        }
    }
    let ua = sanitize(&ua);

    let user = sanitize(&match j.get("user_id") {
        Some(v) => {
            let s = v.display_string();
            if s.is_empty() {
                dav_user(&uri).unwrap_or_else(|| "-".to_string())
            } else {
                s
            }
        }
        None => dav_user(&uri).unwrap_or_else(|| "-".to_string()),
    });

    let size = match j.get("size") {
        Some(Json::Num(n)) if *n > 0.0 => *n as u64,
        _ => 0,
    };
    let bytes_in = match j.get("bytes_read") {
        Some(Json::Num(n)) if *n > 0.0 => *n as u64,
        _ => 0,
    };
    let dur = match j.get("duration") {
        Some(Json::Num(n)) => *n,
        _ => 0.0,
    };

    let mut ctype = String::new();
    if (status == 200 || status == 206) && size > 0 && sensitive_kind(&uri.split('?').next().unwrap_or("").to_lowercase()).is_some() {
        if let Some(h) = j.get("resp_headers").and_then(|h| h.get("Content-Type")) {
            let raw = match h {
                Json::Arr(a) if !a.is_empty() => a[0].display_string(),
                Json::Str(s) => s.clone(),
                _ => String::new(),
            };
            let main = raw.split(';').next().unwrap_or("").trim().to_lowercase();
            ctype = sanitize(&main).chars().take(40).collect();
        }
    }

    Some(Rec {
        ts,
        src,
        status,
        method,
        uri,
        ip,
        user,
        ua,
        size,
        bytes_in,
        dur,
        hidden: false,
        ctype,
    })
}

// ---------------------------------------------------------------------------
// Klassifikation
// ---------------------------------------------------------------------------
/// 0 = intern4, 1 = intern6, 2 = extern4, 3 = extern6.
/// "intern" umfasst privat, Loopback, Link-Local, CGNAT/Tailscale, ULA.
fn ip_kind_idx(ip: &str) -> usize {
    if ip.contains(':') {
        let l = ip.to_lowercase();
        let l = l.as_str();
        if l == "::1" || l == "::" || l.starts_with("::ffff:") {
            return 1;
        }
        if l.starts_with("fe8") || l.starts_with("fe9") || l.starts_with("fea") || l.starts_with("feb") {
            return 1; // Link-Local
        }
        if l.starts_with("fc") || l.starts_with("fd") {
            return 1; // Unique Local
        }
        if l.starts_with("ff") {
            return 1; // Multicast
        }
        3
    } else {
        let parts: Vec<&str> = ip.split('.').collect();
        if parts.len() == 4 {
            // Jedes Oktett muss 0-255 sein (ohne fuehrende Null wie "01", das
            // manche Parser uneindeutig als oktal lesen); sonst ist es keine
            // echte IPv4-Adresse (z. B. manipulierter X-Forwarded-For-Wert).
            let mut octets = [0u32; 4];
            let mut ok = true;
            for (i, p) in parts.iter().enumerate() {
                let valid_digits = !p.is_empty()
                    && p.len() <= 3
                    && p.bytes().all(|c| c.is_ascii_digit())
                    && !(p.len() > 1 && p.starts_with('0'));
                match (valid_digits, p.parse::<u32>()) {
                    (true, Ok(v)) if v <= 255 => octets[i] = v,
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                return 2;
            }
            let a = octets[0];
            let b = octets[1];
            let is_intern = a == 10
                || a == 127
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 169 && b == 254)
                || (a == 100 && (64..=127).contains(&b))
                || a == 0
                || (a == 192 && b == 0 && (parts[2] == "0" || parts[2] == "2"))
                || (a == 198 && (b == 18 || b == 19));
            if is_intern {
                0
            } else {
                2
            }
        } else {
            2 // keine gültige IP (z. B. "-") -> extern4 wie im Python-Skript
        }
    }
}

fn classify_client(ua: &str) -> &'static str {
    if ua.is_empty() {
        return "(kein User-Agent)";
    }
    let u = ua.to_lowercase();
    let u = u.as_str();
    if u.contains("rclone") {
        return "rclone";
    }
    if u.contains("mirall") || u.contains("nextcloud") {
        return "Nextcloud-Client";
    }
    if u.contains("davx5") || u.contains("davdroid") {
        return "DAVx5 (Android)";
    }
    if u.contains("dataaccessd")
        || u.contains("calendaragent")
        || u.contains("cfnetwork")
        || u.contains("darwin")
        || u.contains("accountsd")
    {
        return "Apple Sync (iOS/macOS)";
    }
    let has = |subs: &[&str]| subs.iter().any(|s| u.contains(*s));
    if has(&["networkingextension", "com.apple.", "remindd"]) {
        return "Apple Sync (iOS/macOS)";
    }
    if has(&["schildichat", "element x", "element nightly", "element/", "matrix-rust-sdk"]) {
        return "Matrix-Apps";
    }
    if has(&["synapse/", "tuwunel", "zendrite", "dendrite", "matrixroomssearch", "matrix.gateway", "conduit/"]) {
        return "Matrix-Server (Föderation)";
    }
    if has(&["wordpress", "jetpack"]) {
        return "WordPress / Jetpack";
    }
    if has(&["nextpush", "unifiedpush", "ntfy"]) {
        return "Push (UnifiedPush)";
    }
    if has(&[
        "pentest", "websiphon", "l9explore", "l9tcpid", "detection probes", "cve-", "reconx", "zmap", "cgrab",
        "security research", "security-auditor", "-probe", "public-key-research", "libredtail", "crusader-worker",
        "wpnshell", "masscan", "synyapse", "nuclei", "sqlmap", "nikto", "dirbuster", "gobuster", "wfuzz", "ffuf",
    ]) || u.starts_with("nday") || u.starts_with("hello world")
        || u.starts_with("hello, world")
    {
        return "Scanner / Pentest";
    }
    if has(&[
        "facebookexternalhit", "googleother", "whatsapp", "feinler", "keywatch", "stablecat", "first-sight",
        "ct-monitor", "googleassociationservice", "nameserver-checker", "domainextractor", "risikomonitor", "impressumsabgleich", "xenu", "gregarius", "web downloader", "uptime", "pingdom", "statuscake",
    ]) {
        return "Bots / Crawler";
    }
    if has(&[
        "ktor-client", "dart/", "dalvik", "org.tasks", "com.dreautall", "bitwarden", "immich", "antennapod",
        "ampache", "saber/", "evolution/", "gnome-online-accounts", "libsoup", "polycom", "flutter", "home assistant", "homeassistant",
    ]) {
        return "Apps (Mobil & Desktop)";
    }
    if has(&["apachebench", "fasthttp", "node-fetch", "node.js", "axios", "guzzlehttp", "scrapy", "lavf"])
        || u == "node"
    {
        return "Skripte / Tools";
    }
    if u.contains("bot")
        || u.contains("crawl")
        || u.contains("spider")
        || u.contains("scan")
        || u.contains("nmap")
        || u.contains("masscan")
        || u.contains("zgrab")
        || u.contains("censys")
        || u.contains("shodan")
    {
        return "Bots / Crawler";
    }
    if u.contains("curl")
        || u.contains("wget")
        || u.contains("python")
        || u.contains("go-http")
        || u.contains("libwww")
        || u.contains("okhttp")
        || u.contains("java/")
        || u.contains("httpx")
        || u.contains("aiohttp")
        || u.contains("postman")
    {
        return "Skripte / Tools";
    }
    if u.contains("mozilla")
        || u.contains("chrome")
        || u.contains("safari")
        || u.contains("firefox")
        || u.contains("edg/")
        || u.contains("opera")
    {
        return "Browser";
    }
    "Sonstige"
}

const SCAN_SUBS: [&str; 28] = [
    "/.env",
    "/.git",
    "/.aws",
    "/.ssh",
    "/.ds_store",
    "/phpmyadmin",
    "/pma/",
    "/xmlrpc.php",
    "/cgi-bin",
    "/actuator",
    "/vendor/phpunit",
    "/etc/passwd",
    "../",
    "%2e%2e",
    "/eval-stdin",
    "/server-status",
    "/hnap1",
    "/boaform",
    "/wp-config",
    "/config.php",
    "/config.json",
    "/config.yaml",
    "/config.yml",
    "/solr/",
    "/jenkins",
    "/manager/html",
    "/shell.php",
    "/setup.cgi",
];

/// Scan-Pfad, aber xmlrpc.php von Jetpack/WordPress selbst ist legitimer Verkehr.
fn is_scan_req(lower_path: &str, ua: &str) -> bool {
    if !is_scan(lower_path) {
        return false;
    }
    if lower_path.contains("/xmlrpc.php") {
        let u = ua.to_lowercase();
        if u.contains("jetpack") || u.contains("wordpress") {
            return false;
        }
    }
    true
}

fn is_scan(lower_path: &str) -> bool {
    SCAN_SUBS.iter().any(|s| lower_path.contains(*s))
        || lower_path.ends_with(".sql")
        || lower_path.ends_with(".sql.gz")
        || lower_path.ends_with(".bak")
}

/// Dauerverbindungen: Dauer sagt hier nichts über Geschwindigkeit aus.
fn is_longpoll(path: &str) -> bool {
    (path.contains("/_matrix/client/") && path.contains("/sync"))
        || (path.contains("/apps/spreed/api/") && path.contains("/pull"))
        || path.contains("/notifications/hub")
        || path.contains("/push/ws")
        || path.contains("/apps/uppush/device")
        || path.contains("/apps/notify_push")
        || path.ends_with("/ws")
}

/// Erste 3 Pfad-Segmente (wie "/".join(path.split("/")[:4]) in Python).
fn first_segments(path: &str) -> String {
    let s = path.split('/').take(4).collect::<Vec<&str>>().join("/");
    if s.is_empty() {
        "/".to_string()
    } else {
        s
    }
}

// ---------------------------------------------------------------------------
// Filter
// ---------------------------------------------------------------------------
#[derive(Clone)]
enum StatusSel {
    All,
    Err,
    Codes(Vec<u16>),
}

#[derive(Clone)]
enum PathSel {
    All,
    Cal,
    Files,
    Sub(String),
}

#[derive(Clone)]
struct Filter {
    no_rclone: bool,
    no_207: bool,
    status: StatusSel,
    path: PathSel,
    ua: Option<Vec<String>>, // Alternativen (ODER), Kleinschreibung
    user: String,
    ip: String,
    since: Option<f64>,
    since_label: String,
}

impl Filter {
    fn new() -> Filter {
        Filter {
            no_rclone: true,
            no_207: true,
            status: StatusSel::All,
            path: PathSel::All,
            ua: None,
            user: String::new(),
            ip: String::new(),
            since: None,
            since_label: String::new(),
        }
    }

    fn matches(&self, r: &Rec) -> bool {
        if let Some(since) = self.since {
            if r.ts < since {
                return false;
            }
        }
        if self.no_rclone && r.ua.to_lowercase().contains("rclone") {
            return false;
        }
        if self.no_207 && r.status == 207 {
            return false;
        }
        match &self.status {
            StatusSel::All => {}
            StatusSel::Err => {
                if r.status < 400 {
                    return false;
                }
            }
            StatusSel::Codes(list) => {
                if !list.contains(&r.status) {
                    return false;
                }
            }
        }
        match &self.path {
            PathSel::All => {}
            PathSel::Cal => {
                if !(r.uri.contains("/calendar/")
                    || r.uri.contains("/calendars/")
                    || r.uri.contains("/remote.php/dav"))
                {
                    return false;
                }
            }
            PathSel::Files => {
                if !r.uri.contains("/remote.php/dav/files/") {
                    return false;
                }
            }
            PathSel::Sub(s) => {
                if !r.uri.contains(s.as_str()) {
                    return false;
                }
            }
        }
        if let Some(alts) = &self.ua {
            let hay = r.ua.to_lowercase();
            if !alts.iter().any(|a| hay.contains(a.as_str())) {
                return false;
            }
        }
        if !self.user.is_empty() && !r.user.contains(&self.user) && !r.uri.contains(&self.user) {
            return false;
        }
        if !self.ip.is_empty() && r.ip != self.ip {
            return false;
        }
        true
    }
}

fn ua_alternatives(spec: &str) -> Option<Vec<String>> {
    let alts: Vec<String> = spec
        .split('|')
        .map(|x| x.trim().to_lowercase())
        .filter(|x| !x.is_empty())
        .collect();
    if alts.is_empty() {
        None
    } else {
        Some(alts)
    }
}

fn parse_status_sel(s: &str) -> Option<StatusSel> {
    let t = s.trim();
    if t.is_empty() || t == "1" || t.eq_ignore_ascii_case("alle") {
        return Some(StatusSel::All);
    }
    if t.eq_ignore_ascii_case("err") || t == "2" || t.eq_ignore_ascii_case("fehler") {
        return Some(StatusSel::Err);
    }
    let mut codes = Vec::new();
    for part in t.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        match p.parse::<u16>() {
            Ok(c) => codes.push(c),
            Err(_) => return None,
        }
    }
    if codes.is_empty() {
        None
    } else {
        Some(StatusSel::Codes(codes))
    }
}

fn describe_filters(f: &Filter) -> String {
    let mut parts: Vec<String> = Vec::new();
    if f.no_rclone {
        parts.push("ohne rclone".to_string());
    }
    if f.no_207 {
        parts.push("ohne 207".to_string());
    }
    match &f.status {
        StatusSel::All => {}
        StatusSel::Err => parts.push("nur Fehler (4xx/5xx)".to_string()),
        StatusSel::Codes(list) => {
            if list.len() == 1 && list[0] == 401 {
                parts.push("nur 401".to_string());
            } else {
                parts.push(format!(
                    "Status {}",
                    list.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(",")
                ));
            }
        }
    }
    match &f.path {
        PathSel::All => {}
        PathSel::Cal => parts.push("Kalender/Kontakte".to_string()),
        PathSel::Files => parts.push("Dateisync".to_string()),
        PathSel::Sub(s) => parts.push(format!("Pfad ~ {}", s)),
    }
    if let Some(alts) = &f.ua {
        parts.push(format!("Gerät ~ {}", alts.join("|")));
    }
    if !f.user.is_empty() {
        parts.push(format!("User ~ {}", f.user));
    }
    if !f.ip.is_empty() {
        parts.push(format!("IP = {}", f.ip));
    }
    if !f.since_label.is_empty() {
        parts.push(f.since_label.clone());
    }
    if parts.is_empty() {
        "keine".to_string()
    } else {
        parts.join(", ")
    }
}

// ---------------------------------------------------------------------------
// Statistik
// ---------------------------------------------------------------------------
const CAP: usize = 300000; // max. verschiedene Schlüssel pro Top-Liste (Speicherschutz)

struct IpAgg {
    n: u64,
    err: u64,
}

struct SourceStat {
    n: u64,
    bytes: u64,
    e4: u64,
    e5: u64,
    ips: HashSet<String>,
    durs: Vec<f64>,
}

impl SourceStat {
    fn new() -> SourceStat {
        SourceStat { n: 0, bytes: 0, e4: 0, e5: 0, ips: HashSet::new(), durs: Vec::new() }
    }
}

struct Stats {
    n: u64,
    first: Option<f64>,
    last: Option<f64>,
    bytes_out: u64,
    bytes_in: u64,
    classes: [u64; 6],
    codes: HashMap<u16, u64>,
    methods: HashMap<String, u64>,
    minutes: HashMap<i64, u64>,
    err_minutes: HashMap<i64, u64>,
    heat: [[u64; 24]; 7],
    ips: HashMap<String, IpAgg>,
    ip_kinds: [u64; 4],
    f401: HashMap<(u16, String), u64>,
    srcs: Vec<SourceStat>,
    users: HashMap<String, u64>,
    clients: HashMap<&'static str, u64>,
    other_ua: HashMap<String, u64>,
    endpoints: HashMap<String, u64>,
    paths: HashMap<String, u64>,
    err_paths: HashMap<String, u64>,
    capped: bool,
    scan: HashMap<String, (u64, String)>, // ip -> (Anzahl, Beispiel-Pfad)
    scan_total: u64,
    wp_login: HashMap<String, u64>,
    wp_login_ok: u64,
    ws: HashMap<u16, (u64, f64)>,
    slow: Vec<(f64, u64, u16, String, u16)>,
    big: Vec<(u64, u64, u16, String)>,
    seq: u64,
}

fn bump_cap(map: &mut HashMap<String, u64>, key: &str, cap: usize) -> bool {
    if let Some(v) = map.get_mut(key) {
        *v += 1;
        return true;
    }
    if map.len() < cap {
        map.insert(key.to_string(), 1);
        return true;
    }
    false
}

impl Stats {
    fn new(nsrc: usize) -> Stats {
        let mut srcs = Vec::with_capacity(nsrc);
        for _ in 0..nsrc {
            srcs.push(SourceStat::new());
        }
        Stats {
            n: 0,
            first: None,
            last: None,
            bytes_out: 0,
            bytes_in: 0,
            classes: [0; 6],
            codes: HashMap::new(),
            methods: HashMap::new(),
            minutes: HashMap::new(),
            err_minutes: HashMap::new(),
            heat: [[0; 24]; 7],
            ips: HashMap::new(),
            ip_kinds: [0; 4],
            f401: HashMap::new(),
            srcs,
            users: HashMap::new(),
            clients: HashMap::new(),
            other_ua: HashMap::new(),
            endpoints: HashMap::new(),
            paths: HashMap::new(),
            err_paths: HashMap::new(),
            capped: false,
            scan: HashMap::new(),
            scan_total: 0,
            wp_login: HashMap::new(),
            wp_login_ok: 0,
            ws: HashMap::new(),
            slow: Vec::new(),
            big: Vec::new(),
            seq: 0,
        }
    }

    fn add(&mut self, r: &Rec) {
        self.n += 1;
        let ts = r.ts;
        let st = r.status;
        if self.first.map_or(true, |f| ts < f) {
            self.first = Some(ts);
        }
        if self.last.map_or(true, |l| ts > l) {
            self.last = Some(ts);
        }
        let cls = if st == 0 { 0usize } else { (st / 100) as usize };
        if cls < 6 {
            self.classes[cls] += 1;
        }
        *self.codes.entry(st).or_insert(0) += 1;
        *self.methods.entry(r.method.clone()).or_insert(0) += 1;
        self.bytes_out += r.size;
        self.bytes_in += r.bytes_in;
        let total_secs = if ts.is_finite() && ts >= 0.0 { ts.floor() as i64 } else { 0 };
        let m = total_secs.div_euclid(60);
        *self.minutes.entry(m).or_insert(0) += 1;
        let err = st >= 400;
        if err {
            *self.err_minutes.entry(m).or_insert(0) += 1;
        }
        let day = total_secs.div_euclid(86400);
        let hour = total_secs.div_euclid(3600);
        let w = (day + 3).rem_euclid(7) as usize;
        let h = hour.rem_euclid(24) as usize;
        self.heat[w][h] += 1;

        if self.ips.len() < CAP || self.ips.contains_key(&r.ip) {
            let e = self.ips.entry(r.ip.clone()).or_insert(IpAgg { n: 0, err: 0 });
            e.n += 1;
            if err {
                e.err += 1;
            }
        } else {
            self.capped = true; // Speicherschutz: sehr viele verschiedene IPs
        }
        self.ip_kinds[ip_kind_idx(&r.ip)] += 1;

        let sid = r.src as usize;
        self.srcs[sid].n += 1;
        self.srcs[sid].bytes += r.size;
        if st >= 500 {
            self.srcs[sid].e5 += 1;
        } else if err {
            self.srcs[sid].e4 += 1;
        }
        if self.srcs[sid].ips.len() < CAP {
            self.srcs[sid].ips.insert(r.ip.clone());
        }

        if st == 401 {
            let key = (r.src, r.ip.clone());
            if self.f401.len() < CAP || self.f401.contains_key(&key) {
                *self.f401.entry(key).or_insert(0) += 1;
            } else {
                self.capped = true;
            }
        }
        if r.user != "-" {
            *self.users.entry(r.user.clone()).or_insert(0) += 1;
        }
        let client = classify_client(&r.ua);
        *self.clients.entry(client).or_insert(0) += 1;
        if client == "Sonstige" {
            bump_cap(&mut self.other_ua, &cut(&r.ua, 90), 5000);
        }

        let path: &str = r.uri.split('?').next().unwrap_or("");
        let lower_path = path.to_lowercase();
        let mut ok = bump_cap(&mut self.endpoints, &first_segments(path), CAP);
        if !bump_cap(&mut self.paths, path, CAP) {
            ok = false;
        }
        if err && !bump_cap(&mut self.err_paths, &format!("{} {}", st, path), CAP) {
            ok = false;
        }
        if !ok {
            self.capped = true;
        }
        if is_scan_req(&lower_path, &r.ua) {
            self.scan_total += 1;
            if self.scan.len() < CAP || self.scan.contains_key(&r.ip) {
                let e = self.scan.entry(r.ip.clone()).or_insert((0, path.to_string()));
                e.0 += 1;
            } else {
                self.capped = true;
            }
        }
        if r.method == "POST" && path.contains("wp-login.php") {
            if st == 200 {
                if self.wp_login.len() < CAP || self.wp_login.contains_key(&r.ip) {
                    *self.wp_login.entry(r.ip.clone()).or_insert(0) += 1;
                } else {
                    self.capped = true;
                }
            } else if st == 302 || st == 303 {
                self.wp_login_ok += 1;
            }
        }

        self.seq += 1;
        let seq = self.seq;
        if r.dur > 0.0 {
            if st == 101 || r.dur > 3600.0 || is_longpoll(path) {
                let e = self.ws.entry(r.src).or_insert((0, 0.0));
                e.0 += 1;
                if r.dur > e.1 {
                    e.1 = r.dur;
                }
            } else {
                self.srcs[sid].durs.push(r.dur);
                let item = (r.dur, seq, r.src, path.to_string(), st);
                if self.slow.len() < 5 {
                    self.slow.push(item);
                } else {
                    let mut mi = 0usize;
                    for i in 1..self.slow.len() {
                        if self.slow[i].0 < self.slow[mi].0 {
                            mi = i;
                        }
                    }
                    if item.0 > self.slow[mi].0 {
                        self.slow[mi] = item;
                    }
                }
            }
        }
        if r.size > 0 {
            let item = (r.size, seq, r.src, path.to_string());
            if self.big.len() < 5 {
                self.big.push(item);
            } else {
                let mut mi = 0usize;
                for i in 1..self.big.len() {
                    if self.big[i].0 < self.big[mi].0 {
                        mi = i;
                    }
                }
                if item.0 > self.big[mi].0 {
                    self.big[mi] = item;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Dashboard-Rendering
// ---------------------------------------------------------------------------
fn section(title: &str, icon: &str, width: usize) -> Vec<String> {
    vec![
        String::new(),
        format!("{}{}  {}{}", bold(), fg(C_ACCENT), icon, title),
        format!("{}{}{}", fg(238), "─".repeat(width), rst()),
    ]
}

fn cards(items: &[(String, String, u32)], width: usize) -> Vec<String> {
    let cw = 22usize;
    let per_row = std::cmp::max(1, (width - 2) / (cw + 1));
    let mut lines: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < items.len() {
        let row = &items[i..(i + per_row).min(items.len())];
        let mut l1 = String::from(" ");
        let mut l2 = String::from(" ");
        let mut l3 = String::from(" ");
        let mut l4 = String::from(" ");
        for (label, value, color) in row {
            let inner = cw - 4;
            l1.push_str(&format!("{}┌{}┐{} ", fg(240), "─".repeat(cw - 2), rst()));
            l2.push_str(&format!(
                "{}│{} {}{}{:<inner$}{} {}│{} ",
                fg(240),
                rst(),
                bold(),
                fg(*color),
                cut(value, inner),
                rst(),
                fg(240),
                rst()
            ));
            l3.push_str(&format!(
                "{}│{} {}{:<inner$}{} {}│{} ",
                fg(240),
                rst(),
                fg(C_MUTED),
                cut(label, inner),
                rst(),
                fg(240),
                rst()
            ));
            l4.push_str(&format!("{}└{}┘{} ", fg(240), "─".repeat(cw - 2), rst()));
        }
        lines.push(l1);
        lines.push(l2);
        lines.push(l3);
        lines.push(l4);
        i += per_row;
    }
    lines
}

fn toplist(
    items: &[(String, u64)],
    total: u64,
    namew: usize,
    bw: usize,
    color: u32,
    tag: Option<&dyn Fn(&str) -> String>,
) -> Vec<String> {
    if items.is_empty() {
        return vec!["  (keine Daten)".to_string()];
    }
    let mx = items[0].1;
    let mut out = Vec::new();
    for (name, cnt) in items {
        let extra = match tag {
            Some(f) => format!("  {}", f(name)),
            None => String::new(),
        };
        out.push(format!(
            "  {:<namew$} {:>10} {}{:<bw$}{} {}{}",
            cut(name, namew),
            fmt_int(*cnt),
            fg(color),
            bar(*cnt, mx, bw),
            rst(),
            pct(*cnt, total),
            extra
        ));
    }
    out
}

fn top_n_str(map: &HashMap<String, u64>, n: usize) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = map.iter().map(|(k, c)| (k.clone(), *c)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

fn timeline(st: &Stats, width: usize) -> Vec<String> {
    let first_m = st.minutes.keys().copied().min().unwrap_or(0);
    let last_m = st.minutes.keys().copied().max().unwrap_or(0);
    let span = (last_m - first_m + 1).max(1);
    let target = std::cmp::max(20, std::cmp::min(width.saturating_sub(18), 90));
    let steps = [1usize, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440, 2880, 10080, 43200];
    let b = steps
        .iter()
        .copied()
        .find(|&s| span as f64 / s as f64 <= target as f64)
        .unwrap_or(43200);
    let nb = (((span as i64) - 1) / (b as i64) + 1).max(1) as usize;
    let mut req = vec![0u64; nb];
    let mut err = vec![0u64; nb];
    for (m, c) in &st.minutes {
        let idx = ((m - first_m) / b as i64) as usize;
        if idx < nb {
            req[idx] += c;
        }
    }
    for (m, c) in &st.err_minutes {
        let idx = ((m - first_m) / b as i64) as usize;
        if idx < nb {
            err[idx] += c;
        }
    }
    let blabel = if b < 60 {
        format!("{} Min.", b)
    } else if b < 1440 {
        format!("{} Std.", b / 60)
    } else {
        format!("{} Tag(e)", b / 1440)
    };
    let mut lines = vec![
        format!("  {}je Zeichen: {}{}", fg(C_MUTED), blabel, rst()),
        format!(
            "  {}{:<9}{}{}{}{}",
            fg(C_MUTED),
            "Requests",
            rst(),
            fg(C_ACCENT),
            spark(&req),
            rst()
        ),
        format!(
            "  {}{:<9}{}{}{}{}",
            fg(C_MUTED),
            "Fehler",
            rst(),
            fg(C_BAD),
            spark(&err),
            rst()
        ),
    ];
    let a = fmt_ts(first_m as f64 * 60.0, false);
    let z = fmt_ts((last_m + 1) as f64 * 60.0, false);
    let gap = std::cmp::max(1, nb.saturating_sub(a.chars().count() + z.chars().count()));
    lines.push(format!(
        "  {}{:<9}{}{}{}{}{}",
        fg(C_MUTED),
        "",
        rst(),
        a,
        " ".repeat(gap),
        z,
        rst()
    ));
    let mut pi = 0usize;
    for i in 1..nb {
        if req[i] > req[pi] {
            pi = i;
        }
    }
    lines.push(format!(
        "  {}Peak:{} {} UTC ({} Requests pro {})",
        fg(C_MUTED),
        rst(),
        fmt_ts((first_m + (pi as i64) * (b as i64)) as f64 * 60.0, false),
        fmt_int(req[pi]),
        blabel
    ));
    let mut any_err = false;
    for &e in err.iter() {
        if e > 0 {
            any_err = true;
            break;
        }
    }
    if any_err {
        let mut ei = 0usize;
        for i in 1..nb {
            if err[i] > err[ei] {
                ei = i;
            }
        }
        lines.push(format!(
            "  {}Meiste Fehler:{} {} UTC ({} Fehler pro {})",
            fg(C_MUTED),
            rst(),
            fmt_ts((first_m + (ei as i64) * (b as i64)) as f64 * 60.0, false),
            fmt_int(err[ei]),
            blabel
        ));
    }
    lines
}

fn slot_occurrences(first: f64, last: f64) -> [[u64; 24]; 7] {
    let mut occ = [[0u64; 24]; 7];
    let h0 = (if first >= 0.0 { first } else { 0.0 }).floor() as i64 / 3600;
    let h1 = (if last >= 0.0 { last } else { 0.0 }).floor() as i64 / 3600;
    for h in h0..=h1 {
        let w = ((h / 24) + 3) % 7;
        occ[w as usize][(h % 24) as usize] += 1;
    }
    occ
}

fn heat_averages(st: &Stats) -> ([[f64; 24]; 7], [[u64; 24]; 7]) {
    let first = st.first.unwrap_or(0.0);
    let last = st.last.unwrap_or(0.0);
    let occ = slot_occurrences(first, last);
    let mut avg = [[0.0f64; 24]; 7];
    for w in 0..7 {
        for h in 0..24 {
            if occ[w][h] > 0 {
                avg[w][h] = st.heat[w][h] as f64 / occ[w][h] as f64;
            }
        }
    }
    (avg, occ)
}

fn heatmap(st: &Stats) -> Vec<String> {
    let (avg, _) = heat_averages(st);
    let mut mx = 0.0f64;
    for row in &avg {
        for v in row.iter() {
            if *v > mx {
                mx = *v;
            }
        }
    }
    if mx <= 0.0 {
        mx = 1.0;
    }
    let mut lines = Vec::new();
    let mut hdr = String::new();
    for h in 0..24 {
        if h % 3 == 0 {
            hdr.push_str(&format!("{:02}", h));
        } else {
            hdr.push_str("  ");
        }
    }
    lines.push(format!("      {}{}{}", fg(C_MUTED), hdr, rst()));
    for wd in 0..7usize {
        let mut cells = String::new();
        for h in 0..24usize {
            let v = avg[wd][h];
            let lvl = if v == 0.0 {
                0usize
            } else {
                1 + (((v / mx).sqrt() * 7.999) as usize).min(7)
            };
            if use_color() {
                cells.push_str(&format!("{}  {}", bg(HEAT_COLORS[lvl]), rst()));
            } else {
                cells.push_str(HEAT_CHARS[lvl]);
            }
        }
        let day_sum: f64 = avg[wd].iter().sum();
        lines.push(format!(
            "  {}  {}  {}Ø {} / Tag{}",
            WEEKDAYS[wd],
            cells,
            fg(C_MUTED),
            fmt_int(day_sum.round() as u64),
            rst()
        ));
    }
    let mut legend = String::new();
    for i in 0..9usize {
        if use_color() {
            legend.push_str(&format!("{}  {}", bg(HEAT_COLORS[i]), rst()));
        } else {
            legend.push_str(HEAT_CHARS[i]);
        }
    }
    lines.push(format!(
        "      {}wenig{} {} {}viel   (Ø Requests pro Stunde, Uhrzeit UTC){}",
        fg(C_MUTED),
        rst(),
        legend,
        fg(C_MUTED),
        rst()
    ));
    lines
}

fn insights(st: &Stats, srcs: &[String]) -> Vec<(&'static str, String)> {
    let mut l: Vec<(&'static str, String)> = Vec::new();
    let (avg, occ) = heat_averages(st);
    let mut hour_avg = [0.0f64; 24];
    for h in 0..24 {
        let mut num = 0.0f64;
        let mut den = 0u64;
        for w in 0..7 {
            num += st.heat[w][h] as f64;
            den += occ[w][h];
        }
        hour_avg[h] = num / std::cmp::max(1, den) as f64;
    }
    let mut ph = 0usize;
    for h in 1..24 {
        if hour_avg[h] > hour_avg[ph] {
            ph = h;
        }
    }
    let tot: f64 = hour_avg.iter().sum();
    let tot = if tot == 0.0 { 1.0 } else { tot };
    l.push((
        "⏰",
        format!(
            "Im Schnitt die meisten Requests zwischen {:02}:00 und {:02}:59 UTC ({:.1} % des Tagesvolumens, gleichverteilt wären 4,2 %)",
            ph, ph, hour_avg[ph] / tot * 100.0
        ),
    ));
    let span = st.last.unwrap_or(0.0) - st.first.unwrap_or(0.0);
    if span >= 7.0 * 86400.0 {
        let mut day_avg = [0.0f64; 7];
        for w in 0..7 {
            day_avg[w] = avg[w].iter().sum();
        }
        let mut wd = 0usize;
        for w in 1..7 {
            if day_avg[w] > day_avg[wd] {
                wd = w;
            }
        }
        l.push((
            "📅",
            format!(
                "Aktivster Wochentag (Ø pro Tag): {} mit {} Requests",
                WEEKDAYS[wd],
                fmt_int(day_avg[wd].round() as u64)
            ),
        ));
    }
    // Spitzenminute (bei Gleichstand die früheste)
    let mut pm_key = 0i64;
    let mut pm_val = 0u64;
    let mut first = true;
    for (k, v) in &st.minutes {
        if first || *v > pm_val || (*v == pm_val && *k < pm_key) {
            pm_key = *k;
            pm_val = *v;
            first = false;
        }
    }
    l.push((
        "⚡",
        format!(
            "Spitzenminute: {} UTC mit {} Requests",
            fmt_ts(pm_key as f64 * 60.0, false),
            fmt_int(pm_val)
        ),
    ));
    let mut top_ip = String::new();
    let mut top_c = 0u64;
    for (ip, agg) in st.ips.iter() {
        if agg.n > top_c {
            top_c = agg.n;
            top_ip = ip.clone();
        }
    }
    if st.n >= 50 && !top_ip.is_empty() && top_c as f64 / st.n as f64 > 0.3 {
        l.push((
            "🌐",
            format!(
                "{} verursacht {:.0} % aller Requests",
                top_ip,
                top_c as f64 / st.n as f64 * 100.0
            ),
        ));
    }
    let ext = st.ip_kinds[2] + st.ip_kinds[3];
    l.push((
        "🛰",
        format!(
            "{:.0} % der Requests kommen von externen IPs ({} verschiedene IPs)",
            ext as f64 / st.n as f64 * 100.0,
            fmt_int(st.ips.len() as u64)
        ),
    ));
    let mut cand: Option<(usize, f64)> = None;
    for (i, x) in st.srcs.iter().enumerate() {
        if x.n >= 50 {
            let rate = (x.e4 + x.e5) as f64 / x.n as f64;
            if cand.map_or(true, |(_, r)| rate > r) {
                cand = Some((i, rate));
            }
        }
    }
    if let Some((i, rate)) = cand {
        if rate > 0.05 {
            l.push((
                "⚠️",
                format!("Höchste 4xx/5xx-Quote: {} mit {:.1} %", disp(&srcs[i]), rate * 100.0),
            ));
        }
    }
    let e5 = st.classes[5];
    if e5 > 0 {
        l.push((
            "🔥",
            format!("{} Server-Fehler (5xx) – Details unter 'Statuscodes'", fmt_int(e5)),
        ));
    }
    let t401: u64 = st.f401.values().sum();
    let mut heavy: HashMap<String, u64> = HashMap::new();
    for ((_, ip), c) in st.f401.iter() {
        *heavy.entry(ip.clone()).or_insert(0) += c;
    }
    let mut bad: Vec<(String, u64)> = heavy.into_iter().filter(|(_, c)| *c >= 10).collect();
    if !bad.is_empty() {
        bad.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        l.push((
            "🔐",
            format!(
                "{} IP(s) mit ≥10 Requests mit Status 401, häufigste: {}",
                bad.len(),
                bad[0].0
            ),
        ));
    } else if t401 > 0 {
        l.push((
            "🔐",
            format!("{} Requests mit Status 401, keine Häufung", fmt_int(t401)),
        ));
    }
    if st.scan_total > 0 {
        l.push((
            "🕵️",
            format!(
                "{} Requests auf typische Scanner-Pfade von {} IP(s)",
                fmt_int(st.scan_total),
                st.scan.len()
            ),
        ));
    }
    let mut slowest: Option<(usize, f64)> = None;
    for (i, x) in st.srcs.iter().enumerate() {
        if x.durs.len() >= 50 {
            let mut sv = x.durs.clone();
            sv.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
            let p95 = percentile(&sv, 0.95);
            if slowest.map_or(true, |(_, r)| p95 > r) {
                slowest = Some((i, p95));
            }
        }
    }
    if let Some((i, p95)) = slowest {
        if p95 > 1.0 {
            l.push((
                "🐢",
                format!(
                    "Langsamster Dienst (p95, ohne WebSockets/Long-Polling): {} mit {}",
                    disp(&srcs[i]),
                    fmt_ms(p95)
                ),
            ));
        }
    }
    l
}

fn balance_lines(st_n: u64, read: u64, audit: &Audit, srcs: &[String]) -> Vec<String> {
    let mut rows: Vec<(String, u64)> = Vec::new();
    rows.push(("Zeilen gelesen".to_string(), read));
    if audit.json > 0 {
        rows.push(("− kein gültiges JSON / leere Zeilen".to_string(), audit.json));
    }
    if audit.norequest > 0 {
        rows.push(("− JSON ohne Request-Feld (Systemmeldungen)".to_string(), audit.norequest));
    }
    if audit.nonaccess > 0 {
        rows.push((
            "− Fehler-/Systemlog-Einträge mit Request (kein Access-Log)".to_string(),
            audit.nonaccess,
        ));
    }
    let filtered = read
        .saturating_sub(audit.json)
        .saturating_sub(audit.norequest)
        .saturating_sub(audit.nonaccess)
        .saturating_sub(st_n);
    if filtered > 0 {
        rows.push(("− durch deine Filter aussortiert".to_string(), filtered));
    }
    rows.push(("= ausgewertete Requests".to_string(), st_n));
    let mut out: Vec<String> = rows
        .iter()
        .map(|(label, n)| format!("  {:<62} {:>12}", label, fmt_int(*n)))
        .collect();
    if audit.nonaccess > 0 {
        let mut items: Vec<(u16, u64)> =
            audit.nonaccess_by_src.iter().map(|(k, v)| (*k, *v)).collect();
        items.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let top: Vec<String> = items
            .iter()
            .take(4)
            .map(|(s, c)| format!("{} {}", disp(&srcs[*s as usize]), fmt_int(*c)))
            .collect();
        out.push(format!(
            "  {}Übersprungene Nicht-Access-Einträge stammen aus: {}{}",
            fg(C_MUTED),
            top.join(", "),
            rst()
        ));
    }
    out
}

struct RenderCtx<'a> {
    srcs: &'a [String],
    filter: &'a Filter,
    width: usize,
    nfiles: usize,
    elapsed: f64,
    read_lines: u64,
    audit: &'a Audit,
}

fn render(st: &Stats, ctx: &RenderCtx) -> Vec<String> {
    let width = ctx.width;
    let srcs = ctx.srcs;
    let mut out: Vec<String> = Vec::new();
    if st.n == 0 {
        out.push(String::new());
        out.push(format!("{}Keine passenden Requests gefunden.{}", fg(C_WARN), rst()));
        out.extend(section("Lesebilanz", "🧾", width));
        out.extend(balance_lines(0, ctx.read_lines, ctx.audit, srcs));
        return out;
    }

    // --- Banner ---
    let title = "CADDY LOG DASHBOARD";
    out.push(String::new());
    out.push(format!("{}╔{}╗{}", fg(C_ACCENT), "═".repeat(width - 2), rst()));
    out.push(format!(
        "{}║{}  {}{}{}{}║{}",
        fg(C_ACCENT),
        rst(),
        bold(),
        title,
        rst(),
        " ".repeat(width - 4 - title.chars().count()),
        fg(C_ACCENT)
    ));
    out.push(format!("{}╚{}╝{}", fg(C_ACCENT), "═".repeat(width - 2), rst()));
    let span_h = (st.last.unwrap_or(0.0) - st.first.unwrap_or(0.0)) / 3600.0;
    let span_txt = if span_h < 48.0 {
        format!("{:.1} Std.", span_h)
    } else {
        format!("{:.1} Tage", span_h / 24.0)
    };
    out.push(format!(
        "  {}Zeitraum:{} {} → {} UTC ({})",
        fg(C_MUTED),
        rst(),
        fmt_ts(st.first.unwrap_or(0.0), false),
        fmt_ts(st.last.unwrap_or(0.0), false),
        span_txt
    ));
    let active_srcs = st.srcs.iter().filter(|s| s.n > 0).count();
    out.push(format!(
        "  {}Quellen: {} {} Datei(en), {} Dienst(e)   {}Filter:{} {}   {}Dauer:{} {:.1}s",
        fg(C_MUTED),
        rst(),
        ctx.nfiles,
        active_srcs,
        fg(C_MUTED),
        rst(),
        describe_filters(ctx.filter),
        fg(C_MUTED),
        rst(),
        ctx.elapsed
    ));

    // --- Lesebilanz ---
    out.extend(section("Lesebilanz (nichts geht unbemerkt verloren)", "🧾", width));
    out.extend(balance_lines(st.n, ctx.read_lines, ctx.audit, srcs));

    // --- Kennzahlen ---
    let e4 = st.classes[4];
    let e5 = st.classes[5];
    let min_key_max = st.minutes.keys().copied().max().unwrap_or(0);
    let min_key_min = st.minutes.keys().copied().min().unwrap_or(0);
    let span_min = std::cmp::max(1, min_key_max - min_key_min + 1) as u64;
    let peak = st.minutes.values().copied().max().unwrap_or(0);
    let c4 = if e4 as f64 / st.n as f64 > 0.3 {
        C_BAD
    } else if e4 as f64 / st.n as f64 > 0.1 {
        C_WARN
    } else {
        C_OK
    };
    let c5 = if e5 as f64 / st.n as f64 > 0.05 {
        C_BAD
    } else if e5 as f64 / st.n as f64 > 0.01 {
        C_WARN
    } else {
        C_OK
    };
    out.extend(section("Kennzahlen", "📊", width));
    let items: Vec<(String, String, u32)> = vec![
        ("Requests".to_string(), fmt_int(st.n), C_ACCENT),
        ("Eindeutige IPs".to_string(), fmt_int(st.ips.len() as u64), C_INFO),
        ("Aktive Nutzer".to_string(), fmt_int(st.users.len() as u64), C_PURPLE),
        ("Download (Antwort)".to_string(), fmt_bytes(st.bytes_out), C_OK),
        ("Upload (Anfrage)".to_string(), fmt_bytes(st.bytes_in), C_OK),
        (
            "Client-Fehler 4xx".to_string(),
            format!("{:.1} %", e4 as f64 / st.n as f64 * 100.0),
            c4,
        ),
        (
            "Server-Fehler 5xx".to_string(),
            format!("{:.1} %", e5 as f64 / st.n as f64 * 100.0),
            c5,
        ),
        (
            "Ø Requests/Min".to_string(),
            format!("{:.1}", st.n as f64 / span_min as f64),
            C_ACCENT,
        ),
        ("Peak Req./Min".to_string(), fmt_int(peak), C_WARN),
    ];
    out.extend(cards(&items, width));

    // --- Auffälligkeiten ---
    out.extend(section("Auffälligkeiten", "🔎", width));
    for (icon, text) in insights(st, srcs) {
        out.push(format!("  {}  {}", icon, text));
    }

    // --- Dienste im Vergleich ---
    out.extend(section("Dienste im Vergleich", "🧩", width));
    let mut srcs_sorted: Vec<usize> = (0..st.srcs.len()).collect();
    srcs_sorted.sort_by(|&a, &b| st.srcs[b].n.cmp(&st.srcs[a].n));
    let namew = srcs_sorted
        .iter()
        .map(|&i| disp(&srcs[i]).chars().count())
        .max()
        .unwrap_or(1)
        .min(24)
        .max(1);
    let bw = 22usize;
    out.push(format!(
        "  {}{:<namew$} {:>10} {:<bw$} {:>6} {:>6} {:>7} {:>10}{}",
        fg(C_MUTED),
        "DIENST",
        "REQUESTS",
        "",
        "ANTEIL",
        "IPs",
        "4xx/5xx",
        "DOWNLOAD",
        rst()
    ));
    let palette = [39u32, 41, 135, 214, 45, 205, 148, 111, 179, 141];
    let mx = st.srcs[srcs_sorted[0]].n;
    let mut color_i = 0usize;
    for &si in srcs_sorted.iter() {
        let x = &st.srcs[si];
        if x.n == 0 {
            continue;
        }
        let rate = (x.e4 + x.e5) as f64 / x.n as f64;
        let rc = if rate > 0.25 {
            C_BAD
        } else if rate > 0.05 {
            C_WARN
        } else {
            C_OK
        };
        out.push(format!(
            "  {:<namew$} {:>10} {}{:<bw$}{} {} {:>6} {}{:6.1}%{} {:>10}",
            cut(disp(&srcs[si]), namew),
            fmt_int(x.n),
            fg(palette[color_i % palette.len()]),
            bar(x.n, mx, bw),
            rst(),
            pct(x.n, st.n),
            fmt_int(x.ips.len() as u64),
            fg(rc),
            rate * 100.0,
            rst(),
            fmt_bytes(x.bytes)
        ));
        color_i += 1;
    }

    // --- Verlauf & Heatmap ---
    out.extend(section("Verlauf über die Zeit", "📈", width));
    out.extend(timeline(st, width));
    out.extend(section("Wochen-Heatmap (Wochentag × Stunde)", "🔥", width));
    out.extend(heatmap(st));

    // --- Statuscodes ---
    out.extend(section("Statuscodes", "🚦", width));
    let names = [
        (0usize, "ohne Status (abgebrochen)", C_MUTED),
        (1, "1xx (meist WebSocket 101)", C_MUTED),
        (2, "2xx Erfolg", C_OK),
        (3, "3xx Weiterleitung", C_INFO),
        (4, "4xx Client-Fehler", C_WARN),
        (5, "5xx Server-Fehler", C_BAD),
    ];
    let mxc = st.classes.iter().copied().max().unwrap_or(1);
    for &(k, name, col) in names.iter() {
        if st.classes[k] == 0 {
            continue;
        }
        out.push(format!(
            "  {:<26} {:>10} {}{:<32}{} {}",
            name,
            fmt_int(st.classes[k]),
            fg(col),
            bar(st.classes[k], mxc, 32),
            rst(),
            pct(st.classes[k], st.n)
        ));
    }
    let mut codes_sorted: Vec<(u16, u64)> = st.codes.iter().map(|(k, v)| (*k, *v)).collect();
    codes_sorted.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let top_codes: Vec<String> = codes_sorted
        .iter()
        .take(10)
        .map(|(c, n)| format!("{}{}{}:{}", status_color(*c), c, rst(), fmt_int(*n)))
        .collect();
    out.push(format!("  {}Top-Codes:{} {}", fg(C_MUTED), rst(), top_codes.join("  ")));
    let mut methods_sorted: Vec<(String, u64)> =
        st.methods.iter().map(|(k, v)| (k.clone(), *v)).collect();
    methods_sorted.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let top_m: Vec<String> = methods_sorted
        .iter()
        .take(6)
        .map(|(m, n)| format!("{}:{}", m, fmt_int(*n)))
        .collect();
    out.push(format!("  {}Methoden: {} {}", fg(C_MUTED), rst(), top_m.join("  ")));

    // --- Sicherheit ---
    out.extend(section("Sicherheit", "🛡", width));
    let mut ok = true;
    if !st.f401.is_empty() {
        ok = false;
        out.push(format!(
            "  {}Requests mit Status 401 (Unauthorized) – Top IPs pro Dienst{}",
            bold(),
            rst()
        ));
        out.push(format!(
            "  {}401 = keine/ungültige Zugangsdaten. Enthält auch harmlose Erst-Anfragen von DAV-/App-Clients und abgelaufene Sessions.{}",
            fg(C_MUTED),
            rst()
        ));
        let mut f401_sorted: Vec<((u16, String), u64)> =
            st.f401.iter().map(|(k, v)| (k.clone(), *v)).collect();
        f401_sorted.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let items: Vec<(String, u64)> = f401_sorted
            .iter()
            .take(8)
            .map(|((s, ip), c)| (format!("{}  {}", disp(&srcs[*s as usize]), ip), *c))
            .collect();
        let total401: u64 = st.f401.values().sum();
        out.extend(toplist(&items, total401, 52, 20, C_WARN, None));
    }
    if !st.wp_login.is_empty() {
        ok = false;
        out.push(format!(
            "  {}Fehlgeschlagene WordPress-Logins (POST wp-login.php → 200) – Top IPs{}",
            bold(),
            rst()
        ));
        let wp_sorted = top_n_str(&st.wp_login, 5);
        let wp_total: u64 = st.wp_login.values().sum();
        out.extend(toplist(&wp_sorted, wp_total, 52, 20, C_WARN, None));
        out.push(format!(
            "  {}Zum Vergleich erfolgreiche Logins (302): {}{}",
            fg(C_MUTED),
            fmt_int(st.wp_login_ok),
            rst()
        ));
    }
    if !st.scan.is_empty() {
        ok = false;
        out.push(format!(
            "  {}Scanner-Muster (z. B. /.env, /.git, xmlrpc.php, phpmyadmin) – Top IPs{}",
            bold(),
            rst()
        ));
        let mut scan_sorted: Vec<(String, (u64, String))> =
            st.scan.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        scan_sorted.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let items: Vec<(String, u64)> = scan_sorted
            .iter()
            .take(8)
            .map(|(ip, (c, sample))| (format!("{}  →  {}", ip, cut(&unquote(sample), 30)), *c))
            .collect();
        out.extend(toplist(&items, st.scan_total, 52, 20, C_BAD, None));
    }
    let mut noisy: Vec<(String, u64, u64)> = Vec::new();
    for (ip, agg) in st.ips.iter() {
        if agg.n >= 20 && agg.err as f64 / agg.n as f64 >= 0.8 {
            noisy.push((ip.clone(), agg.n, agg.err));
        }
    }
    if !noisy.is_empty() {
        ok = false;
        noisy.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        out.push(format!(
            "  {}IPs mit ≥20 Requests und ≥80 % Fehlern (4xx/5xx){}",
            bold(),
            rst()
        ));
        for (ip, c, e) in noisy.iter().take(5) {
            out.push(format!(
                "  {:<52} {:>10} {}{:<20}{} {:5.1}% Fehler",
                ip,
                fmt_int(*c),
                fg(C_BAD),
                bar(*e, *c, 20),
                rst(),
                *e as f64 / *c as f64 * 100.0
            ));
        }
    }
    if ok {
        out.push(format!(
            "  {}✔ Keine 401er, Scanner-Muster oder auffälligen IPs{}",
            fg(C_OK),
            rst()
        ));
    }

    // --- Clients ---
    out.extend(section("Clients / Geräte (Schätzung anhand des User-Agents)", "📱", width));
    let mut clients_sorted: Vec<(&'static str, u64)> =
        st.clients.iter().map(|(k, v)| (*k, *v)).collect();
    clients_sorted.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let client_items: Vec<(String, u64)> = clients_sorted
        .iter()
        .take(8)
        .map(|(k, v)| (k.to_string(), *v))
        .collect();
    out.extend(toplist(&client_items, st.n, 26, 30, C_PURPLE, None));
    if !st.other_ua.is_empty() && st.clients.contains_key("Sonstige") {
        out.push(format!(
            "  {}Häufigste 'Sonstige' User-Agents:{}",
            fg(C_MUTED),
            rst()
        ));
        let other_sorted = top_n_str(&st.other_ua, 5);
        for (ua, c) in other_sorted {
            let shown = if ua.is_empty() { "-" } else { ua.as_str() };
            out.push(format!(
                "    {:>8}  {}",
                fmt_int(c),
                cut(shown, width.saturating_sub(16).max(10))
            ));
        }
    }

    // --- Nutzer ---
    out.extend(section(
        "Aktivste Nutzer (aus user_id bzw. /remote.php/dav/<bereich>/<nutzer>/)",
        "👥",
        width,
    ));
    if st.users.is_empty() {
        out.push(format!("  {}(keine Nutzer erkennbar){}", fg(C_MUTED), rst()));
    } else {
        let users_sorted = top_n_str(&st.users, 10);
        out.extend(toplist(&users_sorted, st.n, 26, 30, C_INFO, None));
    }

    // --- IPs ---
    out.extend(section("Top IP-Adressen", "🌐", width));
    let mut ips_sorted: Vec<(String, u64)> =
        st.ips.iter().map(|(k, v)| (k.clone(), v.n)).collect();
    ips_sorted.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let ip_items: Vec<(String, u64)> = ips_sorted.iter().take(10).cloned().collect();
    let iptag = |ip: &str| -> String {
        let agg = &st.ips[ip];
        let e = agg.err as f64 / agg.n as f64 * 100.0;
        let k = ip_kind_idx(ip);
        let kind = if k == 0 || k == 1 { "intern" } else { "extern" };
        let col = if kind == "intern" { C_MUTED } else { C_INFO };
        let ecol = if e > 25.0 { C_BAD } else { C_MUTED };
        format!("{}{:<6}{} {}{:4.0}% Fehler{}", fg(col), kind, rst(), fg(ecol), e, rst())
    };
    out.extend(toplist(&ip_items, st.n, 39, 22, C_ACCENT, Some(&iptag)));
    let v4 = st.ip_kinds[0] + st.ip_kinds[2];
    let v6 = st.ip_kinds[1] + st.ip_kinds[3];
    out.push(format!(
        "  {}IPv4: {}   IPv6: {}{}",
        fg(C_MUTED),
        pct(v4, st.n).trim(),
        pct(v6, st.n).trim(),
        rst()
    ));

    // --- Pfade ---
    let pw = std::cmp::max(30, width.saturating_sub(45));
    out.extend(section("Top Endpunkte (erste 3 Pfad-Segmente)", "🧭", width));
    let ep_sorted = top_n_str(&st.endpoints, 8);
    let ep_items: Vec<(String, u64)> = ep_sorted.iter().map(|(k, v)| (unquote(k), *v)).collect();
    out.extend(toplist(&ep_items, st.n, pw, 22, C_ACCENT, None));
    out.extend(section("Top Pfade", "🔗", width));
    let paths_sorted = top_n_str(&st.paths, 8);
    let path_items: Vec<(String, u64)> =
        paths_sorted.iter().map(|(k, v)| (unquote(k), *v)).collect();
    out.extend(toplist(&path_items, st.n, pw, 22, C_INFO, None));
    out.extend(section("Top Fehler-Pfade (Status + Pfad)", "💥", width));
    let errs = st.classes[4] + st.classes[5];
    let errp_sorted = top_n_str(&st.err_paths, 8);
    let errp_items: Vec<(String, u64)> =
        errp_sorted.iter().map(|(k, v)| (unquote(k), *v)).collect();
    out.extend(toplist(&errp_items, std::cmp::max(1, errs), pw, 22, C_BAD, None));
    if st.capped {
        out.push(format!(
            "  {}Hinweis: Pfad-Listen sind näherungsweise (Limit von {} verschiedenen Pfaden erreicht). Alle Zähler oben sind exakt.{}",
            fg(C_WARN),
            fmt_int(CAP as u64),
            rst()
        ));
    }

    // --- Performance ---
    let timed: Vec<usize> = srcs_sorted
        .iter()
        .copied()
        .filter(|&si| !st.srcs[si].durs.is_empty())
        .collect();
    if !timed.is_empty() {
        out.extend(section(
            "Antwortzeiten pro Dienst (ohne WebSockets/Long-Polling)",
            "⏱",
            width,
        ));
        out.push(format!(
            "  {}{:<namew$} {:>10} {:>9} {:>9} {:>9} {:>9}{}",
            fg(C_MUTED),
            "DIENST",
            "MESSWERTE",
            "p50",
            "p95",
            "p99",
            "MAX",
            rst()
        ));
        for &si in timed.iter().take(10) {
            let mut sv = st.srcs[si].durs.clone();
            sv.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
            let p95 = percentile(&sv, 0.95);
            let col = if p95 > 2.0 {
                C_BAD
            } else if p95 > 0.5 {
                C_WARN
            } else {
                C_OK
            };
            out.push(format!(
                "  {:<namew$} {:>10} {:>9} {}{:>9}{} {:>9} {:>9}",
                cut(disp(&srcs[si]), namew),
                fmt_int(sv.len() as u64),
                fmt_ms(percentile(&sv, 0.5)),
                fg(col),
                fmt_ms(p95),
                rst(),
                fmt_ms(percentile(&sv, 0.99)),
                fmt_ms(sv[sv.len() - 1])
            ));
        }
        if !st.slow.is_empty() {
            out.push(format!("  {}Langsamste Requests{}", bold(), rst()));
            let mut slow_sorted = st.slow.clone();
            slow_sorted.sort_by(|a, b| {
                b.0.partial_cmp(&a.0)
                    .unwrap_or(Ordering::Equal)
                    .then(b.1.cmp(&a.1))
            });
            for (dur, _, s, p, code) in slow_sorted {
                out.push(format!(
                    "  {}{:>9}{}  {}{}{}  {}{:<18}{} {}",
                    fg(C_WARN),
                    fmt_ms(dur),
                    rst(),
                    status_color(code),
                    code,
                    rst(),
                    fg(C_PURPLE),
                    cut(disp(&srcs[s as usize]), 18),
                    rst(),
                    cut(&unquote(&p), width.saturating_sub(40).max(10))
                ));
            }
        }
    }
    if !st.ws.is_empty() {
        out.extend(section("Dauerverbindungen (WebSocket / Long-Polling)", "🔌", width));
        out.push(format!(
            "  {}Status 101, Matrix-/Talk-Long-Polling oder >1 Std. Dauer – bewusst offen gehalten, daher nicht bei den Antwortzeiten.{}",
            fg(C_MUTED),
            rst()
        ));
        let mut ws_sorted: Vec<(u16, (u64, f64))> = st.ws.iter().map(|(k, v)| (*k, *v)).collect();
        ws_sorted.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then(a.0.cmp(&b.0)));
        for (s, (c, maxd)) in ws_sorted.iter().take(8) {
            out.push(format!(
                "  {:<namew$} {:>10} Verbindungen   längste: {}",
                cut(disp(&srcs[*s as usize]), namew),
                fmt_int(*c),
                fmt_ms(*maxd)
            ));
        }
    }
    if !st.big.is_empty() {
        out.extend(section("Größte einzelne Antworten", "📦", width));
        let mut big_sorted = st.big.clone();
        big_sorted.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
        for (size, _, s, p) in big_sorted {
            out.push(format!(
                "  {}{:>10}{}  {}{:<18}{} {}",
                fg(C_OK),
                fmt_bytes(size),
                rst(),
                fg(C_PURPLE),
                cut(disp(&srcs[s as usize]), 18),
                rst(),
                cut(&unquote(&p), width.saturating_sub(40).max(10))
            ));
        }
    }
    out.push(String::new());
    out
}

// ---------------------------------------------------------------------------
// Zeilen-Ausgabe
// ---------------------------------------------------------------------------
fn print_header() -> String {
    format!(
        "{}{}{:<20} {:<22} {:<7} {:<8} {:<12} {:<39} {:<50} {}{}\n{}",
        fg(C_INFO),
        bold(),
        "ZEIT (UTC)",
        "DIENST",
        "STATUS",
        "METHOD",
        "USER",
        "IP-ADRESSE",
        "VOLLER PFAD / URI",
        "USER-AGENT",
        rst(),
        "-".repeat(190)
    )
}

fn fmt_row(r: &Rec, srcs: &[String]) -> String {
    let name = srcs.get(r.src as usize).map(|s| s.as_str()).unwrap_or("?");
    format!(
        "{:<20} {}{:<22}{} {}{:<7}{} {:<8} {:<12} {:<39} {:<50} {}",
        fmt_ts_iso(r.ts),
        fg(C_PURPLE),
        cut(disp(name), 22),
        rst(),
        status_color(r.status),
        r.status,
        rst(),
        r.method,
        cut(&r.user, 12),
        r.ip,
        r.uri,
        if r.ua.is_empty() { "-" } else { r.ua.as_str() }
    )
}

type Out = BufWriter<io::Stdout>;

fn stdout_writer() -> Out {
    BufWriter::with_capacity(256 * 1024, io::stdout())
}

/// Ausgabe-Helfer: bricht bei geschlossener Pipe (z. B. `| head`) still ab.
fn emit_line(w: &mut Out, s: &str) {
    if let Err(e) = writeln!(w, "{}", s) {
        if e.kind() == io::ErrorKind::BrokenPipe {
            let _ = w.flush();
            std::process::exit(0);
        }
        eprintln!("Ausgabefehler: {}", e);
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------
// Log-Dateien finden
// ---------------------------------------------------------------------------
struct Group {
    dir: String,
    app: String,
    arc: Vec<PathBuf>,
    cur: Option<PathBuf>,
}

fn app_of(name: &str) -> String {
    let mut b = name;
    if let Some(s) = b.strip_suffix(".gz") {
        b = s;
    }
    if let Some(s) = b.strip_suffix(".log") {
        b = s;
    }
    let bb = b.as_bytes();
    for i in 0..bb.len() {
        if bb[i] == b'-' && i + 11 < bb.len() && bb[i + 11] == b'T' {
            let y4 = bb[i + 1..i + 5].iter().all(|c| c.is_ascii_digit());
            let m2 = bb[i + 6..i + 8].iter().all(|c| c.is_ascii_digit());
            let d2 = bb[i + 9..i + 11].iter().all(|c| c.is_ascii_digit());
            if y4 && bb[i + 5] == b'-' && m2 && bb[i + 8] == b'-' && d2 {
                return b[..i].to_string();
            }
        }
    }
    b.to_string()
}

fn discover(dirs: &[String]) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    for d in dirs {
        let rd = match fs::read_dir(d) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        let mut names: Vec<String> = Vec::new();
        for e in rd.flatten() {
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        for name in names {
            let gz = name.ends_with(".log.gz");
            if !(gz || name.ends_with(".log")) {
                continue;
            }
            let app = app_of(&name);
            let path = PathBuf::from(d).join(&name);
            match groups.iter_mut().find(|g| g.dir == *d && g.app == app) {
                Some(g) => {
                    if gz {
                        g.arc.push(path);
                    } else {
                        g.cur = Some(path);
                    }
                }
                None => {
                    if gz {
                        groups.push(Group { dir: d.clone(), app, arc: vec![path], cur: None });
                    } else {
                        groups.push(Group {
                            dir: d.clone(),
                            app,
                            arc: Vec::new(),
                            cur: Some(path),
                        });
                    }
                }
            }
        }
    }
    groups
}

#[derive(Clone)]
enum AppSel {
    All,
    Exact(String),
    Substr(String),
}

struct Selection {
    names: Vec<String>,             // src-id -> Dienstname
    jobs: Vec<(u16, Vec<PathBuf>)>, // pro Gruppe: (src-id, Dateien chronologisch)
    live: Vec<(u16, PathBuf)>,      // aktuelle .log-Dateien für Live-Modus
}

fn select(groups: &[Group], sel: &AppSel, archives: bool) -> Option<Selection> {
    let mut apps: Vec<String> = Vec::new();
    for g in groups {
        if !apps.contains(&g.app) {
            apps.push(g.app.clone());
        }
    }
    apps.sort();
    let chosen: Vec<String> = match sel {
        AppSel::All => apps.clone(),
        AppSel::Exact(n) => {
            if apps.iter().any(|a| a == n) {
                vec![n.clone()]
            } else {
                return None;
            }
        }
        AppSel::Substr(t) => {
            let tl = t.to_lowercase();
            let m: Vec<String> = apps
                .iter()
                .filter(|a| a.to_lowercase().contains(tl.as_str()))
                .cloned()
                .collect();
            if m.is_empty() {
                return None;
            }
            m
        }
    };
    let mut names: Vec<String> = Vec::new();
    let mut ids: HashMap<String, u16> = HashMap::new();
    for a in &chosen {
        ids.insert(a.clone(), names.len() as u16);
        names.push(a.clone());
    }
    let mut jobs: Vec<(u16, Vec<PathBuf>)> = Vec::new();
    let mut live: Vec<(u16, PathBuf)> = Vec::new();
    for g in groups {
        if let Some(&sid) = ids.get(&g.app) {
            let mut files: Vec<PathBuf> = Vec::new();
            if archives {
                files.extend(g.arc.iter().cloned());
            }
            if let Some(c) = &g.cur {
                files.push(c.clone());
                live.push((sid, c.clone()));
            }
            if !files.is_empty() {
                jobs.push((sid, files));
            }
        }
    }
    if jobs.is_empty() {
        return None;
    }
    Some(Selection { names, jobs, live })
}

// ---------------------------------------------------------------------------
// Worker-Threads + k-Wege-Merge
// ---------------------------------------------------------------------------
enum Msg {
    Rec(Rec),
    End(Audit),
}

static ANON_WARN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Warnung zu einer Datei; im Selbsttest ohne Dateipfad (anonymer Bericht).
fn warn_file(path: &std::path::Path, msg: &dyn std::fmt::Display) {
    if ANON_WARN.load(std::sync::atomic::Ordering::Relaxed) {
        eprintln!("Warnung: [Datei anonymisiert]: {}", msg);
    } else {
        eprintln!("Warnung: {}: {}", path.display(), msg);
    }
}

fn spawn_worker(
    tx: mpsc::Sender<Msg>,
    src: u16,
    files: Vec<PathBuf>,
    filter: Filter,
    access_only: bool,
    forensic_tap: bool,
) {
    thread::spawn(move || {
        let mut audit = Audit::default();
        for path in &files {
            if let Some(since) = filter.since {
                let mtime = path
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0);
                if mtime < since {
                    continue; // Datei enthält nur ältere Einträge
                }
            }
            let fh = match File::open(path) {
                Ok(f) => f,
                Err(e) => {
                    warn_file(path, &e);
                    continue;
                }
            };
            let is_gz = path.to_string_lossy().ends_with(".log.gz");
            let reader: Box<dyn Read + Send> = if is_gz {
                Box::new(GzDecoder::new(fh))
            } else {
                Box::new(fh)
            };
            let mut br = BufReader::new(reader);
            let mut raw: Vec<u8> = Vec::new();
            loop {
                match read_bounded(&mut br, &mut raw, MAX_LINE) {
                    Ok((0, _)) => break,
                    Ok(_) => {}
                    Err(e) => {
                        warn_file(path, &e);
                        break;
                    }
                }
                audit.lines += 1;
                let line = String::from_utf8_lossy(&raw);
                if let Some(mut rec) = parse_line(&line, src, access_only, &mut audit) {
                    if filter.matches(&rec) {
                        if tx.send(Msg::Rec(rec)).is_err() {
                            return; // Hauptprogramm beendet
                        }
                    } else if forensic_tap && filter.since.map_or(true, |t| rec.ts >= t) {
                        // Die Forensik braucht auch, was der Anzeigefilter ausblendet
                        // (z. B. 207 = WebDAV-Erfolg), sonst fehlen Login-Erfolge.
                        rec.hidden = true;
                        if tx.send(Msg::Rec(rec)).is_err() {
                            return;
                        }
                    }
                }
            }
        }
        let _ = tx.send(Msg::End(audit));
    });
}

struct Stream {
    rx: mpsc::Receiver<Msg>,
    pending: Option<Rec>,
    done: bool,
    audit: Option<Audit>,
}

impl Stream {
    fn fill(&mut self) {
        while !self.done && self.pending.is_none() {
            match self.rx.recv() {
                Ok(Msg::Rec(r)) => self.pending = Some(r),
                Ok(Msg::End(a)) => {
                    self.audit = Some(a);
                    self.done = true;
                }
                Err(_) => {
                    // Worker ohne End-Meldung (z. B. abgestürzt) - weiter mit dem Rest
                    self.done = true;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Export: CSV / JSON Lines fuer externe Tools (Grafana, Excel, pandas, jq)
// ---------------------------------------------------------------------------
fn csv_field(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// JSON-String-Escaping fuer die eigene Ausgabe (Export, Bedrohungs-DB).
/// Ergaenzt sanitize(): das entfernt Steuerzeichen fuer die Terminal-Anzeige,
/// hier geht es zusaetzlich um gueltiges JSON (Anfuehrungszeichen, Backslash).
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

struct ExportWriters {
    csv: Option<BufWriter<File>>,
    json: Option<BufWriter<File>>,
}

impl ExportWriters {
    fn open(csv_path: &Option<String>, json_path: &Option<String>) -> io::Result<ExportWriters> {
        let csv = match csv_path {
            Some(p) => {
                let mut f = BufWriter::new(File::create(p)?);
                writeln!(
                    f,
                    "ts,dienst,status,method,user,ip,uri,size,bytes_in,duration_ms,user_agent"
                )?;
                Some(f)
            }
            None => None,
        };
        let json = match json_path {
            Some(p) => Some(BufWriter::new(File::create(p)?)),
            None => None,
        };
        Ok(ExportWriters { csv, json })
    }

    fn is_active(&self) -> bool {
        self.csv.is_some() || self.json.is_some()
    }

    fn write_rec(&mut self, r: &Rec, srcs: &[String]) {
        let svc = disp(&srcs[r.src as usize]);
        if let Some(f) = self.csv.as_mut() {
            let _ = writeln!(
                f,
                "{},{},{},{},{},{},{},{},{},{:.3},{}",
                fmt_ts_iso(r.ts),
                csv_field(svc),
                r.status,
                csv_field(&r.method),
                csv_field(&r.user),
                csv_field(&r.ip),
                csv_field(&r.uri),
                r.size,
                r.bytes_in,
                r.dur * 1000.0,
                csv_field(&r.ua)
            );
        }
        if let Some(f) = self.json.as_mut() {
            let _ = writeln!(
                f,
                "{{\"ts\":\"{}\",\"service\":\"{}\",\"status\":{},\"method\":\"{}\",\"user\":\"{}\",\"ip\":\"{}\",\"uri\":\"{}\",\"size\":{},\"bytes_in\":{},\"duration_ms\":{:.3},\"user_agent\":\"{}\"}}",
                fmt_ts_iso(r.ts),
                json_escape(svc),
                r.status,
                json_escape(&r.method),
                json_escape(&r.user),
                json_escape(&r.ip),
                json_escape(&r.uri),
                r.size,
                r.bytes_in,
                r.dur * 1000.0,
                json_escape(&r.ua)
            );
        }
    }

    fn flush(&mut self) {
        if let Some(f) = self.csv.as_mut() {
            let _ = f.flush();
        }
        if let Some(f) = self.json.as_mut() {
            let _ = f.flush();
        }
    }
}

// ---------------------------------------------------------------------------
// Bedrohungs-Gedaechtnis: persistente IP-Reputation ueber Programmlaeufe
// hinweg, plus Export einer fertigen Firewall-Blockliste.
// ---------------------------------------------------------------------------
#[derive(Clone)]
struct ThreatEntry {
    first_seen: f64,
    last_seen: f64,
    scan: u64,
    f401: u64,
    wp_fail: u64,
    noisy: u64,
    alerts: u64, // Live-Watchdog-Alarme (zaehlen nicht doppelt mit den Log-Zeilen)
}

impl ThreatEntry {
    fn score(&self) -> u64 {
        // Gewichtung grob nach Aussagekraft: aktive Scanner-Pfade und
        // wiederholte WordPress-Login-Versuche zaehlen staerker als ein paar
        // vereinzelte 401er, die auch von harmlosen Clients stammen koennen.
        self.scan * 3 + self.wp_fail * 2 + self.f401 + self.noisy + self.alerts * 5
    }
}

struct ThreatDb {
    path: String,
    entries: HashMap<String, ThreatEntry>,
    known_before: HashSet<String>,
    /// Zeitstempel der juengsten bereits eingerechneten Log-Zeile. Nur neuere
    /// Zeilen zaehlen beim naechsten Lauf - so verfaelscht erneutes Auswerten
    /// derselben Logs (oder ueberlappende --since-Zeitraeume) die Scores nicht.
    watermark: f64,
}

impl ThreatDb {
    fn load(path: &str) -> ThreatDb {
        let mut entries: HashMap<String, ThreatEntry> = HashMap::new();
        let mut watermark = 0.0f64;
        if let Ok(data) = fs::read_to_string(path) {
            if let Ok(Json::Obj(pairs)) = json_parse(data.as_bytes()) {
                for (ip, v) in pairs {
                    let g = |k: &str| v.get(k).and_then(|x| x.as_f64()).unwrap_or(0.0);
                    if ip == "_meta" {
                        watermark = g("watermark");
                        continue;
                    }
                    entries.insert(
                        ip,
                        ThreatEntry {
                            first_seen: g("first_seen"),
                            last_seen: g("last_seen"),
                            scan: g("scan") as u64,
                            f401: g("f401") as u64,
                            wp_fail: g("wp_fail") as u64,
                            noisy: g("noisy") as u64,
                            alerts: g("alerts") as u64,
                        },
                    );
                }
            }
        }
        let known_before: HashSet<String> = entries.keys().cloned().collect();
        ThreatDb { path: path.to_string(), entries, known_before, watermark }
    }

    fn bump(&mut self, ip: &str, scan: u64, f401: u64, wp_fail: u64, noisy: u64, alerts: u64, now_ts: f64) {
        if scan == 0 && f401 == 0 && wp_fail == 0 && noisy == 0 && alerts == 0 {
            return;
        }
        let e = self.entries.entry(ip.to_string()).or_insert(ThreatEntry {
            first_seen: now_ts,
            last_seen: now_ts,
            scan: 0,
            f401: 0,
            wp_fail: 0,
            noisy: 0,
            alerts: 0,
        });
        e.last_seen = now_ts;
        e.scan += scan;
        e.f401 += f401;
        e.wp_fail += wp_fail;
        e.noisy += noisy;
        e.alerts += alerts;
    }

    fn save(&self) -> io::Result<()> {
        let mut out = String::from("{\n");
        out.push_str(&format!("  \"_meta\": {{\"watermark\": {:.3}}}{}\n", self.watermark, if self.entries.is_empty() { "" } else { "," }));
        let mut keys: Vec<&String> = self.entries.keys().collect();
        keys.sort();
        for (i, ip) in keys.iter().enumerate() {
            let e = &self.entries[*ip];
            out.push_str(&format!(
                "  \"{}\": {{\"first_seen\": {:.0}, \"last_seen\": {:.0}, \"scan\": {}, \"f401\": {}, \"wp_fail\": {}, \"noisy\": {}, \"alerts\": {}}}{}\n",
                json_escape(ip),
                e.first_seen,
                e.last_seen,
                e.scan,
                e.f401,
                e.wp_fail,
                e.noisy,
                e.alerts,
                if i + 1 < keys.len() { "," } else { "" }
            ));
        }
        out.push_str("}\n");
        if let Some(parent) = PathBuf::from(&self.path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        fs::write(&self.path, out)
    }

    /// Neu seit dem letzten Lauf: Eintraege, die vorher noch nicht in der
    /// Datei standen.
    fn new_since_last_run(&self) -> usize {
        self.entries.keys().filter(|ip| !self.known_before.contains(*ip)).count()
    }
}

/// Sammelt pro IP, was in diesem Lauf auffaellig war. Zaehlt nur Zeilen, die
/// neuer als der Wasserstand des Bedrohungs-Gedaechtnisses sind (0 = alle).
struct OffenderAcc {
    watermark: f64,
    max_ts: f64,
    // ip -> (Requests, Fehler, scan, 401, wp_fail)
    m: HashMap<String, (u64, u64, u64, u64, u64)>,
}

impl OffenderAcc {
    fn new(watermark: f64) -> OffenderAcc {
        OffenderAcc { watermark, max_ts: watermark, m: HashMap::new() }
    }

    fn add(&mut self, r: &Rec) {
        if r.ts <= self.watermark {
            return;
        }
        if r.ts > self.max_ts {
            self.max_ts = r.ts;
        }
        if self.m.len() >= CAP && !self.m.contains_key(&r.ip) {
            return;
        }
        let e = self.m.entry(r.ip.clone()).or_insert((0, 0, 0, 0, 0));
        e.0 += 1;
        if r.status >= 400 {
            e.1 += 1;
        }
        let path = r.uri.split('?').next().unwrap_or("").to_lowercase();
        if is_scan_req(&path, &r.ua) {
            e.2 += 1;
        }
        if r.status == 401 {
            e.3 += 1;
        }
        if r.method == "POST" && path.contains("wp-login.php") && r.status == 200 {
            e.4 += 1;
        }
    }

    /// ip -> (scan, f401, wp_fail, noisy)
    fn offenders(&self) -> HashMap<String, (u64, u64, u64, u64)> {
        let mut out = HashMap::new();
        for (ip, &(n, err, scan, f401, wp)) in &self.m {
            let noisy = if n >= 20 && err as f64 / n as f64 >= 0.8 { err } else { 0 };
            if scan > 0 || f401 > 0 || wp > 0 || noisy > 0 {
                out.insert(ip.clone(), (scan, f401, wp, noisy));
            }
        }
        out
    }
}

fn write_blocklist(path: &str, scored: &[(String, u64)], min_score: u64, source: &str) -> io::Result<usize> {
    let mut out = String::new();
    out.push_str(&format!(
        "# Caddy Log Analyzer - automatisch erzeugte Blockliste ({})\n",
        source
    ));
    out.push_str(&format!(
        "# Erzeugt: {} UTC | Schwelle: Score >= {}\n",
        fmt_ts(now(), true),
        min_score
    ));
    out.push_str("# Verwendung (Beispiele, VORHER PRUEFEN - niemals ungesehen scharf schalten):\n");
    out.push_str("#   nft: füge die Zeilen in ein 'set' mit 'elements = {' ... '}' ein\n");
    out.push_str("#   ipset: xargs -a <datei> -I{} ipset add caddy-block {} (Set vorher anlegen)\n");
    out.push_str("#   Caddy: @blocked remote_ip <jede Zeile, leerzeichengetrennt>\n");
    let mut n = 0usize;
    for (ip, score) in scored {
        if *score < min_score {
            continue;
        }
        out.push_str(&format!("{}  # score={}\n", ip, score));
        n += 1;
    }
    if let Some(parent) = PathBuf::from(path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    fs::write(path, out)?;
    Ok(n)
}

/// Nach einem Analyse-Lauf: Bedrohungs-Gedaechtnis aktualisieren und/oder
/// Blockliste schreiben. Gibt Zeilen fuer das Dashboard zurueck.
fn apply_threat_tracking(cfg: &RunCfg, acc: &OffenderAcc, db: Option<ThreatDb>) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let offenders = acc.offenders();
    if offenders.is_empty() && db.is_none() && cfg.blocklist.is_none() {
        return lines;
    }

    let ts = now();
    let mut db = db;
    if let Some(db) = db.as_mut() {
        for (ip, (scan, f401, wp_fail, noisy)) in &offenders {
            db.bump(ip, *scan, *f401, *wp_fail, *noisy, 0, ts);
        }
        if acc.max_ts > db.watermark {
            db.watermark = acc.max_ts;
        }
        match db.save() {
            Ok(()) => {
                let new_n = db.new_since_last_run();
                lines.push(format!(
                    "  {}Bedrohungs-Gedächtnis:{} {} — {} bekannte Angreifer insgesamt, {} neu seit dem letzten Lauf",
                    fg(C_MUTED), rst(), db.path, fmt_int(db.entries.len() as u64), fmt_int(new_n as u64)
                ));
                let mut top: Vec<(&String, &ThreatEntry)> = db.entries.iter().collect();
                top.sort_by(|a, b| b.1.score().cmp(&a.1.score()).then(a.0.cmp(b.0)));
                for (ip, e) in top.iter().take(5) {
                    lines.push(format!(
                        "    {:<39} Score {:>5}  (scan {}, 401 {}, wp-login {}, auffällig {}; seit {})",
                        ip, e.score(), e.scan, e.f401, e.wp_fail, e.noisy, fmt_ts(e.first_seen, false)
                    ));
                }
            }
            Err(e) => lines.push(format!(
                "  {}Warnung: Bedrohungs-Gedächtnis konnte nicht gespeichert werden ({}): {}{}",
                fg(C_WARN), db.path, e, rst()
            )),
        }
    }

    if let Some(path) = &cfg.blocklist {
        // Score bevorzugt aus dem (ggf. gerade aktualisierten) Gedaechtnis,
        // sonst nur aus diesem einen Lauf.
        let scored: Vec<(String, u64)> = if let Some(db) = &db {
            let mut v: Vec<(String, u64)> =
                db.entries.iter().map(|(ip, e)| (ip.clone(), e.score())).collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            v
        } else {
            let mut v: Vec<(String, u64)> = offenders
                .iter()
                .map(|(ip, (scan, f401, wp_fail, noisy))| {
                    let e = ThreatEntry {
                        first_seen: ts,
                        last_seen: ts,
                        scan: *scan,
                        f401: *f401,
                        wp_fail: *wp_fail,
                        noisy: *noisy,
                        alerts: 0,
                    };
                    (ip.clone(), e.score())
                })
                .collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            v
        };
        let source = if db.is_some() { "Bedrohungs-Gedächtnis" } else { "nur dieser Lauf" };
        match write_blocklist(path, &scored, cfg.blocklist_min_score, source) {
            Ok(n) => lines.push(format!(
                "  {}Blockliste:{} {} IP(s) mit Score ≥ {} nach {} geschrieben",
                fg(C_MUTED), rst(), fmt_int(n as u64), cfg.blocklist_min_score, path
            )),
            Err(e) => lines.push(format!(
                "  {}Warnung: Blockliste konnte nicht geschrieben werden ({}): {}{}",
                fg(C_WARN), path, e, rst()
            )),
        }
    }

    lines
}

// ---------------------------------------------------------------------------
// Forensik: Einbruchs-Indikatoren und Anomalie-Erkennung
// ---------------------------------------------------------------------------

/// Pfade, bei denen eine 2xx-Antwort an einen Fremden ernst zu nehmen ist.
/// (/config.json bewusst nicht: Element Web & Co. liefern sie legitim aus.)
const SENSITIVE_SUBS: [&str; 11] = [
    "/.env",
    "/.git",
    "/.aws",
    "/.ssh",
    "/wp-config",
    "/etc/passwd",
    "/config.php",
    "/eval-stdin",
    "/phpmyadmin",
    "../",
    "%2e%2e",
];

/// Welches sensible Muster passt? (None = Pfad unauffaellig)
fn sensitive_kind(lower_path: &str) -> Option<&'static str> {
    for s in SENSITIVE_SUBS.iter() {
        if lower_path.contains(*s) {
            return Some(*s);
        }
    }
    if lower_path.ends_with(".sql") {
        Some(".sql")
    } else if lower_path.ends_with(".sql.gz") {
        Some(".sql.gz")
    } else if lower_path.ends_with(".bak") {
        Some(".bak")
    } else {
        None
    }
}

const MG_K: usize = 6; // Misra-Gries: so viele Schwergewichte pro Stunde
const LOGIN_STREAK_401: u32 = 8; // 401er in Folge, danach authentifizierter Erfolg
const LOGIN_STREAK_WP: u32 = 5; // wp-login-Fehlschläge in Folge, danach Weiterleitung
const STREAK_GAP: f64 = 600.0; // Pause (s), nach der eine Serie als beendet gilt
const STREAK_MAX_SPAN: f64 = 900.0; // Serie muss innerhalb dieser Zeit passiert sein

#[derive(Clone)]
struct Exposed {
    hits: u64,
    sizes: Vec<u64>,                         // verschiedene Antwortgrößen (max. 8)
    examples: Vec<(String, u16, u64, u16)>, // Pfad, Status, Größe, Quelle
    first_ts: f64,
    pats: Vec<&'static str>, // getroffene Muster (max. 4)
    srcset: Vec<u16>,        // betroffene Quellen (max. 4)
    statuses: Vec<u16>,      // beobachtete Statuscodes (max. 4)
    ctypes: Vec<String>,     // beobachtete Content-Types (max. 4)
}

impl Exposed {
    /// Alle beobachteten Antworten sind HTML: typisch für SPA/Soft-404, keine echte Datei.
    fn html_only(&self) -> bool {
        !self.ctypes.is_empty() && self.ctypes.iter().all(|c| c == "text/html" || c == "application/xhtml+xml")
    }
    fn catch_all(&self) -> bool {
        (self.hits >= 3 && self.sizes.len() == 1) || self.html_only()
    }
}

#[derive(Clone)]
struct BreakIn {
    ts: f64,
    ip: String,
    src: u16,
    fails: u32,
    user: String,
    kind: &'static str,
}

#[derive(Clone)]
struct Anomaly {
    hour: i64,
    count: u64,
    expected: f64,
    errs: u64,
    top: Vec<(String, u64)>,
    src: Option<(u16, u64)>,
}

struct FoFindings {
    exposed: Vec<(String, Exposed)>,
    breakins: Vec<BreakIn>,
    anomalies: Vec<Anomaly>,
    anomaly_note: Option<&'static str>,
    flagged_hours: HashSet<i64>,
}

struct Forensics {
    nsrc: usize,
    hour_top: HashMap<i64, Vec<(String, u64)>>,
    hour_src: HashMap<i64, Vec<u64>>,
    exposed: HashMap<String, Exposed>,
    streaks: HashMap<(String, u16, u8), (u32, f64, f64)>, // Anzahl, Beginn, zuletzt
    streak_ips: HashSet<String>,
    breakins: Vec<BreakIn>,
}

fn median(v: &[f64]) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = s.len();
    if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2.0
    }
}

/// Robuste Basislinie: (Median, Streuung). Streuung = 1,4826·MAD, nach unten
/// begrenzt, damit sehr gleichmäßiger Verkehr nicht zu Dauer-Alarmen führt.
fn robust_baseline(v: &[f64]) -> (f64, f64) {
    let m = median(v);
    let dev: Vec<f64> = v.iter().map(|x| (x - m).abs()).collect();
    let mad = median(&dev);
    let sigma = (1.4826 * mad).max((0.15 * m).max(1.0));
    (m, sigma)
}

/// Requests und Fehler je Stunde über den gesamten Zeitraum (inkl. leerer Stunden).
fn hourly_series(st: &Stats) -> Option<(i64, Vec<u64>, Vec<u64>)> {
    let first = st.first?;
    let last = st.last?;
    if !first.is_finite() || !last.is_finite() || first < 0.0 {
        return None;
    }
    let h0 = (first.floor() as i64).div_euclid(3600);
    let h1 = (last.floor() as i64).div_euclid(3600);
    if h1 < h0 || h1 - h0 > 200_000 {
        return None;
    }
    let nh = (h1 - h0 + 1) as usize;
    let mut cnt = vec![0u64; nh];
    let mut errs = vec![0u64; nh];
    for (m, c) in &st.minutes {
        let i = m.div_euclid(60) - h0;
        if i >= 0 && (i as usize) < nh {
            cnt[i as usize] += *c;
        }
    }
    for (m, c) in &st.err_minutes {
        let i = m.div_euclid(60) - h0;
        if i >= 0 && (i as usize) < nh {
            errs[i as usize] += *c;
        }
    }
    Some((h0, cnt, errs))
}

impl Forensics {
    fn new(nsrc: usize) -> Forensics {
        Forensics {
            nsrc,
            hour_top: HashMap::new(),
            hour_src: HashMap::new(),
            exposed: HashMap::new(),
            streaks: HashMap::new(),
            streak_ips: HashSet::new(),
            breakins: Vec::new(),
        }
    }

    fn bump_streak(&mut self, r: &Rec, kind: u8) {
        let key = (r.ip.clone(), r.src, kind);
        if self.streaks.len() >= CAP && !self.streaks.contains_key(&key) {
            return;
        }
        let e = self.streaks.entry(key).or_insert((0, r.ts, r.ts));
        if r.ts - e.2 > STREAK_GAP {
            *e = (0, r.ts, r.ts);
        }
        e.0 = e.0.saturating_add(1);
        e.2 = r.ts;
        if self.streak_ips.len() < CAP {
            self.streak_ips.insert(r.ip.clone());
        }
    }

    fn resolve_streak(&mut self, r: &Rec, kind: u8, min: u32, label: &'static str) {
        let key = (r.ip.clone(), r.src, kind);
        if let Some((n, t0, _)) = self.streaks.remove(&key) {
            if n >= min && r.ts - t0 <= STREAK_MAX_SPAN && self.breakins.len() < 1000 {
                self.breakins.push(BreakIn {
                    ts: r.ts,
                    ip: r.ip.clone(),
                    src: r.src,
                    fails: n,
                    user: r.user.clone(),
                    kind: label,
                });
            }
        }
    }

    fn add(&mut self, r: &Rec) {
        let total = if r.ts.is_finite() && r.ts >= 0.0 { r.ts.floor() as i64 } else { 0 };
        let hour = total.div_euclid(3600);

        // Schwergewichte je Stunde (Misra-Gries, Näherung) – nur für Records, die
        // auch in den Statistiken landen, damit Basislinie und Verursacher passen
        if !r.hidden {
            let top = self.hour_top.entry(hour).or_insert_with(Vec::new);
            if let Some(e) = top.iter_mut().find(|e| e.0 == r.ip) {
                e.1 += 1;
            } else if top.len() < MG_K {
                top.push((r.ip.clone(), 1));
            } else {
                for e in top.iter_mut() {
                    e.1 -= 1;
                }
                top.retain(|e| e.1 > 0);
            }
        }
        if !r.hidden {
            let n = self.nsrc;
            let v = self.hour_src.entry(hour).or_insert_with(|| vec![0u64; n]);
            if let Some(c) = v.get_mut(r.src as usize) {
                *c += 1;
            }
        }

        let path: &str = r.uri.split('?').next().unwrap_or("");
        let lp = path.to_lowercase();

        // Sensible Pfade mit Erfolgsantwort
        let kind = if (r.status == 200 || r.status == 206) && r.size > 0 { sensitive_kind(&lp) } else { None };
        if let Some(kind) = kind {
            if self.exposed.len() < CAP || self.exposed.contains_key(&r.ip) {
                let e = self.exposed.entry(r.ip.clone()).or_insert(Exposed {
                    hits: 0,
                    sizes: Vec::new(),
                    examples: Vec::new(),
                    first_ts: r.ts,
                    pats: Vec::new(),
                    srcset: Vec::new(),
                    statuses: Vec::new(),
                    ctypes: Vec::new(),
                });
                e.hits += 1;
                if e.pats.len() < 4 && !e.pats.contains(&kind) {
                    e.pats.push(kind);
                }
                if e.srcset.len() < 4 && !e.srcset.contains(&r.src) {
                    e.srcset.push(r.src);
                }
                if e.statuses.len() < 4 && !e.statuses.contains(&r.status) {
                    e.statuses.push(r.status);
                }
                if e.ctypes.len() < 4 && !r.ctype.is_empty() && !e.ctypes.contains(&r.ctype) {
                    e.ctypes.push(r.ctype.clone());
                }
                if e.sizes.len() < 8 && !e.sizes.contains(&r.size) {
                    e.sizes.push(r.size);
                }
                if e.examples.len() < 3 {
                    e.examples.push((cut(path, 80), r.status, r.size, r.src));
                }
            }
        }

        // Login-Serien: viele Fehlschläge am Stück, dann ein Erfolg
        if r.status == 401 {
            self.bump_streak(r, 0);
        } else if r.user != "-"
            && r.status >= 200
            && r.status < 400
            && self.streak_ips.contains(r.ip.as_str())
        {
            self.resolve_streak(r, 0, LOGIN_STREAK_401, "401-Serie, dann Login");
        }
        if r.method == "POST" && lp.contains("wp-login.php") {
            if r.status == 200 {
                self.bump_streak(r, 1);
            } else if (r.status == 302 || r.status == 303) && self.streak_ips.contains(r.ip.as_str()) {
                self.resolve_streak(r, 1, LOGIN_STREAK_WP, "wp-login-Serie, dann Weiterleitung");
            }
        }
    }

    fn findings(&self, st: &Stats) -> FoFindings {
        let mut exposed: Vec<(String, Exposed)> =
            self.exposed.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        exposed.sort_by(|a, b| b.1.hits.cmp(&a.1.hits).then(a.0.cmp(&b.0)));
        exposed.truncate(10);

        let mut breakins = self.breakins.clone();
        breakins.sort_by(|a, b| a.ts.partial_cmp(&b.ts).unwrap_or(std::cmp::Ordering::Equal));
        breakins.truncate(20);

        let (anomalies, anomaly_note) = self.find_anomalies(st);
        let flagged_hours = anomalies.iter().map(|a| a.hour).collect();
        FoFindings { exposed, breakins, anomalies, anomaly_note, flagged_hours }
    }

    fn find_anomalies(&self, st: &Stats) -> (Vec<Anomaly>, Option<&'static str>) {
        let (h0, cnt, errs) = match hourly_series(st) {
            Some(x) => x,
            None => return (Vec::new(), Some("keine plausiblen Zeitdaten")),
        };
        let nh = cnt.len();
        if nh < 48 {
            return (Vec::new(), Some("weniger als 48 Stunden Daten – keine belastbare Basislinie"));
        }
        // Basislinie aus den inneren Stunden (erste/letzte sind meist angebrochen)
        let mut slots: Vec<Vec<f64>> = vec![Vec::new(); 24];
        let mut all: Vec<f64> = Vec::new();
        let empty = (1..nh - 1).filter(|&i| cnt[i] == 0).count();
        // Viele leere Stunden = Lücken in der Log-Abdeckung (rotiert/gelöscht), nicht "ruhige" Stunden.
        let skip_empty = empty * 4 > nh;
        for i in 1..nh - 1 {
            if skip_empty && cnt[i] == 0 {
                continue;
            }
            let s = (h0 + i as i64).rem_euclid(24) as usize;
            slots[s].push(cnt[i] as f64);
            all.push(cnt[i] as f64);
        }
        if all.is_empty() {
            return (Vec::new(), Some("keine belastbare Basislinie"));
        }
        let (gm, gs) = robust_baseline(&all);
        let base: Vec<(f64, f64)> = slots
            .iter()
            .map(|v| if v.len() >= 5 { robust_baseline(v) } else { (gm, gs) })
            .collect();

        let mut out: Vec<Anomaly> = Vec::new();
        for i in 0..nh {
            let s = (h0 + i as i64).rem_euclid(24) as usize;
            let (m, sg) = base[s];
            let c = cnt[i] as f64;
            if c > m + 6.0 * sg && c >= 2.0 * m.max(1.0) && cnt[i] >= 60 {
                let hour = h0 + i as i64;
                let mut top = self.hour_top.get(&hour).cloned().unwrap_or_default();
                top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                let src = self.hour_src.get(&hour).and_then(|v| {
                    v.iter()
                        .enumerate()
                        .max_by_key(|(_, c)| **c)
                        .filter(|(_, c)| **c > 0)
                        .map(|(i, c)| (i as u16, *c))
                });
                out.push(Anomaly { hour, count: cnt[i], expected: m, errs: errs[i], top, src });
            }
        }
        out.sort_by(|a, b| {
            let fa = a.count as f64 / a.expected.max(1.0);
            let fb = b.count as f64 / b.expected.max(1.0);
            fb.partial_cmp(&fa).unwrap_or(std::cmp::Ordering::Equal).then(a.hour.cmp(&b.hour))
        });
        out.truncate(8);
        (out, None)
    }
}

fn fmt_factor(x: f64) -> String {
    if x >= 100.0 {
        "×>100".to_string()
    } else {
        format!("×{:.1}", x)
    }
}

fn src_name(srcs: &[String], i: u16) -> String {
    srcs.get(i as usize).map(|s| disp(s).to_string()).unwrap_or_else(|| "?".to_string())
}

fn fo_console(f: &FoFindings, srcs: &[String]) -> Vec<String> {
    let mut l: Vec<String> = Vec::new();

    l.push(format!("  {}Sensible Pfade mit Erfolgsantwort{} (.env, .git, wp-config, Traversal, SQL-Dumps …)", bold(), rst()));
    if f.exposed.is_empty() {
        l.push(format!("    {}✓ keine – kein Scanner hat eine sensible Datei ausgeliefert bekommen{}", fg(C_OK), rst()));
    } else {
        l.push(format!(
            "    {}⚠ {} IP(s) bekamen 2xx auf sensible Pfade – prüfen, ob die Datei wirklich existiert:{}",
            fg(C_BAD), f.exposed.len(), rst()
        ));
        for (ip, e) in &f.exposed {
            let note = if e.html_only() {
                format!(" {}(Antwort ist HTML → Soft-404/SPA, keine echte Datei){}", fg(C_OK), rst())
            } else if e.hits >= 3 && e.sizes.len() == 1 {
                format!(" {}(immer gleiche Größe → vermutlich Catch-all/SPA){}", fg(C_MUTED), rst())
            } else if !e.ctypes.is_empty() {
                format!(" {}(Content-Type: {} → prüfen!){}", fg(C_BAD), e.ctypes.join(", "), rst())
            } else {
                String::new()
            };
            l.push(format!("    {}{:<39}{} {:>4}×  seit {}{}", fg(C_WARN), ip, rst(), e.hits, fmt_ts(e.first_ts, false), note));
            for (p, st, sz, s) in &e.examples {
                l.push(format!("        {}{} → {} ({}) [{}]{}", fg(C_MUTED), p, st, fmt_bytes(*sz), src_name(srcs, *s), rst()));
            }
        }
    }

    l.push(String::new());
    l.push(format!("  {}Login nach Fehlversuchs-Serie{} (≥{}× 401 bzw. ≥{}× wp-login-Fehler am Stück, dann Erfolg)", bold(), rst(), LOGIN_STREAK_401, LOGIN_STREAK_WP));
    if f.breakins.is_empty() {
        l.push(format!("    {}✓ keine Auffälligkeiten{}", fg(C_OK), rst()));
    } else {
        l.push(format!("    {}⚠ {} Fall/Fälle – Indikator, kein Beweis (z. B. mehrere Nutzer hinter einer IP):{}", fg(C_BAD), f.breakins.len(), rst()));
        for b in &f.breakins {
            l.push(format!(
                "    {}  {}{:<39} {} [{}] {}× fehlgeschlagen → {} (User: {})",
                fg(C_MUTED), rst(), b.ip, fmt_ts(b.ts, true), src_name(srcs, b.src), b.fails, b.kind, b.user
            ));
        }
    }

    l.push(String::new());
    l.push(format!("  {}Verkehrsspitzen{} (Abweichung von der Basislinie derselben Tageszeit, robust per Median/MAD)", bold(), rst()));
    if let Some(note) = f.anomaly_note {
        l.push(format!("    {}– nicht berechenbar: {}{}", fg(C_MUTED), note, rst()));
    } else if f.anomalies.is_empty() {
        l.push(format!("    {}✓ keine ungewöhnlichen Stunden{}", fg(C_OK), rst()));
    } else {
        for a in &f.anomalies {
            let factor = a.count as f64 / a.expected.max(1.0);
            l.push(format!(
                "    {}{}{} UTC  {}{} Req{} (erwartet ≈ {:.0}, {}), davon {} Fehler",
                fg(C_WARN), fmt_ts(a.hour as f64 * 3600.0, false), rst(),
                bold(), fmt_int(a.count), rst(), a.expected, fmt_factor(factor), fmt_int(a.errs)
            ));
            let mut who: Vec<String> = Vec::new();
            for (ip, n) in a.top.iter().take(3) {
                who.push(format!("{} ≈{}", ip, fmt_int(*n)));
            }
            let svc = a.src.map(|(s, n)| format!("; meist {} ({})", src_name(srcs, s), fmt_int(n))).unwrap_or_default();
            if who.is_empty() {
                l.push(format!("      {}Verursacher: breit verteilt{}{}", fg(C_MUTED), svc, rst()));
            } else {
                l.push(format!("      {}Hauptverursacher: {}{}{}", fg(C_MUTED), who.join(", "), svc, rst()));
            }
        }
    }
    l
}

// ---------------------------------------------------------------------------
// HTML-Report (eine Datei, keine externen Ressourcen, kein JavaScript)
// ---------------------------------------------------------------------------
fn html_esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

const HTML_CSS: &str = r#"
:root{--bg:#0e1319;--fg:#e6edf3;--muted:#8b98a5;--card:#161d26;--line:#2a3441;--acc:#39a0ff;--ok:#2ecc71;--warn:#f5a623;--bad:#ff5c5c;--pur:#a371f7}
@media (prefers-color-scheme: light){:root{--bg:#f4f6f8;--fg:#1f2328;--muted:#59636e;--card:#ffffff;--line:#d1d9e0;--acc:#0969da;--ok:#1a7f37;--warn:#b35900;--bad:#cf222e;--pur:#8250df}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 16px 48px}
h1{font-size:26px;margin:0 0 4px}
h2{font-size:17px;margin:32px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.sub{color:var(--muted);margin:0 0 20px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.card .v{font-size:24px;font-weight:650;margin-top:2px}
.card .s{color:var(--muted);font-size:12px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;overflow-x:auto}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--muted);font-weight:600;font-size:12px}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
.bar{display:inline-block;height:9px;border-radius:5px;background:var(--acc);vertical-align:middle}
.bar.bad{background:var(--bad)}
.row{display:flex;align-items:center;gap:10px;margin:5px 0}
.row .lbl{flex:0 0 200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.row .val{flex:0 0 90px;text-align:right;color:var(--muted);font-variant-numeric:tabular-nums}
.row .track{flex:1;background:var(--line);border-radius:5px;height:9px;overflow:hidden}
.row .track span{display:block;height:100%;background:var(--acc)}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:16px}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}.muted{color:var(--muted)}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px}
svg text{fill:var(--muted);font-size:11px}
svg .g{stroke:var(--line);stroke-width:1}
footer{margin-top:36px;color:var(--muted);font-size:12px}
@media (max-width:600px){.row .lbl{flex-basis:110px}}
"#;

fn html_bars(rows: &[(String, u64)], max_rows: usize) -> String {
    let take: Vec<&(String, u64)> = rows.iter().take(max_rows).collect();
    let mx = take.iter().map(|r| r.1).max().unwrap_or(0).max(1);
    let mut s = String::new();
    for (k, v) in take {
        s.push_str(&format!(
            "<div class=\"row\"><span class=\"lbl\" title=\"{e}\">{e}</span><span class=\"track\"><span style=\"width:{w:.1}%\"></span></span><span class=\"val\">{v}</span></div>",
            e = html_esc(k),
            w = *v as f64 / mx as f64 * 100.0,
            v = fmt_int(*v)
        ));
    }
    if s.is_empty() {
        s.push_str("<span class=\"muted\">keine Daten</span>");
    }
    s
}

fn sorted_pairs<K: ToString>(m: &HashMap<K, u64>) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = m.iter().map(|(k, c)| (k.to_string(), *c)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v
}

fn html_timeline(st: &Stats, fo: &FoFindings) -> String {
    let (h0, cnt, errs) = match hourly_series(st) {
        Some(x) => x,
        None => return String::from("<span class=\"muted\">keine Zeitreihe verfügbar</span>"),
    };
    let daily = cnt.len() > 24 * 14;
    let bh: i64 = if daily { 24 } else { 1 };
    let b0 = if daily { h0.div_euclid(24) } else { h0 }; // erster Bucket-Index
    let bucket = |i: usize| -> usize {
        let h = h0 + i as i64;
        ((if daily { h.div_euclid(24) } else { h }) - b0) as usize
    };
    let nb = bucket(cnt.len() - 1) + 1;
    let mut bc = vec![0u64; nb];
    let mut be = vec![0u64; nb];
    for i in 0..cnt.len() {
        bc[bucket(i)] += cnt[i];
        be[bucket(i)] += errs[i];
    }
    let mut flagged = vec![false; nb];
    for h in &fo.flagged_hours {
        let i = h - h0;
        if i >= 0 && (i as usize) < cnt.len() {
            flagged[bucket(i as usize)] = true;
        }
    }
    let (w, hgt, lp, rp, tp, bp) = (1100.0f64, 250.0f64, 52.0f64, 8.0f64, 14.0f64, 26.0f64);
    let pw = w - lp - rp;
    let ph = hgt - tp - bp;
    let bw = pw / nb as f64;
    let mx = bc.iter().cloned().max().unwrap_or(1).max(1) as f64;
    let mut s = format!("<svg viewBox=\"0 0 {w} {hgt}\" width=\"100%\" role=\"img\" aria-label=\"Requests im Zeitverlauf\">");
    for k in 0..=3 {
        let y = tp + ph - ph * k as f64 / 3.0;
        s.push_str(&format!("<line class=\"g\" x1=\"{lp}\" x2=\"{x2}\" y1=\"{y:.1}\" y2=\"{y:.1}\"/>", x2 = w - rp));
        s.push_str(&format!(
            "<text x=\"{x}\" y=\"{y:.1}\" text-anchor=\"end\">{t}</text>",
            x = lp - 6.0,
            y = y + 4.0,
            t = fmt_int((mx * k as f64 / 3.0).round() as u64)
        ));
    }
    for b in 0..nb {
        let x = lp + b as f64 * bw;
        let label_ts = ((b0 + b as i64) * bh * 3600) as f64;
        let hh = bc[b] as f64 / mx * ph;
        let he = be[b] as f64 / mx * ph;
        let unit = if daily { "Tag" } else { "Stunde" };
        s.push_str(&format!(
            "<g><title>{t} UTC ({u}): {c} Requests, {e} Fehler{f}</title><rect x=\"{x:.2}\" y=\"{y:.2}\" width=\"{bw:.2}\" height=\"{hh:.2}\" fill=\"var(--acc)\" opacity=\"0.85\"/>",
            t = fmt_ts(label_ts, false),
            u = unit,
            c = fmt_int(bc[b]),
            e = fmt_int(be[b]),
            f = if flagged[b] { " – ANOMALIE" } else { "" },
            x = x,
            y = tp + ph - hh,
            bw = (bw - 0.6).max(0.5),
            hh = hh.max(if bc[b] > 0 { 0.6 } else { 0.0 })
        ));
        if be[b] > 0 {
            s.push_str(&format!(
                "<rect x=\"{x:.2}\" y=\"{y:.2}\" width=\"{bw:.2}\" height=\"{he:.2}\" fill=\"var(--bad)\"/>",
                x = x,
                y = tp + ph - he,
                bw = (bw - 0.6).max(0.5),
                he = he.max(0.6)
            ));
        }
        if flagged[b] {
            s.push_str(&format!(
                "<circle cx=\"{cx:.2}\" cy=\"{cy:.2}\" r=\"4.5\" fill=\"var(--warn)\" stroke=\"var(--bg)\"/>",
                cx = x + bw / 2.0,
                cy = (tp + ph - hh - 7.0).max(5.0)
            ));
        }
        s.push_str("</g>");
    }
    let ticks = 6usize.min(nb);
    for k in 0..ticks {
        let b = if ticks <= 1 { 0 } else { k * (nb - 1) / (ticks - 1) };
        let ts = ((b0 + b as i64) * bh * 3600) as f64;
        let lab = fmt_ts(ts, false);
        let lab = if daily { lab[..10].to_string() } else { lab[5..].to_string() };
        let x = lp + b as f64 * bw + bw / 2.0;
        let anchor = if k == 0 { "start" } else if k + 1 == ticks { "end" } else { "middle" };
        s.push_str(&format!("<text x=\"{x:.1}\" y=\"{y}\" text-anchor=\"{anchor}\">{lab}</text>", y = hgt - 8.0));
    }
    s.push_str("</svg>");
    s.push_str(&format!(
        "<div class=\"muted\" style=\"font-size:12px\">Balken = Requests je {}, rot = davon Fehler (4xx/5xx){}</div>",
        if daily { "Tag" } else { "Stunde" },
        if fo.flagged_hours.is_empty() { "" } else { ", orange Punkt = Anomalie" }
    ));
    s
}

fn html_heatmap(st: &Stats) -> String {
    let (avg, _) = heat_averages(st);
    let mut mx = 0.0f64;
    for w in 0..7 {
        for h in 0..24 {
            if avg[w][h] > mx {
                mx = avg[w][h];
            }
        }
    }
    let mx = if mx > 0.0 { mx } else { 1.0 };
    let (cw, ch, lx, ty) = (38.0f64, 24.0f64, 34.0f64, 18.0f64);
    let mut s = format!(
        "<svg viewBox=\"0 0 {w} {h}\" width=\"100%\" role=\"img\" aria-label=\"Wochenheatmap\">",
        w = lx + 24.0 * cw,
        h = ty + 7.0 * ch + 4.0
    );
    for h in 0..24 {
        if h % 3 == 0 {
            s.push_str(&format!("<text x=\"{x:.1}\" y=\"12\" text-anchor=\"middle\">{h:02}</text>", x = lx + h as f64 * cw + cw / 2.0));
        }
    }
    for w in 0..7 {
        s.push_str(&format!("<text x=\"0\" y=\"{y:.1}\">{d}</text>", y = ty + w as f64 * ch + 16.0, d = WEEKDAYS[w]));
        for h in 0..24 {
            let v = avg[w][h];
            let op = if v <= 0.0 { 0.05 } else { 0.12 + 0.88 * (v / mx) };
            s.push_str(&format!(
                "<rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{cw}\" height=\"{ch}\" rx=\"4\" fill=\"var(--acc)\" fill-opacity=\"{op:.2}\"><title>{d} {h:02}:00 UTC – Ø {v:.1} Req/h</title></rect>",
                x = lx + h as f64 * cw + 1.0,
                y = ty + w as f64 * ch + 1.0,
                cw = cw - 2.0,
                ch = ch - 2.0,
                op = op,
                d = WEEKDAYS[w],
                h = h,
                v = v
            ));
        }
    }
    s.push_str("</svg><div class=\"muted\" style=\"font-size:12px\">Ø Requests pro Stunde nach Wochentag und Uhrzeit (UTC); dunkler = mehr Last</div>");
    s
}

fn write_html_report(
    path: &str,
    st: &Stats,
    srcs: &[String],
    filter_desc: &str,
    fo: &FoFindings,
    elapsed: f64,
    read_lines: u64,
) -> io::Result<()> {
    let mut h = String::with_capacity(96 * 1024);
    let first = st.first.unwrap_or(0.0);
    let last = st.last.unwrap_or(0.0);
    let errn = st.classes[4] + st.classes[5];

    h.push_str("<!doctype html><html lang=\"de\"><head><meta charset=\"utf-8\">");
    h.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    h.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">");
    h.push_str("<title>Caddy-Report</title><style>");
    h.push_str(HTML_CSS);
    h.push_str("</style></head><body><main>");
    h.push_str("<h1>Caddy-Report</h1>");
    h.push_str(&format!(
        "<p class=\"sub\">{} bis {} UTC · Filter: {}</p>",
        html_esc(&fmt_ts(first, false)),
        html_esc(&fmt_ts(last, false)),
        html_esc(filter_desc)
    ));

    let card = |k: &str, v: &str, s: &str| -> String {
        format!(
            "<div class=\"card\"><div class=\"k\">{}</div><div class=\"v\">{}</div><div class=\"s\">{}</div></div>",
            html_esc(k), html_esc(v), html_esc(s)
        )
    };
    h.push_str("<div class=\"grid\">");
    h.push_str(&card("Requests", &fmt_int(st.n), &format!("{} Quellen", srcs.len())));
    h.push_str(&card("Verschiedene IPs", &fmt_int(st.ips.len() as u64), ""));
    h.push_str(&card("Daten raus", &fmt_bytes(st.bytes_out), &format!("rein: {}", fmt_bytes(st.bytes_in))));
    h.push_str(&card(
        "Fehlerquote",
        &format!("{:.1} %", if st.n > 0 { errn as f64 / st.n as f64 * 100.0 } else { 0.0 }),
        &format!("4xx {} · 5xx {}", fmt_int(st.classes[4]), fmt_int(st.classes[5])),
    ));
    h.push_str(&card("Scan-Requests", &fmt_int(st.scan_total), &format!("von {} IPs", fmt_int(st.scan.len() as u64))));
    h.push_str(&card(
        "Findings",
        &fmt_int((fo.exposed.len() + fo.breakins.len() + fo.anomalies.len()) as u64),
        "Forensik-Hinweise",
    ));
    h.push_str("</div>");

    h.push_str("<h2>Verlauf</h2><div class=\"panel\">");
    h.push_str(&html_timeline(st, fo));
    h.push_str("</div>");

    h.push_str("<h2>Wochenrhythmus</h2><div class=\"panel\">");
    h.push_str(&html_heatmap(st));
    h.push_str("</div>");

    // Status-Klassen als gestapelter Balken
    h.push_str("<h2>Statuscodes</h2><div class=\"panel\">");
    let total = st.n.max(1) as f64;
    let cls_def = [(2usize, "2xx", "var(--ok)"), (3, "3xx", "var(--acc)"), (4, "4xx", "var(--warn)"), (5, "5xx", "var(--bad)")];
    h.push_str("<svg viewBox=\"0 0 1100 44\" width=\"100%\" role=\"img\" aria-label=\"Statusklassen\">");
    let mut x = 0.0f64;
    for (i, name, col) in cls_def.iter() {
        let wv = st.classes[*i] as f64 / total * 1100.0;
        if wv > 0.0 {
            h.push_str(&format!(
                "<g><title>{n}: {c} ({p:.1} %)</title><rect x=\"{x:.1}\" y=\"4\" width=\"{w:.1}\" height=\"26\" fill=\"{col}\"/></g>",
                n = name, c = fmt_int(st.classes[*i]), p = st.classes[*i] as f64 / total * 100.0, x = x, w = wv.max(0.5), col = col
            ));
            if wv > 40.0 {
                h.push_str(&format!("<text x=\"{x:.1}\" y=\"41\" style=\"fill:var(--muted)\">{n} {p:.1}%</text>", x = x + 2.0, n = name, p = st.classes[*i] as f64 / total * 100.0));
            }
        }
        x += wv;
    }
    h.push_str("</svg>");
    let mut codes: Vec<(String, u64)> = st.codes.iter().map(|(c, n)| (c.to_string(), *n)).collect();
    codes.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    h.push_str(&html_bars(&codes, 8));
    h.push_str("</div>");

    // Dienste
    h.push_str("<h2>Dienste</h2><div class=\"panel\"><table><tr><th>Dienst</th><th class=\"n\">Requests</th><th>Anteil</th><th class=\"n\">Daten</th><th class=\"n\">4xx</th><th class=\"n\">5xx</th><th class=\"n\">IPs</th><th class=\"n\">p50</th><th class=\"n\">p95</th></tr>");
    let mut order: Vec<usize> = (0..st.srcs.len()).filter(|i| st.srcs[*i].n > 0).collect();
    order.sort_by(|a, b| st.srcs[*b].n.cmp(&st.srcs[*a].n));
    for i in order {
        let s = &st.srcs[i];
        let mut sv = s.durs.clone();
        sv.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let share = s.n as f64 / total * 100.0;
        h.push_str(&format!(
            "<tr><td>{}</td><td class=\"n\">{}</td><td><span class=\"bar\" style=\"width:{:.0}px\"></span> {:.1} %</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n {}\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>",
            html_esc(&src_name(srcs, i as u16)),
            fmt_int(s.n),
            share * 1.6,
            share,
            fmt_bytes(s.bytes),
            fmt_int(s.e4),
            if s.e5 > 0 { "bad" } else { "" },
            fmt_int(s.e5),
            fmt_int(s.ips.len() as u64),
            if sv.is_empty() { "–".to_string() } else { fmt_ms(percentile(&sv, 0.5)) },
            if sv.is_empty() { "–".to_string() } else { fmt_ms(percentile(&sv, 0.95)) },
        ));
    }
    h.push_str("</table></div>");

    // Top-IPs
    h.push_str("<h2>Aktivste IPs</h2><div class=\"panel\"><table><tr><th>IP</th><th>Art</th><th class=\"n\">Requests</th><th class=\"n\">Fehler</th><th>Fehleranteil</th><th class=\"n\">Scan-Treffer</th></tr>");
    let mut ips: Vec<(&String, &IpAgg)> = st.ips.iter().collect();
    ips.sort_by(|a, b| b.1.n.cmp(&a.1.n).then(a.0.cmp(b.0)));
    for (ip, a) in ips.iter().take(15) {
        let rate = if a.n > 0 { a.err as f64 / a.n as f64 * 100.0 } else { 0.0 };
        let scans = st.scan.get(*ip).map(|e| e.0).unwrap_or(0);
        h.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td><span class=\"bar{}\" style=\"width:{:.0}px\"></span> {:.0} %</td><td class=\"n {}\">{}</td></tr>",
            html_esc(ip),
            if ip_kind_idx(ip) < 2 { "intern" } else { "extern" },
            fmt_int(a.n),
            fmt_int(a.err),
            if rate >= 50.0 { " bad" } else { "" },
            rate.min(100.0) * 0.8,
            rate,
            if scans > 0 { "warn" } else { "muted" },
            fmt_int(scans)
        ));
    }
    h.push_str("</table></div>");

    h.push_str("<h2>Clients & Pfade</h2><div class=\"two\">");
    h.push_str("<div class=\"panel\"><b>Clients</b>");
    h.push_str(&html_bars(&sorted_pairs(&st.clients), 10));
    h.push_str("</div><div class=\"panel\"><b>Häufigste Bereiche</b>");
    h.push_str(&html_bars(&sorted_pairs(&st.endpoints), 10));
    h.push_str("</div><div class=\"panel\"><b>Häufigste Fehler (Status + Pfad)</b>");
    h.push_str(&html_bars(&sorted_pairs(&st.err_paths), 10));
    h.push_str("</div><div class=\"panel\"><b>Angreifer-Pfade (Scans)</b>");
    let mut sc: Vec<(String, u64)> = st.scan.iter().map(|(ip, (n, p))| (format!("{}  {}", ip, p), *n)).collect();
    sc.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    h.push_str(&html_bars(&sc, 10));
    h.push_str("</div></div>");

    // Forensik
    h.push_str("<h2>Forensik</h2><div class=\"two\"><div class=\"panel\"><b>Sensible Pfade mit Erfolgsantwort</b>");
    if fo.exposed.is_empty() {
        h.push_str("<p class=\"ok\">✓ keine – kein Scanner hat eine sensible Datei ausgeliefert bekommen</p>");
    } else {
        h.push_str("<p class=\"bad\">⚠ IPs mit 2xx auf sensible Pfade – prüfen, ob die Datei wirklich existiert</p><table><tr><th>IP</th><th class=\"n\">Treffer</th><th>Beispiel</th></tr>");
        for (ip, e) in &fo.exposed {
            let ex = e.examples.first().map(|x| format!("{} → {} ({})", x.0, x.1, fmt_bytes(x.2))).unwrap_or_default();
            let note = if e.html_only() { " · Antwort ist HTML (Soft-404)" } else if e.hits >= 3 && e.sizes.len() == 1 { " · vermutlich Catch-all" } else { "" };
            h.push_str(&format!(
                "<tr><td><code>{}</code></td><td class=\"n\">{}</td><td>{}{}</td></tr>",
                html_esc(ip), fmt_int(e.hits), html_esc(&ex), note
            ));
        }
        h.push_str("</table>");
    }
    h.push_str("</div><div class=\"panel\"><b>Login nach Fehlversuchs-Serie</b>");
    if fo.breakins.is_empty() {
        h.push_str("<p class=\"ok\">✓ keine Auffälligkeiten</p>");
    } else {
        h.push_str("<p class=\"bad\">⚠ Indikator, kein Beweis (z. B. mehrere Nutzer hinter einer IP)</p><table><tr><th>Zeit (UTC)</th><th>IP</th><th>Dienst</th><th class=\"n\">Fehlversuche</th><th>User</th></tr>");
        for b in &fo.breakins {
            h.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td class=\"n\">{}</td><td>{}</td></tr>",
                html_esc(&fmt_ts(b.ts, true)), html_esc(&b.ip), html_esc(&src_name(srcs, b.src)), b.fails, html_esc(&b.user)
            ));
        }
        h.push_str("</table>");
    }
    h.push_str("</div></div><div class=\"panel\" style=\"margin-top:16px\"><b>Verkehrsspitzen</b>");
    if let Some(note) = fo.anomaly_note {
        h.push_str(&format!("<p class=\"muted\">nicht berechenbar: {}</p>", html_esc(note)));
    } else if fo.anomalies.is_empty() {
        h.push_str("<p class=\"ok\">✓ keine ungewöhnlichen Stunden</p>");
    } else {
        h.push_str("<table><tr><th>Stunde (UTC)</th><th class=\"n\">Requests</th><th class=\"n\">erwartet</th><th class=\"n\">Faktor</th><th class=\"n\">Fehler</th><th>Hauptverursacher</th><th>Dienst</th></tr>");
        for a in &fo.anomalies {
            let who: Vec<String> = a.top.iter().take(3).map(|(ip, n)| format!("{} ≈{}", ip, fmt_int(*n))).collect();
            h.push_str(&format!(
                "<tr><td>{}</td><td class=\"n warn\">{}</td><td class=\"n\">{:.0}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td><code>{}</code></td><td>{}</td></tr>",
                html_esc(&fmt_ts(a.hour as f64 * 3600.0, false)),
                fmt_int(a.count),
                a.expected,
                fmt_factor(a.count as f64 / a.expected.max(1.0)),
                fmt_int(a.errs),
                if who.is_empty() { "breit verteilt".to_string() } else { html_esc(&who.join(", ")) },
                html_esc(&a.src.map(|(s, _)| src_name(srcs, s)).unwrap_or_default())
            ));
        }
        h.push_str("</table>");
    }
    h.push_str("</div>");

    h.push_str(&format!(
        "<footer>Caddy Log Analyzer v{} · {} Zeilen gelesen in {:.1} s · erstellt {} UTC</footer>",
        html_esc(VERSION), fmt_int(read_lines), elapsed, html_esc(&fmt_ts(now(), false))
    ));
    h.push_str("</main></body></html>\n");
    std::fs::write(path, h)
}

struct RunCfg {
    mode: u8,
    filter: Filter,
    archives: bool,
    limit: usize,
    width: usize,
    dirs: Vec<String>,
    access_only: bool,
    app: AppSel,
    export_csv: Option<String>,
    export_json: Option<String>,
    html: Option<String>,
    threat_db: Option<String>,
    blocklist: Option<String>,
    blocklist_min_score: u64,
    watchdog_threshold: u64,
    watchdog_window: f64,
}

fn run_analysis(cfg: &RunCfg, sel: &Selection) {
    let filter = cfg.filter.clone();
    let nfiles: usize = sel.jobs.iter().map(|(_, f)| f.len()).sum();
    println!(
        "\n{}Werte {} Datei(en) aus {} Quelle(n) aus …{}",
        fg(C_WARN),
        nfiles,
        sel.jobs.len(),
        rst()
    );

    let mut streams: Vec<Stream> = Vec::with_capacity(sel.jobs.len());
    for (src, files) in &sel.jobs {
        let (tx, rx) = mpsc::channel::<Msg>();
        spawn_worker(tx, *src, files.clone(), filter.clone(), cfg.access_only, cfg.mode != 4);
        streams.push(Stream { rx, pending: None, done: false, audit: None });
    }

    let rows_only = cfg.mode == 4;
    let show_all_rows = rows_only || (cfg.mode == 1 && cfg.limit == 0);
    let keep_rows = cfg.mode == 1 && cfg.limit > 0;
    let mut stats = Stats::new(sel.names.len());
    let mut rows: VecDeque<Rec> = VecDeque::new();
    let limit = cfg.limit;
    let mut progress_shown = false;
    let stderr_tty = io::stderr().is_terminal();
    let t0 = now();
    let mut count: u64 = 0;

    let tdb = if rows_only { None } else { cfg.threat_db.as_ref().map(|p| ThreatDb::load(p)) };
    let mut acc = OffenderAcc::new(tdb.as_ref().map_or(0.0, |d| d.watermark));
    let mut fo = Forensics::new(sel.names.len());
    let mut xw = match ExportWriters::open(&cfg.export_csv, &cfg.export_json) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("Warnung: Export-Datei konnte nicht angelegt werden: {}", e);
            ExportWriters { csv: None, json: None }
        }
    };

    let mut out = stdout_writer();
    if show_all_rows {
        emit_line(&mut out, "");
        emit_line(&mut out, &print_header());
    }

    loop {
        // k-Wege-Merge: kleinsten Timestamp aller Quellen nehmen
        let mut best: Option<usize> = None;
        for i in 0..streams.len() {
            if !streams[i].done && streams[i].pending.is_none() {
                streams[i].fill();
            }
            if let Some(p) = streams[i].pending.as_ref() {
                let better = match best {
                    None => true,
                    Some(b) => p.ts < streams[b].pending.as_ref().map(|r| r.ts).unwrap_or(f64::MAX),
                };
                if better {
                    best = Some(i);
                }
            }
        }
        let bi = match best {
            Some(b) => b,
            None => break,
        };
        let rec = streams[bi].pending.take().unwrap();
        if rec.hidden {
            fo.add(&rec);
            continue;
        }
        count += 1;
        if stderr_tty && count % 200000 == 0 {
            eprint!("\r  {} Zeilen verarbeitet …", fmt_int(count));
            progress_shown = true;
        }
        if !rows_only {
            stats.add(&rec);
            fo.add(&rec);
            if tdb.is_some() || cfg.blocklist.is_some() {
                acc.add(&rec);
            }
        }
        if xw.is_active() {
            xw.write_rec(&rec, &sel.names);
        }
        if show_all_rows {
            emit_line(&mut out, &fmt_row(&rec, &sel.names));
        } else if keep_rows {
            if rows.len() == limit {
                rows.pop_front();
            }
            rows.push_back(rec);
        }
    }
    if progress_shown {
        eprint!("\r{}\r", " ".repeat(40));
    }
    let elapsed = now() - t0;
    let _ = out.flush();

    // Lesebilanzen der Worker einsammeln
    let mut audit = Audit::default();
    let mut lost_worker = false;
    for s in streams.into_iter() {
        match s.audit {
            Some(a) => audit.merge(a),
            None => lost_worker = true,
        }
    }
    if lost_worker {
        eprintln!("Warnung: mindestens eine Quelle lieferte keine vollständige Lesebilanz.");
    }

    xw.flush();
    if xw.is_active() {
        println!("{}", export_summary_line(&cfg.export_csv, &cfg.export_json, count));
    }

    if rows_only {
        let skipped = audit.json + audit.norequest + audit.nonaccess;
        let filtered = audit.lines.saturating_sub(skipped).saturating_sub(count);
        println!(
            "\n{}{} Zeilen ausgegeben – gelesen: {}, übersprungen (kein JSON/Request/Access-Log): {}, durch Filter aussortiert: {} ({:.1}s){}",
            fg(C_MUTED),
            fmt_int(count),
            fmt_int(audit.lines),
            fmt_int(skipped),
            fmt_int(filtered),
            elapsed,
            rst()
        );
        return;
    }

    if keep_rows {
        println!();
        if stats.n > rows.len() as u64 {
            println!(
                "{}(zeige die letzten {} von {} passenden Zeilen){}",
                fg(C_MUTED),
                rows.len(),
                fmt_int(stats.n),
                rst()
            );
        }
        let mut o = stdout_writer();
        emit_line(&mut o, &print_header());
        for r in &rows {
            emit_line(&mut o, &fmt_row(r, &sel.names));
        }
        let _ = o.flush();
    }

    let ctx = RenderCtx {
        srcs: &sel.names,
        filter: &cfg.filter,
        width: cfg.width,
        nfiles,
        elapsed,
        read_lines: audit.lines,
        audit: &audit,
    };
    let lines = render(&stats, &ctx);
    let mut o = stdout_writer();
    for l in &lines {
        emit_line(&mut o, l);
    }
    let findings = fo.findings(&stats);
    if stats.n > 0 {
        for l in section("Forensik: Einbruchs-Indikatoren & Anomalien", "🔎", cfg.width) {
            emit_line(&mut o, &l);
        }
        for l in fo_console(&findings, &sel.names) {
            emit_line(&mut o, &l);
        }
        emit_line(&mut o, "");
    }
    let threat_lines = apply_threat_tracking(cfg, &acc, tdb);
    if !threat_lines.is_empty() {
        for l in section("Bedrohungs-Gedächtnis & Blockliste", "🛡️", cfg.width) {
            emit_line(&mut o, &l);
        }
        for l in &threat_lines {
            emit_line(&mut o, l);
        }
        emit_line(&mut o, "");
    }
    if let Some(p) = &cfg.html {
        if stats.n == 0 {
            emit_line(&mut o, &format!("{}HTML-Report übersprungen: keine passenden Zeilen.{}", fg(C_WARN), rst()));
        } else {
            match write_html_report(p, &stats, &sel.names, &describe_filters(&cfg.filter), &findings, elapsed, audit.lines) {
                Ok(()) => emit_line(&mut o, &format!("{}🌐 HTML-Report geschrieben: {}{}", fg(C_OK), p, rst())),
                Err(e) => emit_line(&mut o, &format!("{}Warnung: HTML-Report konnte nicht geschrieben werden ({}): {}{}", fg(C_WARN), p, e, rst())),
            }
        }
    }
    let _ = o.flush();
}

fn export_summary_line(csv: &Option<String>, json: &Option<String>, count: u64) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(p) = csv {
        parts.push(format!("CSV → {}", p));
    }
    if let Some(p) = json {
        parts.push(format!("JSON Lines → {}", p));
    }
    format!(
        "{}{} Zeilen exportiert: {}{}",
        fg(C_MUTED),
        fmt_int(count),
        parts.join("  ·  "),
        rst()
    )
}

// ---------------------------------------------------------------------------
// Live-Stream (tail -F mit Rotationserkennung)
// ---------------------------------------------------------------------------
struct Tailer {
    path: PathBuf,
    src: u16,
    fh: Option<File>,
    offset: u64,
    ino: Option<u64>, // Inode der offenen Datei (Rotationserkennung)
    buf: Vec<u8>,
}

impl Tailer {
    fn new(path: PathBuf, src: u16) -> Tailer {
        let mut t = Tailer { path, src, fh: None, offset: 0, ino: None, buf: Vec::new() };
        t.open_at(true);
        t
    }

    fn open_at(&mut self, seek_end: bool) {
        self.fh = None;
        self.offset = 0;
        self.ino = None;
        // Bei Rotation (seek_end=false) einen angefangenen Zeilenrest der
        // ALTEN Datei verwerfen statt ihn an den Anfang der neuen Datei zu
        // haengen - sonst entsteht eine kaputte erste Zeile nach jeder
        // Rotation (stiller JSON-Parse-Fehler, Zeile fehlt im Live-Stream).
        if !seek_end {
            self.buf.clear();
        }
        if let Ok(f) = File::open(&self.path) {
            if let Ok(m) = f.metadata() {
                if seek_end {
                    self.offset = m.len();
                }
                self.ino = Some(m.ino());
            }
            self.fh = Some(f);
        }
    }

    fn poll(&mut self) -> Vec<String> {
        // Rotation erkennen: neue Inode (umbenannt/neu angelegt) oder Verkleinerung
        let meta = fs::metadata(&self.path).ok();
        let rotated = match (&meta, self.ino) {
            (Some(m), Some(ino)) => m.ino() != ino || m.len() < self.offset,
            (Some(m), None) => m.len() < self.offset,
            (None, _) => false,
        };
        if rotated || self.fh.is_none() {
            self.open_at(false);
        }
        if let Some(fh) = self.fh.as_mut() {
            let _ = fh.seek(SeekFrom::Start(self.offset));
            let mut chunk: Vec<u8> = Vec::new();
            if let Ok(n) = fh.read_to_end(&mut chunk) {
                self.offset += n as u64;
                self.buf.extend_from_slice(&chunk);
            }
            // Lesefehler: Datei-Handle behalten und im nächsten Durchlauf erneut
            // versuchen (wie tail -F), statt alles neu einzulesen.
        }
        // Zeilen extrahieren (unvollständiger Rest bleibt im Puffer)
        let mut lines: Vec<String> = Vec::new();
        let buf = std::mem::take(&mut self.buf);
        let mut start = 0usize;
        for i in 0..buf.len() {
            if buf[i] == b'\n' {
                let s = String::from_utf8_lossy(&buf[start..i]).into_owned();
                if !s.trim().is_empty() {
                    lines.push(s);
                }
                start = i + 1;
            }
        }
        self.buf = buf[start..].to_vec();
        if self.buf.len() > MAX_LINE {
            self.buf.clear(); // Zeile ohne Ende: verwerfen statt Speicher zu fressen
        }
        lines
    }
}

fn run_live(cfg: &RunCfg, sel: &Selection) {
    let files: Vec<(u16, PathBuf)> = sel.live.clone();
    if files.is_empty() {
        eprintln!("Keine aktuelle .log-Datei für diese Auswahl gefunden.");
        std::process::exit(1);
    }
    println!(
        "{}Live-Stream (Beenden mit Strg+C). Beobachte {} Datei(en):{}",
        fg(C_OK),
        files.len(),
        rst()
    );
    let mut tailers: Vec<Tailer> = files
        .into_iter()
        .map(|(src, p)| Tailer::new(p, src))
        .collect();
    for t in &tailers {
        println!("  {}", t.path.display());
    }
    println!();
    println!("{}", print_header());
    let _ = io::stdout().flush();
    let mut out = stdout_writer();
    let mut audit = Audit::default();

    // Watchdog: zaehlt pro IP Scanner-Pfad-Treffer und 401er in einem festen
    // Zeitfenster. Wird die Schwelle erreicht, erscheint eine Alarmzeile (und
    // die IP landet im Bedrohungs-Gedaechtnis, falls aktiv). Pro IP gibt es
    // nach einem Alarm eine Ruhezeit von 5 Minuten, damit nichts zugespammt wird.
    // Der Watchdog sieht ALLE Requests, auch die vom Anzeigefilter ausgeblendeten.
    let wd_on = cfg.watchdog_threshold > 0;
    let mut wd_counts: HashMap<String, (u64, u64, f64)> = HashMap::new(); // ip -> (scan, 401, Fensterstart)
    let mut wd_quiet: HashMap<String, f64> = HashMap::new();
    let mut tdb = if wd_on { cfg.threat_db.as_ref().map(|p| ThreatDb::load(p)) } else { None };
    if wd_on {
        println!(
            "{}Watchdog aktiv: Alarm ab {} Scanner-/401-Treffern einer IP in {:.0}s{}{}",
            fg(C_MUTED),
            cfg.watchdog_threshold,
            cfg.watchdog_window,
            if tdb.is_some() { " (Treffer werden im Bedrohungs-Gedächtnis gespeichert)" } else { "" },
            rst()
        );
    }
    loop {
        let mut got = false;
        for t in tailers.iter_mut() {
            for line in t.poll() {
                audit.lines += 1;
                if let Some(rec) = parse_line(&line, t.src, cfg.access_only, &mut audit) {
                    if wd_on {
                        let path = rec.uri.split('?').next().unwrap_or("").to_lowercase();
                        let is_s = is_scan_req(&path, &rec.ua);
                        let is_401 = rec.status == 401;
                        if is_s || is_401 {
                            let tnow = now();
                            let e = wd_counts.entry(rec.ip.clone()).or_insert((0, 0, tnow));
                            if tnow - e.2 > cfg.watchdog_window {
                                *e = (0, 0, tnow);
                            }
                            if is_s {
                                e.0 += 1;
                            }
                            if is_401 {
                                e.1 += 1;
                            }
                            let (sc, f4) = (e.0, e.1);
                            let quiet = wd_quiet.get(&rec.ip).map_or(false, |&q| tnow - q < 300.0);
                            if sc + f4 >= cfg.watchdog_threshold && !quiet {
                                wd_quiet.insert(rec.ip.clone(), tnow);
                                wd_counts.remove(&rec.ip);
                                emit_line(
                                    &mut out,
                                    &format!(
                                        "{}{}🚨 ALARM{} {} {}: {} Scanner-Treffer, {} × 401 in {:.0}s (zuletzt: {} {})",
                                        bold(),
                                        fg(C_BAD),
                                        rst(),
                                        fmt_ts_iso(rec.ts),
                                        rec.ip,
                                        sc,
                                        f4,
                                        cfg.watchdog_window,
                                        disp(&sel.names[rec.src as usize]),
                                        cut(&rec.uri, 60)
                                    ),
                                );
                                if let Some(db) = tdb.as_mut() {
                                    db.bump(&rec.ip, 0, 0, 0, 0, 1, tnow);
                                    if let Err(er) = db.save() {
                                        eprintln!("Warnung: Gedächtnis nicht gespeichert: {}", er);
                                    }
                                }
                                got = true;
                            }
                            // Speicher begrenzen: alte Zaehler aufraeumen
                            if wd_counts.len() > 50_000 {
                                wd_counts.retain(|_, v| tnow - v.2 <= cfg.watchdog_window);
                            }
                        }
                    }
                    if cfg.filter.matches(&rec) {
                        emit_line(&mut out, &fmt_row(&rec, &sel.names));
                        got = true;
                    }
                }
            }
        }
        let _ = out.flush();
        if !got {
            thread::sleep(Duration::from_millis(400));
        }
    }
}

// ---------------------------------------------------------------------------
// Menü
// ---------------------------------------------------------------------------
fn ask(prompt: &str, default: &str) -> String {
    print!("{} ", prompt);
    let _ = io::stdout().flush();
    let mut s = String::new();
    match io::stdin().read_line(&mut s) {
        Ok(0) => default.to_string(),
        Ok(_) => {
            let t = s.trim();
            if t.is_empty() {
                default.to_string()
            } else {
                t.to_string()
            }
        }
        Err(_) => default.to_string(),
    }
}

fn heading(text: &str) {
    println!("\n{}{}{}{}", bold(), fg(C_WARN), text, rst());
}

fn default_dirs() -> Vec<String> {
    std::env::var("CADDY_LOG_DIRS")
        .unwrap_or_else(|_| DEFAULT_DIRS.to_string())
        .split(':')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

fn access_only_default() -> bool {
    // Parität zum Python-Skript: CADDY_ALL_ENTRIES gesetzt (nicht leer) -> alles auswerten
    std::env::var("CADDY_ALL_ENTRIES")
        .map(|v| v.is_empty())
        .unwrap_or(true)
}

fn resolve_width(flag: Option<usize>) -> usize {
    let w = flag
        .or_else(|| std::env::var("COLUMNS").ok().and_then(|c| c.parse::<usize>().ok()))
        .unwrap_or(120);
    w.clamp(80, 130)
}

fn menu(groups: &[Group]) -> RunCfg {
    let mut apps: Vec<String> = Vec::new();
    for g in groups {
        if !apps.contains(&g.app) {
            apps.push(g.app.clone());
        }
    }
    apps.sort();

    let bar43 = "=".repeat(43);
    println!(
        "{}{}{}",
        fg(C_ACCENT),
        format!(
            "\n{}\n===      Caddy Log Analyzer v{}        ===\n{}",
            bar43, VERSION, bar43
        ),
        rst()
    );

    heading("[0] Welchen Modus möchtest du nutzen?");
    println!("  1) Historie: Zeilen-Tabelle + Dashboard");
    println!("  2) Live-Stream (Echtzeit wie tail -f)");
    println!("  3) Nur Dashboard / Statistik (keine Zeilen)");
    println!("  4) Nur Zeilen: komplette Historie alt → neu, ohne Auswertung");
    let mode_s = ask("Auswahl [1-4] (Standard: 3): ", "3");
    let mode: u8 = match mode_s.as_str() {
        "1" | "2" | "3" | "4" => mode_s.parse().unwrap_or(3),
        _ => 3,
    };

    heading("[1] Welche Anwendung / Log-Datei soll ausgewertet werden?");
    let mut default_app = 1usize;
    for (i, a) in apps.iter().enumerate() {
        println!("  {:2}) {}", i + 1, a);
        if a == "nextcloud-access" {
            default_app = i + 1;
        }
    }
    let all_n = apps.len() + 1;
    let custom_n = apps.len() + 2;
    println!("  {:2}) Alle Logs (beide Ordner)", all_n);
    println!("  {:2}) Eigener Suchbegriff (z. B. wp, matrix, authelia)", custom_n);
    let choice = ask(
        &format!("Auswahl [1-{}] (Standard: {}): ", custom_n, default_app),
        &default_app.to_string(),
    );
    let c = choice.parse::<usize>().unwrap_or(default_app);
    let app = if c == all_n {
        AppSel::All
    } else if c == custom_n {
        let term = ask("Suchbegriff (Teil des Namens): ", "");
        AppSel::Substr(term.to_lowercase())
    } else if (1..=apps.len()).contains(&c) {
        AppSel::Exact(apps[c - 1].clone())
    } else {
        AppSel::All
    };

    let mut archives = true;
    let mut since: Option<f64> = None;
    let mut since_label = String::new();
    if mode != 2 {
        heading("[2] Archiv-Logs (.log.gz) ebenfalls auswerten?");
        println!("  1) Ja (aktuelle .log + alte .log.gz)");
        println!("  2) Nein (nur aktuelle .log)");
        archives = ask("Auswahl [1-2] (Standard: 1): ", "1") != "2";

        heading("[2b] Zeitraum");
        println!("  1) Alles");
        println!("  2) Letzte 24 Stunden");
        println!("  3) Letzte 7 Tage");
        println!("  4) Letzte 30 Tage");
        let t = ask("Auswahl [1-4] (Standard: 1): ", "1");
        let hours: Option<f64> = match t.as_str() {
            "2" => Some(24.0),
            "3" => Some(24.0 * 7.0),
            "4" => Some(24.0 * 30.0),
            _ => None,
        };
        if let Some(h) = hours {
            since = Some(now() - h * 3600.0);
            since_label = if h == 24.0 {
                "letzte 24 Std.".to_string()
            } else {
                format!("letzte {} Tage", h / 24.0)
            };
        }
    }

    let mut filter = Filter::new();
    filter.since = since;
    filter.since_label = since_label;

    heading("[3] Hintergrund-Spam (rclone / 207 Multi-Status) ausblenden?");
    println!("  1) Ja: 'rclone' UND '207 Multi-Status' ausblenden (Empfohlen)");
    println!("  2) Nur 'rclone' ausblenden");
    println!("  3) Nur '207 Multi-Status' ausblenden");
    println!("  4) Nein: Nichts ausblenden");
    let s = ask("Auswahl [1-4] (Standard: 1): ", "1");
    match s.as_str() {
        "2" => {
            filter.no_rclone = true;
            filter.no_207 = false;
        }
        "3" => {
            filter.no_rclone = false;
            filter.no_207 = true;
        }
        "4" => {
            filter.no_rclone = false;
            filter.no_207 = false;
        }
        _ => {}
    }

    heading("[4] HTTP Status-Code Filter:");
    println!("  1) Alle Statuscodes");
    println!("  2) Nur Fehler (4xx & 5xx)");
    println!("  3) Nur 401 Unauthorized (Fehlgeschlagene Logins)");
    println!("  4) Freitext / Eigener Status (z. B. 200, 404)");
    let s = ask("Auswahl [1-4] (Standard: 1): ", "1");
    match s.as_str() {
        "2" => filter.status = StatusSel::Err,
        "3" => filter.status = StatusSel::Codes(vec![401]),
        "4" => {
            let spec = ask("Gewünschten HTTP Status angeben: ", "");
            filter.status = parse_status_sel(&spec).unwrap_or(StatusSel::All);
        }
        _ => {}
    }

    heading("[5] Pfad / URI Filter:");
    println!("  1) Alle Pfade");
    println!("  2) Kalender & Kontakte (/calendar/, /remote.php/dav)");
    println!("  3) Dateisynchronisation (/remote.php/dav/files/)");
    println!("  4) Freitext (z. B. /apps/)");
    let s = ask("Auswahl [1-4] (Standard: 1): ", "1");
    match s.as_str() {
        "2" => filter.path = PathSel::Cal,
        "3" => filter.path = PathSel::Files,
        "4" => {
            let p = ask("Pfad eingeben: ", "");
            if p.is_empty() {
                filter.path = PathSel::All;
            } else {
                filter.path = PathSel::Sub(p);
            }
        }
        _ => {}
    }

    heading("[6] Gerät / User-Agent Filter:");
    println!("  1) Alle Geräte");
    println!("  2) iOS / Apple Sync (dataaccessd, iOS)");
    println!("  3) Android / DAVx5");
    println!("  4) rclone");
    println!("  5) Freitext ('|' für Alternativen, z. B. davx5|ios)");
    let s = ask("Auswahl [1-5] (Standard: 1): ", "1");
    let pat: Option<String> = match s.as_str() {
        "2" => Some("dataaccessd|iOS|macOS".to_string()),
        "3" => Some("DAVx5|Android".to_string()),
        "4" => Some("rclone".to_string()),
        "5" => {
            let p = ask("User-Agent Begriff eingeben: ", "");
            if p.is_empty() {
                None
            } else {
                Some(p)
            }
        }
        _ => None,
    };
    if let Some(p) = pat {
        filter.ua = ua_alternatives(&p);
    }

    println!();
    filter.user = ask("Filter nach User (Freitext, z. B. finn, carl) [Enter = Alle]: ", "");
    filter.ip = ask("Filter nach IP-Adresse [Enter = Alle]: ", "");

    let mut limit = 0usize;
    if mode == 1 {
        let ls = ask(
            "\nWie viele Zeilen anzeigen? (letzte N, 0 = alle) [Standard: 200]: ",
            "200",
        );
        limit = ls.parse::<usize>().unwrap_or(200);
    }

    let mut html: Option<String> = None;
    if mode == 1 || mode == 3 {
        let p = ask("\nHTML-Report mit Grafiken speichern? Dateiname [Enter = nein]: ", "");
        if !p.is_empty() {
            html = Some(p);
        }
    }

    RunCfg {
        mode,
        filter,
        archives,
        limit,
        width: resolve_width(None),
        dirs: default_dirs(),
        access_only: access_only_default(),
        app,
        export_csv: None,
        export_json: None,
        html,
        threat_db: std::env::var("CADDY_THREAT_DB").ok().filter(|v| !v.is_empty()),
        blocklist: None,
        blocklist_min_score: 10,
        watchdog_threshold: 5,
        watchdog_window: 60.0,
    }
}

// ---------------------------------------------------------------------------
// Kommandozeile
// ---------------------------------------------------------------------------
fn print_help() {
    println!("{}Caddy Log Analyzer v{} (Rust){}", bold(), VERSION, rst());
    println!();
    println!("AUFRUF");
    println!("  caddy-analyze                 ohne Argumente: interaktives Menü");
    println!("  caddy-analyze [Optionen]      nicht-interaktiv (z. B. für Skripte/CRON)");
    println!();
    println!("MODUS");
    println!("  -m, --mode <1-4>              1 Historie (Zeilen + Dashboard)");
    println!("                                2 Live-Stream (tail -F)");
    println!("                                3 Nur Dashboard (Standard)");
    println!("                                4 Nur Zeilen (alt -> neu)");
    println!("  -f, --follow                  Kurzform für --mode 2");
    println!();
    println!("AUSWAHL");
    println!("  -a, --app <name|all>          Teil des Dienstnamens oder 'all' (Standard: all)");
    println!("      --no-archives             archivierte .log.gz ignorieren");
    println!("      --since <zeit>            z. B. 24h, 7d, 30d, 2w, 2026-10-01, '2026-10-01 12:00' (UTC)");
    println!("      --dirs <p1:p2>            Log-Ordner (Standard CADDY_LOG_DIRS bzw. {})", DEFAULT_DIRS);
    println!();
    println!("FILTER");
    println!("  -s, --status <err|codes>      z. B. err, 401, 200,204");
    println!("  -p, --path <cal|files|text>   Kalender/Kontakte, Dateisync oder Freitext");
    println!("  -u, --ua <text>               User-Agent-Teilstring ('|' für Alternativen)");
    println!("      --user <text>             Nutzer (user_id oder DAV-Pfad)");
    println!("      --ip <adresse>            genau eine IP");
    println!("      --keep-rclone             rclone nicht ausblenden (Standard: ausblenden)");
    println!("      --keep-207                207 Multi-Status nicht ausblenden");
    println!("      --all-entries             auch Nicht-Access-Einträge auswerten");
    println!();
    println!("AUSGABE");
    println!("  -n, --limit <n>               Modus 1: letzte N Zeilen (0 = alle, Standard 200)");
    println!("  -w, --width <spalten>         Dashboard-Breite (80-130, Standard 120 bzw. COLUMNS)");
    println!("  -i, --interactive             Menü erzwingen");
    println!("  -h, --help                    diese Hilfe");
    println!();
    println!("ZUSATZFUNKTIONEN");
    println!("      --no-python               mit --selftest: Python-Gegenprobe (JSON/Summen) abschalten");
    println!("      --selftest                prüft Decoder/Parser gegen deine echten Logs und das System-gzip;");
    println!("                                anonymer Bericht (nur Zahlen) -> caddy-selftest-report.txt");
    println!("      --html <datei>            Report als eine HTML-Datei mit Grafiken (Verlauf, Heatmap,");
    println!("                                Dienste, Top-IPs, Forensik); ohne JavaScript, offline lesbar");
    println!("      --export-csv <datei>      alle passenden Zeilen als CSV (Excel, Grafana, pandas)");
    println!("      --export-json <datei>     alle passenden Zeilen als JSON Lines (jq, pandas)");
    println!("      --threat-db <datei>       Bedrohungs-Gedächtnis: IP-Reputation über Läufe hinweg");
    println!("                                (auch via CADDY_THREAT_DB); zeigt 'neu seit letztem Lauf'");
    println!("      --blocklist <datei>       Firewall-Blockliste schreiben (nutzt Gedächtnis, falls aktiv)");
    println!("      --blocklist-min-score <n> Mindest-Score für die Blockliste (Standard 10;");
    println!("                                Score = 3*Scanner-Treffer + 2*WP-Login-Fehler + 401er + Fehler-IPs)");
    println!("      --watchdog <n>            Live-Modus: Alarm ab n Scanner-/401-Treffern einer IP");
    println!("                                im Zeitfenster (Standard 5, 0 = aus)");
    println!("      --watchdog-window <sek>   Zeitfenster für den Watchdog (Standard 60)");
    println!("  Export und Gedächtnis funktionieren mit Modus 1, 3, 4 (Gedächtnis/Blockliste/HTML nicht in Modus 4).");
    println!("  Forensik (sensible Pfade mit 2xx, Login nach Fehlversuchs-Serie, Verkehrsspitzen) läuft");
    println!("  in jedem Dashboard automatisch mit.");
    println!();
    println!("BEISPIELE");
    println!("  caddy-analyze -m 3 --since 7d -a nextcloud");
    println!("  caddy-analyze -m 4 --status err --since 24h");
    println!("  caddy-analyze -f -a nextcloud-access");
    println!("  caddy-analyze -m 3 --since 7d --threat-db ~/.local/state/caddy/threats.json --blocklist block.txt");
    println!("  caddy-analyze -m 3 --since 30d --html report.html");
    println!("  caddy-analyze -m 4 --status err --export-csv fehler.csv");
    println!("  caddy-analyze -f --threat-db ~/.local/state/caddy/threats.json --watchdog 5");
    println!("  CADDY_LOG_DIRS='/var/log/caddy' caddy-analyze -m 3 -a all");
}

fn cli(args: &[String]) -> Result<RunCfg, String> {
    let mut mode: Option<u8> = None;
    let mut app: Option<String> = None;
    let mut archives = true;
    let mut since_spec: Option<String> = None;
    let mut status_spec: Option<String> = None;
    let mut path_spec: Option<String> = None;
    let mut ua: Option<String> = None;
    let mut user = String::new();
    let mut ip = String::new();
    let mut keep_rclone = false;
    let mut keep_207 = false;
    let mut all_entries = false;
    let mut limit: Option<usize> = None;
    let mut width: Option<usize> = None;
    let mut dirs: Option<Vec<String>> = None;
    let mut export_csv: Option<String> = None;
    let mut export_json: Option<String> = None;
    let mut html: Option<String> = None;
    let mut threat_db: Option<String> =
        std::env::var("CADDY_THREAT_DB").ok().filter(|v| !v.is_empty());
    let mut blocklist: Option<String> = None;
    let mut blocklist_min_score: u64 = 10;
    let mut watchdog_threshold: u64 = 5;
    let mut watchdog_window: f64 = 60.0;

    let need = |name: &str, i: &mut usize, args: &[String]| -> Result<String, String> {
        *i += 1;
        match args.get(*i) {
            Some(v) => Ok(v.clone()),
            None => Err(format!("Option '{}' braucht einen Wert", name)),
        }
    };

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].clone();
        match a.as_str() {
            "-m" | "--mode" => {
                let v = need(a.as_str(), &mut i, args)?;
                mode = match v.as_str() {
                    "1" | "hist" | "historie" => Some(1),
                    "2" | "live" | "follow" => Some(2),
                    "3" | "dash" | "dashboard" => Some(3),
                    "4" | "rows" | "zeilen" => Some(4),
                    _ => return Err(format!("unbekannter Modus '{}'", v)),
                };
            }
            "-f" | "--follow" => mode = Some(2),
            "-a" | "--app" => app = Some(need(a.as_str(), &mut i, args)?),
            "--no-archives" => archives = false,
            "--since" => since_spec = Some(need(a.as_str(), &mut i, args)?),
            "-s" | "--status" => status_spec = Some(need(a.as_str(), &mut i, args)?),
            "-p" | "--path" => path_spec = Some(need(a.as_str(), &mut i, args)?),
            "-u" | "--ua" => ua = Some(need(a.as_str(), &mut i, args)?),
            "--user" => user = need(a.as_str(), &mut i, args)?,
            "--ip" => ip = need(a.as_str(), &mut i, args)?,
            "--keep-rclone" => keep_rclone = true,
            "--keep-207" => keep_207 = true,
            "--all-entries" => all_entries = true,
            "-n" | "--limit" => {
                let v = need(a.as_str(), &mut i, args)?;
                limit = Some(v.parse::<usize>().map_err(|_| format!("ungültige Zeilenzahl '{}'", v))?);
            }
            "-w" | "--width" => {
                let v = need(a.as_str(), &mut i, args)?;
                width = Some(v.parse::<usize>().map_err(|_| format!("ungültige Breite '{}'", v))?);
            }
            "--export-csv" => export_csv = Some(need(a.as_str(), &mut i, args)?),
            "--html" => html = Some(need(a.as_str(), &mut i, args)?),
            "--export-json" => export_json = Some(need(a.as_str(), &mut i, args)?),
            "--threat-db" => threat_db = Some(need(a.as_str(), &mut i, args)?),
            "--blocklist" => blocklist = Some(need(a.as_str(), &mut i, args)?),
            "--blocklist-min-score" => {
                let v = need(a.as_str(), &mut i, args)?;
                blocklist_min_score =
                    v.parse::<u64>().map_err(|_| format!("ungültiger Score '{}'", v))?;
            }
            "--watchdog" => {
                let v = need(a.as_str(), &mut i, args)?;
                watchdog_threshold =
                    v.parse::<u64>().map_err(|_| format!("ungültiger Schwellwert '{}'", v))?;
            }
            "--watchdog-window" => {
                let v = need(a.as_str(), &mut i, args)?;
                watchdog_window = v
                    .parse::<f64>()
                    .ok()
                    .filter(|x| *x > 0.0)
                    .ok_or_else(|| format!("ungültiges Zeitfenster '{}'", v))?;
            }
            "--dirs" => {
                let v = need(a.as_str(), &mut i, args)?;
                dirs = Some(
                    v.split(':')
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                        .collect(),
                );
            }
            _ => return Err(format!("unbekannte Option '{}'", a)),
        }
        i += 1;
    }

    let mut filter = Filter::new();
    if let Some(spec) = since_spec {
        let (ts, label) = parse_since(&spec)?;
        filter.since = Some(ts);
        filter.since_label = label;
    }
    if let Some(spec) = status_spec {
        filter.status =
            parse_status_sel(&spec).ok_or_else(|| format!("ungültiger Status-Filter '{}'", spec))?;
    }
    if let Some(spec) = path_spec {
        filter.path = match spec.as_str() {
            "cal" => PathSel::Cal,
            "files" => PathSel::Files,
            other => PathSel::Sub(other.to_string()),
        };
    }
    if let Some(u) = ua {
        filter.ua = ua_alternatives(&u);
    }
    filter.user = user;
    filter.ip = ip;
    if keep_rclone {
        filter.no_rclone = false;
    }
    if keep_207 {
        filter.no_207 = false;
    }

    let app_sel = match app {
        None => AppSel::All,
        Some(x) if x == "all" || x == "alle" => AppSel::All,
        Some(x) => AppSel::Substr(x.to_lowercase()),
    };

    Ok(RunCfg {
        mode: mode.unwrap_or(3),
        filter,
        archives,
        limit: limit.unwrap_or(200),
        width: resolve_width(width),
        dirs: dirs.unwrap_or_else(default_dirs),
        access_only: if all_entries { false } else { access_only_default() },
        app: app_sel,
        export_csv,
        export_json,
        html,
        threat_db,
        blocklist,
        blocklist_min_score,
        watchdog_threshold,
        watchdog_window,
    })
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Zeilenleser mit Obergrenze: robust gegen riesige Zeilen und ungültiges UTF-8
// ---------------------------------------------------------------------------
const MAX_LINE: usize = 4 * 1024 * 1024; // laengere Zeilen werden abgeschnitten (-> JSON-Fehler)

fn push_capped(buf: &mut Vec<u8>, data: &[u8], cap: usize, trunc: &mut bool) {
    let room = cap.saturating_sub(buf.len());
    if data.len() > room {
        buf.extend_from_slice(&data[..room]);
        *trunc = true;
    } else {
        buf.extend_from_slice(data);
    }
}

/// Liest eine Zeile (ohne '\n') nach `buf`. Rueckgabe: (verbrauchte Bytes, abgeschnitten).
/// 0 verbrauchte Bytes = Ende der Datei. Der Rest einer zu langen Zeile wird verworfen.
fn read_bounded<R: BufRead>(r: &mut R, buf: &mut Vec<u8>, cap: usize) -> io::Result<(usize, bool)> {
    buf.clear();
    let mut total = 0usize;
    let mut truncated = false;
    loop {
        let (done, used) = {
            let avail = match r.fill_buf() {
                Ok(a) => a,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if avail.is_empty() {
                return Ok((total, truncated));
            }
            match avail.iter().position(|&b| b == b'\n') {
                Some(i) => {
                    push_capped(buf, &avail[..i], cap, &mut truncated);
                    (true, i + 1)
                }
                None => {
                    push_capped(buf, avail, cap, &mut truncated);
                    (false, avail.len())
                }
            }
        };
        r.consume(used);
        total += used;
        if done {
            return Ok((total, truncated));
        }
    }
}

// ---------------------------------------------------------------------------
// Selbsttest gegen echte Logs (anonymisierter Bericht)
// ---------------------------------------------------------------------------
// Aufruf: caddy-analyze --selftest [--dirs a:b]
// Der Bericht enthaelt NUR Zahlen und Strukturangaben: keine IPs, URIs,
// User-Agents, Benutzernamen, Hostnamen, Dateinamen oder Zeileninhalte.

struct HashRead<R> {
    inner: R,
    hash: u64,
    bytes: u64,
}

impl<R: Read> Read for HashRead<R> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(b)?;
        for &x in &b[..n] {
            self.hash = (self.hash ^ x as u64).wrapping_mul(0x100000001b3);
        }
        self.bytes += n as u64;
        Ok(n)
    }
}

const FNV_START: u64 = 0xcbf29ce484222325;

struct GzRef {
    ok: bool,
    hash: u64,
    bytes: u64,
    secs: f64,
}

/// Referenz: das System-gzip. None = gzip nicht aufrufbar.
fn gzip_reference(path: &std::path::Path) -> Option<GzRef> {
    let t = std::time::Instant::now();
    let mut child = std::process::Command::new("gzip")
        .arg("-dc")
        .arg("--")
        .arg(path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let mut so = child.stdout.take()?;
    let mut hr = HashRead { inner: &mut so, hash: FNV_START, bytes: 0 };
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match hr.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let (h, b) = (hr.hash, hr.bytes);
    let st = child.wait().ok()?;
    Some(GzRef { ok: st.success(), hash: h, bytes: b, secs: t.elapsed().as_secs_f64() })
}

#[derive(Default)]
struct FileRep {
    id: String,
    gz: bool,
    disk: u64,
    unc: u64,
    hash: u64,
    lines: u64,
    parsed: u64,
    truncated: u64,
    bad_utf8: u64,
    max_line: usize,
    json_err: u64,
    norequest: u64,
    nonaccess: u64,
    out_of_order: u64,
    max_back: f64,
    classes: [u64; 6],
    with_size: u64,
    with_dur: u64,
    with_user: u64,
    with_ua: u64,
    ip_missing: u64,
    odd_methods: u64,
    secs: f64,
    own_err: Option<String>,
    refr: Option<GzRef>,
    panicked: bool,
    bad_samples: Vec<String>, // nur Strukturmerkmale, kein Inhalt
    path: std::path::PathBuf,
    json_lines: Vec<u64>, // Zeilennummern der JSON-Fehler (max. 10)
    err4: u64,
    s_status: u64,
    s_size: u64,
    s_in: u64,
    s_dur_us: i64,
    s_ts: i64,
    py: Option<PyRes>,
}

fn name_shape(name: &str) -> String {
    // Buchstabenfolgen -> 'a', Ziffernfolgen -> '9' (je ein Zeichen pro Lauf wäre
    // verräterisch lang, daher feste Länge: Ziffern bleiben stellengetreu)
    let mut out = String::new();
    let mut prev_alpha = false;
    for c in name.chars() {
        if c.is_ascii_digit() {
            out.push('9');
            prev_alpha = false;
        } else if c.is_alphabetic() {
            if !prev_alpha {
                out.push('a');
            }
            prev_alpha = true;
        } else {
            out.push(c);
            prev_alpha = false;
        }
    }
    out
}

fn bad_line_shape(raw: &[u8], truncated: bool) -> String {
    let t: &[u8] = {
        let mut a = 0usize;
        let mut b = raw.len();
        while a < b && raw[a].is_ascii_whitespace() {
            a += 1;
        }
        while b > a && raw[b - 1].is_ascii_whitespace() {
            b -= 1;
        }
        &raw[a..b]
    };
    format!(
        "Länge {} B, beginnt mit '{{': {}, endet mit '}}': {}, enthält NUL: {}, abgeschnitten: {}",
        raw.len(),
        if t.first() == Some(&b'{') { "ja" } else { "nein" },
        if t.last() == Some(&b'}') { "ja" } else { "nein" },
        if raw.contains(&0) { "ja" } else { "nein" },
        if truncated { "ja" } else { "nein" }
    )
}

const STD_METHODS: [&str; 18] = [
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "PROPFIND", "PROPPATCH", "MKCOL",
    "COPY", "MOVE", "REPORT", "LOCK", "UNLOCK", "MKCALENDAR", "CONNECT", "TRACE",
];


/// Beschreibt die Abbruchstelle ohne Inhalt preiszugeben (nur Klasse des Zeichens).
fn describe_pos(b: &[u8], pos: usize) -> String {
    let class = if pos >= b.len() {
        "Zeilenende erreicht".to_string()
    } else {
        let c = b[pos];
        if c < 0x20 || c == 0x7f {
            format!("Steuerzeichen 0x{:02x}", c)
        } else if c >= 0x80 {
            "Nicht-ASCII-Byte".to_string()
        } else if c.is_ascii_alphabetic() {
            "Buchstabe".to_string()
        } else if c.is_ascii_digit() {
            "Ziffer".to_string()
        } else if b"{}[]:,\"\\ ".contains(&c) {
            format!("Zeichen '{}'", c as char)
        } else {
            "Satzzeichen".to_string()
        }
    };
    format!("bei Byte {} von {}: {}", pos, b.len(), class)
}

const PY_REF: &str = r#"import sys, json, gzip, math, re
path = sys.argv[1]
access_only = sys.argv[2] == "1"
want = set(int(x) for x in sys.argv[3].split(",") if x) if len(sys.argv) > 3 else set()

def _bad(x):
    raise ValueError("constant")

dec = json.JSONDecoder(parse_constant=_bad)
WS = " \t\r\n"
c = dict(lines=0, bad=0, norq=0, nonacc=0, n=0, s_status=0, err4=0, s_size=0, s_in=0, s_dur_us=0, s_ts=0, ts_str=0)
diag = []
LONE = re.compile(r"\\u[dD][89abAB][0-9a-fA-F]{2}(?!\\u[dD][c-fC-F][0-9a-fA-F]{2})|(?<!\\u[dD][89abAB][0-9a-fA-F]{2})\\u[dD][c-fC-F][0-9a-fA-F]{2}")

def num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)

def depth(o, d=0):
    if isinstance(o, dict):
        return max([depth(x, d + 1) for x in o.values()] + [d + 1])
    if isinstance(o, list):
        return max([depth(x, d + 1) for x in o] + [d + 1])
    return d

opener = gzip.open if path.endswith(".log.gz") else open
try:
    with opener(path, "rb") as f:
        for ln, raw in enumerate(f, 1):
            c["lines"] += 1
            s = raw.decode("utf-8", "replace").rstrip("\n")
            t = s.lstrip(WS)
            try:
                obj, _ = dec.raw_decode(t)
            except (ValueError, RecursionError) as e:
                c["bad"] += 1
                if ln in want:
                    diag.append("DIAG %d python=ungueltig msg=%s pos=%s len=%d" % (ln, getattr(e, "msg", "constant").replace(" ", "_"), getattr(e, "pos", -1), len(t)))
                continue
            if not isinstance(obj, dict):
                c["bad"] += 1
                if ln in want:
                    diag.append("DIAG %d python=kein_objekt len=%d" % (ln, len(t)))
                continue
            if ln in want:
                diag.append("DIAG %d python=gueltig tiefe=%d nicht_ascii=%d u_escapes=%d einzelne_surrogate=%d len=%d" % (
                    ln, depth(obj), sum(1 for ch in t if ord(ch) > 127), t.count("\\u"), len(LONE.findall(t)), len(t)))
            req = obj.get("request")
            if not isinstance(req, dict):
                c["norq"] += 1
                continue
            if access_only:
                lg = obj.get("logger")
                if isinstance(lg, str) and "http.log.access" not in lg:
                    c["nonacc"] += 1
                    continue
            c["n"] += 1
            v = obj.get("status")
            st = int(v) if num(v) and 0 <= v < 1000 and v == int(v) else 0
            c["s_status"] += st
            if st >= 400:
                c["err4"] += 1
            v = obj.get("size")
            if num(v) and v > 0:
                c["s_size"] += int(v)
            v = obj.get("bytes_read")
            if num(v) and v > 0:
                c["s_in"] += int(v)
            v = obj.get("duration")
            if num(v):
                c["s_dur_us"] += int(math.floor(v * 1e6 + 0.5))
            v = obj.get("ts")
            if num(v):
                c["s_ts"] += int(math.floor(v))
            elif isinstance(v, str):
                c["ts_str"] += 1
except Exception as e:
    print("ERROR " + type(e).__name__)
    sys.exit(0)
for d in diag:
    print(d)
print("RESULT " + " ".join("%s=%s" % (k, v) for k, v in c.items()))
"#;

struct PyRes {
    vals: HashMap<String, i64>,
    diags: Vec<String>,
    error: Option<String>,
}

/// Unabhaengige Referenz: Pythons eigener gzip- und JSON-Parser lesen dieselbe Datei.
/// None = python3 nicht aufrufbar.
fn py_reference(path: &std::path::Path, access_only: bool, want: &[u64]) -> Option<PyRes> {
    let wantcsv = want.iter().take(10).map(|n| n.to_string()).collect::<Vec<_>>().join(",");
    let out = std::process::Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(PY_REF)
        .arg(path)
        .arg(if access_only { "1" } else { "0" })
        .arg(&wantcsv)
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut res = PyRes { vals: HashMap::new(), diags: Vec::new(), error: None };
    let mut got = false;
    for l in text.lines() {
        if let Some(rest) = l.strip_prefix("RESULT ") {
            got = true;
            for kv in rest.split(' ') {
                if let Some((k, v)) = kv.split_once('=') {
                    if let Ok(n) = v.parse::<i64>() {
                        res.vals.insert(k.to_string(), n);
                    }
                }
            }
        } else if let Some(rest) = l.strip_prefix("DIAG ") {
            res.diags.push(rest.to_string());
        } else if let Some(rest) = l.strip_prefix("ERROR ") {
            res.error = Some(rest.to_string());
        }
    }
    if !got && res.error.is_none() {
        return None;
    }
    Some(res)
}

/// Vergleicht eigene Zaehler mit der Python-Referenz. Rueckgabe: Abweichungen (leer = identisch).
fn py_compare(rep: &FileRep, py: &PyRes) -> Vec<String> {
    let mut diffs: Vec<String> = Vec::new();
    let mut chk = |name: &str, ours: i64, key: &str| {
        if let Some(p) = py.vals.get(key) {
            if *p != ours {
                diffs.push(format!("{}: eigen {} / python {}", name, ours, p));
            }
        }
    };
    chk("Zeilen", rep.lines as i64, "lines");
    chk("JSON-Fehler", rep.json_err as i64, "bad");
    chk("ohne Request", rep.norequest as i64, "norq");
    chk("Nicht-Access", rep.nonaccess as i64, "nonacc");
    chk("Requests", rep.parsed as i64, "n");
    chk("Summe Status", rep.s_status as i64, "s_status");
    chk("Fehler>=400", rep.err4 as i64, "err4");
    chk("Summe Größe", rep.s_size as i64, "s_size");
    chk("Summe gelesen", rep.s_in as i64, "s_in");
    chk("Summe Dauer(µs)", rep.s_dur_us, "s_dur_us");
    if py.vals.get("ts_str").copied().unwrap_or(0) == 0 {
        chk("Summe Zeit", rep.s_ts, "s_ts");
    }
    diffs
}

fn analyze_file(
    path: &std::path::Path,
    id: &str,
    src: u16,
    stats: &mut Stats,
    fo: &mut Forensics,
    last_ts: &mut f64,
    access_only: bool,
) -> FileRep {
    let mut rep = FileRep { id: id.to_string(), ..Default::default() };
    rep.gz = path.to_string_lossy().ends_with(".log.gz");
    rep.path = path.to_path_buf();
    rep.disk = path.metadata().map(|m| m.len()).unwrap_or(0);
    let t0 = std::time::Instant::now();
    let fh = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            rep.own_err = Some(format!("nicht lesbar ({:?})", e.kind()));
            return rep;
        }
    };
    let inner: Box<dyn Read> = if rep.gz { Box::new(GzDecoder::new(fh)) } else { Box::new(fh) };
    let hr = HashRead { inner, hash: FNV_START, bytes: 0 };
    let mut br = BufReader::with_capacity(256 * 1024, hr);
    let mut raw: Vec<u8> = Vec::new();
    let mut audit = Audit::default();
    loop {
        let (n, trunc) = match read_bounded(&mut br, &mut raw, MAX_LINE) {
            Ok(x) => x,
            Err(e) => {
                rep.own_err = Some(format!("{}", e));
                break;
            }
        };
        if n == 0 {
            break;
        }
        rep.lines += 1;
        if raw.len() > rep.max_line {
            rep.max_line = raw.len();
        }
        if trunc {
            rep.truncated += 1;
        }
        let lossy = String::from_utf8_lossy(&raw);
        if matches!(lossy, std::borrow::Cow::Owned(_)) {
            rep.bad_utf8 += 1;
        }
        let before = (audit.json, audit.norequest, audit.nonaccess);
        match parse_line(&lossy, src, access_only, &mut audit) {
            Some(r) => {
                rep.parsed += 1;
                if r.ts < *last_ts {
                    rep.out_of_order += 1;
                    if *last_ts - r.ts > rep.max_back {
                        rep.max_back = *last_ts - r.ts;
                    }
                } else {
                    *last_ts = r.ts;
                }
                let c = (r.status / 100) as usize;
                if c < 6 {
                    rep.classes[c] += 1;
                }
                if r.status >= 400 {
                    rep.err4 += 1;
                }
                rep.s_status += r.status as u64;
                rep.s_size += r.size;
                rep.s_in += r.bytes_in;
                if r.dur.is_finite() {
                    rep.s_dur_us += (r.dur * 1e6 + 0.5).floor() as i64;
                }
                if r.ts.is_finite() {
                    rep.s_ts += r.ts.floor() as i64;
                }
                if r.size > 0 {
                    rep.with_size += 1;
                }
                if r.dur > 0.0 {
                    rep.with_dur += 1;
                }
                if r.user != "-" {
                    rep.with_user += 1;
                }
                if !r.ua.is_empty() {
                    rep.with_ua += 1;
                }
                if r.ip.is_empty() || r.ip == "-" {
                    rep.ip_missing += 1;
                }
                if !STD_METHODS.contains(&r.method.as_str()) {
                    rep.odd_methods += 1;
                }
                stats.add(&r);
                fo.add(&r);
            }
            None => {
                if audit.json > before.0 {
                    if rep.json_lines.len() < 10 {
                        rep.json_lines.push(rep.lines);
                    }
                    if rep.bad_samples.len() < 5 {
                        let pos = match json_parse_diag(lossy.as_bytes()) {
                            Err(p) => describe_pos(lossy.as_bytes(), p),
                            Ok(()) => "gültiges JSON, aber kein Objekt".to_string(),
                        };
                        rep.bad_samples.push(format!("Zeile #{}: {} | Parser-Abbruch: {}", rep.lines, bad_line_shape(&raw, trunc), pos));
                    }
                }
            }
        }
    }
    rep.json_err = audit.json;
    rep.norequest = audit.norequest;
    rep.nonaccess = audit.nonaccess;
    let hr = br.into_inner();
    rep.unc = hr.bytes;
    rep.hash = hr.hash;
    rep.secs = t0.elapsed().as_secs_f64();
    rep
}

fn peak_rss_kb() -> Option<u64> {
    let s = fs::read_to_string("/proc/self/status").ok()?;
    for l in s.lines() {
        if let Some(rest) = l.strip_prefix("VmHWM:") {
            return rest.trim().trim_end_matches("kB").trim().parse::<u64>().ok();
        }
    }
    None
}

/// Entfernt alles, was wie eine IPv4-Adresse aussieht (Sicherheitsnetz).
fn scrub_ips(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let mut j = i;
            let mut groups = 0;
            loop {
                let st = j;
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
                if j == st {
                    break;
                }
                groups += 1;
                if groups == 4 {
                    break;
                }
                if j < b.len() && b[j] == b'.' && j + 1 < b.len() && b[j + 1].is_ascii_digit() {
                    j += 1;
                } else {
                    break;
                }
            }
            if groups == 4 {
                out.push_str("[entfernt]");
                i = j;
                continue;
            }
        }
        // sicher nach Zeichengrenze kopieren
        let ch_len = s[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        out.push_str(&s[i..i + ch_len]);
        i += ch_len;
    }
    out
}

fn run_selftest(dirs: &[String], use_py: bool) {
    // Panics: nur Ort ausgeben, nie die Meldung (könnte Logdaten enthalten)
    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "?".to_string());
        eprintln!("[PANIC bei {}]", loc);
    }));

    ANON_WARN.store(true, std::sync::atomic::Ordering::Relaxed);
    let t_all = std::time::Instant::now();
    let groups = discover(dirs);
    let mut r: Vec<String> = Vec::new();
    r.push(format!("=== CADDY-SELBSTTEST v{} ===", VERSION));
    r.push(format!("Erstellt: {} UTC", fmt_ts(now(), false)));
    r.push("Dieser Bericht enthält nur Zahlen und Strukturangaben (keine IPs, Pfade, User-Agents, User, Hostnamen, Dateinamen).".to_string());
    let gzv = std::process::Command::new("gzip")
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).lines().next().map(|s| s.to_string()));
    let pyv = if use_py {
        std::process::Command::new("python3")
            .arg("--version")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    } else {
        None
    };
    match &pyv {
        Some(v) => r.push(format!("JSON-Referenz: {} (eigener gzip- und JSON-Parser, unabhängig vom Tool)", v)),
        None => r.push("JSON-Referenz: python3 nicht verfügbar bzw. mit --no-python abgeschaltet".to_string()),
    }
    match &gzv {
        Some(v) => r.push(format!("gzip-Referenz: vorhanden ({})", v)),
        None => r.push("gzip-Referenz: NICHT verfügbar – Decoder-Vergleich entfällt".to_string()),
    }
    r.push(format!("Ordner angegeben: {}", dirs.len()));
    if groups.is_empty() {
        r.push("Keine Log-Dateien gefunden.".to_string());
        finish_selftest(&r);
        return;
    }
    let access_only = access_only_default();
    let mut stats = Stats::new(groups.len());
    let mut fo = Forensics::new(groups.len());
    let mut reps: Vec<(usize, FileRep)> = Vec::new();
    let mut src_names: Vec<String> = Vec::new();
    let mut total_files = 0usize;
    let mut total_disk = 0u64;
    let mut total_unc = 0u64;

    for (gi, g) in groups.iter().enumerate() {
        src_names.push(format!("S{}", gi + 1));
        let mut files: Vec<std::path::PathBuf> = g.arc.clone();
        if let Some(c) = &g.cur {
            files.push(c.clone());
        }
        let mut last_ts = 0.0f64;
        for (fi, p) in files.iter().enumerate() {
            let id = format!("S{}/F{}", gi + 1, fi + 1);
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                analyze_file(p, &id, gi as u16, &mut stats, &mut fo, &mut last_ts, access_only)
            }));
            let mut rep = match res {
                Ok(x) => x,
                Err(_) => {
                    let mut x = FileRep::default();
                    x.id = id.clone();
                    x.panicked = true;
                    x
                }
            };
            if rep.gz && !rep.panicked {
                rep.refr = gzip_reference(p);
            }
            if use_py && !rep.panicked {
                rep.py = py_reference(p, access_only, &rep.json_lines);
            }
            total_files += 1;
            total_disk += rep.disk;
            total_unc += rep.unc;
            reps.push((gi, rep));
        }
    }

    // ---- Zusammenfassung / Urteil
    let gz_total = reps.iter().filter(|(_, x)| x.gz).count();
    let mut gz_identical = 0usize;
    let mut gz_diff = 0usize;
    let mut gz_both_err = 0usize;
    let mut gz_noref = 0usize;
    for (_, x) in &reps {
        if !x.gz || x.panicked {
            continue;
        }
        match &x.refr {
            None => gz_noref += 1,
            Some(g) => {
                let own_ok = x.own_err.is_none();
                if own_ok && g.ok && g.hash == x.hash && g.bytes == x.unc {
                    gz_identical += 1;
                } else if !own_ok && !g.ok {
                    gz_both_err += 1;
                } else {
                    gz_diff += 1;
                }
            }
        }
    }
    let panics = reps.iter().filter(|(_, x)| x.panicked).count();
    let read_err = reps.iter().filter(|(_, x)| x.own_err.is_some() && !x.gz).count();
    r.push(String::new());
    r.push("--- ERGEBNIS ---".to_string());
    r.push(format!("Quellen: {} · Dateien: {} ({} .log.gz, {} .log) · auf Platte {} · entpackt {}",
        groups.len(), total_files, gz_total, total_files - gz_total, fmt_bytes(total_disk), fmt_bytes(total_unc)));
    r.push(format!("Decoder gegen gzip: {} von {} Archiven byte-identisch · {} ABWEICHUNGEN · {} beide mit Fehler · {} ohne Referenz",
        gz_identical, gz_total, gz_diff, gz_both_err, gz_noref));
    r.push(format!("Panics: {} · nicht lesbare Klartext-Dateien: {}", panics, read_err));
    {
        let mut py_ok = 0usize;
        let mut py_diff = 0usize;
        let mut py_none = 0usize;
        let mut py_both = 0usize;
        for (_, x) in &reps {
            match &x.py {
                None => py_none += 1,
                Some(p) if p.error.is_some() && x.own_err.is_some() => py_both += 1,
                Some(p) if p.error.is_some() => py_diff += 1,
                Some(p) => {
                    if py_compare(x, p).is_empty() {
                        py_ok += 1;
                    } else {
                        py_diff += 1;
                    }
                }
            }
        }
        r.push(format!(
            "Parser/Zähler gegen Python: {} von {} Dateien identisch · {} ABWEICHUNGEN · {} beide melden Lesefehler (defekte Datei) · {} ohne Referenz",
            py_ok, reps.len(), py_diff, py_both, py_none
        ));
    }

    // ---- Pro Quelle / Datei
    r.push(String::new());
    r.push("--- DATEIEN ---".to_string());
    for (gi, g) in groups.iter().enumerate() {
        let n_gz = g.arc.len();
        let cur = if g.cur.is_some() { 1 } else { 0 };
        let shape = g
            .cur
            .as_ref()
            .or(g.arc.first())
            .and_then(|p| p.file_name())
            .map(|n| name_shape(&n.to_string_lossy()))
            .unwrap_or_default();
        r.push(format!("{}  {} Archiv(e) + {} aktuelle Datei · Namensmuster {}", src_names[gi], n_gz, cur, shape));
        for (g2, x) in &reps {
            if *g2 != gi {
                continue;
            }
            if x.panicked {
                r.push(format!("  {}  PANIC beim Auswerten (Ort siehe stderr)", x.id));
                continue;
            }
            let reftxt = if !x.gz {
                String::new()
            } else {
                match &x.refr {
                    None => " | gzip-Vergleich: nicht möglich".to_string(),
                    Some(g) => {
                        let own_ok = x.own_err.is_none();
                        if own_ok && g.ok && g.hash == x.hash && g.bytes == x.unc {
                            " | gzip-Vergleich: IDENTISCH".to_string()
                        } else if !own_ok && !g.ok {
                            " | gzip-Vergleich: beide melden Fehler (Datei defekt)".to_string()
                        } else {
                            format!(
                                " | gzip-Vergleich: *** ABWEICHUNG *** (eigen: {} / {} B, gzip: {} / {} B)",
                                if own_ok { "ok" } else { "Fehler" },
                                x.unc,
                                if g.ok { "ok" } else { "Fehler" },
                                g.bytes
                            )
                        }
                    }
                }
            };
            let (pytxt, pydiffs) = match &x.py {
                None => (String::new(), Vec::new()),
                Some(p) if p.error.is_some() && x.own_err.is_some() => (" | Python: meldet ebenfalls Lesefehler".to_string(), Vec::new()),
                Some(p) if p.error.is_some() => (" | Python: *** Lesefehler, eigener Decoder nicht ***".to_string(), Vec::new()),
                Some(p) => {
                    let d = py_compare(x, p);
                    if d.is_empty() {
                        (" | Python: IDENTISCH".to_string(), d)
                    } else {
                        (" | Python: *** ABWEICHUNG ***".to_string(), d)
                    }
                }
            };
            let reftxt = format!("{}{}", reftxt, pytxt);
            let speed = if x.secs > 0.0 { x.unc as f64 / 1e6 / x.secs } else { 0.0 };
            r.push(format!(
                "  {} {} {} → {} | {} Zeilen: {} ok, {} JSON-Fehler, {} ohne Request, {} Nicht-Access | max. Zeile {} B{}{} | Zeit rückwärts {}× (max {:.1} s) | {:.2} s ({:.0} MB/s){}",
                x.id,
                if x.gz { "gz " } else { "log" },
                fmt_bytes(x.disk),
                fmt_bytes(x.unc),
                fmt_int(x.lines),
                fmt_int(x.parsed),
                fmt_int(x.json_err),
                fmt_int(x.norequest),
                fmt_int(x.nonaccess),
                x.max_line,
                if x.truncated > 0 { format!(" ({} abgeschnitten)", x.truncated) } else { String::new() },
                if x.bad_utf8 > 0 { format!(" | {} Zeilen mit ungültigem UTF-8", x.bad_utf8) } else { String::new() },
                x.out_of_order,
                x.max_back,
                x.secs,
                speed,
                reftxt
            ));
            if let Some(e) = &x.own_err {
                r.push(format!("      Lesefehler: {}", e));
            }
            for d in &pydiffs {
                r.push(format!("      Abweichung zu Python – {}", d));
            }
            for s in &x.bad_samples {
                r.push(format!("      JSON-Fehler-Beispiel: {}", s));
            }
            if let Some(p) = &x.py {
                for d in &p.diags {
                    r.push(format!("      Python-Diagnose zu Zeile {}", d));
                }
            }
            if let Some(g) = &x.refr {
                if x.gz && x.secs > 0.0 && g.secs > 0.0 {
                    r.push(format!("      Tempo: eigener Decoder+Parser {:.2} s, gzip allein {:.2} s", x.secs, g.secs));
                }
            }
        }
    }

    // ---- Feldabdeckung (aus allen geparsten Zeilen)
    let total_parsed: u64 = reps.iter().map(|(_, x)| x.parsed).sum();
    let sum = |f: &dyn Fn(&FileRep) -> u64| -> u64 { reps.iter().map(|(_, x)| f(x)).sum() };
    let p = |n: u64| -> String {
        if total_parsed == 0 { "-".to_string() } else { format!("{:.1} %", n as f64 / total_parsed as f64 * 100.0) }
    };
    r.push(String::new());
    r.push("--- DATENQUALITÄT (alle geparsten Zeilen) ---".to_string());
    r.push(format!("Geparst: {} · Größe>0: {} · Dauer>0: {} · User gesetzt: {} · User-Agent vorhanden: {} · IP fehlt: {} · unübliche HTTP-Methode: {}",
        fmt_int(total_parsed),
        p(sum(&|x| x.with_size)),
        p(sum(&|x| x.with_dur)),
        p(sum(&|x| x.with_user)),
        p(sum(&|x| x.with_ua)),
        fmt_int(sum(&|x| x.ip_missing)),
        fmt_int(sum(&|x| x.odd_methods))));
    let cl: Vec<String> = (1..6)
        .map(|c| format!("{}xx {}", c, p(sum(&|x| x.classes[c]))))
        .collect();
    r.push(format!("Statusklassen: {}", cl.join(" · ")));
    r.push(format!("Zeilen gesamt: {} · JSON-Fehler: {} · ohne Request: {} · Nicht-Access: {} · abgeschnitten: {} · ungültiges UTF-8: {}",
        fmt_int(sum(&|x| x.lines)), fmt_int(sum(&|x| x.json_err)), fmt_int(sum(&|x| x.norequest)),
        fmt_int(sum(&|x| x.nonaccess)), fmt_int(sum(&|x| x.truncated)), fmt_int(sum(&|x| x.bad_utf8))));
    let ooo = sum(&|x| x.out_of_order);
    let max_back = reps.iter().map(|(_, x)| x.max_back).fold(0.0f64, f64::max);
    r.push(format!("Zeitstempel nicht aufsteigend (je Quelle): {} Zeilen, größter Rücksprung {:.2} s{}",
        fmt_int(ooo), max_back,
        if ooo == 0 { " → Quellen sind sauber sortiert" }
        else if max_back < 1.0 { " → unkritisch (gleichzeitig beendete Requests, Sortierfehler unter 1 s)" }
        else { " → Rücksprünge über 1 s: Reihenfolge prüfen" }));

    // ---- Auswertung (nur Zähler)
    r.push(String::new());
    r.push("--- AUSWERTUNG (ungefiltert, nur Zähler) ---".to_string());
    let findings = fo.findings(&stats);
    r.push(format!("Requests: {} · verschiedene IPs: {} · verschiedene Pfade: {}{} · Scan-Requests: {} von {} IPs",
        fmt_int(stats.n), fmt_int(stats.ips.len() as u64), fmt_int(stats.paths.len() as u64),
        if stats.capped { " (Obergrenze erreicht!)" } else { "" },
        fmt_int(stats.scan_total), fmt_int(stats.scan.len() as u64)));
    r.push(format!("Forensik: {} IP(s) mit 2xx auf sensible Pfade · {} Login-nach-Serie-Fälle · {} Verkehrsspitzen{}",
        findings.exposed.len(), findings.breakins.len(), findings.anomalies.len(),
        findings.anomaly_note.map(|n| format!(" (Hinweis: {})", n)).unwrap_or_default()));
    let mut cls: Vec<(&&str, &u64)> = stats.clients.iter().collect();
    cls.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let cs: Vec<String> = cls.iter().map(|(k, v)| format!("{} {}", k, fmt_int(**v))).collect();
    r.push(format!("Client-Klassen: {}", cs.join(" · ")));
    let mut sv_all: Vec<f64> = Vec::new();
    for s in &stats.srcs {
        sv_all.extend_from_slice(&s.durs);
    }
    sv_all.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    if !sv_all.is_empty() {
        r.push(format!("Antwortzeit (ohne Dauerverbindungen): p50 {} · p95 {} · p99 {}",
            fmt_ms(percentile(&sv_all, 0.5)), fmt_ms(percentile(&sv_all, 0.95)), fmt_ms(percentile(&sv_all, 0.99))));
    }

    // ---- Forensik-Details (anonymisiert)
    r.push(String::new());
    r.push("--- FORENSIK-DETAILS (anonymisiert, IPs nur nummeriert) ---".to_string());
    let kind_of = |ip: &str| if ip_kind_idx(ip) < 2 { "intern" } else { "extern" };
    let snames = |v: &Vec<u16>| v.iter().map(|i| format!("S{}", *i as usize + 1)).collect::<Vec<_>>().join("+");
    if findings.exposed.is_empty() {
        r.push("Sensible Pfade mit 2xx: keine".to_string());
    }
    for (i, (ip, e)) in findings.exposed.iter().enumerate() {
        let st: Vec<String> = e.statuses.iter().map(|c| c.to_string()).collect();
        r.push(format!(
            "Sensible Pfade #{}: {} · {} · {} Treffer · Muster {} · Status {} · {} verschiedene Antwortgröße(n) · Content-Type {}{}",
            i + 1, kind_of(ip), snames(&e.srcset), e.hits, e.pats.join(" "), st.join("/"), e.sizes.len(),
            if e.ctypes.is_empty() { "unbekannt".to_string() } else { e.ctypes.join(",") },
            if e.catch_all() { " → Catch-all/Soft-404" } else { "" }
        ));
    }
    for (i, b) in findings.breakins.iter().enumerate() {
        r.push(format!(
            "Login-Serie #{}: {} · S{} · {} · {} Fehlversuche · User {}",
            i + 1, kind_of(&b.ip), b.src as usize + 1, b.kind, b.fails,
            if b.user == "-" { "unbekannt" } else { "bekannt" }
        ));
    }
    for (i, a) in findings.anomalies.iter().enumerate() {
        let days = ((now() - a.hour as f64 * 3600.0) / 86400.0).floor() as i64;
        let (share, kind) = match a.top.first() {
            Some((ip, n)) => (format!("{:.0} %", (*n as f64 / a.count.max(1) as f64 * 100.0).min(100.0)), kind_of(ip)),
            None => ("-".to_string(), "-"),
        };
        r.push(format!(
            "Spitze #{}: vor {} Tagen, {:02}:00 UTC · {} Req ({}) · {:.0} % Fehler · Hauptdienst {} · größter Verursacher {} ({})",
            i + 1, days, (a.hour.rem_euclid(24)), fmt_int(a.count),
            fmt_factor(a.count as f64 / a.expected.max(1.0)),
            if a.count > 0 { a.errs as f64 / a.count as f64 * 100.0 } else { 0.0 },
            a.src.map(|(s, _)| format!("S{}", s as usize + 1)).unwrap_or_else(|| "?".to_string()),
            share, kind
        ));
    }

    // ---- Produktionspfad: Worker + k-Wege-Merge
    r.push(String::new());
    r.push("--- PRODUKTIONSPFAD (Worker + zeitlicher Merge, ungefiltert) ---".to_string());
    if let Some(sel) = select(&groups, &AppSel::All, true) {
        let mut flt = Filter::new();
        flt.no_rclone = false;
        flt.no_207 = false;
        let mut streams: Vec<Stream> = Vec::new();
        for (src, files) in &sel.jobs {
            let (tx, rx) = mpsc::channel::<Msg>();
            spawn_worker(tx, *src, files.clone(), flt.clone(), access_only, false);
            streams.push(Stream { rx, pending: None, done: false, audit: None });
        }
        let t = std::time::Instant::now();
        let mut n = 0u64;
        let mut backwards = 0u64;
        let mut last = 0.0f64;
        loop {
            let mut best: Option<usize> = None;
            for i in 0..streams.len() {
                if !streams[i].done && streams[i].pending.is_none() {
                    streams[i].fill();
                }
                if let Some(pnd) = streams[i].pending.as_ref() {
                    let better = match best {
                        None => true,
                        Some(b) => pnd.ts < streams[b].pending.as_ref().map(|x| x.ts).unwrap_or(f64::MAX),
                    };
                    if better {
                        best = Some(i);
                    }
                }
            }
            let bi = match best {
                Some(b) => b,
                None => break,
            };
            let rec = streams[bi].pending.take().unwrap();
            if rec.ts < last {
                backwards += 1;
            } else {
                last = rec.ts;
            }
            n += 1;
        }
        let lost = streams.iter().filter(|s| s.audit.is_none()).count();
        // Laufende Logs wachsen waehrend des Tests: Dateigroessen jetzt mit denen vom Start vergleichen
        let mut grown_files = 0usize;
        let mut grown_bytes = 0u64;
        for (_, x) in &reps {
            if let Ok(m) = x.path.metadata() {
                if m.len() > x.disk {
                    grown_files += 1;
                    grown_bytes += m.len() - x.disk;
                }
            }
        }
        let verdict = if n == total_parsed {
            "GLEICH"
        } else if n > total_parsed && grown_bytes > 0 {
            "Differenz durch laufend geschriebene Logs erklärbar"
        } else {
            "*** ABWEICHUNG ***"
        };
        r.push(format!("Zeilen durch den echten Worker+Merge: {} (Einzelanalyse oben: {}) → {}",
            fmt_int(n), fmt_int(total_parsed), verdict));
        r.push(format!("Während des Tests gewachsene Dateien: {} (+{})", grown_files, fmt_bytes(grown_bytes)));
        r.push(format!("Im Merge rückwärts laufende Zeitstempel: {} · Worker ohne Abschlussmeldung: {} · Dauer {:.2} s",
            fmt_int(backwards), lost, t.elapsed().as_secs_f64()));
    } else {
        r.push("Keine Auswahl möglich.".to_string());
    }

    // ---- Ressourcen
    r.push(String::new());
    r.push("--- RESSOURCEN ---".to_string());
    r.push(format!("Gesamtdauer {:.1} s · Spitzen-Arbeitsspeicher {}",
        t_all.elapsed().as_secs_f64(),
        peak_rss_kb().map(|k| fmt_bytes(k * 1024)).unwrap_or_else(|| "unbekannt".to_string())));
    r.push("=== ENDE ===".to_string());
    finish_selftest(&r);
}

fn finish_selftest(lines: &[String]) {
    let text = scrub_ips(&lines.join("\n"));
    println!("{}", text);
    let path = "caddy-selftest-report.txt";
    match fs::write(path, format!("{}\n", text)) {
        Ok(()) => eprintln!("\nBericht zusätzlich gespeichert: {} (enthält keine Logdaten)", path),
        Err(e) => eprintln!("\nBericht konnte nicht gespeichert werden: {}", e),
    }
}

// ===========================================================================
// Terminal-Framework (nur Standardbibliothek; Raw-Mode über `stty`)
// ===========================================================================
#[derive(Clone, Copy, PartialEq, Debug)]
enum Key {
    Up,
    Down,
    Left,
    Right,
    PgUp,
    PgDn,
    Home,
    End,
    Enter,
    Esc,
    Tab,
    BackTab,
    Backspace,
    Quit, // Strg+C
    Char(char),
    None, // Zeitüberschreitung (nichts gedrückt)
}

fn stty(args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("stty")
        .arg("-F")
        .arg("/dev/tty")
        .args(args)
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        None
    }
}

struct Term {
    tty: File,
    saved: String,
    rows: usize,
    cols: usize,
    pending: VecDeque<Key>,
}

impl Term {
    /// None, wenn kein interaktives Terminal vorhanden ist.
    fn enter() -> Option<Term> {
        if !io::stdout().is_terminal() {
            return None;
        }
        let tty = fs::OpenOptions::new().read(true).open("/dev/tty").ok()?;
        let saved = stty(&["-g"])?;
        // min 0 / time 1: read() kehrt nach 100 ms ohne Eingabe zurück (Animationen, Resize)
        stty(&["-icanon", "-echo", "-isig", "min", "0", "time", "1"])?;
        let mut o = io::stdout();
        let _ = o.write_all(b"\x1b[?1049h\x1b[?25l\x1b[2J");
        let _ = o.flush();
        let mut t = Term { tty, saved, rows: 24, cols: 80, pending: VecDeque::new() };
        t.resize();
        Some(t)
    }

    fn resize(&mut self) -> bool {
        if let Some(s) = stty(&["size"]) {
            let mut it = s.split_whitespace();
            if let (Some(r), Some(c)) = (it.next(), it.next()) {
                if let (Ok(r), Ok(c)) = (r.parse::<usize>(), c.parse::<usize>()) {
                    if r >= 5 && c >= 20 && (r != self.rows || c != self.cols) {
                        self.rows = r;
                        self.cols = c;
                        return true;
                    }
                }
            }
        }
        false
    }

    fn read_key(&mut self) -> Key {
        if let Some(k) = self.pending.pop_front() {
            return k;
        }
        let mut buf = [0u8; 64];
        let n = match self.tty.read(&mut buf) {
            Ok(n) => n,
            Err(_) => 0,
        };
        if n == 0 {
            return Key::None;
        }
        let keys = parse_keys(&buf[..n]);
        for k in keys {
            self.pending.push_back(k);
        }
        self.pending.pop_front().unwrap_or(Key::None)
    }

    fn draw(&self, lines: &[String]) {
        let mut f = String::with_capacity(self.rows * (self.cols + 16));
        f.push_str("\x1b[H");
        for r in 0..self.rows {
            let l = lines.get(r).map(|s| s.as_str()).unwrap_or("");
            f.push_str(&ansi_trunc(l, self.cols));
            f.push_str("\x1b[0m\x1b[K");
            if r + 1 < self.rows {
                f.push_str("\r\n");
            }
        }
        let mut o = io::stdout();
        let _ = o.write_all(f.as_bytes());
        let _ = o.flush();
    }
}

impl Drop for Term {
    fn drop(&mut self) {
        let mut o = io::stdout();
        let _ = o.write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l");
        let _ = o.flush();
        let saved = self.saved.clone();
        let _ = stty(&[saved.as_str()]);
    }
}

fn parse_keys(b: &[u8]) -> Vec<Key> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c == 0x1b {
            if i + 1 < b.len() && (b[i + 1] == b'[' || b[i + 1] == b'O') {
                // CSI / SS3
                let mut j = i + 2;
                while j < b.len() && !(0x40..=0x7e).contains(&b[j]) {
                    j += 1;
                }
                if j >= b.len() {
                    out.push(Key::Esc);
                    i = b.len();
                    continue;
                }
                let params = &b[i + 2..j];
                let k = match (b[j], params) {
                    (b'A', _) => Key::Up,
                    (b'B', _) => Key::Down,
                    (b'C', _) => Key::Right,
                    (b'D', _) => Key::Left,
                    (b'H', _) => Key::Home,
                    (b'F', _) => Key::End,
                    (b'Z', _) => Key::BackTab,
                    (b'~', p) if p == b"5" => Key::PgUp,
                    (b'~', p) if p == b"6" => Key::PgDn,
                    (b'~', p) if p == b"1" || p == b"7" => Key::Home,
                    (b'~', p) if p == b"4" || p == b"8" => Key::End,
                    _ => Key::None,
                };
                if k != Key::None {
                    out.push(k);
                }
                i = j + 1;
            } else {
                out.push(Key::Esc);
                i += 1;
            }
        } else if c == 0x03 {
            out.push(Key::Quit);
            i += 1;
        } else if c == b'\r' || c == b'\n' {
            out.push(Key::Enter);
            i += 1;
        } else if c == b'\t' {
            out.push(Key::Tab);
            i += 1;
        } else if c == 0x7f || c == 0x08 {
            out.push(Key::Backspace);
            i += 1;
        } else if c < 0x20 {
            i += 1;
        } else {
            // UTF-8-Zeichen
            let len = if c < 0x80 { 1 } else if c >= 0xf0 { 4 } else if c >= 0xe0 { 3 } else { 2 };
            let end = (i + len).min(b.len());
            if let Ok(s) = std::str::from_utf8(&b[i..end]) {
                if let Some(ch) = s.chars().next() {
                    out.push(Key::Char(ch));
                }
            }
            i = end;
        }
    }
    out
}

// ---- Anzeigebreite & ANSI-bewusstes Kürzen ---------------------------------
fn char_w(c: char) -> usize {
    let u = c as u32;
    if u == 0x200d || u == 0xfe0f || (0x300..0x370).contains(&u) {
        0
    } else if (0x1f300..=0x1faff).contains(&u) || (0x1100..=0x115f).contains(&u) || (0x2e80..=0xa4cf).contains(&u) || (0xff00..=0xff60).contains(&u) {
        2
    } else {
        1
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            if it.peek() == Some(&'[') {
                it.next();
                while let Some(&n) = it.peek() {
                    it.next();
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn vis_width(s: &str) -> usize {
    strip_ansi(s).chars().map(char_w).sum()
}

/// Kürzt auf `max` Spalten, ohne Escape-Sequenzen zu zerschneiden.
fn ansi_trunc(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len());
    let mut w = 0usize;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            out.push(c);
            if it.peek() == Some(&'[') {
                out.push('[');
                it.next();
                while let Some(&n) = it.peek() {
                    it.next();
                    out.push(n);
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
            continue;
        }
        let cw = char_w(c);
        if w + cw > max {
            break;
        }
        w += cw;
        out.push(c);
    }
    out
}

fn pad_right(s: &str, w: usize) -> String {
    let v = vis_width(s);
    if v >= w {
        ansi_trunc(s, w)
    } else {
        format!("{}{}", s, " ".repeat(w - v))
    }
}

fn center(s: &str, w: usize) -> String {
    let v = vis_width(s);
    if v >= w {
        return ansi_trunc(s, w);
    }
    let l = (w - v) / 2;
    format!("{}{}", " ".repeat(l), s)
}

// ---- Optik-Bausteine --------------------------------------------------------
const LOGO: [[&str; 6]; 5] = [
    [" ██████╗ ", "██╔════╝ ", "██║      ", "██║      ", "╚██████╗ ", " ╚═════╝ "],
    [" █████╗  ", "██╔══██╗ ", "███████║ ", "██╔══██║ ", "██║  ██║ ", "╚═╝  ╚═╝ "],
    ["██████╗  ", "██╔══██╗ ", "██║  ██║ ", "██║  ██║ ", "██████╔╝ ", "╚═════╝  "],
    ["██████╗  ", "██╔══██╗ ", "██║  ██║ ", "██║  ██║ ", "██████╔╝ ", "╚═════╝  "],
    ["██╗   ██╗", "╚██╗ ██╔╝", " ╚████╔╝ ", "  ╚██╔╝  ", "   ██║   ", "   ╚═╝   "],
];

const GRADIENT: [u32; 14] = [27, 33, 39, 38, 44, 45, 51, 50, 49, 48, 84, 83, 82, 118];

fn gradient_text(s: &str, phase: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len().max(1);
    let mut out = String::new();
    for (i, c) in chars.iter().enumerate() {
        if *c == ' ' {
            out.push(' ');
        } else {
            let idx = (i * GRADIENT.len() / n + phase) % GRADIENT.len();
            out.push_str(&fg(GRADIENT[idx]));
            out.push(*c);
        }
    }
    out.push_str(rst());
    out
}

fn logo_lines(phase: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for row in 0..6 {
        let mut s = String::new();
        for letter in LOGO.iter() {
            s.push_str(letter[row]);
        }
        lines.push(gradient_text(&s, phase));
    }
    lines
}

fn hint(key: &str, text: &str) -> String {
    format!("{}{} {} {}{}{} ", bg(238), fg(255), key, rst(), fg(C_MUTED), text) + rst()
}

fn spinner(tick: usize) -> &'static str {
    const S: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    S[tick % S.len()]
}

fn toast_line(msg: &str, width: usize) -> String {
    format!("{}{} {} {}", bg(22), fg(255), pad_right(msg, width.saturating_sub(2)), rst())
}

/// Rahmen um beliebige Zeilen (Panel). Breite = inner + 4.
fn panel(title: &str, body: &[String], inner: usize, color: u32) -> Vec<String> {
    let mut out = Vec::new();
    let t = if title.is_empty() { String::new() } else { format!(" {} ", title) };
    let tw = vis_width(&t);
    out.push(format!(
        "{}╭─{}{}{}╮{}",
        fg(color),
        t,
        "─".repeat((inner + 1).saturating_sub(tw)),
        fg(color),
        rst()
    ));
    for l in body {
        out.push(format!("{}│{} {} {}│{}", fg(color), rst(), pad_right(l, inner), fg(color), rst()));
    }
    out.push(format!("{}╰{}╯{}", fg(color), "─".repeat(inner + 2), rst()));
    out
}

/// Gestapelter Balken (Anteile), `parts` = (Wert, Farbe).
fn stacked_bar(parts: &[(u64, u32)], width: usize) -> String {
    let total: u64 = parts.iter().map(|p| p.0).sum();
    if total == 0 {
        return " ".repeat(width);
    }
    let mut out = String::new();
    let mut used = 0usize;
    for (i, (v, col)) in parts.iter().enumerate() {
        let w = if i + 1 == parts.len() {
            width.saturating_sub(used)
        } else {
            ((*v as f64 / total as f64) * width as f64).round() as usize
        };
        let w = w.min(width.saturating_sub(used));
        if w > 0 {
            out.push_str(&fg(*col));
            out.push_str(&"█".repeat(w));
        }
        used += w;
    }
    out.push_str(rst());
    out
}

// ---- Auswahl-Widgets ---------------------------------------------------------
struct Item {
    icon: String,
    label: String,
    desc: String,
}

fn item(icon: &str, label: &str, desc: &str) -> Item {
    Item { icon: icon.to_string(), label: label.to_string(), desc: desc.to_string() }
}

/// Liste mit Hervorhebung. Rückgabe: Index oder None bei Esc/q.
fn chooser(term: &mut Term, title: &str, subtitle: &str, items: &[Item], start: usize) -> Option<usize> {
    let mut sel = start.min(items.len().saturating_sub(1));
    let mut tick = 0usize;
    loop {
        term.resize();
        let w = term.cols;
        let mut lines: Vec<String> = Vec::new();
        lines.push(String::new());
        lines.push(format!("  {}{}{}", bold(), gradient_text(title, tick / 3), rst()));
        if !subtitle.is_empty() {
            lines.push(format!("  {}{}{}", fg(C_MUTED), subtitle, rst()));
        }
        lines.push(format!("  {}{}{}", fg(238), "─".repeat(w.saturating_sub(4)), rst()));
        lines.push(String::new());
        let avail = term.rows.saturating_sub(lines.len() + 3);
        let per = 2usize; // Zeilen je Eintrag (Titel + Beschreibung)
        let visible = (avail / per).max(1);
        let first = if sel >= visible { sel + 1 - visible } else { 0 };
        for (i, it) in items.iter().enumerate().skip(first).take(visible) {
            let on = i == sel;
            let num = if i < 9 { format!("{}", i + 1) } else { " ".to_string() };
            let mark = if on { format!("{}▌{}", fg(C_ACCENT), rst()) } else { " ".to_string() };
            let head = format!(" {} {}  {}  {}", num, it.icon, it.label, "");
            if on {
                lines.push(format!(" {}{}{}{}{}", mark, bg(24), bold(), pad_right(&format!("{}{}", fg(255), head), w.saturating_sub(4)), rst()));
                lines.push(format!(" {}{}{}{}", mark, bg(24), pad_right(&format!("{}     {}", fg(117), it.desc), w.saturating_sub(4)), rst()));
            } else {
                lines.push(format!("  {}{}{}", fg(252), pad_right(&head, w.saturating_sub(4)), rst()));
                lines.push(format!("  {}{}{}", fg(C_MUTED), pad_right(&format!("     {}", it.desc), w.saturating_sub(4)), rst()));
            }
        }
        while lines.len() + 2 < term.rows {
            lines.push(String::new());
        }
        lines.push(format!("  {}{}{}{}", hint("↑↓", "wählen"), hint("Enter", "öffnen"), hint("1-9", "Direktwahl"), hint("q", "zurück")));
        term.draw(&lines);
        tick += 1;
        match term.read_key() {
            Key::Up | Key::Char('k') => sel = if sel == 0 { items.len() - 1 } else { sel - 1 },
            Key::Down | Key::Char('j') => sel = (sel + 1) % items.len(),
            Key::Home => sel = 0,
            Key::End => sel = items.len() - 1,
            Key::Enter => return Some(sel),
            Key::Esc | Key::Char('q') | Key::Quit => return None,
            Key::Char(c) if c.is_ascii_digit() && c != '0' => {
                let n = c as usize - '1' as usize;
                if n < items.len() {
                    return Some(n);
                }
            }
            _ => {}
        }
    }
}

/// Mehrfachauswahl mit Leertaste. Rückgabe: gesetzte Häkchen oder None bei Abbruch.
fn checklist(term: &mut Term, title: &str, subtitle: &str, items: &[(String, String)], initial: &[bool]) -> Option<Vec<bool>> {
    let mut on: Vec<bool> = initial.to_vec();
    let mut sel = 0usize;
    loop {
        term.resize();
        let w = term.cols;
        let mut lines: Vec<String> = Vec::new();
        lines.push(String::new());
        lines.push(format!("  {}{}{}", bold(), gradient_text(title, 4), rst()));
        lines.push(format!("  {}{}{}", fg(C_MUTED), subtitle, rst()));
        lines.push(format!("  {}{}{}", fg(238), "─".repeat(w.saturating_sub(4)), rst()));
        lines.push(String::new());
        for (i, (label, desc)) in items.iter().enumerate() {
            let boxs = if on[i] { format!("{}[✔]{}", fg(C_OK), rst()) } else { format!("{}[ ]{}", fg(C_MUTED), rst()) };
            let cur = i == sel;
            let head = format!(" {} {}", boxs, label);
            if cur {
                lines.push(format!(" {}▌{}{}{}", fg(C_ACCENT), bg(24), pad_right(&head, w.saturating_sub(4)), rst()));
                lines.push(format!(" {}▌{}{}{}", fg(C_ACCENT), bg(24), pad_right(&format!("{}     {}", fg(117), desc), w.saturating_sub(4)), rst()));
            } else {
                lines.push(format!("  {}", pad_right(&head, w.saturating_sub(4))));
                lines.push(format!("  {}{}{}", fg(C_MUTED), pad_right(&format!("     {}", desc), w.saturating_sub(4)), rst()));
            }
        }
        while lines.len() + 2 < term.rows {
            lines.push(String::new());
        }
        lines.push(format!("  {}{}{}{}", hint("↑↓", "wählen"), hint("Leertaste", "an/aus"), hint("Enter", "weiter"), hint("q", "zurück")));
        term.draw(&lines);
        match term.read_key() {
            Key::Up | Key::Char('k') => sel = if sel == 0 { items.len() - 1 } else { sel - 1 },
            Key::Down | Key::Char('j') => sel = (sel + 1) % items.len(),
            Key::Char(' ') => on[sel] = !on[sel],
            Key::Enter => return Some(on),
            Key::Esc | Key::Char('q') | Key::Quit => return None,
            _ => {}
        }
    }
}

/// Meldung mit Taste bestätigen.
fn message_box(term: &mut Term, title: &str, text: &[String]) {
    loop {
        term.resize();
        let mut body: Vec<String> = text.to_vec();
        body.push(String::new());
        body.push(format!("{}Beliebige Taste …{}", fg(C_MUTED), rst()));
        let inner = body.iter().map(|l| vis_width(l)).max().unwrap_or(10).max(30).min(term.cols.saturating_sub(6));
        let pl = panel(title, &body, inner, C_ACCENT);
        let top = term.rows.saturating_sub(pl.len()) / 2;
        let mut lines: Vec<String> = vec![String::new(); top];
        for l in pl {
            lines.push(center(&l, term.cols));
        }
        term.draw(&lines);
        if term.read_key() != Key::None {
            return;
        }
    }
}

// ---- Tabs mit scrollbarem Inhalt -------------------------------------------
struct Tab {
    title: String,
    icon: &'static str,
    lines: Vec<String>,
}

#[derive(PartialEq, Clone, Copy)]
enum TabsExit {
    Back,
    Export,
    Rescope,
    Reload,
}

/// `build(breite)` liefert die Tabs für die aktuelle Terminalbreite.
fn run_tabs(
    term: &mut Term,
    head: &str,
    start_tab: &mut usize,
    toast_init: &str,
    build: &mut dyn FnMut(usize) -> Vec<Tab>,
) -> TabsExit {
    let mut width = term.cols.saturating_sub(2).max(60);
    let mut tabs = build(width);
    let mut cur = (*start_tab).min(tabs.len().saturating_sub(1));
    let mut scroll: Vec<usize> = vec![0; tabs.len()];
    let mut toast: Option<(String, Instant)> = if toast_init.is_empty() { None } else { Some((toast_init.to_string(), Instant::now())) };
    let mut help = false;
    loop {
        if term.resize() {
            width = term.cols.saturating_sub(2).max(60);
            tabs = build(width);
            scroll.resize(tabs.len(), 0);
            if cur >= tabs.len() {
                cur = tabs.len().saturating_sub(1);
            }
        }
        let body_h = term.rows.saturating_sub(4).max(1);
        let total = tabs[cur].lines.len();
        let max_scroll = total.saturating_sub(body_h);
        if scroll[cur] > max_scroll {
            scroll[cur] = max_scroll;
        }
        let mut f: Vec<String> = Vec::with_capacity(term.rows);
        // Kopfleiste
        let left = format!(" {} CADDY LENS ", "◢");
        let titlebar = format!(
            "{}{}{}{}{}{}",
            bg(17),
            bold(),
            gradient_text(&left, 0),
            bg(17),
            fg(252),
            pad_right(&format!(" {}", head), term.cols.saturating_sub(vis_width(&left)))
        );
        f.push(titlebar);
        // Tab-Leiste
        let mut strip = String::new();
        let compact = tabs.iter().map(|t| vis_width(&t.title) + 7).sum::<usize>() > term.cols;
        for (i, t) in tabs.iter().enumerate() {
            let label = if compact && i != cur { format!(" {}{} ", i + 1, t.icon) } else { format!(" {} {} {} ", i + 1, t.icon, t.title) };
            if i == cur {
                strip.push_str(&format!("{}{}{}{}", bg(31), fg(255), bold(), label));
                strip.push_str(rst());
            } else {
                strip.push_str(&format!("{}{}{}", fg(245), label, rst()));
            }
            strip.push(' ');
        }
        f.push(strip);
        f.push(format!("{}{}{}", fg(238), "─".repeat(term.cols), rst()));
        // Inhalt + Scrollbalken
        let thumb_h = if total <= body_h { body_h } else { ((body_h * body_h) / total).max(1) };
        let thumb_top = if max_scroll == 0 { 0 } else { scroll[cur] * (body_h - thumb_h) / max_scroll };
        for r in 0..body_h {
            let idx = scroll[cur] + r;
            let content = tabs[cur].lines.get(idx).cloned().unwrap_or_default();
            let sb = if total <= body_h {
                " ".to_string()
            } else if r >= thumb_top && r < thumb_top + thumb_h {
                format!("{}┃{}", fg(C_ACCENT), rst())
            } else {
                format!("{}│{}", fg(237), rst())
            };
            f.push(format!("{}{}", pad_right(&format!(" {}", content), term.cols.saturating_sub(1)), sb));
        }
        // Fuß
        let pct = if max_scroll == 0 { 100 } else { scroll[cur] * 100 / max_scroll };
        let pos = format!("{}{} {}–{} / {}  {:>3}% {}", fg(C_MUTED), rst(), (scroll[cur] + 1).min(total.max(1)), (scroll[cur] + body_h).min(total), total, pct, rst());
        let keys = format!("{}{}{}{}{}{}", hint("←→", "Tabs"), hint("↑↓ PgUp/PgDn", "blättern"), hint("e", "HTML"), hint("s", "Auswahl"), hint("?", "Hilfe"), hint("q", "zurück"));
        let foot = if let Some((m, t0)) = &toast {
            if t0.elapsed().as_secs() < 6 {
                toast_line(m, term.cols)
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        let foot = if foot.is_empty() {
            let kv = vis_width(&keys);
            let pv = vis_width(&pos);
            if kv + pv + 1 <= term.cols {
                format!("{}{}{}", keys, " ".repeat(term.cols - kv - pv), pos)
            } else {
                keys.clone()
            }
        } else {
            foot
        };
        f.push(foot);
        if help {
            let rows = vec![
                format!("{}←  →  Tab / Shift+Tab{}   Tabs wechseln", bold(), rst()),
                format!("{}1 … 9{}                    Tab direkt öffnen", bold(), rst()),
                format!("{}↑ ↓  j k{}                 zeilenweise scrollen", bold(), rst()),
                format!("{}PgUp PgDn  Leertaste{}     seitenweise scrollen", bold(), rst()),
                format!("{}g  G  Home End{}           Anfang / Ende", bold(), rst()),
                format!("{}e{}                        HTML-Report speichern", bold(), rst()),
                format!("{}s{}                        Zeitraum/Dienst neu wählen", bold(), rst()),
                format!("{}r{}                        Daten neu einlesen", bold(), rst()),
                format!("{}q  Esc{}                   zurück zum Menü", bold(), rst()),
            ];
            let pl = panel("Tastenkürzel", &rows, 50, C_ACCENT);
            let top = term.rows.saturating_sub(pl.len()) / 2;
            for (i, l) in pl.iter().enumerate() {
                let r = top + i;
                if r < f.len() {
                    let ll = center(l, term.cols);
                    f[r] = ll;
                }
            }
        }
        term.draw(&f);
        let k = term.read_key();
        if help {
            if k != Key::None {
                help = false;
            }
            continue;
        }
        match k {
            Key::Right | Key::Tab | Key::Char('l') => cur = (cur + 1) % tabs.len(),
            Key::Left | Key::BackTab | Key::Char('h') => cur = if cur == 0 { tabs.len() - 1 } else { cur - 1 },
            Key::Char(c) if c.is_ascii_digit() && c != '0' => {
                let n = c as usize - '1' as usize;
                if n < tabs.len() {
                    cur = n;
                }
            }
            Key::Down | Key::Char('j') => scroll[cur] = (scroll[cur] + 1).min(max_scroll),
            Key::Up | Key::Char('k') => scroll[cur] = scroll[cur].saturating_sub(1),
            Key::PgDn | Key::Char(' ') => scroll[cur] = (scroll[cur] + body_h.saturating_sub(1)).min(max_scroll),
            Key::PgUp => scroll[cur] = scroll[cur].saturating_sub(body_h.saturating_sub(1)),
            Key::Home | Key::Char('g') => scroll[cur] = 0,
            Key::End | Key::Char('G') => scroll[cur] = max_scroll,
            Key::Char('e') => { *start_tab = cur; return TabsExit::Export; }
            Key::Char('s') => { *start_tab = cur; return TabsExit::Rescope; }
            Key::Char('r') => { *start_tab = cur; return TabsExit::Reload; }
            Key::Char('?') => help = true,
            Key::Esc | Key::Char('q') | Key::Quit => { *start_tab = cur; return TabsExit::Back; }
            _ => {}
        }
        // Toast nur im Fuß; Zeitablauf prüft die Anzeige selbst
        if let Some((_, t0)) = &toast {
            if t0.elapsed().as_secs() >= 6 {
                toast = None;
            }
        }
    }
}

// ===========================================================================
// Tiefenanalyse: Angreifer-Profile, Endpunkt-Performance, Bandbreite, Trends
// ===========================================================================
const HIST_EDGES: [f64; 13] = [0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 5.0, 10.0];
const HN: usize = 14;

fn hist_idx(d: f64) -> usize {
    for (i, e) in HIST_EDGES.iter().enumerate() {
        if d <= *e {
            return i;
        }
    }
    HN - 1
}

/// Perzentil aus dem Histogramm (obere Klassengrenze, daher leicht pessimistisch).
fn hist_pct(h: &[u64; HN], p: f64) -> f64 {
    let total: u64 = h.iter().sum();
    if total == 0 {
        return 0.0;
    }
    let target = (p * total as f64).ceil().max(1.0) as u64;
    let mut cum = 0u64;
    for i in 0..HN {
        cum += h[i];
        if cum >= target {
            return if i < HIST_EDGES.len() { HIST_EDGES[i] } else { 10.0 };
        }
    }
    10.0
}

fn hist_label(i: usize) -> String {
    let f = |s: f64| -> String {
        if s < 1.0 {
            format!("{:.0} ms", s * 1000.0)
        } else {
            format!("{:.0} s", s)
        }
    };
    if i == 0 {
        format!("≤ {}", f(HIST_EDGES[0]))
    } else if i < HIST_EDGES.len() {
        format!("≤ {}", f(HIST_EDGES[i]))
    } else {
        format!("> {}", f(HIST_EDGES[HIST_EDGES.len() - 1]))
    }
}

#[derive(Clone)]
struct EpAgg {
    n: u64,
    err: u64,
    bytes: u64,
    sum_dur: f64,
    hist: [u64; HN],
}

#[derive(Clone)]
struct IpProfile {
    first: f64,
    last: f64,
    n: u64,
    err: u64,
    scan: u64,
    f401: u64,
    wp: u64,
    sens: u64,
    bytes: u64,
    srcs: u64, // Bitmaske der betroffenen Quellen (Quelle < 64)
    ua: &'static str,
}

struct UserAgg {
    n: u64,
    last: f64,
    clients: HashMap<&'static str, u64>,
}

struct Deep {
    eps: HashMap<String, EpAgg>,
    ips: HashMap<String, IpProfile>,
    src_hours: HashMap<(u16, i64), (u64, u64)>,
    hist: [u64; HN],
    src_hist: Vec<[u64; HN]>,
    src_bytes: Vec<u64>,
    users: HashMap<String, UserAgg>,
}

/// Pfad -> Endpunkt-Schlüssel: Zahlen, UUIDs, Hashes und lange Tokens werden zu Platzhaltern,
/// damit /files/123 und /files/456 zusammengefasst werden.
fn norm_endpoint(path: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for seg in path.split('/').filter(|s| !s.is_empty()).take(4) {
        let all_digits = seg.chars().all(|c| c.is_ascii_digit());
        let hexish = seg.len() >= 16 && seg.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
        let seg_n = if all_digits {
            ":n".to_string()
        } else if hexish {
            ":id".to_string()
        } else if seg.len() >= 28 {
            ":token".to_string()
        } else {
            cut(seg, 28)
        };
        parts.push(seg_n);
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

impl Deep {
    fn new(nsrc: usize) -> Deep {
        Deep {
            eps: HashMap::new(),
            ips: HashMap::new(),
            src_hours: HashMap::new(),
            hist: [0; HN],
            src_hist: vec![[0; HN]; nsrc],
            src_bytes: vec![0; nsrc],
            users: HashMap::new(),
        }
    }

    fn add(&mut self, r: &Rec) {
        let path: &str = r.uri.split('?').next().unwrap_or("");
        let lp = path.to_lowercase();
        let err = r.status >= 400;
        let long = r.status == 101 || r.dur > 3600.0 || is_longpoll(path);

        // Endpunkte
        let key = norm_endpoint(path);
        if self.eps.len() < CAP || self.eps.contains_key(&key) {
            let e = self.eps.entry(key).or_insert(EpAgg { n: 0, err: 0, bytes: 0, sum_dur: 0.0, hist: [0; HN] });
            e.n += 1;
            if err {
                e.err += 1;
            }
            e.bytes += r.size;
            if r.dur > 0.0 && !long {
                e.sum_dur += r.dur;
                e.hist[hist_idx(r.dur)] += 1;
            }
        }
        if r.dur > 0.0 && !long {
            let i = hist_idx(r.dur);
            self.hist[i] += 1;
            if let Some(h) = self.src_hist.get_mut(r.src as usize) {
                h[i] += 1;
            }
        }
        if let Some(b) = self.src_bytes.get_mut(r.src as usize) {
            *b += r.size;
        }

        // Dienste über die Zeit
        let hour = (if r.ts.is_finite() && r.ts >= 0.0 { r.ts.floor() as i64 } else { 0 }).div_euclid(3600);
        let e = self.src_hours.entry((r.src, hour)).or_insert((0, 0));
        e.0 += 1;
        if err {
            e.1 += 1;
        }

        // IP-Profil
        if self.ips.len() < CAP || self.ips.contains_key(&r.ip) {
            let p = self.ips.entry(r.ip.clone()).or_insert(IpProfile {
                first: r.ts,
                last: r.ts,
                n: 0,
                err: 0,
                scan: 0,
                f401: 0,
                wp: 0,
                sens: 0,
                bytes: 0,
                srcs: 0,
                ua: "",
            });
            if r.ts < p.first {
                p.first = r.ts;
            }
            if r.ts > p.last {
                p.last = r.ts;
            }
            p.n += 1;
            if err {
                p.err += 1;
            }
            p.bytes += r.size;
            if r.src < 64 {
                p.srcs |= 1u64 << r.src;
            }
            if is_scan_req(&lp, &r.ua) {
                p.scan += 1;
            }
            if r.status == 401 {
                p.f401 += 1;
            }
            if r.method == "POST" && lp.contains("wp-login.php") && r.status == 200 {
                p.wp += 1;
            }
            if (r.status == 200 || r.status == 206) && r.size > 0 && sensitive_kind(&lp).is_some() {
                p.sens += 1;
            }
            if p.ua.is_empty() || p.n <= 3 {
                p.ua = classify_client(&r.ua);
            }
        }

        // Benutzer & Geräte
        if r.user != "-" && (self.users.len() < 5000 || self.users.contains_key(&r.user)) {
            let u = self.users.entry(r.user.clone()).or_insert(UserAgg { n: 0, last: r.ts, clients: HashMap::new() });
            u.n += 1;
            if r.ts > u.last {
                u.last = r.ts;
            }
            *u.clients.entry(classify_client(&r.ua)).or_insert(0) += 1;
        }
    }
}

struct Session {
    stats: Stats,
    fo: Forensics,
    deep: Deep,
    acc: OffenderAcc,
    audit: Audit,
    names: Vec<String>,
    filter: Filter,
    #[allow(dead_code)]
    label: String,
    elapsed: f64,
    nfiles: usize,
    threat_lines: Vec<String>,
}

// ---- Angreifer-Profile ---------------------------------------------------------
fn atk_phases(p: &IpProfile) -> Vec<(&'static str, &'static str)> {
    let mut v = Vec::new();
    let err_share = if p.n > 0 { p.err as f64 / p.n as f64 } else { 0.0 };
    if p.scan >= 3 || (p.n >= 20 && err_share >= 0.8 && p.scan > 0) {
        v.push(("🔭", "Recon"));
    }
    if p.f401 >= 8 || p.wp >= 5 {
        v.push(("🔨", "Brute-Force"));
    }
    if p.sens > 0 {
        v.push(("💀", "Treffer"));
    }
    if p.n >= 2000 && err_share >= 0.5 {
        v.push(("🌊", "Flood"));
    }
    if p.last - p.first >= 2.0 * 86400.0 && (p.scan > 0 || p.f401 > 0) {
        v.push(("⏳", "Dauerhaft"));
    }
    v
}

fn atk_score(p: &IpProfile) -> u64 {
    let noisy = if p.n >= 20 && p.err as f64 / p.n as f64 >= 0.8 { p.err } else { 0 };
    let brute = if p.f401 >= 8 || p.wp >= 5 { 20 } else { 0 };
    p.scan * 3 + p.wp * 2 + p.f401 + noisy + p.sens * 10 + brute
}

fn src_list(mask: u64, names: &[String]) -> String {
    let mut v: Vec<String> = Vec::new();
    for i in 0..64usize {
        if mask & (1u64 << i) != 0 {
            v.push(names.get(i).map(|n| disp(n).to_string()).unwrap_or_else(|| format!("S{}", i + 1)));
        }
    }
    v.join(",")
}

fn view_attackers(s: &Session, width: usize) -> Vec<String> {
    let mut out = section("Angreifer-Profile", "🎯", width);
    let total_ips = s.deep.ips.len() as u64;
    let total_req: u64 = s.deep.ips.values().map(|p| p.n).sum();
    let mut atk: Vec<(&String, &IpProfile, u64)> = s
        .deep
        .ips
        .iter()
        .map(|(ip, p)| (ip, p, atk_score(p)))
        .filter(|(_, p, sc)| *sc > 0 || !atk_phases(p).is_empty())
        .collect();
    atk.sort_by(|a, b| b.2.cmp(&a.2).then(b.1.n.cmp(&a.1.n)).then(a.0.cmp(b.0)));
    let atk_req: u64 = atk.iter().map(|a| a.1.n).sum();
    let mut recon = 0u64;
    let mut brute = 0u64;
    let mut hit = 0u64;
    let mut flood = 0u64;
    for a in &atk {
        for (_, name) in atk_phases(a.1) {
            match name {
                "Recon" => recon += 1,
                "Brute-Force" => brute += 1,
                "Treffer" => hit += 1,
                "Flood" => flood += 1,
                _ => {}
            }
        }
    }
    out.push(format!(
        "  {}{}{} verdächtige IPs von {} ({:.1} %) verursachen {} von {} Requests ({:.1} %)",
        bold(), fmt_int(atk.len() as u64), rst(), fmt_int(total_ips),
        if total_ips > 0 { atk.len() as f64 / total_ips as f64 * 100.0 } else { 0.0 },
        fmt_int(atk_req), fmt_int(total_req),
        if total_req > 0 { atk_req as f64 / total_req as f64 * 100.0 } else { 0.0 }
    ));
    out.push(format!(
        "  Verkehr: {} echt  {}  {} verdächtig",
        fmt_int(total_req.saturating_sub(atk_req)),
        stacked_bar(&[(total_req.saturating_sub(atk_req), C_OK), (atk_req, C_BAD)], 40.min(width.saturating_sub(50))),
        fmt_int(atk_req)
    ));
    out.push(format!(
        "  Phasen:  🔭 Recon {}   🔨 Brute-Force {}   💀 Treffer auf sensible Pfade {}   🌊 Flood {}",
        fmt_int(recon), fmt_int(brute), fmt_int(hit), fmt_int(flood)
    ));
    out.push(String::new());
    if atk.is_empty() {
        out.push(format!("  {}✓ keine auffälligen IPs{}", fg(C_OK), rst()));
        return out;
    }
    let max_score = atk.first().map(|a| a.2).unwrap_or(1).max(1);
    let wide = width >= 118;
    out.push(format!(
        "  {}{:>2}  {:<39} {:<6} {:<14} {:>7}  {:<11} {:>8} {:>5} {:>7} {:>6}{}{}",
        fg(C_MUTED), "#", "IP", "Art", "Score", "", "Phasen", "Req", "Fehl", "Scans", "401",
        if wide { "  Zeitspanne                  Dienste" } else { "" },
        rst()
    ));
    for (i, (ip, p, sc)) in atk.iter().take(25).enumerate() {
        let ph: String = atk_phases(p).iter().map(|x| x.0).collect::<Vec<_>>().join("");
        let kind = if ip_kind_idx(ip) < 2 { "intern" } else { "extern" };
        let col = if *sc >= 200 { C_BAD } else if *sc >= 50 { C_WARN } else { C_ACCENT };
        let errp = if p.n > 0 { p.err as f64 / p.n as f64 * 100.0 } else { 0.0 };
        let mut line = format!(
            "  {:>2}  {}{} {}{:<6}{} {}{:<14}{} {:>7}  {} {:>8} {:>4.0}% {:>7} {:>6}",
            i + 1,
            fg(if kind == "extern" { 252 } else { C_MUTED }),
            pad_right(&cut(ip, 39), 39),
            fg(C_MUTED),
            kind,
            rst(),
            fg(col),
            bar(*sc, max_score, 14),
            rst(),
            fmt_int(*sc),
            pad_right(&ph, 11),
            fmt_int(p.n),
            errp,
            fmt_int(p.scan),
            fmt_int(p.f401)
        );
        if wide {
            line.push_str(&format!(
                "  {}{} → {}{}  {}",
                fg(C_MUTED),
                fmt_ts(p.first, false),
                fmt_ts(p.last, false),
                rst(),
                cut(&src_list(p.srcs, &s.names), width.saturating_sub(118))
            ));
        }
        out.push(line);
    }
    out.push(String::new());
    out.push(format!(
        "  {}Score = 3×Scan-Treffer + 2×WP-Login-Fehler + 401er + Fehler-Quote(≥80 %) + 10×Treffer auf sensible Pfade + 20 bei Brute-Force.{}",
        fg(C_MUTED), rst()
    ));
    out
}

// ---- Performance ----------------------------------------------------------------
fn hist_bars(h: &[u64; HN], width: usize) -> Vec<String> {
    let total: u64 = h.iter().sum();
    let mx = h.iter().copied().max().unwrap_or(0).max(1);
    let mut out = Vec::new();
    let w = width.saturating_sub(34).clamp(10, 60);
    for i in 0..HN {
        let share = if total > 0 { h[i] as f64 / total as f64 * 100.0 } else { 0.0 };
        let col = if i <= 6 { C_OK } else if i <= 9 { C_WARN } else { C_BAD };
        out.push(format!(
            "  {:<8} {}{}{}{} {:>9}  {:>5.1}%",
            hist_label(i),
            fg(col),
            bar(h[i], mx, w),
            rst(),
            " ".repeat(w.saturating_sub(bar(h[i], mx, w).chars().count())),
            fmt_int(h[i]),
            share
        ));
    }
    out
}

fn view_performance(s: &Session, width: usize) -> Vec<String> {
    let mut out = Vec::new();
    let d = &s.deep;
    let total_time: f64 = d.eps.values().map(|e| e.sum_dur).sum();

    out.extend(section("Wo bleibt die Serverzeit? (Endpunkte nach Gesamtdauer)", "⏱", width));
    let mut by_time: Vec<(&String, &EpAgg)> = d.eps.iter().filter(|(_, e)| e.sum_dur > 0.0).collect();
    by_time.sort_by(|a, b| b.1.sum_dur.partial_cmp(&a.1.sum_dur).unwrap_or(std::cmp::Ordering::Equal).then(a.0.cmp(b.0)));
    out.push(format!(
        "  {}{:<36} {:>9} {:>9} {:<16} {:>7} {:>7} {:>7} {:>6}{}",
        fg(C_MUTED), "Endpunkt", "Requests", "Σ Zeit", "Anteil", "p50", "p95", "p99", "Fehl", rst()
    ));
    for (k, e) in by_time.iter().take(12) {
        let share = if total_time > 0.0 { e.sum_dur / total_time } else { 0.0 };
        out.push(format!(
            "  {:<36} {:>9} {:>9} {}{:<16}{} {:>7} {:>7} {:>7} {:>5.1}%",
            cut(k, 36),
            fmt_int(e.n),
            fmt_ms(e.sum_dur),
            fg(C_ACCENT),
            format!("{} {:.0}%", bar((share * 1000.0) as u64, 1000, 10), share * 100.0),
            rst(),
            fmt_ms(hist_pct(&e.hist, 0.5)),
            fmt_ms(hist_pct(&e.hist, 0.95)),
            fmt_ms(hist_pct(&e.hist, 0.99)),
            if e.n > 0 { e.err as f64 / e.n as f64 * 100.0 } else { 0.0 }
        ));
    }

    out.extend(section("Langsamste Endpunkte (p95, mind. 30 Requests)", "🐢", width));
    let mut slow: Vec<(&String, &EpAgg, f64)> = d
        .eps
        .iter()
        .filter(|(_, e)| e.hist.iter().sum::<u64>() >= 30)
        .map(|(k, e)| (k, e, hist_pct(&e.hist, 0.95)))
        .collect();
    slow.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal).then(b.1.n.cmp(&a.1.n)).then(a.0.cmp(b.0)));
    if slow.is_empty() {
        out.push(format!("  {}keine ausreichenden Daten{}", fg(C_MUTED), rst()));
    }
    for (k, e, p95) in slow.iter().take(10) {
        let col = if *p95 >= 2.0 { C_BAD } else if *p95 >= 0.5 { C_WARN } else { C_OK };
        out.push(format!(
            "  {}{:<36}{} {:>9} Req   p95 {}{:>8}{}   p99 {:>8}",
            fg(252), cut(k, 36), rst(), fmt_int(e.n), fg(col), fmt_ms(*p95), rst(), fmt_ms(hist_pct(&e.hist, 0.99))
        ));
    }

    out.extend(section("Latenzverteilung (ohne Dauerverbindungen)", "📉", width));
    let tot: u64 = d.hist.iter().sum();
    out.push(format!(
        "  p50 {}   p95 {}   p99 {}   ({} gemessene Requests; Klassengrenzen, daher leicht pessimistisch)",
        fmt_ms(hist_pct(&d.hist, 0.5)), fmt_ms(hist_pct(&d.hist, 0.95)), fmt_ms(hist_pct(&d.hist, 0.99)), fmt_int(tot)
    ));
    out.extend(hist_bars(&d.hist, width));

    out.extend(section("Apdex je Dienst (zufrieden ≤ 0,5 s, tolerierbar ≤ 2 s)", "😊", width));
    for (i, h) in d.src_hist.iter().enumerate() {
        let n: u64 = h.iter().sum();
        if n == 0 {
            continue;
        }
        let sat: u64 = h[..=8].iter().sum();
        let tol: u64 = h[9] + h[10];
        let apdex = (sat as f64 + tol as f64 / 2.0) / n as f64;
        let col = if apdex >= 0.94 { C_OK } else if apdex >= 0.85 { C_WARN } else { C_BAD };
        let label = if apdex >= 0.94 { "ausgezeichnet" } else if apdex >= 0.85 { "gut" } else if apdex >= 0.7 { "mäßig" } else { "schlecht" };
        out.push(format!(
            "  {:<26} {}{:<22}{} {}{:.3}{}  {}  p95 {}",
            cut(disp(&s.names[i]), 26),
            fg(col),
            bar((apdex * 1000.0) as u64, 1000, 20),
            rst(),
            fg(col),
            apdex,
            rst(),
            label,
            fmt_ms(hist_pct(h, 0.95))
        ));
    }

    out.extend(section("Bandbreite: wer verbraucht den Traffic?", "📡", width));
    let total_bytes: u64 = d.src_bytes.iter().sum();
    out.push(format!("  Gesamt ausgeliefert: {}{}{}", bold(), fmt_bytes(total_bytes), rst()));
    let mut sb: Vec<(usize, u64)> = d.src_bytes.iter().copied().enumerate().filter(|x| x.1 > 0).collect();
    sb.sort_by(|a, b| b.1.cmp(&a.1));
    let mxb = sb.first().map(|x| x.1).unwrap_or(1).max(1);
    out.push(format!("  {}nach Dienst{}", fg(C_MUTED), rst()));
    for (i, b) in sb.iter().take(8) {
        out.push(format!(
            "    {:<26} {}{:<24}{} {:>10}  {:>5.1}%",
            cut(disp(&s.names[*i]), 26), fg(C_PURPLE), bar(*b, mxb, 24), rst(), fmt_bytes(*b),
            *b as f64 / total_bytes.max(1) as f64 * 100.0
        ));
    }
    let mut eb: Vec<(&String, &EpAgg)> = d.eps.iter().filter(|(_, e)| e.bytes > 0).collect();
    eb.sort_by(|a, b| b.1.bytes.cmp(&a.1.bytes).then(a.0.cmp(b.0)));
    let mxe = eb.first().map(|x| x.1.bytes).unwrap_or(1).max(1);
    out.push(format!("  {}nach Endpunkt{}", fg(C_MUTED), rst()));
    for (k, e) in eb.iter().take(8) {
        out.push(format!(
            "    {:<36} {}{:<24}{} {:>10}  {:>9} Req",
            cut(k, 36), fg(C_PURPLE), bar(e.bytes, mxe, 24), rst(), fmt_bytes(e.bytes), fmt_int(e.n)
        ));
    }
    let mut ib: Vec<(&String, &IpProfile)> = d.ips.iter().filter(|(_, p)| p.bytes > 0).collect();
    ib.sort_by(|a, b| b.1.bytes.cmp(&a.1.bytes).then(a.0.cmp(b.0)));
    let mxi = ib.first().map(|x| x.1.bytes).unwrap_or(1).max(1);
    out.push(format!("  {}nach Client-IP{}", fg(C_MUTED), rst()));
    for (ip, p) in ib.iter().take(8) {
        out.push(format!(
            "    {:<39} {}{:<24}{} {:>10}  {}",
            cut(ip, 39), fg(C_PURPLE), bar(p.bytes, mxi, 24), rst(), fmt_bytes(p.bytes),
            if ip_kind_idx(ip) < 2 { "intern" } else { "extern" }
        ));
    }
    out
}

// ---- Dienste über die Zeit ---------------------------------------------------------
fn view_services_trend(s: &Session, width: usize) -> Vec<String> {
    let mut out = section("Dienste über die Zeit (Requests je Zeitabschnitt)", "🧩", width);
    let d = &s.deep;
    let (first, last) = match (s.stats.first, s.stats.last) {
        (Some(a), Some(b)) => (a, b),
        _ => return out,
    };
    let h0 = (first.floor() as i64).div_euclid(3600);
    let h1 = (last.floor() as i64).div_euclid(3600);
    let span = (h1 - h0 + 1).max(1) as usize;
    let cols = span.min(width.saturating_sub(70).clamp(16, 64));
    let mut rows: Vec<(usize, Vec<u64>, u64, u64)> = Vec::new();
    for sid in 0..s.names.len() {
        let mut b = vec![0u64; cols];
        let mut n = 0u64;
        let mut e = 0u64;
        for ((src, hour), (c, er)) in &d.src_hours {
            if *src as usize != sid {
                continue;
            }
            let i = (((*hour - h0).max(0) as usize) * cols / span).min(cols - 1);
            b[i] += c;
            n += c;
            e += er;
        }
        if n > 0 {
            rows.push((sid, b, n, e));
        }
    }
    rows.sort_by(|a, b| b.2.cmp(&a.2));
    out.push(format!(
        "  {}{} bis {} UTC · je Zeichen ≈ {}{}",
        fg(C_MUTED),
        fmt_ts(first, false),
        fmt_ts(last, false),
        if span / cols >= 24 { format!("{:.1} Tage", span as f64 / cols as f64 / 24.0) } else { format!("{:.1} Std.", span as f64 / cols as f64) },
        rst()
    ));
    for (sid, b, n, e) in rows.iter().take(30) {
        let third = (cols / 3).max(1);
        let early: u64 = b[..third].iter().sum();
        let late: u64 = b[cols - third..].iter().sum();
        let (arrow, col) = if early == 0 && late > 0 {
            ("↗ neu", C_WARN)
        } else if late as f64 > early as f64 * 1.25 {
            ("↗", C_WARN)
        } else if (late as f64) < early as f64 * 0.75 {
            ("↘", C_INFO)
        } else {
            ("→", C_MUTED)
        };
        out.push(format!(
            "  {:<24} {}{}{} {:>9} {:>5.1}% Fehler {}{}{}",
            cut(disp(&s.names[*sid]), 24),
            fg(C_ACCENT),
            spark(b),
            rst(),
            fmt_int(*n),
            *e as f64 / *n as f64 * 100.0,
            fg(col),
            arrow,
            rst()
        ));
    }
    out
}

// ---- Benutzer & Geräte -------------------------------------------------------------
fn view_users(s: &Session, width: usize) -> Vec<String> {
    let mut out = section("Benutzer & ihre Geräte", "👤", width);
    let mut us: Vec<(&String, &UserAgg)> = s.deep.users.iter().collect();
    us.sort_by(|a, b| b.1.n.cmp(&a.1.n).then(a.0.cmp(b.0)));
    if us.is_empty() {
        out.push(format!("  {}keine authentifizierten Zugriffe im Zeitraum{}", fg(C_MUTED), rst()));
        return out;
    }
    let mx = us.first().map(|u| u.1.n).unwrap_or(1).max(1);
    out.push(format!("  {}{:<22} {:<20} {:>9}  {:<18} Geräte{}", fg(C_MUTED), "Benutzer", "Aktivität", "Requests", "zuletzt (UTC)", rst()));
    for (name, u) in us.iter().take(20) {
        let mut cl: Vec<(&&str, &u64)> = u.clients.iter().collect();
        cl.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let devs: Vec<String> = cl
            .iter()
            .take(3)
            .map(|(k, v)| format!("{} {:.0}%", k, **v as f64 / u.n.max(1) as f64 * 100.0))
            .collect();
        out.push(format!(
            "  {:<22} {}{:<20}{} {:>9}  {:<18} {}",
            cut(name, 22), fg(C_INFO), bar(u.n, mx, 18), rst(), fmt_int(u.n), fmt_ts(u.last, false),
            cut(&devs.join(" · "), width.saturating_sub(80))
        ));
    }
    out
}

// ---- Vergleich -----------------------------------------------------------------------
fn delta_cell(new: f64, old: f64, higher_is_bad: Option<bool>) -> String {
    let diff = new - old;
    let rel = if old.abs() > f64::EPSILON { diff / old * 100.0 } else if new.abs() > f64::EPSILON { 100.0 } else { 0.0 };
    let (arrow, col) = if rel.abs() < 1.0 {
        ("•", C_MUTED)
    } else if diff > 0.0 {
        ("▲", match higher_is_bad { Some(true) => C_BAD, Some(false) => C_OK, None => C_INFO })
    } else {
        ("▼", match higher_is_bad { Some(true) => C_OK, Some(false) => C_BAD, None => C_INFO })
    };
    format!("{}{} {:+.1} %{}", fg(col), arrow, rel, rst())
}

fn view_compare(cur: &Session, prev: &Session, label_cur: &str, label_prev: &str, width: usize) -> Vec<String> {
    let mut out = section(&format!("Vergleich: {} gegen {}", label_cur, label_prev), "⚖", width);
    let (a, b) = (&cur.stats, &prev.stats);
    let err = |s: &Stats| if s.n > 0 { (s.classes[4] + s.classes[5]) as f64 / s.n as f64 * 100.0 } else { 0.0 };
    let fa = cur.fo.findings(a);
    let fb = prev.fo.findings(b);
    out.push(format!("  {}{:<26} {:>16} {:>16}   Veränderung{}", fg(C_MUTED), "Kennzahl", "vorher", "jetzt", rst()));
    let rows: Vec<(&str, String, String, String)> = vec![
        ("Requests", fmt_int(b.n), fmt_int(a.n), delta_cell(a.n as f64, b.n as f64, None)),
        ("Verschiedene IPs", fmt_int(b.ips.len() as u64), fmt_int(a.ips.len() as u64), delta_cell(a.ips.len() as f64, b.ips.len() as f64, None)),
        ("Daten ausgeliefert", fmt_bytes(b.bytes_out), fmt_bytes(a.bytes_out), delta_cell(a.bytes_out as f64, b.bytes_out as f64, None)),
        ("Fehlerquote 4xx/5xx", format!("{:.2} %", err(b)), format!("{:.2} %", err(a)), delta_cell(err(a), err(b), Some(true))),
        ("Serverfehler (5xx)", fmt_int(b.classes[5]), fmt_int(a.classes[5]), delta_cell(a.classes[5] as f64, b.classes[5] as f64, Some(true))),
        ("Scan-Requests", fmt_int(b.scan_total), fmt_int(a.scan_total), delta_cell(a.scan_total as f64, b.scan_total as f64, Some(true))),
        ("Scanner-IPs", fmt_int(b.scan.len() as u64), fmt_int(a.scan.len() as u64), delta_cell(a.scan.len() as f64, b.scan.len() as f64, Some(true))),
        ("Latenz p95", fmt_ms(hist_pct(&prev.deep.hist, 0.95)), fmt_ms(hist_pct(&cur.deep.hist, 0.95)), delta_cell(hist_pct(&cur.deep.hist, 0.95), hist_pct(&prev.deep.hist, 0.95), Some(true))),
        ("Sensible Pfade mit 2xx", fmt_int(fb.exposed.len() as u64), fmt_int(fa.exposed.len() as u64), delta_cell(fa.exposed.len() as f64, fb.exposed.len() as f64, Some(true))),
        ("Login nach Fehlserie", fmt_int(fb.breakins.len() as u64), fmt_int(fa.breakins.len() as u64), delta_cell(fa.breakins.len() as f64, fb.breakins.len() as f64, Some(true))),
    ];
    for (k, o, n, d) in rows {
        out.push(format!("  {:<26} {:>16} {:>16}   {}", k, o, n, d));
    }

    out.extend(section("Statusklassen", "🚦", width));
    for (i, name, col) in [(2usize, "2xx", C_OK), (3, "3xx", C_INFO), (4, "4xx", C_WARN), (5, "5xx", C_BAD)] {
        let pa = if a.n > 0 { a.classes[i] as f64 / a.n as f64 * 100.0 } else { 0.0 };
        let pb = if b.n > 0 { b.classes[i] as f64 / b.n as f64 * 100.0 } else { 0.0 };
        out.push(format!(
            "  {}{}{}  vorher {}{:<22}{} {:>6.2}%   jetzt {}{:<22}{} {:>6.2}%",
            fg(col), name, rst(), fg(col), bar((pb * 100.0) as u64, 10000, 20), rst(), pb, fg(col), bar((pa * 100.0) as u64, 10000, 20), rst(), pa
        ));
    }

    out.extend(section("Dienste", "🧩", width));
    let mut sv: Vec<(usize, u64, u64)> = (0..cur.names.len().min(prev.names.len()))
        .map(|i| (i, prev.stats.srcs[i].n, cur.stats.srcs[i].n))
        .filter(|x| x.1 + x.2 > 0)
        .collect();
    sv.sort_by(|x, y| (y.1 + y.2).cmp(&(x.1 + x.2)));
    for (i, o, n) in sv.iter().take(15) {
        out.push(format!("  {:<26} {:>12} → {:>12}   {}", cut(disp(&cur.names[*i]), 26), fmt_int(*o), fmt_int(*n), delta_cell(*n as f64, *o as f64, None)));
    }

    out.extend(section("Endpunkte: größte Veränderungen", "🧭", width));
    let mut mv: Vec<(&String, i64, u64, u64)> = Vec::new();
    for (k, e) in &cur.deep.eps {
        let o = prev.deep.eps.get(k).map(|x| x.n).unwrap_or(0);
        mv.push((k, e.n as i64 - o as i64, o, e.n));
    }
    for (k, e) in &prev.deep.eps {
        if !cur.deep.eps.contains_key(k) {
            mv.push((k, -(e.n as i64), e.n, 0));
        }
    }
    mv.retain(|m| m.2.max(m.3) >= 20);
    mv.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(y.0)));
    out.push(format!("  {}stärkster Anstieg{}", fg(C_MUTED), rst()));
    for (k, d, o, n) in mv.iter().take(6).filter(|m| m.1 > 0) {
        out.push(format!("    {}▲{} {:<38} {:>9} → {:>9}  ({:+})", fg(C_WARN), rst(), cut(k, 38), fmt_int(*o), fmt_int(*n), d));
    }
    out.push(format!("  {}stärkster Rückgang{}", fg(C_MUTED), rst()));
    for (k, d, o, n) in mv.iter().rev().take(6).filter(|m| m.1 < 0) {
        out.push(format!("    {}▼{} {:<38} {:>9} → {:>9}  ({:+})", fg(C_INFO), rst(), cut(k, 38), fmt_int(*o), fmt_int(*n), d));
    }

    out.extend(section("Neue und verschwundene IPs", "🌐", width));
    let mut newips: Vec<(&String, &IpProfile)> = cur.deep.ips.iter().filter(|(ip, _)| !prev.deep.ips.contains_key(*ip)).collect();
    newips.sort_by(|x, y| atk_score(y.1).cmp(&atk_score(x.1)).then(y.1.n.cmp(&x.1.n)).then(x.0.cmp(y.0)));
    let gone = prev.deep.ips.keys().filter(|ip| !cur.deep.ips.contains_key(*ip)).count();
    let new_sus = newips.iter().filter(|(_, p)| atk_score(p) > 0).count();
    out.push(format!(
        "  {} neue IPs (davon {} verdächtig) · {} IPs aus dem Vorzeitraum tauchen nicht mehr auf",
        fmt_int(newips.len() as u64), fmt_int(new_sus as u64), fmt_int(gone as u64)
    ));
    for (ip, p) in newips.iter().take(8) {
        let ph: String = atk_phases(p).iter().map(|x| x.0).collect::<Vec<_>>().join("");
        out.push(format!(
            "    {:<39} {:>8} Req  Score {:>5}  {}  {}",
            cut(ip, 39), fmt_int(p.n), fmt_int(atk_score(p)), pad_right(&ph, 8),
            if ip_kind_idx(ip) < 2 { "intern" } else { "extern" }
        ));
    }
    out
}

// ===========================================================================
// Cockpit: Startbildschirm, Auswahl-Assistent, Laden, Tabs, Vergleich
// ===========================================================================
struct Scope {
    app: AppSel,
    app_label: String,
    since: Option<f64>,
    since_label: String,
    no_rclone: bool,
    no_207: bool,
    archives: bool,
}

fn default_cfg() -> RunCfg {
    RunCfg {
        mode: 3,
        filter: Filter::new(),
        archives: true,
        limit: 200,
        width: 100,
        dirs: default_dirs(),
        access_only: access_only_default(),
        app: AppSel::All,
        export_csv: None,
        export_json: None,
        html: None,
        threat_db: std::env::var("CADDY_THREAT_DB").ok().filter(|v| !v.is_empty()),
        blocklist: None,
        blocklist_min_score: 10,
        watchdog_threshold: 5,
        watchdog_window: 60.0,
    }
}

fn scope_cfg(sc: &Scope, width: usize) -> RunCfg {
    let mut c = default_cfg();
    c.filter.no_rclone = sc.no_rclone;
    c.filter.no_207 = sc.no_207;
    c.filter.since = sc.since;
    c.filter.since_label = sc.since_label.clone();
    c.archives = sc.archives;
    c.app = sc.app.clone();
    c.width = width;
    c
}

fn group_stats(groups: &[Group]) -> (usize, usize, u64, f64) {
    let mut apps: Vec<&String> = Vec::new();
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut newest = 0.0f64;
    for g in groups {
        if !apps.contains(&&g.app) {
            apps.push(&g.app);
        }
        for p in g.arc.iter().chain(g.cur.iter()) {
            files += 1;
            if let Ok(m) = p.metadata() {
                bytes += m.len();
                if let Ok(t) = m.modified() {
                    if let Ok(d) = t.duration_since(UNIX_EPOCH) {
                        newest = newest.max(d.as_secs_f64());
                    }
                }
            }
        }
    }
    (apps.len(), files, bytes, newest)
}

fn ago(secs: f64) -> String {
    let s = secs.max(0.0) as u64;
    if s < 90 {
        format!("{} s", s)
    } else if s < 5400 {
        format!("{} min", s / 60)
    } else if s < 172800 {
        format!("{} Std.", s / 3600)
    } else {
        format!("{} Tagen", s / 86400)
    }
}

const TIPS: [&str; 7] = [
    "Im Cockpit wechselst du mit ←/→ zwischen den Tabs und scrollst mit ↑/↓.",
    "Mit  e  speicherst du den aktuellen Stand als HTML-Report mit Grafiken.",
    "Der Vergleich zeigt sofort, was sich gegenüber gestern oder letzter Woche geändert hat.",
    "Das Security-Center bewertet jede IP: Recon, Brute-Force, Treffer, Flood.",
    "Der Live-Modus kann bei Angriffen einen Alarm ausgeben (--watchdog).",
    "Der Selbsttest prüft Decoder und Parser gegen deine echten Logs, anonym.",
    "Mit  ?  blendest du in jeder Ansicht die Tastenkürzel ein.",
];

/// Startbildschirm mit animiertem Logo. Rückgabe: Index oder None (beenden).
fn home_screen(term: &mut Term, groups: &[Group], items: &[Item], start: usize) -> Option<usize> {
    let mut sel = start;
    let mut tick = 0usize;
    let (nsrc, nfiles, bytes, newest) = group_stats(groups);
    loop {
        term.resize();
        let w = term.cols;
        let mut l: Vec<String> = Vec::new();
        l.push(String::new());
        for row in logo_lines(tick / 2) {
            l.push(center(&row, w));
        }
        l.push(center(&format!("{}L O G · A N A L Y S E · C O C K P I T   v{}{}", fg(C_MUTED), VERSION, rst()), w));
        l.push(String::new());
        let info = format!(
            "{}📂 {} Quellen · {} Dateien · {}    🕒 neuester Eintrag vor {}{}",
            fg(252), nsrc, nfiles, fmt_bytes(bytes), ago(now() - newest), rst()
        );
        l.push(center(&info, w));
        l.push(String::new());
        let avail = term.rows.saturating_sub(l.len() + 4);
        let visible = (avail / 2).max(1).min(items.len());
        let first = if sel >= visible { sel + 1 - visible } else { 0 };
        let box_w = 100.min(w.saturating_sub(4));
        let lpad = " ".repeat(w.saturating_sub(box_w) / 2);
        for (i, it) in items.iter().enumerate().skip(first).take(visible) {
            let on = i == sel;
            let num = if i < 9 { format!("{}", i + 1) } else { " ".to_string() };
            let head = format!(" {} {}  {}", num, it.icon, it.label);
            if on {
                l.push(format!("{}{}▌{}{}{}", lpad, fg(C_ACCENT), bg(24), bold(), pad_right(&format!("{}{}", fg(255), head), box_w)));
                l.push(format!("{}{}▌{}{}", lpad, fg(C_ACCENT), bg(24), pad_right(&format!("{}     {}", fg(117), it.desc), box_w)));
            } else {
                l.push(format!("{} {}{}", lpad, fg(252), pad_right(&head, box_w)));
                l.push(format!("{} {}{}", lpad, fg(C_MUTED), pad_right(&format!("     {}", it.desc), box_w)));
            }
            l.push(rst().to_string());
        }
        // Tipp
        while l.len() + 3 < term.rows {
            l.push(String::new());
        }
        let tip = TIPS[(tick / 60) % TIPS.len()];
        l.push(center(&format!("{}💡 {}{}", fg(C_MUTED), tip, rst()), w));
        l.push(String::new());
        l.push(center(&format!("{}{}{}{}", hint("↑↓", "wählen"), hint("Enter", "öffnen"), hint("1-9", "Direktwahl"), hint("q", "beenden")), w));
        term.draw(&l);
        tick += 1;
        match term.read_key() {
            Key::Up | Key::Char('k') => sel = if sel == 0 { items.len() - 1 } else { sel - 1 },
            Key::Down | Key::Char('j') => sel = (sel + 1) % items.len(),
            Key::Home => sel = 0,
            Key::End => sel = items.len() - 1,
            Key::Enter => return Some(sel),
            Key::Esc | Key::Char('q') | Key::Quit => return None,
            Key::Char(c) if c.is_ascii_digit() && c != '0' => {
                let n = c as usize - '1' as usize;
                if n < items.len() {
                    return Some(n);
                }
            }
            _ => {}
        }
    }
}

fn app_names(groups: &[Group]) -> Vec<String> {
    let mut apps: Vec<String> = Vec::new();
    for g in groups {
        if !apps.contains(&g.app) {
            apps.push(g.app.clone());
        }
    }
    apps.sort();
    apps
}

/// Dienst + Optionen wählen (Zeitraum wird vom Aufrufer vorgegeben).
fn pick_service_options(term: &mut Term, groups: &[Group], title: &str) -> Option<(AppSel, String, bool, bool, bool)> {
    let apps = app_names(groups);
    let mut items: Vec<Item> = vec![item("🌍", "Alle Dienste", "alle Logs beider Ordner zusammen (empfohlen)")];
    for a in &apps {
        let mut files = 0usize;
        let mut bytes = 0u64;
        for g in groups.iter().filter(|g| &g.app == a) {
            for p in g.arc.iter().chain(g.cur.iter()) {
                files += 1;
                bytes += p.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
        items.push(item("🧩", disp(a), &format!("{} Dateien · {}", files, fmt_bytes(bytes))));
    }
    let c = chooser(term, title, "Welchen Dienst möchtest du auswerten?", &items, 0)?;
    let (app, label) = if c == 0 { (AppSel::All, "Alle Dienste".to_string()) } else { (AppSel::Exact(apps[c - 1].clone()), disp(&apps[c - 1]).to_string()) };
    let opts = checklist(
        term,
        "Optionen",
        "Was soll in die Auswertung einfließen?",
        &[
            ("rclone-Spam ausblenden".to_string(), "Sync-Rauschen von rclone-Clients herausfiltern".to_string()),
            ("207 Multi-Status ausblenden".to_string(), "WebDAV-Erfolgsmeldungen (sehr häufig) ausblenden".to_string()),
            ("Archive (.log.gz) einbeziehen".to_string(), "ältere, rotierte Logs mitlesen".to_string()),
        ],
        &[true, true, true],
    )?;
    Some((app, label, opts[0], opts[1], opts[2]))
}

fn pick_scope(term: &mut Term, groups: &[Group], title: &str) -> Option<Scope> {
    let items = vec![
        item("⏱", "Letzte Stunde", "für akute Fragen: was passiert gerade?"),
        item("📅", "Letzte 24 Stunden", "der letzte Tag"),
        item("🗓", "Letzte 7 Tage", "guter Standard für Trends"),
        item("📆", "Letzte 30 Tage", "ein Monat"),
        item("♾", "Alles", "komplette Historie inkl. Archive (dauert länger)"),
    ];
    let c = chooser(term, title, "Welchen Zeitraum möchtest du auswerten?", &items, 2)?;
    let (since, label) = match c {
        0 => (Some(now() - 3600.0), "letzte Stunde"),
        1 => (Some(now() - 86400.0), "letzte 24 Std."),
        2 => (Some(now() - 7.0 * 86400.0), "letzte 7 Tage"),
        3 => (Some(now() - 30.0 * 86400.0), "letzte 30 Tage"),
        _ => (None, "gesamte Historie"),
    };
    let (app, app_label, no_rclone, no_207, archives) = pick_service_options(term, groups, title)?;
    Some(Scope { app, app_label, since, since_label: label.to_string(), no_rclone, no_207, archives })
}

/// Lädt eine oder mehrere Zeitscheiben in einem Durchlauf (k-Wege-Merge wie im Dashboard).
fn load_sessions(term: &mut Term, cfg: &RunCfg, sel: &Selection, ranges: &[(f64, f64)], labels: &[String]) -> Vec<Session> {
    let mut filter = cfg.filter.clone();
    let min_since = ranges.iter().map(|r| r.0).fold(f64::MAX, f64::min);
    filter.since = if min_since > 0.0 && min_since < f64::MAX { Some(min_since) } else { None };
    let nfiles: usize = sel.jobs.iter().map(|(_, f)| f.len()).sum();
    let mut streams: Vec<Stream> = Vec::new();
    for (src, files) in &sel.jobs {
        let (tx, rx) = mpsc::channel::<Msg>();
        spawn_worker(tx, *src, files.clone(), filter.clone(), cfg.access_only, true);
        streams.push(Stream { rx, pending: None, done: false, audit: None });
    }
    let nsrc = sel.names.len();
    let mut sessions: Vec<Session> = ranges
        .iter()
        .enumerate()
        .map(|(i, _)| Session {
            stats: Stats::new(nsrc),
            fo: Forensics::new(nsrc),
            deep: Deep::new(nsrc),
            acc: OffenderAcc::new(0.0),
            audit: Audit::default(),
            names: sel.names.clone(),
            filter: filter.clone(),
            label: labels.get(i).cloned().unwrap_or_default(),
            elapsed: 0.0,
            nfiles,
            threat_lines: Vec::new(),
        })
        .collect();
    let last_idx = sessions.len() - 1;
    let tdb = cfg.threat_db.as_ref().map(|p| ThreatDb::load(p));
    sessions[last_idx].acc = OffenderAcc::new(tdb.as_ref().map_or(0.0, |d| d.watermark));
    let t0 = Instant::now();
    let mut last_draw = Instant::now();
    let mut count = 0u64;
    let mut tick = 0usize;
    loop {
        let mut best: Option<usize> = None;
        for i in 0..streams.len() {
            if !streams[i].done && streams[i].pending.is_none() {
                streams[i].fill();
            }
            if let Some(p) = streams[i].pending.as_ref() {
                let better = match best {
                    None => true,
                    Some(b) => p.ts < streams[b].pending.as_ref().map(|r| r.ts).unwrap_or(f64::MAX),
                };
                if better {
                    best = Some(i);
                }
            }
        }
        let bi = match best {
            Some(b) => b,
            None => break,
        };
        let rec = streams[bi].pending.take().unwrap();
        let si = match ranges.iter().position(|(a, b)| rec.ts >= *a && rec.ts < *b) {
            Some(i) => i,
            None => continue,
        };
        let s = &mut sessions[si];
        if rec.hidden {
            s.fo.add(&rec);
            continue;
        }
        count += 1;
        s.stats.add(&rec);
        s.fo.add(&rec);
        s.deep.add(&rec);
        if si == last_idx && (tdb.is_some() || cfg.blocklist.is_some()) {
            s.acc.add(&rec);
        }
        if count % 4096 == 0 && last_draw.elapsed().as_millis() >= 90 {
            last_draw = Instant::now();
            tick += 1;
            draw_loading(term, count, t0.elapsed().as_secs_f64(), nfiles, &labels.join("  ·  "), tick);
            // Abbruch mit q/Esc
            match term.read_key() {
                Key::Esc | Key::Char('q') | Key::Quit => {
                    // Rest verwerfen: Worker beenden sich, wenn der Empfänger verschwindet
                    break;
                }
                _ => {}
            }
        }
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let mut audit = Audit::default();
    for st in streams.into_iter() {
        if let Some(a) = st.audit {
            audit.merge(a);
        }
    }
    sessions[last_idx].audit = audit;
    for s in sessions.iter_mut() {
        s.elapsed = elapsed;
    }
    // Bedrohungs-Gedächtnis nur für den aktuellen Zeitraum
    if tdb.is_some() || cfg.blocklist.is_some() {
        let mut c2 = default_cfg();
        c2.threat_db = cfg.threat_db.clone();
        c2.blocklist = cfg.blocklist.clone();
        c2.blocklist_min_score = cfg.blocklist_min_score;
        let acc = std::mem::replace(&mut sessions[last_idx].acc, OffenderAcc::new(0.0));
        let lines = apply_threat_tracking(&c2, &acc, tdb);
        sessions[last_idx].threat_lines = lines;
        sessions[last_idx].acc = acc;
    }
    sessions
}

fn draw_loading(term: &mut Term, count: u64, secs: f64, nfiles: usize, label: &str, tick: usize) {
    term.resize();
    let w = term.cols;
    let mut l: Vec<String> = Vec::new();
    for _ in 0..(term.rows.saturating_sub(12) / 2) {
        l.push(String::new());
    }
    for row in logo_lines(tick) {
        l.push(center(&row, w));
    }
    l.push(String::new());
    l.push(center(&format!("{}{}  Logs werden gelesen und ausgewertet …{}", fg(C_ACCENT), spinner(tick), rst()), w));
    l.push(String::new());
    let bw = 50.min(w.saturating_sub(10));
    let pos = tick % (bw * 2).max(1);
    let mut b = String::new();
    for i in 0..bw {
        let d = (i as isize - if pos < bw { pos } else { bw * 2 - pos } as isize).unsigned_abs();
        let c = if d < 3 { 51 } else if d < 6 { 39 } else if d < 10 { 33 } else { 238 };
        b.push_str(&format!("{}━", fg(c)));
    }
    l.push(center(&format!("{}{}", b, rst()), w));
    l.push(String::new());
    let rate = if secs > 0.0 { count as f64 / secs } else { 0.0 };
    l.push(center(
        &format!("{}{}{} Requests · {} Dateien · {:.1} s · {} Zeilen/s{}", bold(), fmt_int(count), rst().to_string() + &fg(C_MUTED), nfiles, secs, fmt_int(rate as u64), rst()),
        w,
    ));
    l.push(center(&format!("{}{}{}", fg(C_MUTED), label, rst()), w));
    l.push(String::new());
    l.push(center(&format!("{}", hint("q", "abbrechen")), w));
    term.draw(&l);
}

// ---- Tabs bauen ---------------------------------------------------------------------
fn split_sections(lines: &[String]) -> Vec<(String, Vec<String>)> {
    let mut res: Vec<(String, Vec<String>)> = vec![(String::new(), Vec::new())];
    let mut i = 0usize;
    while i < lines.len() {
        if lines[i].is_empty()
            && i + 2 < lines.len()
            && strip_ansi(&lines[i + 2]).starts_with('─')
            && !strip_ansi(&lines[i + 1]).trim().is_empty()
        {
            res.push((strip_ansi(&lines[i + 1]).trim().to_string(), Vec::new()));
        }
        if let Some(last) = res.last_mut() {
            last.1.push(lines[i].clone());
        }
        i += 1;
    }
    res
}

fn build_tabs(s: &Session, cmp: Option<(&Session, &str, &str)>, width: usize) -> Vec<Tab> {
    let ctx = RenderCtx {
        srcs: &s.names,
        filter: &s.filter,
        width,
        nfiles: s.nfiles,
        elapsed: s.elapsed,
        read_lines: s.audit.lines,
        audit: &s.audit,
    };
    let rendered = render(&s.stats, &ctx);
    let secs = split_sections(&rendered);
    let mut used = vec![false; secs.len()];
    let mut take = |keys: &[&str]| -> Vec<String> {
        let mut out = Vec::new();
        for (i, (title, lines)) in secs.iter().enumerate() {
            if i == 0 {
                continue;
            }
            if keys.iter().any(|k| title.contains(k)) {
                used[i] = true;
                out.extend(lines.iter().cloned());
            }
        }
        out
    };
    let findings = s.fo.findings(&s.stats);

    let mut overview = secs[0].1.clone();
    overview.extend(take(&["Kennzahlen", "Auffälligkeiten"]));
    overview.extend(take(&["Dienste im Vergleich"]));

    let mut timeline = take(&["Verlauf über die Zeit", "Wochen-Heatmap"]);
    timeline.extend(view_services_trend(s, width));

    let mut security = take(&["Sicherheit"]);
    security.extend(section("Forensik: Einbruchs-Indikatoren & Anomalien", "🔎", width));
    security.extend(fo_console(&findings, &s.names));
    security.extend(view_attackers(s, width));
    if !s.threat_lines.is_empty() {
        security.extend(section("Bedrohungs-Gedächtnis & Blockliste", "🛡️", width));
        security.extend(s.threat_lines.iter().cloned());
    }

    let mut clients = take(&["Clients / Geräte"]);
    clients.extend(view_users(s, width));

    let mut data = take(&["Lesebilanz"]);

    let mut traffic = take(&["Statuscodes", "Top IP", "Top Endpunkte", "Top Pfade", "Top Fehler", "Dauerverbindungen", "Größte einzelne"]);
    // alles, was oben nicht untergebracht wurde, landet im Tab "Daten"
    for (i, (_, lines)) in secs.iter().enumerate() {
        if i > 0 && !used[i] {
            data.extend(lines.iter().cloned());
        }
    }
    if traffic.is_empty() {
        traffic.push(String::new());
    }

    let mut tabs: Vec<Tab> = Vec::new();
    if let Some((prev, lc, lp)) = cmp {
        tabs.push(Tab { title: "Vergleich".to_string(), icon: "⚖", lines: view_compare(s, prev, lc, lp, width) });
    }
    tabs.push(Tab { title: "Übersicht".to_string(), icon: "📊", lines: overview });
    tabs.push(Tab { title: "Verlauf".to_string(), icon: "📈", lines: timeline });
    tabs.push(Tab { title: "Sicherheit".to_string(), icon: "🛡", lines: security });
    tabs.push(Tab { title: "Traffic".to_string(), icon: "🚦", lines: traffic });
    tabs.push(Tab { title: "Performance".to_string(), icon: "⚡", lines: view_performance(s, width) });
    tabs.push(Tab { title: "Clients".to_string(), icon: "📱", lines: clients });
    tabs.push(Tab { title: "Daten".to_string(), icon: "🧾", lines: data });
    tabs
}

fn export_html_from(s: &Session) -> String {
    let stamp = fmt_ts(now(), false).replace(' ', "_").replace(':', "-");
    let path = format!("caddy-report-{}.html", stamp);
    if s.stats.n == 0 {
        return "Kein Report: keine passenden Zeilen.".to_string();
    }
    let findings = s.fo.findings(&s.stats);
    match write_html_report(&path, &s.stats, &s.names, &describe_filters(&s.filter), &findings, s.elapsed, s.audit.lines) {
        Ok(()) => format!("🌐 HTML-Report gespeichert: {}", path),
        Err(e) => format!("Report konnte nicht geschrieben werden: {}", e),
    }
}

/// Lädt + zeigt das Cockpit. Rückgabe: true = zurück zum Menü, false = Programm beenden.
fn cockpit_session(term: &mut Term, groups: &[Group], start_tab_name: &str, compare: bool) -> bool {
    loop {
        // Zeitraum / Vergleichsperiode wählen
        let (scope, ranges, labels, lc, lp) = if compare {
            let items = vec![
                item("📅", "Letzte 24 Stunden gegen die 24 Stunden davor", "schneller Tagesvergleich"),
                item("🗓", "Letzte 7 Tage gegen die Vorwoche", "Wochentrend (empfohlen)"),
                item("📆", "Letzte 30 Tage gegen den Vormonat", "Monatstrend"),
                item("☀", "Heute (UTC) gegen gestern", "heute ist noch unvollständig"),
                item("⏱", "Letzte Stunde gegen die Stunde davor", "akute Veränderung"),
            ];
            let c = match chooser(term, "Vergleich", "Welche beiden Zeiträume sollen verglichen werden?", &items, 1) {
                Some(c) => c,
                None => return true,
            };
            let t = now();
            let (cur, prev, lc, lp): ((f64, f64), (f64, f64), &str, &str) = match c {
                0 => ((t - 86400.0, f64::MAX), (t - 2.0 * 86400.0, t - 86400.0), "letzte 24 Std.", "24 Std. davor"),
                1 => ((t - 7.0 * 86400.0, f64::MAX), (t - 14.0 * 86400.0, t - 7.0 * 86400.0), "letzte 7 Tage", "Vorwoche"),
                2 => ((t - 30.0 * 86400.0, f64::MAX), (t - 60.0 * 86400.0, t - 30.0 * 86400.0), "letzte 30 Tage", "Vormonat"),
                3 => {
                    let d0 = (t / 86400.0).floor() * 86400.0;
                    ((d0, f64::MAX), (d0 - 86400.0, d0), "heute", "gestern")
                }
                _ => ((t - 3600.0, f64::MAX), (t - 7200.0, t - 3600.0), "letzte Stunde", "Stunde davor"),
            };
            let (app, app_label, no_rclone, no_207, archives) = match pick_service_options(term, groups, "Vergleich") {
                Some(x) => x,
                None => continue,
            };
            let sc = Scope { app, app_label, since: Some(prev.0), since_label: format!("{} vs. {}", lc, lp), no_rclone, no_207, archives };
            (sc, vec![prev, cur], vec![lp.to_string(), lc.to_string()], lc.to_string(), lp.to_string())
        } else {
            let sc = match pick_scope(term, groups, "Analyse-Cockpit") {
                Some(s) => s,
                None => return true,
            };
            let label = format!("{} · {}", sc.app_label, sc.since_label);
            (sc, vec![(sc_since_or_zero(&None), f64::MAX)], vec![label], String::new(), String::new())
        };
        let ranges: Vec<(f64, f64)> = if compare { ranges } else { vec![(scope.since.unwrap_or(0.0), f64::MAX)] };
        let cfg = scope_cfg(&scope, term.cols.saturating_sub(4));
        let sel = match select(groups, &cfg.app, cfg.archives) {
            Some(s) => s,
            None => {
                message_box(term, "Keine Daten", &["Für diese Auswahl wurden keine Log-Dateien gefunden.".to_string()]);
                continue;
            }
        };
        'reload: loop {
            let mut sessions = load_sessions(term, &cfg, &sel, &ranges, &labels);
            let cur = sessions.pop().unwrap();
            let prev = sessions.pop();
            if cur.stats.n == 0 && prev.as_ref().map_or(true, |p| p.stats.n == 0) {
                message_box(
                    term,
                    "Keine passenden Einträge",
                    &["Im gewählten Zeitraum gibt es keine Zugriffe.".to_string(), "Tipp: größeren Zeitraum wählen oder 'Alles'.".to_string()],
                );
                break 'reload;
            }
            let head = if compare {
                format!("Vergleich {} ↔ {} · {} · {} Requests", lc, lp, scope.app_label, fmt_int(cur.stats.n))
            } else {
                format!("{} · {} · {} Requests · {} Dateien · {:.1} s", scope.app_label, scope.since_label, fmt_int(cur.stats.n), cur.nfiles, cur.elapsed)
            };
            let mut start_tab = if compare {
                0
            } else {
                match start_tab_name {
                    "Sicherheit" => 2,
                    _ => 0,
                }
            };
            let mut toast = String::new();
            loop {
                let exit = {
                    let prev_ref = prev.as_ref();
                    let mut build = |w: usize| -> Vec<Tab> {
                        let cmp = prev_ref.map(|p| (p, lc.as_str(), lp.as_str()));
                        build_tabs(&cur, cmp, w)
                    };
                    run_tabs(term, &head, &mut start_tab, &toast, &mut build)
                };
                toast.clear();
                match exit {
                    TabsExit::Back => return true,
                    TabsExit::Export => toast = export_html_from(&cur),
                    TabsExit::Rescope => break 'reload,
                    TabsExit::Reload => continue 'reload,
                }
            }
        }
    }
}

fn sc_since_or_zero(s: &Option<f64>) -> f64 {
    s.unwrap_or(0.0)
}

fn wait_enter(msg: &str) {
    print!("\n{}{}{}", fg(C_MUTED), msg, rst());
    let _ = io::stdout().flush();
    let mut s = String::new();
    let _ = io::stdin().read_line(&mut s);
}

fn show_cli_help(term: &mut Term) {
    let rows = vec![
        format!("{}Nicht-interaktiv (Skripte, Cron):{}", bold(), rst()),
        "  caddy-analyze -m 3 --since 7d --html report.html".to_string(),
        "  caddy-analyze -m 4 --status err --export-csv fehler.csv".to_string(),
        "  caddy-analyze -f --watchdog 5   (Live mit Alarm)".to_string(),
        "  caddy-analyze --selftest        (Prüfung gegen echte Logs)".to_string(),
        String::new(),
        format!("{}Weitere Optionen:{}  --help", bold(), rst()),
        "  --threat-db <datei>  --blocklist <datei>  --dirs a:b".to_string(),
        "  --legacy   klassisches Menü   ·   --cockpit   dieses Menü".to_string(),
    ];
    message_box(term, "Kommandozeile", &rows);
}

/// Hauptschleife des Cockpits. Rückgabe: false, wenn kein interaktives Terminal verfügbar ist.
fn cockpit(groups: &[Group], dirs: &[String]) -> bool {
    let mut term = match Term::enter() {
        Some(t) => t,
        None => return false,
    };
    let items = vec![
        item("📊", "Analyse-Cockpit", "Dashboard in Tabs: Übersicht, Verlauf, Sicherheit, Performance, Clients …"),
        item("🛡", "Security-Center", "Angreifer-Profile, Einbruchs-Indikatoren, Anomalien, Bedrohungs-Gedächtnis"),
        item("⚖", "Vergleich", "Zeitraum gegen Vorzeitraum: was hat sich verändert?"),
        item("🔴", "Live-Stream", "Echtzeit wie tail -f mit Angriffs-Wächter"),
        item("📜", "Zeilen-Explorer", "Historie filtern und lesen (klassisches Filter-Menü)"),
        item("🧪", "Selbsttest", "prüft Decoder und Parser gegen deine echten Logs, anonym"),
        item("🕰", "Klassisches Menü", "das bisherige Menü mit allen Modi"),
        item("❓", "Hilfe", "Kommandozeile und Tastenkürzel"),
    ];
    let mut sel = 0usize;
    loop {
        let choice = match home_screen(&mut term, groups, &items, sel) {
            Some(c) => c,
            None => return true,
        };
        sel = choice;
        match choice {
            0 => {
                if !cockpit_session(&mut term, groups, "", false) {
                    return true;
                }
            }
            1 => {
                if !cockpit_session(&mut term, groups, "Sicherheit", false) {
                    return true;
                }
            }
            2 => {
                if !cockpit_session(&mut term, groups, "", true) {
                    return true;
                }
            }
            3 => {
                let (app, _l, no_rclone, no_207, _a) = match pick_service_options(&mut term, groups, "Live-Stream") {
                    Some(x) => x,
                    None => continue,
                };
                let mut cfg = default_cfg();
                cfg.mode = 2;
                cfg.app = app;
                cfg.filter.no_rclone = no_rclone;
                cfg.filter.no_207 = no_207;
                cfg.dirs = dirs.to_vec();
                drop(term);
                run_cfg(&cfg);
                return true;
            }
            4 | 6 => {
                drop(term);
                let g = discover(dirs);
                let cfg = menu(&g);
                run_cfg(&cfg);
                wait_enter("Enter für das Cockpit … ");
                match Term::enter() {
                    Some(t) => term = t,
                    None => return true,
                }
            }
            5 => {
                drop(term);
                run_selftest(dirs, true);
                wait_enter("\nEnter für das Cockpit … ");
                match Term::enter() {
                    Some(t) => term = t,
                    None => return true,
                }
            }
            _ => show_cli_help(&mut term),
        }
    }
}


fn run_cfg(cfg: &RunCfg) {
    let groups = discover(&cfg.dirs);
    if groups.is_empty() {
        eprintln!("Keine Log-Dateien gefunden in: {}", cfg.dirs.join(", "));
        return;
    }
    match select(&groups, &cfg.app, cfg.archives) {
        Some(sel) => {
            if cfg.mode == 2 {
                run_live(cfg, &sel);
            } else {
                run_analysis(cfg, &sel);
            }
        }
        None => eprintln!("Keine Log-Dateien für diese Auswahl gefunden."),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }
    if args.iter().any(|a| a == "--selftest") {
        let mut dirs = default_dirs();
        if let Some(i) = args.iter().position(|a| a == "--dirs") {
            if let Some(v) = args.get(i + 1) {
                dirs = v.split(':').filter(|x| !x.is_empty()).map(|x| x.to_string()).collect();
            }
        }
        run_selftest(&dirs, !args.iter().any(|a| a == "--no-python"));
        return;
    }
    let legacy = args.iter().any(|a| a == "--legacy");
    let want_cockpit = args.iter().any(|a| a == "--cockpit") || (args.is_empty() && io::stdin().is_terminal() && io::stdout().is_terminal());
    let interactive = args.iter().any(|a| a == "-i" || a == "--interactive");
    let dirs0 = default_dirs();
    let groups = discover(&dirs0);
    if groups.is_empty() && (want_cockpit || interactive || args.is_empty()) {
        eprintln!("Keine Log-Dateien gefunden in: {}", dirs0.join(", "));
        std::process::exit(1);
    }
    if want_cockpit && !legacy {
        if cockpit(&groups, &dirs0) {
            return;
        }
        eprintln!("(Kein interaktives Terminal – starte klassisches Menü)");
    }

    let cfg = if interactive || legacy || args.is_empty() {
        menu(&groups)
    } else {
        match cli(&args) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Fehler: {}", e);
                eprintln!("Hilfe: --help");
                std::process::exit(2);
            }
        }
    };

    let groups = discover(&cfg.dirs);
    if groups.is_empty() {
        eprintln!("Keine Log-Dateien gefunden in: {}", cfg.dirs.join(", "));
        std::process::exit(1);
    }
    let sel = match select(&groups, &cfg.app, cfg.archives) {
        Some(s) => s,
        None => {
            eprintln!("Keine Log-Dateien für diese Auswahl gefunden.");
            std::process::exit(1);
        }
    };
    if cfg.mode == 2 {
        run_live(&cfg, &sel);
    } else {
        run_analysis(&cfg, &sel);
    }
}

// ---------------------------------------------------------------------------
// Tests (cargo test bzw. rustc --test)
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn int_format() {
        assert_eq!(fmt_int(0), "0");
        assert_eq!(fmt_int(999), "999");
        assert_eq!(fmt_int(1234567), "1.234.567");
    }

    #[test]
    fn civil_roundtrip() {
        for &(y, m, d) in &[(1970, 1, 1), (2000, 2, 29), (2026, 10, 25), (1999, 12, 31)] {
            let z = days_from_civil(y, m, d);
            assert_eq!(civil_from_days(z), (y, m, d));
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(fmt_ts_iso(0.0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn iso_ts() {
        assert_eq!(parse_iso_ts("1970-01-01T00:00:00Z"), Some(0.0));
        assert_eq!(
            parse_iso_ts("2026-10-25"),
            Some((days_from_civil(2026, 10, 25) * 86400) as f64)
        );
        assert_eq!(parse_iso_ts("1970-01-01T02:00:00+02:00"), Some(0.0));
    }

    #[test]
    fn json_basics() {
        let j = json_parse(
            br#"{"ts":1760000000.5,"status":200,"request":{"method":"GET","uri":"/a?b=1","headers":{"User-Agent":["curl/8.0"]}}}"#,
        )
        .unwrap();
        assert_eq!(j.get("status").and_then(|v| v.as_f64()), Some(200.0));
        let req = j.get("request").unwrap();
        assert_eq!(req.get("method").and_then(|v| v.as_str()), Some("GET"));
        assert_eq!(req.get("uri").and_then(|v| v.as_str()), Some("/a?b=1"));
        let ua = req.get("headers").unwrap().get("User-Agent").unwrap();
        if let Json::Arr(a) = ua {
            assert_eq!(a[0].as_str(), Some("curl/8.0"));
        } else {
            panic!("UA sollte ein Array sein");
        }
        assert!(json_parse(b"{ kaputt").is_err());
        assert!(json_parse(b"{} trailing").is_err());
        assert!(json_parse(b"{}{}").is_err());
        assert!(json_parse(b"{} \\n \\t").is_ok());
        assert!(json_parse_diag(b"{} trailing").is_err());
    }

    #[test]
    fn dav_user_extraction() {
        assert_eq!(
            dav_user("/remote.php/dav/files/finn/readme.txt"),
            Some("finn".to_string())
        );
        assert_eq!(dav_user("/remote.php/dav/public.php/x"), None);
        assert_eq!(
            dav_user("/remote.php/dav/calendars/carol/pers%C3%B6nlich.ics"),
            Some("carol".to_string())
        );
        assert_eq!(
            dav_user("/remote.php/dav/files/f%C3%B6%C3%B6/readme.txt"),
            Some("föö".to_string())
        );
        assert_eq!(dav_user("/remote.php/webdav/finn/x"), None);
    }

    #[test]
    fn gzip_stored_roundtrip() {
        // gzip-Member mit einem Stored-Block für "hello"
        let data = b"hello";
        let mut gz: Vec<u8> = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03];
        gz.push(0x01); // BFINAL=1, BTYPE=00
        gz.extend_from_slice(&(data.len() as u16).to_le_bytes());
        let nlen = !(data.len() as u16);
        gz.extend_from_slice(&nlen.to_le_bytes());
        gz.extend_from_slice(data);
        // CRC32("hello") = 0x3610A686
        let crc: u32 = 0x3610A686;
        gz.extend_from_slice(&crc.to_le_bytes());
        gz.extend_from_slice(&(data.len() as u32).to_le_bytes());
        let mut dec = GzDecoder::new(std::io::Cursor::new(gz));
        let mut out = Vec::new();
        dec.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"hello");
    }

    #[test]
    fn gzip_fixed_huffman_with_copy() {
        // Fixed-Huffman-Block: Literal 'A' + LZ77-Kopie (Länge 3, Distanz 1)
        // -> erwartete Ausgabe "AAAA". Prüft besonders, dass der Dekompressor
        // nach einer abgeschlossenen Kopie die Symbol-Dekodierung im SELBEN
        // Block fortsetzt (statt einen neuen Block-Header zu lesen).
        let mut gz: Vec<u8> = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03];
        // Deflate: BFINAL=1, BTYPE=01 (fix), 'A'=Code 0b01110001,
        // Längen-Symbol 257 (Code 0000001), Distanz-Symbol 0 (00000),
        // End-of-Block 256 (0000000), 2 Bit Padding.
        gz.extend_from_slice(&[0x73, 0x04, 0x02, 0x00]);
        // CRC32("AAAA") = 0x9B0D08F1, ISIZE = 4
        let crc: u32 = 0x9B0D08F1;
        gz.extend_from_slice(&crc.to_le_bytes());
        gz.extend_from_slice(&4u32.to_le_bytes());
        let mut dec = GzDecoder::new(std::io::Cursor::new(gz));
        let mut out = Vec::new();
        dec.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"AAAA");
    }

    #[test]
    fn gzip_dynamic_huffman_large_roundtrip() {
        // Regression: frueher scheiterte jede echte .log.gz (falsche Offsets in
        // Huff::build, Fenster mit Ausgabepuffer vermischt). Testvektor: 90000 Byte
        // (3000 Byte Zufallsblock, 30x wiederholt), von gzip -6 erzeugt:
        // dynamische Huffman-Bloecke und Rueckverweise ueber die 64-KiB-Grenze.
        let gz: &[u8] = &[31,139,8,0,17,252,222,106,0,255,237,214,73,182,27,57,12,68,209,181,18,36,216,130,205,254,71,255,165,188,3,143,99,80,62,101,89,169,100,3,4,238,140,253,226,166,254,214,181,94,198,76,197,239,206,59,207,156,78,41,239,248,27,171,188,120,215,107,206,230,51,173,234,167,215,30,233,165,56,105,215,153,82,126,101,223,87,235,216,22,251,164,103,117,222,122,7,79,88,142,151,211,27,173,204,211,91,226,61,135,79,214,182,150,143,247,119,94,239,209,189,229,246,222,234,213,124,159,186,119,172,93,195,251,14,127,107,166,225,171,31,62,89,113,234,57,241,222,24,249,220,30,17,121,207,213,230,94,145,114,95,101,173,212,75,202,53,151,212,219,156,229,166,230,205,78,77,211,70,157,239,180,179,106,158,243,189,89,111,178,57,243,186,173,21,127,237,221,233,175,183,250,186,119,155,157,53,240,206,187,139,231,231,179,175,25,182,125,84,31,189,198,76,222,239,29,105,183,25,171,243,252,41,126,236,68,243,125,115,231,27,121,110,43,103,175,196,58,131,3,92,47,178,223,60,91,158,201,154,165,25,55,183,58,251,171,41,242,26,119,76,31,190,71,46,53,114,44,91,102,44,188,215,157,216,211,91,197,222,58,121,214,82,103,229,192,214,110,103,204,25,252,78,73,183,239,212,239,108,221,114,174,237,102,247,236,165,167,91,31,43,123,182,124,5,39,81,172,189,234,221,57,44,214,178,218,75,172,61,141,55,170,217,237,151,223,105,201,155,167,244,242,104,195,170,141,59,79,73,163,207,182,226,122,63,197,220,184,148,108,252,210,44,44,171,120,181,86,247,184,107,79,238,229,69,248,110,220,179,47,190,56,168,133,122,222,44,173,114,238,39,108,228,232,111,91,189,189,245,125,199,155,118,26,133,51,57,187,226,101,212,93,42,53,118,56,159,211,83,182,184,133,139,62,243,91,227,228,160,88,91,143,246,206,141,53,168,180,53,220,168,45,10,227,58,183,178,222,141,19,179,140,91,168,176,212,184,81,14,196,98,68,189,197,125,222,188,118,177,201,211,173,141,203,7,148,226,119,241,101,174,8,42,241,213,179,110,137,211,173,176,129,105,59,206,142,251,214,51,179,82,251,10,107,163,217,172,156,231,227,31,221,168,128,219,188,199,158,94,207,72,173,44,78,167,243,238,107,92,217,102,185,189,141,84,40,106,163,116,249,2,117,114,169,75,206,252,156,219,30,69,178,169,244,194,111,248,178,220,173,221,91,18,231,149,203,125,41,83,69,117,231,241,194,108,213,218,231,43,84,71,100,90,109,183,49,119,226,7,191,87,172,91,7,203,124,158,233,216,224,229,62,78,230,235,220,190,85,106,214,89,234,89,109,209,200,253,230,156,130,91,57,253,208,7,65,91,176,57,170,140,31,9,91,135,202,246,196,93,246,76,35,20,174,191,205,149,105,166,206,217,121,167,60,87,219,199,205,235,245,197,177,236,202,51,51,61,106,195,27,21,20,237,24,93,194,197,90,43,105,58,213,243,186,109,27,198,153,248,120,141,171,105,44,151,2,79,28,202,157,195,191,190,102,187,17,246,136,147,62,137,3,227,52,19,215,201,253,246,67,204,208,33,237,113,117,36,204,183,15,218,150,27,157,59,247,180,191,214,228,182,222,41,255,54,152,232,78,222,20,212,68,95,201,79,230,168,173,247,221,105,209,61,207,12,86,123,127,27,171,70,169,123,180,76,205,148,70,20,17,47,52,212,185,187,45,206,162,151,234,20,203,56,149,251,206,206,93,24,93,114,234,53,126,146,31,223,223,226,115,235,191,126,31,101,113,150,173,158,205,45,14,91,119,177,170,206,129,25,75,50,106,211,42,17,88,86,39,125,216,18,45,227,103,212,113,190,48,105,45,119,246,72,21,114,173,182,175,125,157,154,122,102,143,180,193,201,189,78,227,192,222,107,231,229,32,27,115,163,228,102,35,151,210,89,165,207,113,55,143,103,146,212,191,82,219,223,173,151,231,197,140,24,103,69,217,201,220,206,89,156,136,59,218,116,42,230,43,231,215,105,149,218,232,46,190,147,104,101,47,108,195,163,92,155,188,231,80,237,36,152,69,237,227,248,152,203,189,83,11,125,20,251,94,149,190,117,216,23,128,95,85,57,187,93,209,199,126,196,243,170,139,237,112,134,17,101,206,196,130,70,236,254,40,223,26,148,12,141,203,174,102,188,125,40,247,71,133,143,181,136,241,222,105,144,87,123,42,116,230,102,41,196,30,117,96,153,205,215,66,230,219,240,204,101,110,238,228,165,75,76,17,53,251,151,191,249,145,3,109,116,82,155,39,27,219,159,252,230,168,116,119,99,60,209,186,133,158,54,98,61,210,229,114,218,153,165,16,69,60,218,119,126,135,11,120,245,18,11,230,223,221,85,70,6,249,222,222,220,55,93,43,180,55,161,195,19,233,189,74,79,246,124,57,130,194,220,243,57,232,141,71,146,77,66,168,180,252,13,195,196,31,20,121,148,151,57,181,59,131,201,54,131,189,48,209,6,161,72,226,188,201,160,107,196,250,164,49,130,8,231,138,106,62,65,112,178,243,112,42,140,102,15,46,139,1,124,41,147,213,124,53,162,116,81,62,181,238,213,110,26,135,108,28,151,143,88,20,45,124,50,57,179,217,236,43,236,209,227,206,50,191,32,33,109,8,124,227,90,230,96,62,206,99,118,78,34,213,25,27,155,122,34,138,203,123,116,96,235,203,57,23,242,35,83,144,148,44,193,29,185,49,138,24,76,76,19,251,110,96,251,121,151,137,116,59,255,95,9,82,18,153,137,223,47,83,102,190,221,9,191,233,95,62,190,71,248,28,238,197,115,142,130,30,206,87,17,222,26,229,187,151,149,185,203,215,118,220,73,165,143,136,17,146,154,65,62,122,161,244,232,149,65,116,126,193,6,54,10,185,77,133,149,76,36,70,45,251,59,153,71,142,210,49,217,222,93,70,45,5,1,198,228,163,228,179,173,214,11,104,104,223,9,51,108,242,162,109,223,247,233,248,226,253,59,227,111,166,114,108,99,144,73,225,139,68,39,153,143,99,133,67,70,93,154,154,0,108,140,0,39,253,217,231,105,177,99,215,76,225,209,6,39,91,170,188,112,84,70,87,24,183,16,59,159,146,227,120,35,206,30,145,242,74,161,74,32,14,127,43,140,175,183,231,30,5,2,37,134,46,149,206,188,187,155,254,232,94,94,57,140,64,218,135,38,94,132,20,164,104,244,238,26,196,17,185,247,242,151,119,78,145,16,92,155,41,55,106,167,216,75,174,148,35,109,64,221,51,7,60,14,100,34,211,8,24,166,109,255,134,69,12,94,185,156,83,78,149,249,254,77,6,174,166,69,37,53,152,173,157,240,228,40,51,21,87,243,45,101,70,154,99,208,156,8,169,167,213,153,164,81,99,209,57,131,255,2,104,112,170,55,165,206,212,43,123,222,130,180,112,218,68,36,167,13,170,169,132,59,83,129,114,197,55,15,33,36,198,193,225,192,8,11,66,228,25,101,133,163,238,252,98,195,25,207,167,245,204,36,222,110,136,141,179,105,153,17,189,94,51,172,96,116,53,19,129,76,34,152,173,231,125,15,116,96,60,49,232,41,145,150,7,67,157,73,95,246,151,176,95,40,177,209,67,192,85,142,248,92,146,220,71,190,35,115,24,135,40,169,84,54,207,113,163,119,115,29,149,249,197,65,211,223,52,18,112,97,236,20,94,81,40,136,243,233,229,125,55,12,184,72,195,148,236,193,72,168,200,201,141,50,8,144,217,91,204,224,143,92,75,57,95,166,116,102,22,219,104,251,147,141,211,95,144,224,148,184,123,112,129,52,41,107,159,153,254,91,231,145,52,4,26,199,12,65,147,1,29,226,132,134,238,32,217,129,119,163,141,54,203,216,204,1,184,72,178,178,73,106,232,23,62,137,220,186,182,22,253,68,171,6,166,108,216,149,36,227,75,228,140,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,46,183,203,237,114,187,220,254,63,110,255,3,83,174,54,192,144,95,1,0];
        for chunk in [1usize, 37, 4096, 1 << 20] {
            let mut dec = GzDecoder::new(std::io::Cursor::new(gz.to_vec()));
            let mut out = Vec::new();
            let mut buf = vec![0u8; chunk];
            loop {
                let n = dec.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            assert_eq!(out.len(), 90000);
            let mut h: u64 = 1469598103934665603;
            for b in &out {
                h = (h ^ *b as u64).wrapping_mul(1099511628211);
            }
            assert_eq!(h, 12072452424095457815u64);
        }
    }

    #[test]
    fn sanitize_strips_control_chars() {
        assert_eq!(sanitize("a\x1b[2Jb\r\n"), "a·[2Jb··");
        assert_eq!(unquote("/x%1b%5b2J"), "/x·[2J");
        assert_eq!(sanitize("ok äöü"), "ok äöü");
    }

    #[test]
    fn ip_classification() {
        assert_eq!(ip_kind_idx("192.168.1.5"), 0);
        assert_eq!(ip_kind_idx("100.64.0.7"), 0);
        assert_eq!(ip_kind_idx("8.8.8.8"), 2);
        assert_eq!(ip_kind_idx("999.1.1.1"), 2);
        assert_eq!(ip_kind_idx("010.0.0.1"), 2);
        assert_eq!(ip_kind_idx("fd00::1"), 1);
        assert_eq!(ip_kind_idx("2a02:c207::1"), 3);
    }

    #[test]
    fn export_escaping() {
        assert_eq!(csv_field("a,b\"c"), "\"a,b\"\"c\"");
        assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
    }

    fn mk(ts: f64, ip: &str, uri: &str, status: u16, size: u64, user: &str, method: &str) -> Rec {
        Rec {
            ts,
            src: 0,
            status,
            method: method.to_string(),
            uri: uri.to_string(),
            ip: ip.to_string(),
            user: user.to_string(),
            ua: "x".to_string(),
            size,
            bytes_in: 0,
            dur: 0.01,
            hidden: false,
            ctype: String::new(),
        }
    }

    #[test]
    fn html_escaping() {
        assert_eq!(html_esc("<img src=x onerror='a'>&\""), "&lt;img src=x onerror=&#39;a&#39;&gt;&amp;&quot;");
    }

    #[test]
    fn forensics_login_streak_and_legit_client() {
        let mut fo = Forensics::new(1);
        // Brute Force: 10x 401, dann authentifizierter Erfolg
        for i in 0..10 {
            fo.add(&mk(1000.0 + i as f64, "9.9.9.9", "/dav", 401, 5, "-", "GET"));
        }
        fo.add(&mk(1020.0, "9.9.9.9", "/dav", 207, 5, "alice", "GET"));
        // Legitimer Client: 401 -> Erfolg im Wechsel darf nichts melden
        for i in 0..50 {
            let t = 2000.0 + i as f64 * 10.0;
            fo.add(&mk(t, "10.0.0.9", "/dav", 401, 5, "-", "GET"));
            fo.add(&mk(t + 0.2, "10.0.0.9", "/dav", 207, 5, "carl", "GET"));
        }
        assert_eq!(fo.breakins.len(), 1);
        assert_eq!(fo.breakins[0].ip, "9.9.9.9");
        assert_eq!(fo.breakins[0].fails, 10);
        // Serie mit zu großem Zeitabstand zählt nicht
        let mut fo2 = Forensics::new(1);
        for i in 0..10 {
            fo2.add(&mk(i as f64 * 700.0, "1.2.3.4", "/dav", 401, 5, "-", "GET"));
        }
        fo2.add(&mk(7000.0, "1.2.3.4", "/dav", 207, 5, "bob", "GET"));
        assert!(fo2.breakins.is_empty());
    }

    #[test]
    fn forensics_exposed_paths() {
        let mut fo = Forensics::new(1);
        fo.add(&mk(1.0, "7.7.7.7", "/.env", 200, 100, "-", "GET"));
        fo.add(&mk(2.0, "7.7.7.7", "/.env", 404, 100, "-", "GET"));
        fo.add(&mk(3.0, "6.6.6.6", "/config.json", 200, 100, "-", "GET"));
        assert_eq!(fo.exposed.len(), 1);
        assert_eq!(fo.exposed["7.7.7.7"].hits, 1);
    }

    #[test]
    fn anomaly_detection_finds_spike() {
        let mut st = Stats::new(1);
        let mut fo = Forensics::new(1);
        // 10 Tage, je Stunde 50 Requests, an Tag 6 um 12 Uhr 2000
        for h in 0..240i64 {
            let n = if h == 6 * 24 + 12 { 2000 } else { 50 };
            for k in 0..n {
                let ip = if n == 2000 && k % 10 != 0 { "6.6.6.6" } else { "1.1.1.1" };
                let r = mk((h * 3600 + (k as i64 % 3600)) as f64, ip, "/", 200, 1, "-", "GET");
                st.add(&r);
                fo.add(&r);
            }
        }
        let f = fo.findings(&st);
        assert_eq!(f.anomalies.len(), 1);
        assert_eq!(f.anomalies[0].hour, 6 * 24 + 12);
        assert_eq!(f.anomalies[0].top[0].0, "6.6.6.6");
        // zu wenig Daten -> keine Auswertung
        let mut st2 = Stats::new(1);
        st2.add(&mk(10.0, "1.1.1.1", "/", 200, 1, "-", "GET"));
        let fo2 = Forensics::new(1);
        assert!(fo2.findings(&st2).anomaly_note.is_some());
    }

    #[test]
    fn html_report_is_safe() {
        let mut st = Stats::new(1);
        let mut fo = Forensics::new(1);
        let r = mk(1_700_000_000.0, "<b>1.1.1.1</b>", "/<script>alert(1)</script>.env", 200, 5, "-", "GET");
        st.add(&r);
        fo.add(&r);
        let f = fo.findings(&st);
        let p = std::env::temp_dir().join("caddy_test_report.html");
        let ps = p.to_string_lossy().to_string();
        write_html_report(&ps, &st, &["web-access".to_string()], "<x>", &f, 0.1, 1).unwrap();
        let html = std::fs::read_to_string(&p).unwrap();
        let _ = std::fs::remove_file(&p);
        assert!(!html.contains("<script"));
        assert!(!html.contains("<b>1.1.1.1"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn gzip_multi_member_dynamic() {
        // Zwei aneinandergehaengte gzip-Member (cat a.gz b.gz), je dynamische Huffman-Bloecke.
        // Regression: Restbits des ersten Members verfaelschten den zweiten.
        let gz: &[u8] = &[31,139,8,0,155,189,223,106,0,255,237,149,201,145,36,49,8,69,239,88,129,107,98,71,254,27,208,47,203,134,62,106,14,29,19,89,18,130,191,240,171,165,122,188,231,90,216,221,35,50,99,167,143,251,169,210,158,154,10,17,221,240,56,55,53,69,143,107,73,158,185,97,33,215,220,206,245,46,95,27,43,231,75,168,167,142,137,199,141,56,214,62,89,188,161,110,122,221,87,92,116,202,142,248,198,157,240,61,222,58,33,126,162,142,103,91,170,204,210,195,209,149,51,181,33,167,87,119,175,230,170,214,165,169,236,57,67,83,185,93,106,151,83,190,53,18,39,214,157,234,26,227,28,212,236,176,82,234,132,87,120,50,138,74,81,248,108,199,61,86,116,110,92,158,185,178,94,76,188,30,212,156,155,87,77,214,106,40,161,87,106,124,239,172,171,72,51,159,230,169,190,220,230,126,94,179,175,61,41,49,239,216,105,237,72,85,206,118,123,211,168,116,222,174,61,157,34,81,70,95,244,50,66,219,160,17,57,182,214,1,130,201,236,62,220,31,229,53,141,248,144,50,142,216,173,107,9,78,171,98,125,123,253,192,80,115,250,107,8,36,235,70,117,205,89,245,218,116,235,163,119,117,114,250,99,99,47,188,253,254,238,201,58,57,227,242,253,70,63,179,23,136,105,2,224,45,180,91,90,6,56,239,17,184,164,226,167,141,140,97,174,56,188,74,161,79,33,71,171,196,91,182,228,142,1,254,105,171,173,232,186,45,32,9,209,220,2,199,129,112,81,61,80,59,116,101,124,202,114,104,164,20,191,85,220,132,181,6,188,52,78,129,18,180,248,64,35,83,231,38,23,208,30,227,5,186,243,252,254,57,0,104,59,248,124,16,124,221,246,53,38,71,125,59,238,183,111,38,141,245,174,38,32,32,2,153,222,91,101,43,233,60,41,39,140,183,15,220,30,16,244,239,86,248,13,8,253,152,197,14,126,228,102,119,200,112,138,34,99,22,128,243,117,10,105,87,47,253,25,8,140,198,133,117,212,207,119,164,30,128,191,150,31,40,39,23,70,169,227,19,136,48,19,255,32,228,102,62,51,219,253,57,196,205,242,135,48,212,64,65,46,23,153,29,69,100,95,128,69,233,72,98,185,165,254,245,226,92,151,44,19,131,169,70,202,223,25,220,214,116,112,142,227,92,112,75,16,241,162,2,98,236,64,19,38,83,9,209,180,202,120,248,176,241,76,128,216,226,224,193,4,157,216,1,221,251,1,42,192,246,109,60,101,45,199,25,74,193,115,176,76,148,200,103,111,132,13,133,42,62,14,126,11,100,75,139,56,247,179,158,227,156,209,225,216,6,27,160,186,207,4,35,199,245,104,46,157,186,73,21,84,48,183,91,97,215,175,125,86,189,136,225,3,108,246,219,19,108,30,164,113,232,20,127,130,43,250,99,82,15,99,138,131,4,190,58,8,20,71,168,37,91,3,156,247,123,128,181,132,166,81,56,88,226,162,98,93,97,80,255,140,82,244,15,140,140,154,40,25,57,33,122,147,79,33,0,206,116,183,15,0,24,240,23,144,99,99,99,160,76,253,225,114,166,175,4,155,107,89,58,206,154,131,172,40,20,90,160,192,95,22,64,227,45,190,158,111,93,198,73,118,0,11,101,4,57,193,105,102,176,188,128,11,37,176,37,28,3,119,242,115,127,117,121,4,218,224,30,35,245,231,154,79,142,205,250,99,47,212,45,195,62,104,19,1,209,49,218,195,35,232,5,115,176,160,7,247,179,247,216,43,208,140,40,5,176,216,35,60,134,136,168,188,253,173,231,111,233,240,221,216,181,252,246,81,137,64,132,37,158,55,15,30,133,83,41,165,39,128,79,124,128,146,240,212,221,132,21,1,35,56,62,141,249,62,110,51,244,51,38,18,217,79,189,197,28,1,137,224,7,219,130,179,65,141,101,203,148,80,236,163,202,154,49,165,199,74,159,79,13,236,90,152,3,125,220,200,138,69,73,35,151,173,193,178,199,76,144,143,36,113,162,127,147,42,99,210,146,178,4,177,139,146,24,67,155,203,10,139,9,182,49,179,27,234,70,15,200,30,58,7,117,85,203,103,61,218,228,85,254,59,117,62,234,227,179,156,33,226,228,145,23,120,47,240,94,224,189,192,123,129,247,2,239,5,222,11,188,23,120,47,240,94,224,189,192,123,129,247,2,239,5,222,11,188,23,120,47,240,94,224,189,192,123,129,247,2,239,5,222,11,188,23,120,47,240,94,224,189,192,123,129,247,2,239,5,222,11,188,23,120,47,240,94,224,189,192,123,129,247,2,239,5,222,11,188,23,120,255,31,120,127,54,3,89,144,151,48,0,0,31,139,8,0,155,189,223,106,2,255,237,150,75,118,37,49,8,67,231,172,130,253,153,159,193,251,63,185,188,77,100,82,125,186,211,73,94,149,13,66,18,210,190,166,150,57,147,42,167,43,43,166,69,36,95,143,156,202,118,241,180,28,243,238,137,55,207,234,168,232,201,123,237,197,181,107,118,227,121,30,175,91,202,81,114,179,85,242,216,155,177,123,44,164,121,250,132,73,20,31,220,171,25,19,89,220,196,73,231,222,116,203,40,159,58,73,1,146,157,209,29,117,31,239,198,171,125,220,228,241,237,235,243,78,95,233,35,239,158,169,17,57,175,30,231,88,204,49,165,19,110,187,212,123,41,164,40,126,164,38,159,141,245,246,208,151,15,178,75,98,60,230,198,121,57,197,121,90,229,207,66,207,220,75,153,239,217,115,191,109,239,170,76,202,132,78,248,185,17,97,197,151,61,156,187,230,54,85,29,128,242,189,104,251,16,163,54,5,18,225,176,62,231,202,40,149,94,191,185,253,81,209,149,107,193,211,252,1,237,234,233,22,187,66,241,114,206,227,254,247,248,95,52,51,207,11,10,158,114,117,139,122,225,29,55,212,61,98,134,67,41,49,37,153,89,218,123,249,192,108,234,209,50,247,187,50,62,177,17,183,81,32,72,80,57,76,40,220,46,55,112,157,159,120,91,9,147,19,134,82,190,72,50,50,31,63,254,170,139,7,78,116,86,71,234,101,176,92,44,74,103,18,60,210,244,103,147,183,24,245,169,184,93,86,213,140,23,220,222,139,125,65,138,87,64,196,245,137,12,172,225,147,112,57,23,90,41,32,49,81,229,168,39,109,115,244,61,101,170,149,75,26,111,96,8,186,29,9,158,145,5,57,46,76,185,53,76,197,227,64,61,233,76,47,177,2,137,230,41,96,117,232,114,129,38,224,45,132,40,40,122,98,248,230,78,2,51,55,158,226,213,226,98,186,18,11,167,190,84,24,189,68,164,87,168,86,90,0,10,43,38,70,56,166,29,176,114,78,50,10,208,118,216,250,32,208,108,133,204,74,16,0,85,222,91,222,218,188,111,189,3,134,17,103,103,148,145,247,100,67,44,113,55,228,16,53,231,169,175,210,188,24,41,165,251,130,201,253,79,199,115,92,213,211,231,0,9,234,66,14,40,199,206,146,149,119,131,114,25,62,99,9,200,13,21,30,130,228,119,160,77,85,59,176,215,52,165,51,116,4,115,1,192,97,37,99,144,3,193,40,132,169,188,190,94,220,85,72,161,143,183,51,118,136,208,43,108,136,103,126,64,14,169,33,246,223,176,80,74,137,135,204,129,120,112,105,26,70,194,178,123,32,126,88,171,95,250,112,106,230,182,210,133,134,83,236,28,77,59,186,229,67,58,174,65,1,112,47,235,128,35,191,103,130,88,74,142,158,149,53,68,77,125,134,88,146,97,82,186,34,138,196,94,78,7,192,151,74,44,54,156,113,152,105,44,125,188,70,165,2,107,168,177,39,160,120,0,238,226,88,140,153,241,112,61,237,241,3,189,189,180,25,0,165,124,200,65,245,232,10,95,130,96,111,93,38,17,72,225,60,9,69,172,250,113,42,104,106,153,233,236,69,184,13,18,51,172,81,159,243,53,184,237,136,116,160,109,142,199,62,252,46,149,179,0,222,108,229,195,160,150,216,221,75,118,252,44,247,159,190,237,15,15,121,180,99,64,103,192,172,24,3,163,157,211,200,195,152,32,158,16,224,139,126,21,0,214,93,19,71,133,148,77,91,198,212,102,240,8,16,94,59,133,5,200,109,171,0,72,120,159,12,23,179,52,167,63,60,100,129,121,252,227,23,74,63,137,166,224,120,109,161,177,244,2,206,149,73,252,6,153,123,61,109,152,199,50,53,113,28,212,41,130,253,227,141,203,25,213,11,250,37,253,142,79,250,234,48,49,209,1,61,88,25,171,47,218,1,217,119,43,31,156,132,138,181,134,163,244,5,21,232,138,126,94,225,167,28,160,120,231,204,145,203,239,113,63,219,194,51,215,71,4,156,129,189,83,98,29,137,135,253,41,190,44,179,114,199,110,2,205,184,175,133,174,187,142,162,244,129,36,53,32,128,255,210,36,244,216,6,29,143,196,1,33,28,188,77,28,153,31,250,9,158,119,40,168,177,216,70,98,252,168,152,35,152,83,2,163,1,105,180,126,81,148,194,143,64,195,203,209,230,28,236,84,152,73,115,255,13,86,28,107,1,53,50,99,24,250,118,215,97,186,56,51,134,134,215,207,218,191,173,33,45,76,161,120,180,179,184,96,47,92,194,45,241,132,195,48,120,147,82,129,103,0,127,28,123,2,146,100,42,128,73,7,224,192,193,59,12,199,86,46,12,199,5,241,2,252,151,235,84,169,20,249,28,236,5,23,110,104,213,176,35,118,71,3,3,248,236,102,126,72,26,124,30,85,2,1,114,231,192,85,9,123,239,80,28,15,83,9,7,192,184,208,238,94,37,195,111,244,15,204,184,130,34,35,28,110,232,21,186,193,98,186,199,132,208,50,12,125,0,199,201,0,121,241,187,125,204,113,89,228,182,27,242,186,173,122,215,33,151,88,156,198,19,221,112,28,51,159,125,135,215,161,35,195,132,87,88,6,131,130,32,189,239,2,93,73,65,121,195,50,29,195,208,179,214,13,143,137,25,152,30,110,71,145,87,87,146,230,16,39,24,220,195,242,126,166,192,236,48,115,216,183,67,216,221,26,219,21,141,158,101,176,110,153,187,11,96,10,222,110,248,211,214,243,144,93,81,51,110,98,108,26,12,157,53,192,2,129,144,72,142,53,30,56,40,127,97,108,19,11,48,95,54,46,133,6,210,42,214,239,221,124,0,15,57,128,225,110,8,154,141,44,136,208,239,58,239,33,85,16,56,58,215,228,224,212,94,229,252,140,7,140,34,45,220,103,221,112,123,121,40,39,183,86,180,65,237,240,129,53,138,211,88,254,10,102,56,236,39,193,232,28,65,96,207,116,178,3,228,12,140,147,217,176,245,24,37,172,99,113,211,26,210,74,18,144,109,226,17,70,184,182,4,175,183,58,182,94,111,25,180,78,241,233,107,162,139,32,11,147,137,237,81,244,14,247,11,162,82,18,89,131,157,106,56,160,220,161,114,26,39,219,189,253,52,214,159,241,45,62,192,72,241,60,188,27,63,224,118,32,103,215,255,224,10,224,188,248,221,2,139,64,17,48,46,137,201,92,66,28,252,160,102,250,231,67,132,131,63,224,162,244,69,169,84,67,67,248,50,131,3,81,2,141,205,226,178,54,201,224,222,38,14,14,34,120,33,27,228,117,7,51,3,215,252,229,188,135,73,98,179,248,55,25,0,118,33,36,236,150,112,187,156,158,245,197,29,72,46,19,12,32,16,5,214,163,191,112,87,27,211,206,166,0,140,237,103,202,191,81,162,24,106,0,25,182,1,222,130,28,123,211,151,208,242,193,8,96,62,7,179,69,48,8,248,75,76,146,95,164,220,141,11,157,152,26,50,184,107,1,119,205,15,83,72,174,164,60,162,152,226,63,68,58,44,22,254,17,19,122,87,58,68,100,107,225,26,36,143,93,220,250,197,246,47,182,127,177,253,139,237,95,108,255,98,251,23,219,191,216,254,197,246,47,182,127,177,253,139,237,95,108,255,98,251,23,219,191,216,254,197,246,47,182,127,177,253,139,237,95,108,255,98,251,23,219,191,216,254,197,246,47,182,127,177,253,139,237,95,108,255,98,251,23,219,191,216,254,197,246,47,182,127,177,253,139,237,95,108,255,98,251,23,219,191,216,254,197,246,47,182,127,177,253,139,237,95,108,255,98,251,63,199,246,63,140,240,55,119,147,58,0,0];
        let mut dec = GzDecoder::new(std::io::Cursor::new(gz.to_vec()));
        let mut out = Vec::new();
        dec.read_to_end(&mut out).unwrap();
        assert_eq!(out.len(), 27434);
        let mut h: u64 = 1469598103934665603;
        for b in &out {
            h = (h ^ *b as u64).wrapping_mul(1099511628211);
        }
        assert_eq!(h, 15320278055214203928u64);
    }

    #[test]
    fn json_depth_limit_no_stack_overflow() {
        let deep = "[".repeat(100_000);
        assert!(json_parse(deep.as_bytes()).is_err());
        let ok = format!("{}1{}", "[".repeat(100), "]".repeat(100));
        assert!(json_parse(ok.as_bytes()).is_ok());
        assert!(json_parse_diag(b"{\"a\": }").is_err());
    }

    #[test]
    fn read_bounded_caps_lines() {
        let data = b"abc\nxxxxxxxxxx\nlast";
        let mut r = std::io::BufReader::new(&data[..]);
        let mut buf = Vec::new();
        let (n, t) = read_bounded(&mut r, &mut buf, 5).unwrap();
        assert_eq!((n, t, &buf[..]), (4, false, &b"abc"[..]));
        let (n, t) = read_bounded(&mut r, &mut buf, 5).unwrap();
        assert_eq!((n, t, buf.len()), (11, true, 5));
        let (n, t) = read_bounded(&mut r, &mut buf, 5).unwrap();
        assert_eq!((n, t, &buf[..]), (4, false, &b"last"[..]));
        let (n, _) = read_bounded(&mut r, &mut buf, 5).unwrap();
        assert_eq!(n, 0);
    }
    #[test]
    fn tui_keys_and_ansi() {
        let k = parse_keys(b"\x1b[A\x1b[B\r q");
        assert!(matches!(k[0], Key::Up) && matches!(k[1], Key::Down) && matches!(k[2], Key::Enter));
        assert_eq!(strip_ansi("\x1b[31mrot\x1b[0m"), "rot");
        assert_eq!(vis_width("\x1b[31mabc\x1b[0m"), 3);
        let t = ansi_trunc("\x1b[31mabcdefgh\x1b[0m", 4);
        assert_eq!(vis_width(&t), 4);
        assert!(!strip_ansi(&t).contains('\x1b'));
    }

    #[test]
    fn deep_helpers() {
        assert!(hist_idx(0.0005) < hist_idx(0.5));
        assert!(hist_idx(0.5) < hist_idx(100.0));
        assert!(hist_idx(1e9) < HN);
        let a = norm_endpoint("/remote.php/dav/files/bob/Dokumente/x.txt");
        assert!(a.starts_with("/remote.php/dav/files"));
        assert!(!norm_endpoint("/api/user/123456/items").contains("123456"));
    }

    #[test]
    fn sensitive_ctype_capture() {
        let mut a = Audit::default();
        let l = r#"{"ts":1760000000.5,"status":200,"size":777,"request":{"method":"GET","uri":"/.env","client_ip":"1.2.3.4","headers":{"User-Agent":["x"]}},"resp_headers":{"Content-Type":["text/HTML; charset=utf-8"]}}"#;
        let r = parse_line(l, 0, false, &mut a).unwrap();
        assert_eq!(r.ctype, "text/html");
        let l2 = r#"{"ts":1760000000.5,"status":200,"size":777,"request":{"method":"GET","uri":"/index.html","client_ip":"1.2.3.4"},"resp_headers":{"Content-Type":["text/html"]}}"#;
        assert_eq!(parse_line(l2, 0, false, &mut a).unwrap().ctype, "");
    }

    #[test]
    fn spike_factor_cap() {
        assert_eq!(fmt_factor(7119.0), "×>100");
        assert_eq!(fmt_factor(3.14), "×3.1");
    }

    #[test]
    fn client_classes_from_real_report() {
        assert_eq!(classify_client("SchildiChat Next/1.2.3-ex_4 (Google Pixel 8a; Android 15)"), "Matrix-Apps");
        assert_eq!(classify_client("Element X/25.1.0 (iPhone SE (2nd generation); iOS 18.1; Scale/2.0)"), "Matrix-Apps");
        assert_eq!(classify_client("Synapse/1.119.0"), "Matrix-Server (Föderation)");
        assert_eq!(classify_client("Jetpack by WordPress.com"), "WordPress / Jetpack");
        assert_eq!(classify_client("WordPress/6.7; https://example.org"), "WordPress / Jetpack");
        assert_eq!(classify_client("Go Web Pentest Tool"), "Scanner / Pentest");
        assert_eq!(classify_client("ktor-client"), "Apps (Mobil & Desktop)");
        assert_eq!(classify_client("NetworkingExtension/8620.1.16 Network/4 iOS/18.1"), "Apple Sync (iOS/macOS)");
        assert_eq!(classify_client("node"), "Skripte / Tools");
        assert_eq!(classify_client("Mozilla/5.0 (X11; Linux) Firefox/130"), "Browser");
        assert_eq!(classify_client("völlig-unbekannt/1.0"), "Sonstige");
    }

    #[test]
    fn longpoll_and_jetpack_scan() {
        assert!(is_longpoll("/index.php/apps/uppush/device/abc"));
        assert!(!is_longpoll("/index.php/apps/uppush/push/abc"));
        assert!(!is_scan_req("/xmlrpc.php", "Jetpack by WordPress.com"));
        assert!(is_scan_req("/xmlrpc.php", "python-requests/2.31"));
        assert!(is_scan_req("/.env", "Jetpack"));
        assert_eq!(classify_client("GoogleAssociationService"), "Bots / Crawler");
    }

}
