//! UTC timestamp parsing and formatting helpers.
//! Kept independent from the analyzer pipeline so date handling can be tested in isolation.
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Zeit (alles UTC)
// ---------------------------------------------------------------------------
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub(crate) fn civil_from_days(z: i64) -> (i64, i64, i64) {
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
    let total = if ts.is_finite() && ts >= 0.0 {
        ts.floor() as i64
    } else {
        0
    };
    let days = total.div_euclid(86400);
    let rem = total.rem_euclid(86400);
    let (y, mo, d) = civil_from_days(days);
    (y, mo, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}

pub(crate) fn fmt_ts(ts: f64, secs: bool) -> String {
    let (y, mo, d, h, mi, s) = ts_parts(ts);
    if secs {
        format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, mo, d, h, mi, s)
    } else {
        format!("{:04}-{:02}-{:02} {:02}:{:02}", y, mo, d, h, mi)
    }
}

pub(crate) fn fmt_ts_iso(ts: f64) -> String {
    let (y, mo, d, h, mi, s) = ts_parts(ts);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, mo, d, h, mi, s)
}

pub(crate) fn now() -> f64 {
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
pub(crate) fn parse_iso_ts(s: &str) -> Option<f64> {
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
pub(crate) fn parse_since(spec: &str) -> Result<(f64, String), String> {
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
