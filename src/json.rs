//! Small, bounded JSON parser used for Caddy log records and local state.
//! This module intentionally has no third-party dependencies.

// ---------------------------------------------------------------------------
// Minimaler JSON-Parser (DOM pro Zeile)
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub(crate) fn get(&self, key: &str) -> Option<&Json> {
        if let Json::Obj(pairs) = self {
            pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        } else {
            None
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        if let Json::Str(s) = self {
            Some(s)
        } else {
            None
        }
    }

    pub(crate) fn as_f64(&self) -> Option<f64> {
        if let Json::Num(n) = self {
            Some(*n)
        } else {
            None
        }
    }

    pub(crate) fn display_string(&self) -> String {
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
pub(crate) fn json_parse_diag(bytes: &[u8]) -> Result<(), usize> {
    let mut p = JParser {
        b: bytes,
        i: 0,
        d: 0,
    };
    match p.value() {
        Ok(_) => {
            p.ws();
            if p.i == p.b.len() {
                Ok(())
            } else {
                Err(p.i)
            }
        }
        Err(_) => Err(p.i),
    }
}

pub(crate) fn json_parse(bytes: &[u8]) -> Result<Json, ()> {
    let mut p = JParser {
        b: bytes,
        i: 0,
        d: 0,
    };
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
