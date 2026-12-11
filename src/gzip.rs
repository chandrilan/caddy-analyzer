//! Streaming gzip/DEFLATE decoder with CRC32 and concatenated-member support.
//! Isolated from Caddy record parsing behind the standard Read interface.
#![allow(clippy::needless_range_loop)] // DEFLATE tables are defined and indexed by RFC code positions.
use std::collections::VecDeque;
use std::io::{self, Read};

const LENS: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEXT: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTS: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DEXT: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn gz_err(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn gz_eof() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "gzip: unerwartetes Ende der Daten",
    )
}

struct Huff {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huff {
    fn empty() -> Huff {
        Huff {
            counts: [0; 16],
            symbols: Vec::new(),
        }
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
        BitIn {
            inner,
            buf: Vec::new(),
            pos: 0,
            bitbuf: 0,
            bitcnt: 0,
            eof: false,
        }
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

pub(crate) struct GzDecoder<R> {
    bi: BitIn<R>,
    st: GzSt,
    bfinal: bool,
    block: bool, // gerade in einem Huffman-Block (Symbole folgen, kein Header)
    lit: Huff,
    dist: Huff,
    copy: Option<(usize, usize)>, // (verbleibende Länge, Distanz)
    raw: Option<usize>,           // verbleibende Stored-Bytes
    win: VecDeque<u8>, // Sliding-Window: History fuer Rueckverweise, fest auf 32768 Bytes gedeckelt
    out: VecDeque<u8>, // Ausgabe-Puffer, von Read::read() entnommen (unabhaengig vom Fenster!)
    crc: u32,
    crc_table: [u32; 256],
    isize_: u64,
}

impl<R: Read> GzDecoder<R> {
    pub(crate) fn new(inner: R) -> GzDecoder<R> {
        let mut table = [0u32; 256];
        for n in 0..256usize {
            let mut c = n as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB88320 ^ (c >> 1)
                } else {
                    c >> 1
                };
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
