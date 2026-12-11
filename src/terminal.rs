//! Terminal input, rendering primitives, and reusable interactive widgets.
//! Application-specific screens are composed by the analyzer entry point.
use super::{
    bg, bold, fg, fs, io, rst, File, Instant, IsTerminal, Read, VecDeque, Write, C_ACCENT, C_MUTED,
    C_OK,
};

// ===========================================================================
// Terminal-Framework (nur Standardbibliothek; Raw-Mode über `stty`)
// ===========================================================================
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Key {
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

pub(super) fn stty(args: &[&str]) -> Option<String> {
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

pub(super) struct Term {
    pub(super) tty: File,
    pub(super) saved: String,
    pub(super) rows: usize,
    pub(super) cols: usize,
    pub(super) pending: VecDeque<Key>,
}

impl Term {
    /// None, wenn kein interaktives Terminal vorhanden ist.
    pub(super) fn enter() -> Option<Term> {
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
        let mut t = Term {
            tty,
            saved,
            rows: 24,
            cols: 80,
            pending: VecDeque::new(),
        };
        t.resize();
        Some(t)
    }

    pub(super) fn resize(&mut self) -> bool {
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

    pub(super) fn read_key(&mut self) -> Key {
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

    pub(super) fn draw(&self, lines: &[String]) {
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

pub(super) fn parse_keys(b: &[u8]) -> Vec<Key> {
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
            let len = if c < 0x80 {
                1
            } else if c >= 0xf0 {
                4
            } else if c >= 0xe0 {
                3
            } else {
                2
            };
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
pub(super) fn char_w(c: char) -> usize {
    let u = c as u32;
    if u == 0x200d || u == 0xfe0f || (0x300..0x370).contains(&u) {
        0
    } else if (0x1f300..=0x1faff).contains(&u)
        || (0x1100..=0x115f).contains(&u)
        || (0x2e80..=0xa4cf).contains(&u)
        || (0xff00..=0xff60).contains(&u)
    {
        2
    } else {
        1
    }
}

pub(super) fn strip_ansi(s: &str) -> String {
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

pub(super) fn vis_width(s: &str) -> usize {
    strip_ansi(s).chars().map(char_w).sum()
}

/// Kürzt auf `max` Spalten, ohne Escape-Sequenzen zu zerschneiden.
pub(super) fn ansi_trunc(s: &str, max: usize) -> String {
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

pub(super) fn pad_right(s: &str, w: usize) -> String {
    let v = vis_width(s);
    if v >= w {
        ansi_trunc(s, w)
    } else {
        format!("{}{}", s, " ".repeat(w - v))
    }
}

pub(super) fn center(s: &str, w: usize) -> String {
    let v = vis_width(s);
    if v >= w {
        return ansi_trunc(s, w);
    }
    let l = (w - v) / 2;
    format!("{}{}", " ".repeat(l), s)
}

// ---- Optik-Bausteine --------------------------------------------------------
pub(super) const LOGO: [[&str; 6]; 5] = [
    [
        " ██████╗ ",
        "██╔════╝ ",
        "██║      ",
        "██║      ",
        "╚██████╗ ",
        " ╚═════╝ ",
    ],
    [
        " █████╗  ",
        "██╔══██╗ ",
        "███████║ ",
        "██╔══██║ ",
        "██║  ██║ ",
        "╚═╝  ╚═╝ ",
    ],
    [
        "██████╗  ",
        "██╔══██╗ ",
        "██║  ██║ ",
        "██║  ██║ ",
        "██████╔╝ ",
        "╚═════╝  ",
    ],
    [
        "██████╗  ",
        "██╔══██╗ ",
        "██║  ██║ ",
        "██║  ██║ ",
        "██████╔╝ ",
        "╚═════╝  ",
    ],
    [
        "██╗   ██╗",
        "╚██╗ ██╔╝",
        " ╚████╔╝ ",
        "  ╚██╔╝  ",
        "   ██║   ",
        "   ╚═╝   ",
    ],
];

pub(super) const GRADIENT: [u32; 14] = [27, 33, 39, 38, 44, 45, 51, 50, 49, 48, 84, 83, 82, 118];

pub(super) fn gradient_text(s: &str, phase: usize) -> String {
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

pub(super) fn logo_lines(phase: usize) -> Vec<String> {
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

pub(super) fn hint(key: &str, text: &str) -> String {
    format!(
        "{}{} {} {}{}{} ",
        bg(238),
        fg(255),
        key,
        rst(),
        fg(C_MUTED),
        text
    ) + rst()
}

pub(super) fn spinner(tick: usize) -> &'static str {
    const S: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    S[tick % S.len()]
}

pub(super) fn toast_line(msg: &str, width: usize) -> String {
    format!(
        "{}{} {} {}",
        bg(22),
        fg(255),
        pad_right(msg, width.saturating_sub(2)),
        rst()
    )
}

/// Rahmen um beliebige Zeilen (Panel). Breite = inner + 4.
pub(super) fn panel(title: &str, body: &[String], inner: usize, color: u32) -> Vec<String> {
    let mut out = Vec::new();
    let t = if title.is_empty() {
        String::new()
    } else {
        format!(" {} ", title)
    };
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
        out.push(format!(
            "{}│{} {} {}│{}",
            fg(color),
            rst(),
            pad_right(l, inner),
            fg(color),
            rst()
        ));
    }
    out.push(format!("{}╰{}╯{}", fg(color), "─".repeat(inner + 2), rst()));
    out
}

/// Gestapelter Balken (Anteile), `parts` = (Wert, Farbe).
pub(super) fn stacked_bar(parts: &[(u64, u32)], width: usize) -> String {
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
pub(super) struct Item {
    pub(super) icon: String,
    pub(super) label: String,
    pub(super) desc: String,
}

pub(super) fn item(icon: &str, label: &str, desc: &str) -> Item {
    Item {
        icon: icon.to_string(),
        label: label.to_string(),
        desc: desc.to_string(),
    }
}

/// Liste mit Hervorhebung. Rückgabe: Index oder None bei Esc/q.
pub(super) fn chooser(
    term: &mut Term,
    title: &str,
    subtitle: &str,
    items: &[Item],
    start: usize,
) -> Option<usize> {
    let mut sel = start.min(items.len().saturating_sub(1));
    let mut tick = 0usize;
    loop {
        term.resize();
        let w = term.cols;
        let mut lines: Vec<String> = Vec::new();
        lines.push(String::new());
        lines.push(format!(
            "  {}{}{}",
            bold(),
            gradient_text(title, tick / 3),
            rst()
        ));
        if !subtitle.is_empty() {
            lines.push(format!("  {}{}{}", fg(C_MUTED), subtitle, rst()));
        }
        lines.push(format!(
            "  {}{}{}",
            fg(238),
            "─".repeat(w.saturating_sub(4)),
            rst()
        ));
        lines.push(String::new());
        let avail = term.rows.saturating_sub(lines.len() + 3);
        let per = 2usize; // Zeilen je Eintrag (Titel + Beschreibung)
        let visible = (avail / per).max(1);
        let first = if sel >= visible { sel + 1 - visible } else { 0 };
        for (i, it) in items.iter().enumerate().skip(first).take(visible) {
            let on = i == sel;
            let num = if i < 9 {
                format!("{}", i + 1)
            } else {
                " ".to_string()
            };
            let mark = if on {
                format!("{}▌{}", fg(C_ACCENT), rst())
            } else {
                " ".to_string()
            };
            let head = format!(" {} {}  {}  {}", num, it.icon, it.label, "");
            if on {
                lines.push(format!(
                    " {}{}{}{}{}",
                    mark,
                    bg(24),
                    bold(),
                    pad_right(&format!("{}{}", fg(255), head), w.saturating_sub(4)),
                    rst()
                ));
                lines.push(format!(
                    " {}{}{}{}",
                    mark,
                    bg(24),
                    pad_right(&format!("{}     {}", fg(117), it.desc), w.saturating_sub(4)),
                    rst()
                ));
            } else {
                lines.push(format!(
                    "  {}{}{}",
                    fg(252),
                    pad_right(&head, w.saturating_sub(4)),
                    rst()
                ));
                lines.push(format!(
                    "  {}{}{}",
                    fg(C_MUTED),
                    pad_right(&format!("     {}", it.desc), w.saturating_sub(4)),
                    rst()
                ));
            }
        }
        while lines.len() + 2 < term.rows {
            lines.push(String::new());
        }
        lines.push(format!(
            "  {}{}{}{}",
            hint("↑↓", "wählen"),
            hint("Enter", "öffnen"),
            hint("1-9", "Direktwahl"),
            hint("q", "zurück")
        ));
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
pub(super) fn checklist(
    term: &mut Term,
    title: &str,
    subtitle: &str,
    items: &[(String, String)],
    initial: &[bool],
) -> Option<Vec<bool>> {
    let mut on: Vec<bool> = initial.to_vec();
    let mut sel = 0usize;
    loop {
        term.resize();
        let w = term.cols;
        let mut lines: Vec<String> = Vec::new();
        lines.push(String::new());
        lines.push(format!("  {}{}{}", bold(), gradient_text(title, 4), rst()));
        lines.push(format!("  {}{}{}", fg(C_MUTED), subtitle, rst()));
        lines.push(format!(
            "  {}{}{}",
            fg(238),
            "─".repeat(w.saturating_sub(4)),
            rst()
        ));
        lines.push(String::new());
        for (i, (label, desc)) in items.iter().enumerate() {
            let boxs = if on[i] {
                format!("{}[✔]{}", fg(C_OK), rst())
            } else {
                format!("{}[ ]{}", fg(C_MUTED), rst())
            };
            let cur = i == sel;
            let head = format!(" {} {}", boxs, label);
            if cur {
                lines.push(format!(
                    " {}▌{}{}{}",
                    fg(C_ACCENT),
                    bg(24),
                    pad_right(&head, w.saturating_sub(4)),
                    rst()
                ));
                lines.push(format!(
                    " {}▌{}{}{}",
                    fg(C_ACCENT),
                    bg(24),
                    pad_right(&format!("{}     {}", fg(117), desc), w.saturating_sub(4)),
                    rst()
                ));
            } else {
                lines.push(format!("  {}", pad_right(&head, w.saturating_sub(4))));
                lines.push(format!(
                    "  {}{}{}",
                    fg(C_MUTED),
                    pad_right(&format!("     {}", desc), w.saturating_sub(4)),
                    rst()
                ));
            }
        }
        while lines.len() + 2 < term.rows {
            lines.push(String::new());
        }
        lines.push(format!(
            "  {}{}{}{}",
            hint("↑↓", "wählen"),
            hint("Leertaste", "an/aus"),
            hint("Enter", "weiter"),
            hint("q", "zurück")
        ));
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
pub(super) fn message_box(term: &mut Term, title: &str, text: &[String]) {
    loop {
        term.resize();
        let mut body: Vec<String> = text.to_vec();
        body.push(String::new());
        body.push(format!("{}Beliebige Taste …{}", fg(C_MUTED), rst()));
        let inner = body
            .iter()
            .map(|l| vis_width(l))
            .max()
            .unwrap_or(10)
            .max(30)
            .min(term.cols.saturating_sub(6));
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
pub(super) struct Tab {
    pub(super) title: String,
    pub(super) icon: &'static str,
    pub(super) lines: Vec<String>,
}

#[derive(PartialEq, Clone, Copy)]
pub(super) enum TabsExit {
    Back,
    Export,
    Rescope,
    Reload,
}

/// `build(breite)` liefert die Tabs für die aktuelle Terminalbreite.
pub(super) fn run_tabs(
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
    let mut toast: Option<(String, Instant)> = if toast_init.is_empty() {
        None
    } else {
        Some((toast_init.to_string(), Instant::now()))
    };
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
            pad_right(
                &format!(" {}", head),
                term.cols.saturating_sub(vis_width(&left))
            )
        );
        f.push(titlebar);
        // Tab-Leiste
        let mut strip = String::new();
        let compact = tabs.iter().map(|t| vis_width(&t.title) + 7).sum::<usize>() > term.cols;
        for (i, t) in tabs.iter().enumerate() {
            let label = if compact && i != cur {
                format!(" {}{} ", i + 1, t.icon)
            } else {
                format!(" {} {} {} ", i + 1, t.icon, t.title)
            };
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
        let thumb_h = if total <= body_h {
            body_h
        } else {
            ((body_h * body_h) / total).max(1)
        };
        let thumb_top = if max_scroll == 0 {
            0
        } else {
            scroll[cur] * (body_h - thumb_h) / max_scroll
        };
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
            f.push(format!(
                "{}{}",
                pad_right(&format!(" {}", content), term.cols.saturating_sub(1)),
                sb
            ));
        }
        // Fuß
        let pct = if max_scroll == 0 {
            100
        } else {
            scroll[cur] * 100 / max_scroll
        };
        let pos = format!(
            "{}{} {}–{} / {}  {:>3}% {}",
            fg(C_MUTED),
            rst(),
            (scroll[cur] + 1).min(total.max(1)),
            (scroll[cur] + body_h).min(total),
            total,
            pct,
            rst()
        );
        let keys = format!(
            "{}{}{}{}{}{}",
            hint("←→", "Tabs"),
            hint("↑↓ PgUp/PgDn", "blättern"),
            hint("e", "HTML"),
            hint("s", "Auswahl"),
            hint("?", "Hilfe"),
            hint("q", "zurück")
        );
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
                format!(
                    "{}1 … 9{}                    Tab direkt öffnen",
                    bold(),
                    rst()
                ),
                format!(
                    "{}↑ ↓  j k{}                 zeilenweise scrollen",
                    bold(),
                    rst()
                ),
                format!(
                    "{}PgUp PgDn  Leertaste{}     seitenweise scrollen",
                    bold(),
                    rst()
                ),
                format!("{}g  G  Home End{}           Anfang / Ende", bold(), rst()),
                format!(
                    "{}e{}                        HTML-Report speichern",
                    bold(),
                    rst()
                ),
                format!(
                    "{}s{}                        Zeitraum/Dienst neu wählen",
                    bold(),
                    rst()
                ),
                format!(
                    "{}r{}                        Daten neu einlesen",
                    bold(),
                    rst()
                ),
                format!(
                    "{}q  Esc{}                   zurück zum Menü",
                    bold(),
                    rst()
                ),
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
            Key::Left | Key::BackTab | Key::Char('h') => {
                cur = if cur == 0 { tabs.len() - 1 } else { cur - 1 }
            }
            Key::Char(c) if c.is_ascii_digit() && c != '0' => {
                let n = c as usize - '1' as usize;
                if n < tabs.len() {
                    cur = n;
                }
            }
            Key::Down | Key::Char('j') => scroll[cur] = (scroll[cur] + 1).min(max_scroll),
            Key::Up | Key::Char('k') => scroll[cur] = scroll[cur].saturating_sub(1),
            Key::PgDn | Key::Char(' ') => {
                scroll[cur] = (scroll[cur] + body_h.saturating_sub(1)).min(max_scroll)
            }
            Key::PgUp => scroll[cur] = scroll[cur].saturating_sub(body_h.saturating_sub(1)),
            Key::Home | Key::Char('g') => scroll[cur] = 0,
            Key::End | Key::Char('G') => scroll[cur] = max_scroll,
            Key::Char('e') => {
                *start_tab = cur;
                return TabsExit::Export;
            }
            Key::Char('s') => {
                *start_tab = cur;
                return TabsExit::Rescope;
            }
            Key::Char('r') => {
                *start_tab = cur;
                return TabsExit::Reload;
            }
            Key::Char('?') => help = true,
            Key::Esc | Key::Char('q') | Key::Quit => {
                *start_tab = cur;
                return TabsExit::Back;
            }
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
