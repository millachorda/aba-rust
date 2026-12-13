//! ABA's terminal look: colours, layout helpers and the small part of
//! lipgloss (styles, widths, wrapping, borders) the screens use.
//!
//! One palette everywhere: green for "protected / yes / go", red for danger,
//! amber for "look at this", sky for information, and two greys for
//! secondary text. Everything adapts to light terminals.

use std::io::IsTerminal;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::{DateTime, Local};

use crate::config::{TIER_CRITICAL, TIER_INFO, TIER_WARN, Tier};

/// A colour for light and for dark terminals (lipgloss.AdaptiveColor).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdaptiveColor {
    pub light: &'static str,
    pub dark: &'static str,
}

/// A style's colour: adaptive, or one fixed `#RRGGBB`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Color {
    Adaptive(AdaptiveColor),
    Rgb(u8, u8, u8),
}

const fn ac(light: &'static str, dark: &'static str) -> Color {
    Color::Adaptive(AdaptiveColor { light, dark })
}

pub const LEAF: Color = ac("#1E8A4C", "#7BD88F");
pub const JAW: Color = ac("#C4314B", "#FF6B85");
pub const AMBER: Color = ac("#B26B00", "#FFC66D");
pub const SKY: Color = ac("#1F6FB2", "#7CC4FF");
pub const MUTED: Color = ac("#5B6472", "#9AA3B2");
pub const FAINT: Color = ac("#9CA3AF", "#5C6370");
pub const BORDER: Color = ac("#D1D5DB", "#3B4252");
pub const TEXT: Color = ac("#111827", "#E5E9F0");
/// text on a green fill
pub const INK: Color = ac("#FFFFFF", "#0B1F12");
/// quiet fills (blurred buttons, empty bar)
pub const SHADE: Color = ac("#E5E7EB", "#2A303B");

/// A box border (lipgloss.Border).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BorderKind {
    Rounded,
    Thick,
}

/// A lipgloss style, reduced to what ABA uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Style {
    fg: Option<Color>,
    bg: Option<Color>,
    bold: bool,
    reverse: bool,
    /// top, right, bottom, left
    pad: [usize; 4],
    margin_right: usize,
    margin_bottom: usize,
    width: usize,
    border: Option<BorderKind>,
    border_fg: Option<Color>,
}

impl Style {
    pub const fn new() -> Style {
        Style {
            fg: None,
            bg: None,
            bold: false,
            reverse: false,
            pad: [0; 4],
            margin_right: 0,
            margin_bottom: 0,
            width: 0,
            border: None,
            border_fg: None,
        }
    }
    pub const fn fg(mut self, c: Color) -> Style {
        self.fg = Some(c);
        self
    }
    pub const fn bg(mut self, c: Color) -> Style {
        self.bg = Some(c);
        self
    }
    pub const fn bold(mut self, b: bool) -> Style {
        self.bold = b;
        self
    }
    pub(crate) const fn reverse(mut self) -> Style {
        self.reverse = true;
        self
    }
    /// Padding(vertical, horizontal).
    pub const fn padding(mut self, v: usize, h: usize) -> Style {
        self.pad = [v, h, v, h];
        self
    }
    pub const fn padding_left(mut self, n: usize) -> Style {
        self.pad[3] = n;
        self
    }
    pub const fn margin_right(mut self, n: usize) -> Style {
        self.margin_right = n;
        self
    }
    pub const fn margin_bottom(mut self, n: usize) -> Style {
        self.margin_bottom = n;
        self
    }
    /// Width of the block, padding included, border not (assumed lipgloss v1
    /// behaviour; Go's comment "card border and padding take 6 columns" fits it).
    pub const fn width(mut self, w: usize) -> Style {
        self.width = w;
        self
    }
    pub const fn border(mut self, b: BorderKind, c: Color) -> Style {
        self.border = Some(b);
        self.border_fg = Some(c);
        self
    }

    /// Render applies the style the way lipgloss does: wrap to the width,
    /// colour each line, pad, line up, then draw the border.
    pub fn render(&self, s: &str) -> String {
        let s = s.replace('\t', "    ").replace("\r\n", "\n");
        let [pt, pr, pb, pl] = self.pad;
        let s = if self.width > 0 {
            wrap(&s, self.width.saturating_sub(pl + pr).max(1))
        } else {
            s
        };
        let sgr = self.sgr();
        let ws = Style {
            bg: self.bg,
            ..Style::new()
        }
        .sgr();
        let mut lines: Vec<String> = s
            .split('\n')
            .map(|l| {
                let mut o = paint(&ws, &" ".repeat(pl));
                o += &paint(&sgr, l);
                o += &paint(&ws, &" ".repeat(pr));
                o
            })
            .collect();
        for _ in 0..pt {
            lines.insert(0, String::new());
        }
        for _ in 0..pb {
            lines.push(String::new());
        }
        if lines.len() > 1 || self.width > 0 {
            let widest = lines.iter().map(|l| cells(l)).max().unwrap_or(0);
            let to = widest.max(self.width);
            for l in &mut lines {
                let short = to - cells(l);
                *l += &paint(&ws, &" ".repeat(short));
            }
        }
        if let Some(b) = self.border {
            let (h, v, tl, tr, bl, br) = match b {
                BorderKind::Rounded => ("─", "│", "╭", "╮", "╰", "╯"),
                BorderKind::Thick => ("━", "┃", "┏", "┓", "┗", "┛"),
            };
            let bs = Style {
                fg: self.border_fg,
                ..Style::new()
            }
            .sgr();
            let w = lines.iter().map(|l| cells(l)).max().unwrap_or(0);
            let mut out = vec![paint(&bs, &format!("{tl}{}{tr}", h.repeat(w)))];
            for l in &lines {
                out.push(format!("{}{l}{}", paint(&bs, v), paint(&bs, v)));
            }
            out.push(paint(&bs, &format!("{bl}{}{br}", h.repeat(w))));
            lines = out;
        }
        if self.margin_right > 0 {
            for l in &mut lines {
                *l += &" ".repeat(self.margin_right);
            }
        }
        let mut out = lines.join("\n");
        for _ in 0..self.margin_bottom {
            out.push('\n');
        }
        out
    }

    /// The SGR parameters ("1;38;2;…"), empty without colour.
    fn sgr(&self) -> String {
        if !color_on() {
            return String::new();
        }
        let mut p: Vec<String> = Vec::new();
        if self.bold {
            p.push("1".into());
        }
        if self.reverse {
            p.push("7".into());
        }
        if let Some(c) = self.fg {
            let (r, g, b) = rgb(c);
            p.push(format!("38;2;{r};{g};{b}"));
        }
        if let Some(c) = self.bg {
            let (r, g, b) = rgb(c);
            p.push(format!("48;2;{r};{g};{b}"));
        }
        p.join(";")
    }
}

impl Default for Style {
    fn default() -> Style {
        Style::new()
    }
}

fn paint(sgr: &str, s: &str) -> String {
    if sgr.is_empty() || s.is_empty() {
        return s.to_string();
    }
    format!("\x1b[{sgr}m{s}\x1b[0m")
}

fn rgb(c: Color) -> (u8, u8, u8) {
    match c {
        Color::Rgb(r, g, b) => (r, g, b),
        Color::Adaptive(a) => {
            let h = if has_dark_background() {
                a.dark
            } else {
                a.light
            };
            let v = u32::from_str_radix(h.trim_start_matches('#'), 16).unwrap_or(0);
            ((v >> 16) as u8, (v >> 8) as u8, v as u8)
        }
    }
}

/// termenv on Windows is assumed to report a black background (not checked
/// against its source), so Go's ABA uses the dark palette there. The light
/// values are kept for other systems.
fn has_dark_background() -> bool {
    true
}

/// Whether styles are drawn at all, as termenv's profile is assumed to work
/// (from memory, not its source): none when stdout isn't a terminal or
/// NO_COLOR is set; CLICOLOR_FORCE turns it on anyway.
fn color_on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let env = |k: &str| std::env::var(k).unwrap_or_default();
        if !env("NO_COLOR").is_empty() {
            return false;
        }
        let forced = !env("CLICOLOR_FORCE").is_empty() && env("CLICOLOR_FORCE") != "0";
        // shortcut: true colour or nothing (termenv also has 256 colours for
        // Windows builds before 14931), upgrade if those matter.
        (forced || (is_tty() && env("CLICOLOR") != "0")) && crossterm::ansi_support::supports_ansi()
    })
}

pub const BOLD: Style = Style::new().bold(true).fg(TEXT);
pub const PLAIN: Style = Style::new().fg(TEXT);
pub const DIM: Style = Style::new().fg(MUTED);
pub const FAINTER: Style = Style::new().fg(FAINT);
pub const GOOD: Style = Style::new().fg(LEAF);
pub const BAD: Style = Style::new().fg(JAW);
pub const WARN: Style = Style::new().fg(AMBER);
pub const INFO: Style = Style::new().fg(SKY);
pub const CODE: Style = Style::new().fg(LEAF).bold(true);
pub const TITLE: Style = Style::new().bold(true).fg(TEXT).margin_bottom(1);
pub const SECTION: Style = Style::new().bold(true).fg(LEAF);
pub const CARD: Style = Style::new()
    .border(BorderKind::Rounded, BORDER)
    .padding(0, 2);

pub const ICON_OK: &str = "✓";
pub const ICON_BAD: &str = "✗";
pub const ICON_WARN: &str = "!";
pub const ICON_DOT: &str = "•";
pub const ICON_ARR: &str = "›";

/// IsTTY reports whether stdout is an interactive terminal.
pub fn is_tty() -> bool {
    std::io::stdout().is_terminal()
}

/// ForceWidth fixes the layout width (previews and tests); 0 = the terminal's.
pub static FORCE_WIDTH: AtomicUsize = AtomicUsize::new(0);

/// Width of the terminal (80 if unknown), capped for readability.
pub fn width() -> usize {
    let f = FORCE_WIDTH.load(Ordering::Relaxed);
    if f > 0 {
        return f;
    }
    // Go asks about stdout itself: a redirected stdout has no size.
    if !is_tty() {
        return 80;
    }
    match crossterm::terminal::size() {
        Ok((w, _)) if w > 0 => (w as usize).min(100),
        _ => 80,
    }
}

// ---- ANSI-aware text helpers (x/ansi) ----

/// Splits s into escape sequences (true) and single characters (false).
fn tokens(s: &str) -> Vec<(&str, bool)> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < s.len() {
        if b[i] == 0x1b && i + 1 < s.len() && b[i + 1] == b'[' {
            let mut j = i + 2;
            while j < s.len() && !(0x40..=0x7e).contains(&b[j]) {
                j += 1;
            }
            let end = (j + 1).min(s.len());
            out.push((&s[i..end], true));
            i = end;
            continue;
        }
        let n = s[i..].chars().next().map_or(1, char::len_utf8);
        out.push((&s[i..i + n], false));
        i += n;
    }
    out
}

/// Strip removes ANSI escape sequences.
pub(crate) fn strip(s: &str) -> String {
    tokens(s)
        .into_iter()
        .filter(|t| !t.1)
        .map(|t| t.0)
        .collect()
}

/// Display width of s, escape sequences left out (lipgloss.Width: the widest
/// line).
// shortcut: one cell per character (no East Asian wide characters); add
// unicode-width if names in CJK scripts must line up.
pub(crate) fn cells(s: &str) -> usize {
    strip(s)
        .split('\n')
        .map(|l| l.chars().count())
        .max()
        .unwrap_or(0)
}

/// Word-wraps s at limit cells; words longer than a line are broken. Escape
/// sequences are kept where they were.
pub fn wrap(s: &str, limit: usize) -> String {
    let mut w = Wrapper {
        out: Vec::new(),
        cur: String::new(),
        cur_w: 0,
        limit,
    };
    for line in s.split('\n') {
        // the word being read (with its escape codes) and the spaces before it
        let (mut word, mut word_w, mut spaces) = (String::new(), 0, 0);
        for (t, esc) in tokens(line) {
            if !esc && t == " " {
                if word_w > 0 {
                    w.place(&word, word_w, spaces);
                    (word, word_w, spaces) = (String::new(), 0, 0);
                }
                spaces += 1;
                continue;
            }
            word.push_str(t);
            word_w += usize::from(!esc);
        }
        w.place(&word, word_w, spaces);
        w.out.push(std::mem::take(&mut w.cur));
        w.cur_w = 0;
    }
    w.out.join("\n")
}

struct Wrapper {
    out: Vec<String>,
    cur: String,
    cur_w: usize,
    limit: usize,
}

impl Wrapper {
    /// Adds a word after its spaces, on a new line if it doesn't fit (the
    /// spaces at a break go). Runs of spaces inside a line stay, as in x/ansi.
    fn place(&mut self, word: &str, word_w: usize, spaces: usize) {
        if word_w == 0 {
            self.cur.push_str(word);
            return;
        }
        let mut spaces = spaces;
        if self.cur_w > 0 && self.cur_w + spaces + word_w > self.limit {
            self.out.push(std::mem::take(&mut self.cur));
            self.cur_w = 0;
            spaces = 0;
        }
        self.cur += &" ".repeat(spaces);
        self.cur_w += spaces;
        // hard-break a word longer than a line
        for (t, esc) in tokens(word) {
            if !esc && self.cur_w >= self.limit {
                self.out.push(std::mem::take(&mut self.cur));
                self.cur_w = 0;
            }
            self.cur.push_str(t);
            self.cur_w += usize::from(!esc);
        }
    }
}

/// Truncate shortens s to n display cells with an ellipsis. Colour codes in s
/// are kept intact (and closed), so a styled string can be cut too.
pub fn truncate(s: &str, n: usize) -> String {
    if n <= 1 || cells(s) <= n {
        return s.to_string();
    }
    let mut out = String::new();
    let mut w = 0;
    let mut cut = false;
    for (t, esc) in tokens(s) {
        if esc {
            out.push_str(t);
            continue;
        }
        if cut {
            continue;
        }
        if w + 1 > n - 1 {
            out.push('…');
            cut = true;
            continue;
        }
        out.push_str(t);
        w += 1;
    }
    out
}

/// TruncateMiddle keeps the start and end of a path.
pub fn truncate_middle(s: &str, n: usize) -> String {
    let r: Vec<char> = s.chars().collect();
    if r.len() <= n || n < 8 {
        return s.to_string();
    }
    let keep = (n - 1) / 2;
    let head: String = r[..keep].iter().collect();
    let tail: String = r[r.len() - (n - 1 - keep)..].iter().collect();
    format!("{head}…{tail}")
}

/// Puts blocks side by side, top-aligned (lipgloss.JoinHorizontal(Top, …)).
pub fn join_horizontal(blocks: &[&str]) -> String {
    let split: Vec<Vec<&str>> = blocks.iter().map(|b| b.split('\n').collect()).collect();
    let h = split.iter().map(Vec::len).max().unwrap_or(0);
    let mut out = vec![String::new(); h];
    for b in &split {
        let w = b.iter().map(|l| cells(l)).max().unwrap_or(0);
        for (i, line) in out.iter_mut().enumerate() {
            let l = b.get(i).copied().unwrap_or("");
            line.push_str(l);
            line.push_str(&" ".repeat(w - cells(l)));
        }
    }
    out.join("\n")
}

// ---- logo ----

/// The wordmark: "ABA" in half-block letters, two rows tall.
const LOGO_ROWS: [&str; 2] = ["▄▀█ █▄▄ ▄▀█", "█▀█ █▄█ █▀█"];

/// Logo renders the wordmark with a soft green gradient.
pub fn logo() -> Vec<String> {
    let (mut from, mut to) = ([0x9B, 0xF0, 0xAA], [0x3F, 0xB8, 0xAF]);
    if !has_dark_background() {
        (from, to) = ([0x1E, 0x8A, 0x4C], [0x0F, 0x76, 0x6E]);
    }
    let lerp = |a: i32, b: i32, t: f64| (a as f64 + (b - a) as f64 * t + 0.5) as u8;
    LOGO_ROWS
        .iter()
        .map(|row| {
            let runes: Vec<char> = row.chars().collect();
            let mut b = String::new();
            for (i, r) in runes.iter().enumerate() {
                if *r == ' ' {
                    b.push(' ');
                    continue;
                }
                let t = i as f64 / (runes.len() - 1) as f64;
                let c = Color::Rgb(
                    lerp(from[0], to[0], t),
                    lerp(from[1], to[1], t),
                    lerp(from[2], to[2], t),
                );
                b += &Style::new().fg(c).render(&r.to_string());
            }
            b
        })
        .collect()
}

/// Banner is the two-line header on every interactive screen: the wordmark,
/// the name, and what this screen is.
pub fn banner(subtitle: &str) -> String {
    let logo = logo();
    let name = BOLD.render("A Better Antivirus");
    format!(
        " {}   {name}\n {}   {}",
        logo[0],
        logo[1],
        DIM.render(subtitle)
    )
}

// ---- building blocks ----

/// TierBadge renders a coloured tier label.
pub fn tier_badge(t: &Tier) -> String {
    let s = Style::new().bold(true).padding(0, 1);
    let hex = |r, g, b| Color::Rgb(r, g, b);
    if *t == TIER_CRITICAL {
        return s
            .fg(hex(0xFF, 0xFF, 0xFF))
            .bg(hex(0xD7, 0x26, 0x3D))
            .render("CRITICAL");
    }
    if *t == TIER_WARN {
        return s
            .fg(hex(0x1A, 0x1A, 0x1A))
            .bg(hex(0xFF, 0xB0, 0x00))
            .render("SUSPICIOUS");
    }
    if *t == TIER_INFO {
        return s
            .fg(hex(0xFF, 0xFF, 0xFF))
            .bg(hex(0x3B, 0x82, 0xF6))
            .render("INFO");
    }
    s.render(&t.as_str().to_uppercase())
}

/// TierWord is a coloured tier name without a background (for tables).
pub fn tier_word(t: &Tier) -> String {
    if *t == TIER_CRITICAL {
        return BAD.bold(true).render("critical");
    }
    if *t == TIER_WARN {
        return WARN.render("suspicious");
    }
    INFO.render("info")
}

/// TierDot is a small coloured marker for a tier.
pub fn tier_dot(t: &Tier) -> String {
    if *t == TIER_CRITICAL {
        return BAD.render("●");
    }
    if *t == TIER_WARN {
        return WARN.render("●");
    }
    INFO.render("●")
}

/// Check renders ✓/✗ with a label.
pub fn check(ok: bool, label: &str) -> String {
    if ok {
        return format!("{} {label}", GOOD.render(ICON_OK));
    }
    format!("{} {label}", BAD.render(ICON_BAD))
}

fn pad_right(s: &str, w: usize) -> String {
    format!("{s}{}", " ".repeat(w.saturating_sub(s.chars().count())))
}

/// KV renders aligned key/value rows.
pub fn kv(rows: &[[String; 2]]) -> String {
    let w = rows.iter().map(|r| cells(&r[0])).max().unwrap_or(0);
    rows.iter()
        .map(|r| format!("{}  {}", DIM.render(&pad_right(&r[0], w)), r[1]))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Bar renders a thin progress bar of width cells, done/total filled.
pub fn bar(done: usize, total: usize, width: usize) -> String {
    if total == 0 || width == 0 {
        return String::new();
    }
    let n = done * width / total;
    GOOD.render(&"━".repeat(n)) + &Style::new().fg(SHADE).render(&"━".repeat(width - n))
}

/// Rule is a faint horizontal line.
pub fn rule(width: usize) -> String {
    Style::new().fg(BORDER).render(&"─".repeat(width))
}

/// Callout is an amber "heads up" line with a ! marker, wrapped to width.
pub fn callout(text: &str, width: usize) -> String {
    let body = Style::new()
        .width(width.saturating_sub(2))
        .fg(TEXT)
        .render(text);
    body.split('\n')
        .enumerate()
        .map(|(i, l)| {
            if i == 0 {
                format!("{} {l}", WARN.bold(true).render("!"))
            } else {
                format!("  {l}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Ago formats a time relative to now.
pub fn ago(t: Option<DateTime<Local>>) -> String {
    let Some(t) = t else {
        return "never".into();
    };
    let d = Local::now() - t;
    if d < chrono::Duration::minutes(1) {
        return "just now".into();
    }
    if d < chrono::Duration::hours(1) {
        return format!("{}m ago", d.num_minutes());
    }
    if d < chrono::Duration::hours(48) {
        return format!("{}h ago", d.num_hours());
    }
    format!("{}d ago", d.num_hours() / 24)
}

/// Until formats a remaining duration.
pub fn until(t: Option<DateTime<Local>>) -> String {
    let Some(t) = t else {
        return "ended".into();
    };
    let d = t - Local::now();
    if d <= chrono::Duration::zero() {
        return "ended".into();
    }
    let hours = d.num_milliseconds() as f64 / 3_600_000.0;
    if d > chrono::Duration::hours(48) {
        return format!("{} days left", (hours / 24.0 + 0.5) as i64);
    }
    if d > chrono::Duration::hours(1) {
        return format!("{}h left", hours as i64);
    }
    format!("{}m left", d.num_minutes() + 1)
}

/// Println prints with a trailing newline.
pub fn println(s: &[&str]) {
    println!("{}", s.join(" "));
}

/// Fail prints an error line (`{e:#}`: the whole chain, like Go's Error()).
pub fn fail(err: &anyhow::Error) {
    eprintln!(
        "\n{}{}",
        BAD.bold(true).render(&format!("{ICON_BAD} ")),
        PLAIN.render(&format!("{err:#}"))
    );
}

/// Hint prints a dim hint with a highlighted command.
pub fn hint(text: &str, cmd: &str) -> String {
    DIM.render(&format!("{text} ")) + &CODE.render(cmd)
}

/// Cmd lists commands with what they do, aligned:  aba test   watch it…
pub fn cmd(rows: &[[String; 2]]) -> String {
    let w = rows.iter().map(|r| cells(&r[0])).max().unwrap_or(0);
    rows.iter()
        .map(|r| {
            format!(
                "{}   {}",
                CODE.render(&pad_right(&r[0], w)),
                DIM.render(&r[1])
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn rand_byte() -> u8 {
    let mut b = [0u8; 1];
    crate::clipbait::rand_bytes(&mut b);
    b[0]
}

/// Heading is a section title preceded by a blank line.
pub fn heading(s: &str) -> String {
    format!("\n{}", SECTION.render(s))
}

/// Tagline is the one-liner shown under the name.
pub const TAGLINE: &str = "it's not an antivirus. it's a better one.";

#[cfg(test)]
mod tests {
    use super::*;

    // Not in Go: the escape-aware helpers, fed real escape codes (tests run
    // without a terminal, so styles render plain there).
    #[test]
    fn helpers_skip_escape_codes() {
        let red = "\x1b[38;2;255;0;0m";
        let s = format!("{red}critical    frozen\x1b[0m");
        assert_eq!(strip(&s), "critical    frozen");
        assert_eq!(cells(&s), 18);
        let t = truncate(&s, 10);
        assert_eq!(strip(&t), "critical …");
        assert!(t.starts_with(red) && t.ends_with("\x1b[0m"), "{t:?}");
        // runs of spaces stay inside a line and go at a break
        assert_eq!(strip(&wrap(&s, 30)), "critical    frozen");
        assert_eq!(strip(&wrap(&s, 10)), "critical\nfrozen");
        assert_eq!(wrap("abcdefghij", 4), "abcd\nefgh\nij");
        assert_eq!(wrap("  a  b", 10), "  a  b");
    }

    #[test]
    fn render_pads_and_boxes() {
        let s = Style::new().padding(0, 1).width(6).render("ab");
        assert_eq!(s, " ab   ");
        let b = Style::new()
            .border(BorderKind::Rounded, BORDER)
            .render("x\nyz");
        assert_eq!(strip(&b), "╭──╮\n│x │\n│yz│\n╰──╯");
        assert_eq!(join_horizontal(&["a\nb", " ", "cc"]), "a cc\nb   ");
    }
}
