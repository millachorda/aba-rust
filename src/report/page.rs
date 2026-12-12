//! The page (Go: `page.go`).

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use chrono::{DateTime, Local};
use regex::Regex;

use super::WHERE;
use crate::alerts::Alert;
use crate::autopsy::{self, Section};

/// The order the page shows the sections in: the answer and what to do
/// first, then what it took and where it went, then the details. Anything
/// `autopsy::render` adds later that isn't listed comes at the end.
const ORDER: [&str; 15] = [
    autopsy::SEC_ANSWER,
    autopsy::SEC_STEPS,
    autopsy::SEC_UNSURE,
    autopsy::SEC_READS,
    autopsy::SEC_SENT,
    autopsy::SEC_LEFT,
    autopsy::SEC_STAGED,
    autopsy::SEC_ADDRESSES,
    autopsy::SEC_LEADS,
    autopsy::SEC_PROGRAM,
    autopsy::SEC_DID,
    autopsy::SEC_WATCHED,
    autopsy::SEC_OPEN,
    autopsy::SEC_EVIDENCE,
    autopsy::SEC_NOTES,
];

/// cell is a piece of a report line: the report's lines put two spaces
/// between their parts (a time, a name, a path), which the page shows as
/// separate pieces.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Cell {
    pub text: String,
    /// "time", "path", "cmd", "tag" or ""
    pub class: &'static str,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Line {
    pub cells: Vec<Cell>,
    /// "File" in "File: C:\…" (the program's details)
    pub label: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct SectionView {
    pub key: String,
    pub title: String,
    pub lines: Vec<Line>,
}

/// reportView is one report, ready for the template.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ReportView {
    pub id: String,
    pub anchor: String,
    pub program: String,
    pub title: String,
    pub when: String,
    pub tone: String,
    pub headline: String,
    pub summary: Vec<Line>,
    pub steps_title: String,
    pub steps: Vec<Line>,
    pub sections: Vec<SectionView>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct PageView {
    pub title: String,
    /// the list of every report
    pub index: bool,
    pub reports: Vec<ReportView>,
    /// how to get back to the reports
    pub r#where: String,
    pub generated: String,
}

fn generated(now: DateTime<Local>) -> String {
    now.format("%a %b %-d %Y, %H:%M").to_string()
}

/// Page is the full report of one alert, as a complete HTML page.
pub fn page(a: &Alert) -> Vec<u8> {
    render(&PageView {
        title: format!("ABA report: {}", a.exe_name()),
        r#where: WHERE.into(),
        generated: generated(Local::now()),
        reports: vec![view(a)],
        ..Default::default()
    })
}

/// Index is every report, newest first, as one page: a list, and each report
/// shown when it's picked from the list (no script: the page's own links).
/// Alerts without an autopsy aren't reports and are left out.
pub fn index(list: &[Alert]) -> Vec<u8> {
    render(&PageView {
        title: "ABA reports".into(),
        index: true,
        r#where: WHERE.into(),
        generated: generated(Local::now()),
        reports: list
            .iter()
            .filter(|a| a.autopsy.is_some())
            .map(view)
            .collect(),
    })
}

fn view(a: &Alert) -> ReportView {
    let mut r = ReportView {
        id: a.id.clone(),
        anchor: anchor(&a.id),
        program: a.exe_name(),
        title: a.title.clone(),
        tone: autopsy::tone(a.autopsy.as_ref()).into(),
        ..Default::default()
    };
    if let Some(t) = a.time {
        r.when = t.format("%a %b %-d %Y, %H:%M:%S").to_string();
    }
    let mut by_key: HashMap<String, Section> = HashMap::new();
    let mut keys = Vec::new();
    for s in autopsy::render(a) {
        if !by_key.contains_key(&s.key) {
            keys.push(s.key.clone());
        }
        by_key.insert(s.key.clone(), s);
    }
    if let Some(s) = by_key.get(autopsy::SEC_ANSWER)
        && !s.lines.is_empty()
    {
        r.headline = s.lines[0].clone();
        r.summary = lines(&s.key, &s.lines[1..]);
    }
    if let Some(s) = by_key.get(autopsy::SEC_STEPS) {
        r.steps_title = s.title.clone();
        r.steps = lines(&s.key, &s.lines);
    }
    let mut done: HashSet<&str> = HashSet::from([autopsy::SEC_ANSWER, autopsy::SEC_STEPS]);
    let mut add_sec = |k: &str, r: &mut ReportView| {
        let Some(s) = by_key.get(k) else { return };
        if done.contains(k) {
            return;
        }
        done.insert(s.key.as_str());
        r.sections.push(SectionView {
            key: k.into(),
            title: s.title.clone(),
            lines: lines(k, &s.lines),
        });
    };
    for k in ORDER.iter().copied().chain(keys.iter().map(String::as_str)) {
        add_sec(k, &mut r);
    }
    r
}

/// anchor is the name a report goes by within the page: its alert ID, with
/// nothing but letters, digits and dashes.
pub(super) fn anchor(id: &str) -> String {
    let safe: String = id
        .chars()
        .map(|r| {
            if r == '-' || r.is_ascii_alphanumeric() {
                r
            } else {
                '_'
            }
        })
        .collect();
    format!("r-{safe}")
}

pub(super) static GAP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r" {2,}").unwrap());
// [0-9], not \d: Go's \d is ASCII only.
static CLOCK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]{1,2}:[0-9]{2}(:[0-9]{2})?$").unwrap());
pub(super) static LABEL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Z][A-Za-z0-9 ()-]{0,30}): (.+)$").unwrap());
static PATH_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^("?[A-Za-z]:\\|\\\\|/|~/|[a-z]+://)"#).unwrap());

fn lines(key: &str, input: &[String]) -> Vec<Line> {
    let mut out = Vec::new();
    for l in input {
        let mut ln = Line::default();
        let mut l = l.as_str();
        if key == autopsy::SEC_PROGRAM
            && let Some(m) = LABEL_RE.captures(l)
        {
            ln.label = m[1].to_string();
            l = m.get(2).unwrap().as_str();
        }
        for (i, p) in GAP.split(l.trim()).enumerate() {
            ln.cells.push(Cell {
                text: p.to_string(),
                class: class_of(key, i, p),
            });
        }
        out.push(ln);
    }
    out
}

fn class_of(key: &str, i: usize, p: &str) -> &'static str {
    if i == 0 && CLOCK_RE.is_match(p) {
        "time"
    } else if p.starts_with("aba ") {
        "cmd"
    } else if i == 0
        && ((key == autopsy::SEC_WATCHED && p.split_whitespace().count() <= 2)
            || (key == autopsy::SEC_ADDRESSES && p.len() <= 16))
    {
        "tag"
    } else if looks_like_path(p) {
        "path"
    } else {
        ""
    }
}

/// looksLikePath: a piece that is a file path or an address (not a sentence
/// that mentions one), which gets a fixed-width font.
fn looks_like_path(p: &str) -> bool {
    if p.contains(". ") || p.contains(": ") {
        return false; // a sentence
    }
    PATH_START.is_match(p)
        || (p.len() == 64 && p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// html/template's escaper for the contexts this page uses: text, `<title>`
/// (RCDATA) and double-quoted attribute values all share Go's
/// `htmlReplacementTable`.
pub(super) fn esc(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '\0' => out.push('\u{FFFD}'),
            '"' => out.push_str("&#34;"),
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#39;"),
            '+' => out.push_str("&#43;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
}

/// The `cells` template.
fn cells(out: &mut String, l: &Line) {
    for c in &l.cells {
        out.push_str("<span class=\"c");
        if !c.class.is_empty() {
            out.push(' ');
            esc(out, c.class);
        }
        out.push_str("\">");
        esc(out, &c.text);
        out.push_str("</span>");
    }
}

/// The page: everything in it is escaped as html/template does (file names,
/// web addresses and program names come from the caught program, which chose
/// them). No script, nothing loaded from anywhere, and the policy at the top
/// says so to the browser too. This is Go's template, written out: the static
/// text is copied from it verbatim, and so are the newlines between actions.
pub(super) fn render(v: &PageView) -> Vec<u8> {
    let mut o = String::with_capacity(16 * 1024);
    o.push_str(HEAD);
    esc(&mut o, &v.title);
    o.push_str(STYLE);
    if v.index {
        o.push_str("index");
    }
    o.push_str("\">\n<header class=\"top\"><span class=\"brand\">A Better Antivirus</span><span class=\"meta\">Shown ");
    esc(&mut o, &v.generated);
    o.push_str("</span></header>\n");
    if v.index {
        o.push_str("\n<section class=\"listing\" id=\"list\">\n<h1>Reports</h1>\n<p class=\"meta\">Every program ABA caught and looked into, newest first. Pick one to see its full report.</p>\n<div class=\"card\">\n");
        if v.reports.is_empty() {
            o.push_str("<p>No reports yet. ABA writes one each time it catches a program and looks into what it did.</p>");
        } else {
            o.push_str("<nav class=\"list\">");
            for r in &v.reports {
                // A URL fragment in Go, which percent-escapes it: anchor() leaves
                // nothing that needs it, so it's the same as the attribute escaper.
                o.push_str("<a href=\"#");
                esc(&mut o, &r.anchor);
                o.push_str("\"><span class=\"dot ");
                esc(&mut o, &r.tone);
                o.push_str("\"></span><span class=\"what\">");
                esc(&mut o, &r.program);
                o.push_str("</span> <span class=\"meta\">· ");
                esc(&mut o, &r.when);
                o.push_str("</span><br><span>");
                esc(&mut o, &r.headline);
                o.push_str("</span></a>");
            }
            o.push_str("</nav>\n");
        }
        o.push_str("\n</div>\n</section>\n");
    }
    o.push('\n');
    for r in &v.reports {
        o.push_str("\n<article class=\"report\" id=\"");
        esc(&mut o, &r.anchor);
        o.push_str("\">\n");
        if v.index {
            o.push_str("<a class=\"back\" href=\"#list\">← All reports</a>");
        }
        o.push_str("\n<h1>");
        esc(&mut o, &r.title);
        o.push_str("</h1>\n<p class=\"meta\">");
        esc(&mut o, &r.when);
        o.push_str(" · alert ");
        esc(&mut o, &r.id);
        o.push_str("</p>\n<section class=\"card answer ");
        esc(&mut o, &r.tone);
        o.push_str("\">\n<p class=\"headline\">");
        esc(&mut o, &r.headline);
        o.push_str("</p>\n");
        for l in &r.summary {
            o.push_str("<p class=\"line\">");
            cells(&mut o, l);
            o.push_str("</p>");
        }
        o.push_str("\n</section>\n");
        if !r.steps.is_empty() {
            o.push_str("<section class=\"card steps\"><h2>");
            esc(&mut o, &r.steps_title);
            o.push_str("</h2><ul class=\"lines\">");
            for l in &r.steps {
                o.push_str("<li>");
                cells(&mut o, l);
                o.push_str("</li>");
            }
            o.push_str("</ul></section>");
        }
        o.push('\n');
        for s in &r.sections {
            o.push_str("\n<section class=\"card sec-");
            esc(&mut o, &s.key);
            o.push_str("\"><h2>");
            esc(&mut o, &s.title);
            o.push_str("</h2>\n");
            if s.key == "program" {
                o.push_str("<dl>");
                for l in &s.lines {
                    o.push_str("<dt>");
                    esc(&mut o, &l.label);
                    o.push_str("</dt><dd>");
                    cells(&mut o, l);
                    o.push_str("</dd>");
                }
                o.push_str("</dl>\n");
            } else {
                o.push_str("<ul class=\"lines\">");
                for l in &s.lines {
                    o.push_str("<li>");
                    cells(&mut o, l);
                    o.push_str("</li>");
                }
                o.push_str("</ul>");
            }
            o.push_str("\n</section>\n");
        }
        o.push_str("\n</article>\n");
    }
    o.push_str("\n<footer>\n<p>This page isn't saved anywhere on this computer. ABA keeps its reports where only administrators can read them, because they name ABA's bait files: a stealer that could read them would know which files to leave alone. To see a report again: ");
    esc(&mut o, &v.r#where);
    o.push_str(".</p>\n<p>To keep one, print it (Ctrl+P, or ⌘P on a Mac). A copy saved on this computer could be read by any program running as you.</p>\n</footer>\n</main>\n</body>\n</html>\n");
    o.into_bytes()
}

// Go's template text, up to and including `<title>`, and from `</title>` to
// `<main class="`: copied from page.go as is.
const HEAD: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<link rel="icon" href="data:,">
<title>"##;
const STYLE: &str = r##"</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--text:#1b1e24;--dim:#5b6472;--line:#e2e5ea;--code:#eef0f3;
--bad:#b4232c;--bad-bg:#fdeced;--warn:#8a5a00;--warn-bg:#fff4d6;--good:#1d7a3e;--good-bg:#e5f6ea;--accent:#2457c5}
@media (prefers-color-scheme:dark){:root{--bg:#111318;--card:#1a1d24;--text:#e7e9ee;--dim:#a0a8b6;--line:#2c313b;--code:#242832;
--bad:#ff7b82;--bad-bg:#3a1c20;--warn:#ffc65c;--warn-bg:#352a12;--good:#6fd894;--good-bg:#16301f;--accent:#8fb0ff}}
*{box-sizing:border-box}
body{margin:0;overflow-wrap:anywhere;background:var(--bg);color:var(--text);font:16px/1.55 "Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif}
main{max-width:58rem;margin:0 auto;padding:2rem 1.25rem 3rem}
header.top{display:flex;justify-content:space-between;align-items:baseline;gap:1rem;flex-wrap:wrap;margin-bottom:1.25rem}
.brand{font-weight:600;color:var(--dim);letter-spacing:.02em}
.meta{color:var(--dim);font-size:.9rem}
h1{font-size:1.5rem;line-height:1.3;margin:.1rem 0 .3rem}
h2{font-size:1.1rem;margin:0 0 .6rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:1.1rem 1.3rem;margin:0 0 1rem}
.answer{border-left:6px solid var(--warn);background:var(--warn-bg)}
.answer.bad{border-left-color:var(--bad);background:var(--bad-bg)}
.answer.good{border-left-color:var(--good);background:var(--good-bg)}
.headline{font-size:1.3rem;font-weight:650;line-height:1.35;margin:0 0 .5rem}
.answer.bad .headline{color:var(--bad)}.answer.good .headline{color:var(--good)}.answer.warn .headline{color:var(--warn)}
.steps{border:2px solid var(--text)}
.steps li{margin:.35rem 0;font-size:1.05rem}
ul.lines{list-style:none;margin:0;padding:0}
ul.lines li{padding:.4rem 0;border-top:1px solid var(--line)}
ul.lines li:first-child{border-top:0;padding-top:0}
p.line{margin:.35rem 0}
.c{margin-right:.6rem}
.time{font-variant-numeric:tabular-nums;color:var(--dim);font-weight:600}
.path,.cmd{font-family:ui-monospace,"Cascadia Mono",Consolas,Menlo,monospace;font-size:.9em;overflow-wrap:anywhere;word-break:break-word}
.path{background:var(--code);border-radius:4px;padding:0 .25rem}
.cmd{background:var(--code);border-radius:4px;padding:.05rem .35rem;font-weight:600}
.tag{display:inline-block;font-size:.8rem;font-weight:600;border:1px solid var(--line);border-radius:999px;padding:0 .5rem;color:var(--dim)}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.3rem 1rem;margin:0}
dt{color:var(--dim)}dd{margin:0;overflow-wrap:anywhere}
.note{color:var(--dim);font-size:.9rem}
nav.list a{display:block;text-decoration:none;color:inherit;padding:.7rem .2rem;border-top:1px solid var(--line)}
nav.list a:first-of-type{border-top:0}
nav.list a:hover .what{text-decoration:underline}
.dot{display:inline-block;width:.7rem;height:.7rem;border-radius:50%;background:var(--warn);margin-right:.5rem}
.dot.bad{background:var(--bad)}.dot.good{background:var(--good)}
.what{font-weight:600}
.back{display:inline-block;margin-bottom:1rem;color:var(--accent)}
.index .report{display:none}
.index .report:target{display:block}
.index:has(.report:target) .listing{display:none}
footer{color:var(--dim);font-size:.85rem;margin-top:2rem;border-top:1px solid var(--line);padding-top:1rem}
@media print{
:root{--bg:#fff;--card:#fff;--text:#000;--dim:#333;--line:#bbb;--code:#f2f2f2;
--bad:#a1121b;--bad-bg:#fdeced;--warn:#6e4700;--warn-bg:#fff4d6;--good:#14632f;--good-bg:#e5f6ea;--accent:#1d4fb8}
body{font-size:11pt}main{max-width:none;padding:0}
.card{break-inside:avoid;border-color:#bbb}
.back{display:none}
.index:has(.report:target) .report:not(:target){display:none}
}
</style>
</head>
<body>
<main class=""##;
