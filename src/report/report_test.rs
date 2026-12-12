//! report_test.go. Rewritten: Go's `golang.org/x/net/html` tokenizer and
//! `net/http` client are a small hand tokenizer and a raw `TcpStream` client
//! here; Go's open-swapping test calls `show_with`. Added: golden tests for
//! the escaper and the template (hand-derived from page.go, not run in Go).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use chrono::{Local, TimeZone};

use super::page::{Cell, GAP, LABEL_RE, Line, PageView, ReportView, SectionView, esc, render};
use super::serve::show_with;
use super::*;
use crate::alerts::{
    self, Address, Alert, ArchiveEntry, Autopsy, NetSend, Process, Staged, StoreRead,
};
use crate::autopsy::{self, KIND_DISCORD, KIND_URL};
use crate::config::{ACTION_BLOCK_PROGRAM, ACTION_FREEZE, TIER_CRITICAL};

/// hostile is what a stealer controls: its own file name, the names of the
/// files it made, the addresses it sends to.
const HOSTILE: &str = r#"<script>alert(1)</script>"><img src=x onerror=alert(2)>"#;

/// A Discord webhook address, put together at run time (see PORTING.md).
fn webhook() -> String {
    format!("https://{}.com/api/{}/123/abc", "discord", "webhooks")
}

fn caught() -> Alert {
    let at = Local.with_ymd_and_hms(2026, 11, 26, 18, 4, 31).unwrap();
    let image = r"C:\Users\bob\Downloads\Umbral.exe".to_string();
    let mut a = Alert {
        id: "20261126-180431-2962".into(),
        time: Some(at),
        kind: alerts::KIND_READ.into(),
        tier: TIER_CRITICAL,
        status: "open".into(),
        title: "Possible stealer: Umbral.exe opened your bait".into(),
        process: Some(Process {
            pid: 10608,
            image: image.clone(),
            sha256: "ab".repeat(32),
            ..Default::default()
        }),
        instant: true,
        latency_ms: 98,
        autopsy: Some(Autopsy {
            answer: alerts::ANSWER_READ.into(),
            sent: alerts::SENT_SOME.into(),
            headline: "It opened your Discord token store and then connected to discord.com, so assume it was sent. Act on it now.".into(),
            summary: vec!["Your Discord token store: 000005.ldb at 18:04:31.".into()],
            steps: vec!["Your Discord token store: change your Discord password.".into()],
            bait_at: Some(at),
            reads: vec![StoreRead {
                name: "your Discord token store".into(),
                path: r"C:\Users\bob\AppData\Roaming\discord\Local Storage\leveldb\000005.ldb".into(),
                at: Some(at - chrono::Duration::milliseconds(58)),
                pid: 10608,
                how: "the flight recorder saw it open it".into(),
                ..Default::default()
            }],
            sends: vec![NetSend {
                pid: 10608,
                to: "162.159.135.232:443".into(),
                name: "discord.com".into(),
                first: Some(at),
                bytes: 814,
                after: true,
                ..Default::default()
            }],
            left: vec![r"A copy of itself in your Startup folder: C:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\RzPUk.scr".into()],
            addresses: vec![Address {
                kind: KIND_DISCORD.into(),
                value: webhook(),
                r#where: "memory".into(),
            }],
            ..Default::default()
        }),
        ..Default::default()
    };
    a.add_action(
        ACTION_FREEZE,
        None,
        "1 process(es) frozen the moment it opened the bait",
    );
    a.add_action(ACTION_BLOCK_PROGRAM, None, &image);
    a
}

/// html.UnescapeString, for what the escaper and the page's own text write.
fn unescape(s: &str) -> String {
    s.replace("&#39;", "'")
        .replace("&#34;", "\"")
        .replace("&#43;", "+")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// text is the page with its markup taken out, for what it says.
fn text(page: &[u8]) -> String {
    let s = String::from_utf8_lossy(page);
    let s = regex::Regex::new(r"(?s)<style>.*?</style>")
        .unwrap()
        .replace_all(&s, "");
    let s = regex::Regex::new(r"<[^>]+>").unwrap().replace_all(&s, " ");
    unescape(&s)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn page_says_what_the_terminal_says() {
    let a = caught();
    let page = String::from_utf8(page(&a)).unwrap();
    let txt = text(page.as_bytes());
    // Every line of the terminal's report is on the page, word for word.
    for s in autopsy::render(&a) {
        if s.key != autopsy::SEC_ANSWER && !txt.contains(&s.title) {
            panic!("section {:?} is missing", s.title);
        }
        for l in &s.lines {
            let mut l = l.clone();
            if s.key == autopsy::SEC_PROGRAM
                && let Some(m) = LABEL_RE.captures(&l)
            {
                l = format!("{} {}", &m[1], &m[2]);
            }
            for part in GAP.split(l.trim()) {
                let want = part.split_whitespace().collect::<Vec<_>>().join(" ");
                assert!(txt.contains(&want), "{}: {part:?} is missing", s.key);
            }
        }
    }
    // The headline comes first, with its colour, then the steps.
    assert!(
        page.contains(r#"class="card answer bad""#),
        "the answer isn't marked as bad (it read your data and sent it)"
    );
    let ap = a.autopsy.as_ref().unwrap();
    let h = page.find(&ap.headline);
    let st = page.find("Do this now");
    let rd = page.find("Real data it opened");
    assert!(
        h.is_some() && st > h && rd > st,
        "order: headline {h:?}, steps {st:?}, reads {rd:?}"
    );
    for want in [
        "aba kill 2962",
        "aba resume 2962",
        "dis.gd/request",
        "Fingerprint (SHA-256)",
        "isn't saved anywhere",
        WHERE,
    ] {
        assert!(txt.contains(want), "the page doesn't say {want:?}");
    }
}

/// templateEscape is how html/template writes an apostrophe and the like.
fn template_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('\'', "&#39;")
        .replace('"', "&#34;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('+', "&#43;")
}

#[test]
fn hostile_names_are_only_text() {
    let mut a = caught();
    a.process.as_mut().unwrap().image = format!(r"C:\Users\bob\Downloads\{HOSTILE}.exe");
    a.title = format!("Possible stealer: {HOSTILE}");
    let time = a.time;
    let ap = a.autopsy.as_mut().unwrap();
    ap.headline = HOSTILE.into();
    ap.reads[0].path = format!(r"C:\x\{HOSTILE}");
    ap.left = vec![HOSTILE.into()];
    ap.addresses.push(Address {
        kind: KIND_URL.into(),
        value: format!("javascript:alert(3)//{HOSTILE}"),
        r#where: "file".into(),
    });
    ap.staged = vec![Staged {
        path: format!(r"C:\Users\bob\AppData\Local\Temp\{HOSTILE}.zip"),
        size: 2048,
        appeared: time,
        entries: vec![ArchiveEntry {
            name: HOSTILE.into(),
            what: "a bait".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    a.id = r#"x"><script>alert(4)</script>"#.into();
    let hostile_text = HOSTILE.split_whitespace().collect::<Vec<_>>().join(" ");
    for (name, page) in [
        ("report", page(&a)),
        ("list", index(std::slice::from_ref(&a))),
    ] {
        let s = String::from_utf8(page.clone()).unwrap();
        let bad = markup_problems(&s);
        assert!(
            bad.is_empty(),
            "{name}: the caught program's names made it into the page as markup:\n{}",
            bad.join("\n")
        );
        assert!(
            text(&page).contains(&hostile_text),
            "{name}: the hostile name should still be shown, as text"
        );
        // Nothing is loaded from anywhere, and no script runs.
        let without = s.replace(&webhook(), "");
        for bad in [
            "http://",
            "https://fonts",
            "<link rel=\"stylesheet",
            "src=\"http",
            "@import",
        ] {
            assert!(
                !without.contains(bad),
                "{name}: the page loads something from outside ({bad:?})"
            );
        }
        assert!(
            s.contains("default-src 'none'"),
            "{name}: no content security policy"
        );
    }
}

/// markupProblems reads the page's tags the way a browser does (for the
/// markup this page has: double-quoted attributes, one raw-text `<style>`)
/// and lists anything in it that could run or load something: a script, an
/// image, an event handler, a link out of the page.
fn markup_problems(page: &str) -> Vec<String> {
    let mut bad = Vec::new();
    let mut styles = 0;
    let mut rest = page;
    while let Some(i) = rest.find('<') {
        rest = &rest[i + 1..];
        if !rest.starts_with(|c: char| c.is_ascii_alphabetic()) {
            continue; // an end tag, <!doctype>, or text
        }
        let end = rest.find('>').expect("unclosed tag");
        let tag = &rest[..end];
        rest = &rest[end + 1..];
        let name_end = tag
            .find(|c: char| c.is_whitespace() || c == '/')
            .unwrap_or(tag.len());
        let name = tag[..name_end].to_ascii_lowercase();
        match name.as_str() {
            "script" | "img" | "iframe" | "object" | "embed" | "form" | "input" | "base"
            | "svg" | "math" | "video" | "audio" | "source" => {
                bad.push(format!("element <{name}>"))
            }
            "style" => {
                styles += 1;
                if styles > 1 {
                    bad.push("a second <style>".into());
                }
                rest = &rest[rest.find("</style>").expect("unclosed style")..];
            }
            _ => {}
        }
        for (k, v) in attrs(&tag[name_end..]) {
            let (k, v) = (k.to_ascii_lowercase(), unescape(&v));
            let lv = v.to_ascii_lowercase();
            if k.starts_with("on") || ["src", "style", "srcdoc", "action"].contains(&k.as_str()) {
                bad.push(format!("attribute {k}={v} on <{name}>"));
            } else if k == "href" && !lv.starts_with('#') && lv != "data:," {
                bad.push(format!("link to {v}"));
            } else if (k == "id" || k == "class") && lv.contains(['<', '>', '"', '\'']) {
                bad.push(format!("{k}={v}"));
            }
        }
    }
    bad
}

/// The attributes in a tag's text: `k="v"`, `k=v` or a bare `k`.
fn attrs(mut s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    loop {
        s = s.trim_start_matches(|c: char| c.is_whitespace() || c == '/');
        if s.is_empty() {
            return out;
        }
        let k_end = s
            .find(|c: char| c.is_whitespace() || c == '=')
            .unwrap_or(s.len());
        let k = s[..k_end].to_string();
        s = s[k_end..].trim_start();
        let mut v = String::new();
        if let Some(r) = s.strip_prefix('=') {
            let r = r.trim_start();
            if let Some(q) = r.strip_prefix('"') {
                let e = q.find('"').expect("unclosed attribute");
                v = q[..e].to_string();
                s = &q[e + 1..];
            } else {
                let e = r.find(char::is_whitespace).unwrap_or(r.len());
                v = r[..e].to_string();
                s = &r[e..];
            }
        }
        out.push((k, v));
    }
}

#[test]
fn long_paths_may_break() {
    let mut a = caught();
    let long = format!(
        r"C:\Users\bob\AppData\Local\{}file.dat",
        r"VeryLongFolderNameWithoutSpaces\".repeat(12)
    );
    a.autopsy.as_mut().unwrap().reads[0].path = long.clone();
    let page = String::from_utf8(page(&a)).unwrap();
    assert!(
        page.contains(&format!(
            r#"<span class="c path">{}</span>"#,
            template_escape(&long)
        )),
        "a long path isn't shown whole in a path piece (which may break anywhere)"
    );
    assert!(
        page.contains("overflow-wrap:anywhere"),
        "paths aren't allowed to break"
    );
}

#[test]
fn missing_sections() {
    // The barest autopsy there is: an answer and nothing else.
    let a = Alert {
        id: "20261126-120000-0001".into(),
        kind: alerts::KIND_READ.into(),
        title: "Possible stealer".into(),
        autopsy: Some(Autopsy {
            answer: alerts::ANSWER_NO_SIGN.into(),
            headline: "No sign it opened anything of yours.".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let page = String::from_utf8(page(&a)).unwrap();
    assert!(
        page.contains("No sign it opened anything of yours.") && page.contains("answer good"),
        "the bare answer isn't shown, or not as good news"
    );
    for absent in [
        "Do this now",
        "To be safe",
        "Real data it opened",
        "The program",
        "What ABA did",
    ] {
        assert!(!page.contains(absent), "empty section {absent:?} is shown");
    }
    // No autopsy at all: not a report, nothing on the list.
    let bare = Alert {
        id: "x".into(),
        title: "Bait missing".into(),
        ..Default::default()
    };
    assert!(
        !String::from_utf8(index(&[bare]))
            .unwrap()
            .contains("Bait missing"),
        "an alert without an autopsy is listed as a report"
    );
    assert!(
        String::from_utf8(index(&[]))
            .unwrap()
            .contains("No reports yet"),
        "an empty list should say so"
    );
}

#[test]
fn index_lists_newest_first_and_links_each_report() {
    let (mut older, mut newer) = (caught(), caught());
    older.id = "20261120-100000-aaaa".into();
    newer.id = "20261126-180431-2962".into();
    let page = String::from_utf8(index(&[newer.clone(), older.clone()])).unwrap();
    let n = page.find(r##"href="#r-20261126-180431-2962""##);
    let o = page.find(r##"href="#r-20261120-100000-aaaa""##);
    assert!(
        n.is_some() && o > n,
        "list order: newer at {n:?}, older at {o:?}"
    );
    for id in [&newer.id, &older.id] {
        assert!(
            page.contains(&format!(r#"id="r-{id}""#)),
            "report {id} isn't on the page to link to"
        );
    }
}

// Not in Go: pins the escaper to html/template's htmlReplacementTable.
#[test]
fn escaper_golden() {
    let mut out = String::new();
    esc(&mut out, "<a href='x'>\"Tom & Jerry\" + 1\0é</a>");
    assert_eq!(
        out,
        "&lt;a href=&#39;x&#39;&gt;&#34;Tom &amp; Jerry&#34; &#43; 1\u{FFFD}é&lt;/a&gt;"
    );
}

// Not in Go: the template's output, byte for byte, for a page that goes
// through every branch of it. Hand-derived from page.go's template.
#[test]
fn template_golden() {
    let line = |cells: &[(&str, &'static str)], label: &str| Line {
        cells: cells
            .iter()
            .map(|(t, c)| Cell {
                text: (*t).into(),
                class: c,
            })
            .collect(),
        label: label.into(),
    };
    let v = PageView {
        title: "T<".into(),
        index: true,
        r#where: "W".into(),
        generated: "G".into(),
        reports: vec![ReportView {
            id: "i\"d".into(),
            anchor: "r-i_d".into(),
            program: "p'".into(),
            title: "t+".into(),
            when: "w".into(),
            tone: "bad".into(),
            headline: "h&".into(),
            summary: vec![line(&[("10:00", "time"), ("s", "")], "")],
            steps_title: "S".into(),
            steps: vec![line(&[("aba kill 1", "cmd")], "")],
            sections: vec![
                SectionView {
                    key: "program".into(),
                    title: "P".into(),
                    lines: vec![line(&[(r"C:\x", "path")], "File")],
                },
                SectionView {
                    key: "notes".into(),
                    title: "N".into(),
                    lines: vec![line(&[("n", "")], "")],
                },
            ],
        }],
    };
    let got = String::from_utf8(render(&v)).unwrap();
    let head_end = got.find("<title>").unwrap() + "<title>".len();
    assert!(
        got.starts_with("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
    );
    assert_eq!(
        &got[head_end..head_end + "T&lt;</title>\n<style>\n".len()],
        "T&lt;</title>\n<style>\n"
    );
    let body = &got[got.find("<main class=\"").unwrap()..];
    let want = concat!(
        "<main class=\"index\">\n",
        "<header class=\"top\"><span class=\"brand\">A Better Antivirus</span><span class=\"meta\">Shown G</span></header>\n",
        "\n<section class=\"listing\" id=\"list\">\n<h1>Reports</h1>\n",
        "<p class=\"meta\">Every program ABA caught and looked into, newest first. Pick one to see its full report.</p>\n",
        "<div class=\"card\">\n",
        "<nav class=\"list\"><a href=\"#r-i_d\"><span class=\"dot bad\"></span><span class=\"what\">p&#39;</span> <span class=\"meta\">· w</span><br><span>h&amp;</span></a></nav>\n",
        "\n</div>\n</section>\n",
        "\n",
        "\n<article class=\"report\" id=\"r-i_d\">\n",
        "<a class=\"back\" href=\"#list\">← All reports</a>\n",
        "<h1>t&#43;</h1>\n",
        "<p class=\"meta\">w · alert i&#34;d</p>\n",
        "<section class=\"card answer bad\">\n",
        "<p class=\"headline\">h&amp;</p>\n",
        "<p class=\"line\"><span class=\"c time\">10:00</span><span class=\"c\">s</span></p>\n",
        "</section>\n",
        "<section class=\"card steps\"><h2>S</h2><ul class=\"lines\"><li><span class=\"c cmd\">aba kill 1</span></li></ul></section>\n",
        "\n<section class=\"card sec-program\"><h2>P</h2>\n",
        "<dl><dt>File</dt><dd><span class=\"c path\">C:\\x</span></dd></dl>\n",
        "\n</section>\n",
        "\n<section class=\"card sec-notes\"><h2>N</h2>\n",
        "<ul class=\"lines\"><li><span class=\"c\">n</span></li></ul>\n",
        "</section>\n",
        "\n</article>\n",
        "\n<footer>\n",
        "<p>This page isn't saved anywhere on this computer. ABA keeps its reports where only administrators can read them, because they name ABA's bait files: a stealer that could read them would know which files to leave alone. To see a report again: W.</p>\n",
        "<p>To keep one, print it (Ctrl+P, or ⌘P on a Mac). A copy saved on this computer could be read by any program running as you.</p>\n",
        "</footer>\n</main>\n</body>\n</html>\n",
    );
    assert_eq!(body, want);
    // The page (not the index): no list, no way back to it, and an empty list.
    let one = String::from_utf8(render(&PageView {
        index: false,
        ..v.clone()
    }))
    .unwrap();
    assert!(one.contains("<main class=\"\">\n"));
    assert!(one.contains("</span></header>\n\n\n<article class=\"report\" id=\"r-i_d\">\n\n<h1>"));
    let empty = String::from_utf8(render(&PageView {
        reports: vec![],
        ..v
    }))
    .unwrap();
    assert!(empty.contains("<div class=\"card\">\n<p>No reports yet. ABA writes one each time it catches a program and looks into what it did.</p>\n</div>\n</section>\n\n\n<footer>"));
}

/// A plain HTTP/1.1 request: (status, body). `host` overrides the Host header.
fn request(
    url: &str,
    method: &str,
    host: Option<&str>,
    body: &str,
) -> std::io::Result<(u16, String)> {
    let rest = url.strip_prefix("http://").unwrap();
    let (addr, path) = rest.split_at(rest.find('/').unwrap());
    let mut c = TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_secs(5))?;
    c.set_read_timeout(Some(Duration::from_secs(10)))?;
    write!(
        c,
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        host.unwrap_or(addr),
        body.len()
    )?;
    let mut resp = String::new();
    c.read_to_string(&mut resp)?;
    let code = resp[9..12].parse().unwrap();
    let body = resp.split_once("\r\n\r\n").map(|x| x.1).unwrap_or_default();
    Ok((code, body.to_string()))
}

fn get(url: &str) -> (u16, String) {
    request(url, "GET", None, "").unwrap()
}

#[test]
fn served_once_then_gone() {
    let o = serve(b"<p>the report</p>".to_vec()).unwrap();
    assert!(
        o.url.starts_with("http://127.0.0.1:") && o.url.len() >= "http://127.0.0.1:1/".len() + 32,
        "address {:?}: want 127.0.0.1 and a long random key",
        o.url
    );
    let base = &o.url[..o.url.rfind('/').unwrap()];
    for wrong in [
        format!("{base}/"),
        format!("{base}/favicon.ico"),
        format!("{base}/{}", "0".repeat(32)),
    ] {
        assert_eq!(get(&wrong).0, 404, "{wrong}");
    }
    assert!(
        o.wait(Duration::from_millis(10)).is_err(),
        "wait says it was loaded before anyone had it"
    );
    let (code, body) = get(&o.url);
    assert!(
        code == 200 && body == "<p>the report</p>",
        "first load: {code} {body:?}"
    );
    o.wait(Duration::from_secs(1)).expect("wait after the load");
    let (code, body) = get(&o.url);
    assert!(
        code == 410 && !body.contains("the report</p>"),
        "second load: {code} {body:?}, want it gone"
    );
    o.close();
    assert!(
        request(&o.url, "GET", None, "").is_err(),
        "still answering after close"
    );
}

#[test]
fn wait_says_not_opened() {
    let o = serve(b"x".to_vec()).unwrap();
    let err = o.wait(Duration::from_millis(10)).unwrap_err();
    assert!(err.downcast_ref::<ErrNotOpened>().is_some(), "{err}");
}

#[test]
fn served_only_by_its_own_name() {
    let o = serve(b"x".to_vec()).unwrap();
    // A web page that points its own name at 127.0.0.1 (DNS rebinding) gets nothing.
    let (code, _) = request(&o.url, "GET", Some("evil.example"), "").unwrap();
    assert_eq!(code, 404, "another host name");
    let (code, _) = request(&o.url, "POST", None, "x").unwrap();
    assert_eq!(code, 404, "POST");
    // Neither used up the one load.
    assert_eq!(get(&o.url).0, 200, "the real load after them");
}

#[test]
fn no_store_and_policy_headers() {
    let o = serve(b"x".to_vec()).unwrap();
    let rest = o.url.strip_prefix("http://").unwrap();
    let (addr, path) = rest.split_at(rest.find('/').unwrap());
    let mut c = TcpStream::connect(addr).unwrap();
    write!(c, "GET {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
    let mut resp = String::new();
    c.read_to_string(&mut resp).unwrap();
    let head = resp.split_once("\r\n\r\n").unwrap().0;
    for want in [
        "Cache-Control: no-store",
        "X-Content-Type-Options: nosniff",
        "Referrer-Policy: no-referrer",
    ] {
        assert!(head.contains(want), "missing {want:?} in\n{head}");
    }
    assert!(
        head.lines()
            .any(|l| l.starts_with("Content-Security-Policy:") && l.contains("default-src 'none'")),
        "no content security policy header"
    );
}

#[test]
fn show_opens_the_browser_and_waits() {
    let mut opened = String::new();
    show_with(b"page".to_vec(), |url| {
        opened = url.to_string();
        let url = url.to_string();
        std::thread::spawn(move || get(&url)); // the browser
        Ok(())
    })
    .unwrap();
    assert!(opened.starts_with("http://127.0.0.1:"), "opened {opened:?}");
    assert!(
        request(&opened, "GET", None, "").is_err(),
        "the page is still served after show returned"
    );
}

// Not in Go: the date as Go's "Mon Jan 2 2006, 15:04:05" writes it (no padded day).
#[test]
fn when_is_written_like_go() {
    let mut a = caught();
    a.time = Some(Local.with_ymd_and_hms(2026, 11, 2, 18, 4, 31).unwrap());
    let page = String::from_utf8(page(&a)).unwrap();
    assert!(
        page.contains("Mon Nov 2 2026, 18:04:31 · alert"),
        "date not as Go writes it"
    );
}
