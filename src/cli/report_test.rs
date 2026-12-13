use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread;

use super::{NO_PAUSE, commands, show_page_to};

/// Go checks `aba report(s)` on the whole root (group "respond" too); the
/// group is core's root, so this checks this module's commands.
#[test]
fn report_commands_are_there() {
    let cmds = commands();
    for name in ["report", "reports"] {
        let c = cmds
            .iter()
            .find(|c| c.get_name() == name)
            .unwrap_or_else(|| panic!("no `aba {name}`"));
        assert!(
            c.get_arguments().any(|a| a.get_id() == "no-browser"),
            "`aba {name}` has no --no-browser"
        );
        assert!(!c.is_hide_set(), "`aba {name}` should be listed");
    }
}

/// Fetches url with a bare HTTP/1.1 GET (no proxy): status line and body.
fn get(url: &str) -> io::Result<(String, String)> {
    let rest = url.strip_prefix("http://").unwrap();
    let (host, path) = rest.split_at(rest.find('/').unwrap());
    let mut c = TcpStream::connect(host)?;
    write!(
        c,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )?;
    let mut b = String::new();
    c.read_to_string(&mut b)?;
    let (head, body) = b.split_once("\r\n\r\n").unwrap_or((&b, ""));
    Ok((head.lines().next().unwrap_or("").into(), body.into()))
}

/// Stdout as a pipe: what's written arrives on the channel.
struct Pipe(mpsc::Sender<Vec<u8>>);

impl Write for Pipe {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let _ = self.0.send(b.to_vec());
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn no_browser(_: &str) -> anyhow::Result<()> {
    panic!("--no-browser opened the browser")
}

/// --no-browser prints the one-time address first, on a line of its own,
/// and returns once the page has been fetched: what the e2e test and anyone
/// without a browser on this computer use.
#[test]
fn show_page_prints_the_address_and_waits_for_the_load() {
    let (tx, rx) = mpsc::channel();
    NO_PAUSE.store(false, Ordering::SeqCst);
    let done = thread::spawn(move || {
        show_page_to(
            &mut Pipe(tx),
            b"<p>the report</p>".to_vec(),
            true,
            no_browser,
        )
    });
    let mut out = Vec::new();
    while !out.contains(&b'\n') {
        out.extend(rx.recv().expect("nothing printed"));
    }
    let out = String::from_utf8(out).unwrap();
    let url = out.lines().next().unwrap().trim().to_string();
    assert!(
        url.starts_with("http://127.0.0.1:"),
        "first line {url:?}, want the page's address"
    );
    let (status, body) = get(&url).unwrap();
    assert!(status.contains("200"), "status {status:?}");
    assert_eq!(body, "<p>the report</p>", "page");
    done.join().unwrap().expect("showPage");
    assert!(
        NO_PAUSE.load(Ordering::SeqCst),
        "the window should close by itself once the page is open"
    );
    assert!(
        get(&url).is_err(),
        "the page is still served after the command ended"
    );
}

/// Without --no-browser the address goes to the browser (here a fake that
/// loads it), and a browser that can't be started is told about.
#[test]
fn show_page_opens_the_browser() {
    let mut out = Vec::new();
    show_page_to(&mut out, b"page".to_vec(), false, |url| {
        assert_eq!(get(url).unwrap().1, "page");
        Ok(())
    })
    .unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("Opening it in your web browser"), "{out}");
    assert!(!out.contains("http://"), "{out}");

    let mut out = Vec::new();
    show_page_to(&mut out, b"page".to_vec(), false, |url| {
        get(url).unwrap();
        anyhow::bail!("no browser")
    })
    .unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(
        out.contains("Couldn't open the browser (no browser)") && out.contains("http://127.0.0.1:"),
        "{out}"
    );
}
