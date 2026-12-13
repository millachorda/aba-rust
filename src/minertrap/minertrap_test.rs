//! Go: `minertrap_test.go`. Kept out of the module's own files so that
//! `pool_names_not_compiled_in` can tell what goes into aba.exe (`*_test.rs`
//! never does).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::ops::Deref;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use super::dns::{DNS_CLASS_IN, DNS_TYPE_A, DNS_TYPE_AAAA, RCODE_FORM_ERR, RCODE_REFUSED};
use super::server::MAX_CONNS;
use super::*;

/// The tests use the list the release ships (Go: `TestMain`).
pub(super) fn setup() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let b = std::fs::read(pools_txt()).expect("miner-pools.txt");
        set_pools(&parse_pools(&b).expect("the shipped list parses"));
    });
}

fn pools_txt() -> String {
    format!(
        "{}/src/minertrap/{}",
        env!("CARGO_MANIFEST_DIR"),
        POOLS_FILE_NAME
    )
}

#[test]
fn pool_list() {
    setup();
    let pools = pools();
    for p in &pools {
        for q in &pools {
            if q != p && p.ends_with(&format!(".{q}")) {
                panic!("pool {p:?} is already covered by {q:?}");
            }
        }
    }
    for must in [
        "hashvault.pro",
        "hashvault.sh",
        "supportxmr.com",
        "moneroocean.stream",
        "nanopool.org",
        "c3pool.com",
        "2miners.com",
        "herominers.com",
        "unmineable.com",
        "xmrpool.eu",
        "monerohash.com",
        "minexmr.com",
        "xmr.f2pool.com",
        "xmr.kryptex.network",
    ] {
        assert!(pools.iter().any(|p| p == must), "{must} is missing");
    }
    assert_eq!(namespaces().len(), 2 * pools.len());
    assert_eq!(test_pool(), "pool.hashvault.pro");
}

#[test]
fn parse_pools_cases() {
    let got =
        parse_pools(b"# comment\r\n\n  Pool.Example.ORG  # trailing\r\nxmr.example.net\n").unwrap();
    assert_eq!(got, ["pool.example.org", "xmr.example.net"]);
    let long = format!("{}.com\n", "a".repeat(64));
    for bad in [
        "",
        "# only comments\n",
        "com\n",
        "example.com\nexample.com\n",
        "exa mple.com\n",
        "-x.example.com\n",
        "example..com\n",
        ".example.com\n",
        "example.com.\n",
        "127.0.0.1\n",
        "*.example.com\n",
        "ex_ample.com\n",
        &long,
        "bücher.de\n",
    ] {
        assert!(
            parse_pools(bad.as_bytes()).is_err(),
            "parse_pools({bad:?}) took it"
        );
    }
    let many: String = (0..=MAX_POOLS)
        .map(|i| format!("p{i}.example.com\n"))
        .collect();
    assert!(
        parse_pools(many.as_bytes()).is_err(),
        "a list of more than MAX_POOLS names was taken"
    );
}

/// The pools' names stay out of the program: in it, they're what antivirus
/// engines look for in a crypto miner. No Rust file that goes into aba.exe may
/// spell one out (`*_test.rs` files and the preview-only ones don't go in).
#[test]
fn pool_names_not_compiled_in() {
    setup();
    let pools = pools();
    let mut stack = vec![std::path::PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src"
    ))];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if !name.ends_with(".rs") || name.ends_with("_test.rs") {
                continue;
            }
            let src = std::fs::read_to_string(&path).unwrap();
            if src.contains("#![cfg(feature = \"preview\")]") {
                continue; // never part of aba.exe
            }
            let embeds = src.contains(concat!("include_", "str!"))
                || src.contains(concat!("include_", "bytes!"));
            assert!(
                !(embeds && src.contains(POOLS_FILE_NAME)),
                "{} embeds {POOLS_FILE_NAME}",
                path.display()
            );
            let lower = src.to_lowercase();
            for p in &pools {
                assert!(
                    !lower.contains(p.as_str()),
                    "{} spells out the pool name {p}",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn match_cases() {
    setup();
    for (name, want) in [
        ("pool.hashvault.pro", "hashvault.pro"),
        ("POOL.HashVault.Pro.", "hashvault.pro"),
        ("hashvault.pro", "hashvault.pro"),
        ("gulf.moneroocean.stream", "moneroocean.stream"),
        ("xmr-eu1.nanopool.org", "nanopool.org"),
        ("xmr.f2pool.com", "xmr.f2pool.com"),
        ("randomxmonero.auto.nicehash.com", "auto.nicehash.com"),
        // Never anything else.
        ("f2pool.com", ""),
        ("btc.f2pool.com", ""),
        ("nicehash.com", ""),
        ("www.nicehash.com", ""),
        ("nothashvault.pro", ""),
        ("hashvault.pro.evil.com", ""),
        ("supportxmr.co", ""),
        ("github.com", ""),
        ("xmrig.com", ""),
        ("microsoft.com", ""),
        ("", ""),
        (".", ""),
    ] {
        assert_eq!(
            match_pool(name).unwrap_or_default(),
            want,
            "match_pool({name:?})"
        );
    }
}

/// Builds a DNS question.
fn query(id: u16, name: &str, typ: u16) -> Vec<u8> {
    let mut b = vec![
        (id >> 8) as u8,
        id as u8,
        0x01,
        0x00,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    for l in name.split('.') {
        b.push(l.len() as u8);
        b.extend_from_slice(l.as_bytes());
    }
    b.push(0);
    b.extend_from_slice(&typ.to_be_bytes());
    b.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    b
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

#[test]
fn answer_cases() {
    setup();
    let ip = ADDR_IP;
    let (resp, q) = answer(&query(0x1234, "pool.hashvault.pro", DNS_TYPE_A), ip).unwrap();
    assert!(
        q.pool == "hashvault.pro" && q.name == "pool.hashvault.pro",
        "{q:?}"
    );
    assert!(
        resp[0] == 0x12
            && resp[1] == 0x34
            && resp[2] & 0x80 != 0
            && resp[3] & 0x0f == 0
            && be16(&resp, 6) == 1,
        "bad header {:x?}",
        &resp[..12]
    );
    assert_eq!(&resp[resp.len() - 4..], &[127, 97, 98, 97]);
    // IPv6: the name exists, with no IPv6 address.
    let (resp, _) = answer(&query(1, "pool.hashvault.pro", DNS_TYPE_AAAA), ip).unwrap();
    assert!(
        resp[3] & 0x0f == 0 && be16(&resp, 6) == 0,
        "AAAA: {:x?}",
        &resp[..12]
    );
    // Anything else is refused, never answered.
    for n in ["example.com", "hashvault.pro.example.com", "a.b"] {
        let (resp, q) = answer(&query(2, n, DNS_TYPE_A), ip).unwrap();
        assert!(
            u16::from(resp[3] & 0x0f) == RCODE_REFUSED && be16(&resp, 6) == 0 && q.pool.is_empty(),
            "{n}: {:x?}",
            &resp[..12]
        );
    }
    // A reply is never answered (no loops), and garbage gets no answer or an error code.
    let mut r = query(3, "pool.hashvault.pro", DNS_TYPE_A);
    r[2] |= 0x80;
    assert!(answer(&r, ip).is_err(), "answered a reply");
    assert!(answer(&[1, 2, 3], ip).is_err(), "answered a scrap");
    let mut ptr = query(4, "a", DNS_TYPE_A)[..12].to_vec();
    ptr.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
    let (resp, _) = answer(&ptr, ip).unwrap();
    assert_eq!(
        u16::from(resp[3] & 0x0f),
        RCODE_FORM_ERR,
        "a compressed question: {resp:x?}"
    );
}

/// The check of Go's `FuzzAnswer`, for one input.
fn check_answer(b: &[u8]) {
    if let Ok((resp, q)) = answer(b, ADDR_IP) {
        assert!(resp.len() >= 12, "short reply");
        if !q.pool.is_empty() {
            assert!(match_pool(&q.name).is_some(), "answered {:?}", q.name);
        }
    }
}

/// Go: `FuzzAnswer`, run on its seed corpus (Rust has no built-in fuzzing).
#[test]
fn fuzz_answer_seeds() {
    setup();
    check_answer(&query(1, "pool.hashvault.pro", DNS_TYPE_A));
    check_answer(&[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 63]);
}

#[test]
fn answer_garbage() {
    setup();
    // xorshift64*: Go's test uses math/rand's PCG; any fixed sequence does.
    let mut s: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = |n: u64| {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        s.wrapping_mul(0x2545_F491_4F6C_DD1D) % n
    };
    let real = query(1, "pool.hashvault.pro", 1);
    for i in 0..20000 {
        let mut b: Vec<u8> = (0..next(80)).map(|_| next(256) as u8).collect();
        if i % 2 == 0 && b.len() > 12 {
            let n = b.len().min(real.len());
            b[..n].copy_from_slice(&real[..n]); // a real start, then noise
        }
        check_answer(&b);
    }
}

const XMRIG_LOGIN: &str = r##"{"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"43iNancbmDEMOkv43M","pass":"RealBigTonka#","agent":"XMRig/6.24.0 (Windows NT 10.0; Win64; x64) libuv/1.51.0 msvc/2022","rigid":"","algo":["cn/1","rx/0","rx/wow","rx/arq"]}}"##;

#[test]
fn parse_message_cases() {
    let (l, id) = parse_message(XMRIG_LOGIN.as_bytes()).unwrap();
    assert!(
        id == "1"
            && l.method == "login"
            && l.wallet == "43iNancbmDEMOkv43M"
            && l.pass == "RealBigTonka#"
            && l.agent.starts_with("XMRig/6.24.0")
            && l.algo.len() == 4,
        "{l:?}"
    );
    let (l, _) =
        parse_message(br#"{"id":2,"method":"mining.authorize","params":["RVNwallet.rig1","x"]}"#)
            .unwrap();
    assert!(
        l.wallet == "RVNwallet.rig1" && l.pass == "x",
        "authorize: {l:?}"
    );
    let (l, _) =
        parse_message(br#"{"id":1,"method":"mining.subscribe","params":["SRBMiner-MULTI/2.4.0","EthereumStratum/1.0.0"]}"#)
            .unwrap();
    assert!(
        l.agent == "SRBMiner-MULTI/2.4.0" && l.wallet.is_empty(),
        "subscribe: {l:?}"
    );
    let (l, _) = parse_message(
        br#"{"id":1,"method":"eth_submitLogin","worker":"w1","params":["0xabc","x"]}"#,
    )
    .unwrap();
    assert!(l.wallet == "0xabc" && l.rig == "w1", "eth: {l:?}");
    // Not a miner.
    let braces = "{".repeat(5000);
    for s in [
        "",
        "{}",
        "[]",
        "null",
        r#"{"method":"getjob"}"#,
        r#"{"method":"eth_call","params":[]}"#,
        "GET / HTTP/1.1",
        r#"{"method":"login""#,
        r#"{"jsonrpc":"2.0","method":"initialize"}"#,
        &braces,
    ] {
        assert!(
            parse_message(s.as_bytes()).is_none(),
            "{s:?} taken for a miner"
        );
    }
    // Wrong types where strings belong: still a miner, nothing made up.
    let (l, _) = parse_message(br#"{"method":"login","params":{"login":42,"agent":["x"]}}"#)
        .expect("odd types");
    assert!(
        l.wallet.is_empty() && l.agent.is_empty(),
        "odd types: {l:?}"
    );
    let (l, _) =
        parse_message(br#"{"method":"mining.authorize","params":[1,2]}"#).expect("odd params");
    assert!(l.wallet.is_empty(), "odd params: {l:?}");
    // Huge: refused. Long fields: cut. Control characters and text-reordering ones: dropped.
    let huge = format!(
        r#"{{"method":"login","params":{{"login":"{}"}}}}"#,
        "a".repeat(MAX_LINE)
    );
    assert!(
        parse_message(huge.as_bytes()).is_none(),
        "a huge message was taken"
    );
    let long = format!(
        r#"{{"method":"login","params":{{"login":"{}","agent":"evil\u001b[2J{}agent\nline"}}}}"#,
        "w".repeat(1000),
        "\\u202e" // a JSON escape: the character itself would be a text-reordering one in this file
    );
    let (l, _) = parse_message(long.as_bytes()).unwrap();
    assert!(
        l.wallet.len() <= 210
            && !l.agent.contains(['\x1b', '\n', '\u{202e}'])
            && l.agent == "evil[2Jagentline",
        "not cleaned: {} {:?}",
        l.wallet.len(),
        l.agent
    );
}

/// The check of Go's `FuzzParseMessage`, for one input.
fn check_parse_message(b: &[u8]) {
    let Some((l, _)) = parse_message(b) else {
        return;
    };
    let all = format!("{}{}{}{}", l.wallet, l.agent, l.pass, l.rig);
    assert!(
        is_stratum(&l.method)
            && l.wallet.len() <= 250
            && l.agent.len() <= 350
            && l.algo.len() <= 16
            && !all.contains(['\0', '\n', '\r', '\x1b']),
        "{l:?}"
    );
}

/// Go: `FuzzParseMessage`, run on its seed corpus.
#[test]
fn fuzz_parse_message_seeds() {
    check_parse_message(XMRIG_LOGIN.as_bytes());
    check_parse_message(br#"{"id":2,"method":"mining.authorize","params":["w","x"]}"#);
    check_parse_message(br#"{"method":"eth_submitLogin","params":[1,{"a":[]}]}"#);
}

/// A started trap, stopped when dropped (Go: `t.Cleanup(tr.Stop)`).
struct Running(Arc<Trap>);

impl Deref for Running {
    type Target = Trap;
    fn deref(&self) -> &Trap {
        &self.0
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.stop();
    }
}

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn run(tr: Trap) -> Running {
    let tr = Arc::new(tr);
    tr.start().unwrap();
    Running(tr)
}

/// Runs a trap on 127.0.0.1 with free ports.
fn start_trap() -> (Running, Receiver<Catch>) {
    setup();
    let (tx, rx) = channel();
    let mut tr = Trap::new(LOCALHOST, 0, vec![0]);
    tr.on_catch = Some(Box::new(move |c| {
        let _ = tx.send(c);
    }));
    tr.logf = Some(Box::new(|a| eprintln!("{a}")));
    (run(tr), rx)
}

fn dial(tr: &Trap) -> TcpStream {
    TcpStream::connect(tr.status().pool[0]).unwrap()
}

fn wait(caught: &Receiver<Catch>) -> Catch {
    caught
        .recv_timeout(Duration::from_secs(5))
        .expect("not caught")
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    )
}

#[test]
fn trap_plain() {
    let (tr, caught) = start_trap();
    let mut c = dial(&tr);
    c.write_all(format!("{XMRIG_LOGIN}\n").as_bytes()).unwrap();
    let got = wait(&caught);
    assert!(
        got.login.wallet == "43iNancbmDEMOkv43M"
            && !got.tls
            && got.client == c.local_addr().unwrap()
            && got.server == c.peer_addr().unwrap(),
        "{got:?}"
    );
    // It's held, and told nothing: no job to mine.
    c.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    match c.read(&mut [0u8; 10]) {
        Err(e) if is_timeout(&e) => {}
        r => panic!("the miner was answered ({r:?})"),
    }
}

/// Takes any certificate, as `InsecureSkipVerify` does (test only).
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[test]
fn trap_tls() {
    let (tr, caught) = start_trap();
    let raw = dial(&tr);
    #[allow(deprecated)] // see server::self_signed
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
        .with_no_client_auth();
    let conn =
        rustls::ClientConnection::new(Arc::new(cfg), "pool.hashvault.pro".try_into().unwrap())
            .unwrap();
    let mut c = rustls::StreamOwned::new(conn, raw);
    while c.conn.is_handshaking() {
        c.conn.complete_io(&mut c.sock).unwrap();
    }
    c.write_all(format!("{XMRIG_LOGIN}\n").as_bytes()).unwrap();
    c.flush().unwrap();
    let got = wait(&caught);
    assert!(
        got.tls && got.sni == "pool.hashvault.pro" && !got.login.agent.is_empty(),
        "{got:?}"
    );
    assert_eq!(got.pool(), ("pool.hashvault.pro".to_string(), true));
}

#[test]
fn trap_subscribe_then_authorize() {
    let (tr, caught) = start_trap();
    let mut c = dial(&tr);
    c.write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"T-Rex/0.26.8\"]}\n")
        .unwrap();
    let mut line = String::new();
    BufReader::new(&c).read_line(&mut line).unwrap();
    assert!(
        line.contains(r#""id":1"#) && serde_json::from_str::<serde_json::Value>(&line).is_ok(),
        "subscribe reply {line:?}"
    );
    c.write_all(b"{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"RVN123.w\",\"x\"]}\n")
        .unwrap();
    let got = wait(&caught);
    assert!(
        got.login.wallet == "RVN123.w" && got.login.agent == "T-Rex/0.26.8",
        "{:?}",
        got.login
    );
}

#[test]
fn trap_not_miners() {
    let (tr, caught) = start_trap();
    // A browser opening the pool's website: told why, never caught.
    let mut c = dial(&tr);
    c.write_all(b"GET / HTTP/1.1\r\nHost: supportxmr.com\r\n\r\n")
        .unwrap();
    let mut b = Vec::new();
    let _ = c.read_to_end(&mut b);
    let page = String::from_utf8_lossy(&b);
    assert!(
        page.starts_with("HTTP/1.1 403") && page.contains("aba miners off"),
        "web page: {page:?}"
    );
    // Garbage, an endless line, a client that says nothing then leaves.
    let mut g = dial(&tr);
    g.write_all(&[0, 1, 2, 3, b'\n']).unwrap();
    let _ = g.read_to_end(&mut Vec::new());
    let mut h = dial(&tr);
    let mut hw = h.try_clone().unwrap();
    std::thread::spawn(move || {
        let _ = hw.write_all(&vec![b'x'; 4 * MAX_LINE]);
    });
    h.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    if let Err(e) = h.read_to_end(&mut Vec::new()) {
        assert!(!is_timeout(&e), "an endless line wasn't cut off");
    }
    drop(dial(&tr));
    if let Ok(c) = caught.recv_timeout(Duration::from_millis(300)) {
        panic!("caught {c:?}");
    }
}

#[test]
fn trap_many_connections() {
    let (tr, caught) = start_trap();
    // Far more than it holds at once: the extra ones are turned away, and the
    // trap still works after.
    let mut conns = Vec::new();
    for _ in 0..MAX_CONNS + 40 {
        match TcpStream::connect(tr.status().pool[0]) {
            Ok(c) => conns.push(c),
            Err(_) => break,
        }
    }
    drop(conns);
    std::thread::sleep(Duration::from_millis(200));
    let mut c = dial(&tr);
    c.write_all(format!("{XMRIG_LOGIN}\n").as_bytes()).unwrap();
    wait(&caught);
}

#[test]
fn trap_dns_and_recent_names() {
    setup();
    let heard = Arc::new(Mutex::new(Vec::<Query>::new()));
    let h = heard.clone();
    let (tx, caught) = channel();
    // The DNS port is picked for UDP; TCP on the same number can be taken by
    // a socket of another test running in parallel (then the trap quietly
    // serves UDP only, like the Go version). Try again on another port.
    let mut attempt = 0;
    let (_tr, st, dns, mut tc) = loop {
        attempt += 1;
        let (h, tx) = (h.clone(), tx.clone());
        let mut tr = Trap::new(LOCALHOST, 0, vec![0]);
        tr.on_query = Some(Box::new(move |q| h.lock().unwrap().push(q)));
        tr.on_catch = Some(Box::new(move |c| {
            let _ = tx.send(c);
        }));
        let tr = run(tr);
        let st = tr.status();
        assert!(!st.dns.is_empty(), "no DNS: {:?}", st.failed);
        let dns: SocketAddr = st.dns.parse().unwrap();
        match TcpStream::connect(dns) {
            Ok(tc) => break (tr, st, dns, tc),
            Err(e) if attempt < 20 => {
                let _ = e;
                tr.stop();
            }
            Err(e) => panic!("no DNS over TCP after {attempt} tries: {e}"),
        }
    };
    let u = UdpSocket::bind((LOCALHOST, 0)).unwrap();
    u.connect(dns).unwrap();
    u.send(&query(7, "gulf.moneroocean.stream", DNS_TYPE_A))
        .unwrap();
    u.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut buf = [0u8; 512];
    let n = u.recv(&mut buf).unwrap();
    assert_eq!(&buf[n - 4..n], &[127, 0, 0, 1], "dns: {:x?}", &buf[..n]);
    // Over TCP too.
    let q = query(8, "example.org", DNS_TYPE_A);
    let mut msg = (q.len() as u16).to_be_bytes().to_vec();
    msg.extend_from_slice(&q);
    tc.write_all(&msg).unwrap();
    tc.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut ln = [0u8; 2];
    tc.read_exact(&mut ln).unwrap();
    let mut resp = vec![0u8; u16::from_be_bytes(ln) as usize];
    tc.read_exact(&mut resp).unwrap();
    assert_eq!(
        u16::from(resp[3] & 0x0f),
        RCODE_REFUSED,
        "tcp dns: {resp:x?}"
    );
    // A plain login right after: the pool it looked up is the one it wanted.
    let mut c = TcpStream::connect(st.pool[0]).unwrap();
    c.write_all(format!("{XMRIG_LOGIN}\n").as_bytes()).unwrap();
    let got = wait(&caught);
    assert_eq!(
        got.pool(),
        ("gulf.moneroocean.stream".to_string(), false),
        "{:?}",
        got.names
    );
    assert_eq!(
        heard.lock().unwrap().len(),
        2,
        "heard {:?}",
        heard.lock().unwrap()
    );
    // Two pools looked up: the last one before it connected is the likely one.
    u.send(&query(9, "pool.hashvault.pro", DNS_TYPE_A)).unwrap();
    u.recv(&mut buf).unwrap();
    let mut c2 = TcpStream::connect(st.pool[0]).unwrap();
    c2.write_all(format!("{XMRIG_LOGIN}\n").as_bytes()).unwrap();
    let got = wait(&caught);
    assert!(
        got.pool().0 == "pool.hashvault.pro" && got.names.len() == 2,
        "pool {:?} ({:?})",
        got.pool(),
        got.names
    );
}

#[test]
fn trap_stop() {
    let (tr, _caught) = start_trap();
    let mut c = dial(&tr);
    let addr = tr.status().pool[0];
    tr.stop();
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    match c.read(&mut [0u8; 1]) {
        Ok(0) => {}
        Err(e) if !is_timeout(&e) => {}
        r => panic!("an open connection survived stop: {r:?}"),
    }
    assert!(
        TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_err(),
        "still listening after stop"
    );
    tr.stop(); // twice is fine
}

#[test]
fn trap_port_taken() {
    let l = TcpListener::bind((LOCALHOST, 0)).unwrap();
    let taken = l.local_addr().unwrap().port();
    let tr = run(Trap::new(LOCALHOST, 0, vec![taken, 0]));
    let st = tr.status();
    assert!(st.pool.len() == 1 && st.failed.len() == 1, "{st:?}");
}

#[test]
fn trap_stop_is_prompt_and_frees_ports() {
    setup();
    let tr = run(Trap::new(LOCALHOST, 0, vec![0, 0]));
    let st = tr.status();
    let dns: SocketAddr = st.dns.parse().unwrap();
    let t = Instant::now();
    tr.stop();
    assert!(
        t.elapsed() < Duration::from_secs(1),
        "stop took {:?}",
        t.elapsed()
    );
    for a in &st.pool {
        TcpListener::bind(a).unwrap_or_else(|e| panic!("{a} still taken: {e}"));
    }
    UdpSocket::bind(dns).unwrap_or_else(|e| panic!("DNS {dns} still taken: {e}"));
}

#[test]
fn trap_idle_does_not_spin() {
    let (tr, caught) = start_trap();
    std::thread::sleep(Duration::from_millis(50)); // let the thread reach its wait
    let before = tr.wakes.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(300));
    let after = tr.wakes.load(Ordering::Relaxed);
    assert_eq!(after, before, "the idle trap woke {} times", after - before);
    // And it still works.
    let mut c = dial(&tr);
    c.write_all(format!("{XMRIG_LOGIN}\n").as_bytes()).unwrap();
    wait(&caught);
}
