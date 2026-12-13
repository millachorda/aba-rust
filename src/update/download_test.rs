use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use sha2::{Digest, Sha256};

use super::update_test::{keypair, public_b64};
use super::*;

/// fakeReleases serves one release, v9.9.9, the way GitHub does: its JSON,
/// and its files, the checksum list signed with a key of the test's own.
/// Go's `httptest.NewTLSServer`: HTTPS on 127.0.0.1 with a self-signed
/// certificate, and a client that takes it (Go: `srv.Client()`).
fn fake_releases(files: &[(&str, &[u8])], tamper: &str) -> (Source, Release) {
    let k = keypair();
    let mut sums = String::new();
    for (name, b) in files {
        let h: String = Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        sums += &format!("{h}  {name}\n");
    }
    let mut all: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    all.insert(
        format!("{SUMS_NAME}.sig"),
        B64.encode(k.sign(sums.as_bytes())).into_bytes(),
    );
    all.insert(SUMS_NAME.into(), sums.into_bytes());
    for (name, b) in files {
        all.insert(name.to_string(), b.to_vec());
    }
    if !tamper.is_empty() {
        let mut t = b"tampered ".to_vec();
        t.extend_from_slice(&all[tamper]);
        all.insert(tamper.into(), t);
    }

    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = l.local_addr().unwrap().to_string();
    let base = format!("https://{host}");
    let rel = Release {
        tag: "v9.9.9".into(),
        assets: all
            .keys()
            .map(|name| Asset {
                name: name.clone(),
                url: format!("{base}/dl/{name}"),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    let mut routes: BTreeMap<String, Vec<u8>> = all
        .into_iter()
        .map(|(name, b)| (format!("/dl/{name}"), b))
        .collect();
    routes.insert(
        "/releases/tags/v9.9.9".into(),
        serde_json::to_vec(&rel).unwrap(),
    );
    serve(l, Arc::new(routes));

    let tls = native_tls::TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .build()
        .unwrap();
    let src = Source {
        public_key: public_b64(&k),
        releases_api: format!("{base}/releases"),
        trusted_hosts: vec![host],
        agent: ureq::AgentBuilder::new()
            .tls_connector(Arc::new(tls))
            .timeout(Duration::from_secs(30))
            .build(),
    };
    (src, rel)
}

/// A one-request-per-connection HTTPS server for `routes` (404 otherwise).
fn serve(l: TcpListener, routes: Arc<BTreeMap<String, Vec<u8>>>) {
    let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    #[allow(deprecated)] // ring, like minertrap: no CMake/NASM needed.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![ck.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into()),
            )
            .unwrap(),
    );
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(conn) = conn else { continue };
            let (cfg, routes) = (cfg.clone(), routes.clone());
            std::thread::spawn(move || {
                let tls = rustls::ServerConnection::new(cfg).unwrap();
                let mut r = BufReader::new(rustls::StreamOwned::new(tls, conn));
                let mut first = String::new();
                if r.read_line(&mut first).is_err() {
                    return;
                }
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                }
                let path = first.split(' ').nth(1).unwrap_or("");
                let (status, body) = match routes.get(path) {
                    Some(b) => ("200 OK", b.as_slice()),
                    None => ("404 Not Found", &b"404 page not found\n"[..]),
                };
                let w = r.get_mut();
                let _ = write!(
                    w,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = w.write_all(body);
                let _ = w.flush();
                w.conn.send_close_notify();
                let _ = w.flush();
            });
        }
    });
}

fn tempdir() -> (tempfile::TempDir, String) {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().to_string_lossy().to_string();
    (t, d)
}

#[test]
fn test_download_brings_the_pool_list() {
    let cancel = AtomicBool::new(false);
    let exe = asset_name("v9.9.9");
    let list = b"pool.example.org\n";
    let (src, rel) = fake_releases(
        &[(&exe, b"new program"), (minertrap::POOLS_FILE_NAME, list)],
        "",
    );
    let (_t, dir) = tempdir();
    let out = download_from(&src, &cancel, &rel, &dir).unwrap();
    assert_eq!(fs::read(&out).unwrap(), b"new program", "exe");
    assert_eq!(
        fs::read(pools_beside(&out)).unwrap(),
        list,
        "pool list beside the exe"
    );
    let got = pools_from(&src, &cancel, "v9.9.9").unwrap();
    assert_eq!(got, list, "pools");
    // Only published versions have one to fetch.
    assert!(
        pools_from(&src, &cancel, "ci-abc").is_err(),
        "fetched a list for a build that was never published"
    );
}

#[test]
fn test_download_refuses_a_tampered_pool_list() {
    let cancel = AtomicBool::new(false);
    let exe = asset_name("v9.9.9");
    let (src, rel) = fake_releases(
        &[
            (&exe, b"new program"),
            (minertrap::POOLS_FILE_NAME, b"pool.example.org\n"),
        ],
        minertrap::POOLS_FILE_NAME,
    );
    let (_t, dir) = tempdir();
    match download_from(&src, &cancel, &rel, &dir) {
        Err(e) if e.to_string().contains("checksum mismatch") => {}
        r => panic!("a list that isn't the signed one was taken: {r:?}"),
    }
    assert!(
        pools_from(&src, &cancel, "v9.9.9").is_err(),
        "Pools took a list that isn't the signed one"
    );
    let files = gofs::glob(&gofs::j(&[&dir, "*"]));
    assert!(files.is_empty(), "left behind: {files:?}");
}

#[test]
fn test_download_without_a_pool_list() {
    // Releases from before the list was a file of its own.
    let cancel = AtomicBool::new(false);
    let exe = asset_name("v9.9.9");
    let (src, rel) = fake_releases(&[(&exe, b"new program")], "");
    let (_t, dir) = tempdir();
    let out = download_from(&src, &cancel, &rel, &dir).unwrap();
    assert!(
        fs::metadata(pools_beside(&out)).is_err(),
        "a pool list out of nowhere"
    );
}

/// Not in Go: a set `cancel` stops before any request (Go: a done `ctx`).
#[test]
fn cancelled_download_makes_no_request() {
    let exe = asset_name("v9.9.9");
    let (src, rel) = fake_releases(&[(&exe, b"new program")], "");
    let (_t, dir) = tempdir();
    let err = download_from(&src, &AtomicBool::new(true), &rel, &dir).unwrap_err();
    assert_eq!(err.to_string(), "context canceled");
}

/// Not in Go: a missing file is the server's status, by path.
#[test]
fn http_error_names_the_path() {
    let (src, _) = fake_releases(&[], "");
    let url = format!("{}/nothing", src.releases_api);
    let err = get(&src, &AtomicBool::new(false), &url, 10).unwrap_err();
    assert_eq!(err.to_string(), "/releases/nothing: HTTP 404");
}
