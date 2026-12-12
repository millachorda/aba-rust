//! Fake browser databases.
//!
//! A stealer's first look at "Login Data" is the folder listing: its size. An
//! empty database is exactly one page, 4096 bytes, on every install, which no
//! profile that was ever used has. So these are real SQLite files: the tables
//! the browser makes, a few rows in them (sites, user names, encrypted-looking
//! passwords and cookies), and a per-install amount of free pages, like a
//! database that has seen deletions. Sizes differ from install to install.
//!
//! The writer below produces only what that needs: tables whose rows fit on
//! one page each, no indexes. (Chromium's own tables also carry UNIQUE
//! constraints; those would need index pages kept in step with the rows, and
//! nothing reading "SELECT … FROM logins" misses them.)
//!
//! Ported byte for byte from the Go writer (no SQLite library): for the same
//! rows and random draws the file is the same.

use chrono::{DateTime, Datelike, Local, TimeDelta, TimeZone};

use super::content::{Gen, b64_raw_url, past, rand_bytes, rint};

pub(crate) const SQLITE_PAGE: usize = 4096;

/// One column value (Go: nil, int / int64, string or []byte).
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Val {
    Null,
    Int(i64),
    Text(String),
    Blob(Vec<u8>),
}

use Val::{Blob, Int, Null, Text};

fn t(s: &str) -> Val {
    Text(s.to_string())
}

pub(crate) struct SqlTable {
    name: String,
    sql: String,
    rows: Vec<Vec<Val>>,
}

fn table(name: &str, sql: &str, rows: Vec<Vec<Val>>) -> SqlTable {
    SqlTable {
        name: name.into(),
        sql: sql.into(),
        rows,
    }
}

pub(crate) fn sql_varint(v: u64) -> Vec<u8> {
    if v <= 0x7f {
        return vec![v as u8];
    }
    if v > 0x00ff_ffff_ffff_ffff {
        let mut out = vec![0u8; 9];
        let mut v = v;
        out[8] = v as u8;
        v >>= 8;
        for i in (0..8).rev() {
            out[i] = (v & 0x7f) as u8 | 0x80;
            v >>= 7;
        }
        return out;
    }
    let mut tmp = Vec::new();
    let mut v = v;
    while v > 0 {
        tmp.insert(0, (v & 0x7f) as u8);
        v >>= 7;
    }
    let n = tmp.len();
    for b in &mut tmp[..n - 1] {
        *b |= 0x80;
    }
    tmp
}

/// sqlRecord encodes one row in SQLite's record format.
pub(crate) fn sql_record(vals: &[Val]) -> Vec<u8> {
    let (mut types, mut body) = (Vec::new(), Vec::new());
    for v in vals {
        match v {
            Null => types.push(0),
            Int(x) => {
                let (t, b) = sql_int(*x);
                types.push(t);
                body.extend(b);
            }
            Text(x) => {
                types.extend(sql_varint(x.len() as u64 * 2 + 13));
                body.extend_from_slice(x.as_bytes());
            }
            Blob(x) => {
                types.extend(sql_varint(x.len() as u64 * 2 + 12));
                body.extend_from_slice(x);
            }
        }
    }
    // The header starts with its own length, which includes that length.
    let mut n = types.len() + 1;
    if n > 0x7f {
        n += 1;
    }
    let mut out = sql_varint(n as u64);
    out.extend(types);
    out.extend(body);
    out
}

fn sql_int(x: i64) -> (u8, Vec<u8>) {
    match x {
        0 => (8, vec![]),
        1 => (9, vec![]),
        -128..=127 => (1, vec![x as u8]),
        -32768..=32767 => (2, (x as i16).to_be_bytes().to_vec()),
        -2147483648..=2147483647 => (4, (x as i32).to_be_bytes().to_vec()),
        _ => (6, x.to_be_bytes().to_vec()),
    }
}

fn put_u16(b: &mut [u8], v: u16) {
    b[..2].copy_from_slice(&v.to_be_bytes());
}

fn put_u32(b: &mut [u8], v: u32) {
    b[..4].copy_from_slice(&v.to_be_bytes());
}

/// sqlLeaf lays rows out on one table b-tree leaf page. hdr is where the page
/// header starts (100 on the first page, after the file header). Rows that
/// don't fit are left out.
fn sql_leaf(page: &mut [u8], hdr: usize, rows: &[Vec<Val>]) {
    let mut end = page.len();
    let mut ptr = hdr + 8;
    let mut n = 0u16;
    for (i, row) in rows.iter().enumerate() {
        let rec = sql_record(row);
        let mut cell = sql_varint(rec.len() as u64);
        cell.extend(sql_varint(i as u64 + 1));
        cell.extend(rec);
        // Go: end-len(cell) < ptr+2+16, which can go negative.
        if end < cell.len() + ptr + 2 + 16 {
            break;
        }
        end -= cell.len();
        page[end..end + cell.len()].copy_from_slice(&cell);
        put_u16(&mut page[ptr..], end as u16);
        ptr += 2;
        n += 1;
    }
    page[hdr] = 0x0D; // table leaf
    put_u16(&mut page[hdr + 3..], n);
    put_u16(&mut page[hdr + 5..], end as u16);
}

/// buildSQLite returns a database with the given tables, followed by free
/// pages (what deleting rows leaves behind), which is what makes its size vary.
fn build_sqlite(tables: &[SqlTable], free: usize) -> Vec<u8> {
    let mut pages = 1 + tables.len();
    if free > 0 {
        pages += 1 + free; // a trunk page listing the free ones
    }
    let mut db = vec![0u8; pages * SQLITE_PAGE];

    let mut schema = Vec::new();
    for (i, t) in tables.iter().enumerate() {
        schema.push(vec![
            Text("table".into()),
            Text(t.name.clone()),
            Text(t.name.clone()),
            Int(i as i64 + 2),
            Text(t.sql.clone()),
        ]);
        sql_leaf(
            &mut db[(i + 1) * SQLITE_PAGE..(i + 2) * SQLITE_PAGE],
            0,
            &t.rows,
        );
    }
    sql_leaf(&mut db[..SQLITE_PAGE], 100, &schema);

    db[..16].copy_from_slice(b"SQLite format 3\x00");
    put_u16(&mut db[16..], SQLITE_PAGE as u16);
    (db[18], db[19]) = (1, 1); // rollback journal
    (db[21], db[22], db[23]) = (64, 32, 32);
    let change = (3 + rint(400)) as u32;
    put_u32(&mut db[24..], change); // file change counter
    put_u32(&mut db[28..], pages as u32); // size in pages
    if free > 0 {
        let trunk = 2 + tables.len();
        put_u32(&mut db[32..], trunk as u32); // first freelist trunk page
        put_u32(&mut db[36..], 1 + free as u32); // freelist pages in total
        let tp = (trunk - 1) * SQLITE_PAGE;
        put_u32(&mut db[tp + 4..], free as u32);
        for i in 0..free {
            put_u32(&mut db[tp + 8 + 4 * i..], (trunk + 1 + i) as u32);
            // Free pages keep whatever was on them: old rows, to anything looking.
            db[(trunk + i) * SQLITE_PAGE..(trunk + i + 1) * SQLITE_PAGE]
                .copy_from_slice(&rand_bytes(SQLITE_PAGE));
        }
    }
    put_u32(&mut db[40..], tables.len() as u32); // schema cookie
    put_u32(&mut db[44..], 4); // schema format
    put_u32(&mut db[56..], 1); // UTF-8
    put_u32(&mut db[92..], change); // version-valid-for
    put_u32(&mut db[96..], 3046001); // SQLITE_VERSION_NUMBER
    db
}

/// webkitTime is how Chromium stores times: microseconds since 1601.
fn webkit_time<Tz: TimeZone>(t: &DateTime<Tz>) -> Val {
    Int(t.timestamp_micros() + 11644473600 * 1_000_000)
}

/// chromeBlob looks like a value Chromium encrypted: "v10", a nonce, ciphertext and a tag.
fn chrome_blob(plain_len: i64) -> Val {
    let mut b = b"v10".to_vec();
    b.extend(rand_bytes(12 + plain_len as usize + 16));
    Blob(b)
}

const BAIT_SITES: &[(&str, &str)] = &[
    (
        "accounts.google.com",
        "https://accounts.google.com/signin/v2/identifier",
    ),
    ("www.paypal.com", "https://www.paypal.com/signin"),
    ("www.amazon.com", "https://www.amazon.com/ap/signin"),
    ("github.com", "https://github.com/login"),
    ("www.facebook.com", "https://www.facebook.com/login.php"),
    ("login.live.com", "https://login.live.com/login.srf"),
    ("www.netflix.com", "https://www.netflix.com/login"),
    ("discord.com", "https://discord.com/login"),
    (
        "store.steampowered.com",
        "https://store.steampowered.com/login/",
    ),
    ("www.binance.com", "https://www.binance.com/en/login"),
    ("www.coinbase.com", "https://www.coinbase.com/signin"),
    ("twitter.com", "https://twitter.com/i/flow/login"),
    (
        "www.instagram.com",
        "https://www.instagram.com/accounts/login/",
    ),
    ("www.ebay.com", "https://signin.ebay.com/ws/eBayISAPI.dll"),
    ("www.dropbox.com", "https://www.dropbox.com/login"),
];

/// someSites picks n distinct sites.
fn some_sites(n: i64) -> Vec<(&'static str, &'static str)> {
    let mut idx = std::collections::HashSet::new();
    let mut out = Vec::new();
    while (out.len() as i64) < n && out.len() < BAIT_SITES.len() {
        let i = rint(BAIT_SITES.len() as i64) as usize;
        if idx.insert(i) {
            out.push(BAIT_SITES[i]);
        }
    }
    out
}

/// cookieDomain is the domain a site's login cookies are set for: ".google.com"
/// for accounts.google.com.
fn cookie_domain(host: &str) -> String {
    let parts: Vec<&str> = host.split('.').collect();
    let parts = if parts.len() > 2 {
        &parts[parts.len() - 2..]
    } else {
        &parts[..]
    };
    format!(".{}", parts.join("."))
}

fn sql_meta(version: i64) -> SqlTable {
    table(
        "meta",
        "CREATE TABLE meta(key LONGVARCHAR NOT NULL, value LONGVARCHAR)",
        vec![
            vec![t("mmap_status"), t("-1")],
            vec![t("version"), Text(version.to_string())],
            vec![
                t("last_compatible_version"),
                Text((version - 1).to_string()),
            ],
        ],
    )
}

fn pick<'a>(xs: &[&'a str]) -> &'a str {
    xs[rint(xs.len() as i64) as usize]
}

/// genLoginData is a Chromium "Login Data": saved logins for a handful of sites.
pub(crate) fn gen_login_data(g: &Gen) -> Vec<u8> {
    let mut logins = table(
        "logins",
        concat!(
            "CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR, ",
            "username_value VARCHAR, password_element VARCHAR, password_value BLOB, submit_element VARCHAR, signon_realm VARCHAR NOT NULL, ",
            "date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL, scheme INTEGER NOT NULL, password_type INTEGER, times_used INTEGER, ",
            "form_data BLOB, display_name VARCHAR, icon_url VARCHAR, federation_url VARCHAR, skip_zero_click INTEGER, generation_upload_status INTEGER, ",
            "possible_username_pairs BLOB, id INTEGER PRIMARY KEY AUTOINCREMENT, date_last_used INTEGER NOT NULL DEFAULT 0, moving_blocked_for BLOB, ",
            "date_password_modified INTEGER NOT NULL DEFAULT 0, sender_email VARCHAR, sender_name VARCHAR, date_received INTEGER, ",
            "sharing_notification_displayed INTEGER NOT NULL DEFAULT 0, keychain_identifier BLOB, sender_profile_image_url VARCHAR)"
        ),
        vec![],
    );
    for (host, login) in some_sites(3 + rint(5)) {
        let mut user = g.email.clone();
        if rint(3) == 0 {
            user = g.user.clone();
        }
        let created = past(400);
        let realm = format!("https://{host}/");
        logins.rows.push(vec![
            t(login),
            t(login),
            t("email"),
            Text(user),
            t("password"),
            chrome_blob(8 + rint(14)),
            t(""),
            Text(realm),
            webkit_time(&created),
            Int(0),
            Int(0),
            Int(0),
            Int(1 + rint(40)),
            Null,
            t(""),
            t(""),
            t(""),
            Int(0),
            Int(0),
            Null,
            Null,
            webkit_time(&(created + TimeDelta::hours(rint(2000)))),
            Null,
            webkit_time(&created),
            Null,
            Null,
            Int(0),
            Int(0),
            Null,
            Null,
        ]);
    }
    let seq = table(
        "sqlite_sequence",
        "CREATE TABLE sqlite_sequence(name,seq)",
        vec![vec![t("logins"), Int(logins.rows.len() as i64 + rint(6))]],
    );
    let stats = table(
        "stats",
        "CREATE TABLE stats (origin_domain VARCHAR NOT NULL, username_value VARCHAR, dismissal_count INTEGER, update_time INTEGER NOT NULL)",
        vec![],
    );
    build_sqlite(&[sql_meta(40), logins, seq, stats], 2 + rint(14) as usize)
}

/// genCookies is a Chromium "Cookies" database.
pub(crate) fn gen_cookies(_: &Gen) -> Vec<u8> {
    let mut cookies = table(
        "cookies",
        concat!(
            "CREATE TABLE cookies(creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, top_frame_site_key TEXT NOT NULL, ",
            "name TEXT NOT NULL, value TEXT NOT NULL, encrypted_value BLOB NOT NULL, path TEXT NOT NULL, expires_utc INTEGER NOT NULL, is_secure INTEGER NOT NULL, ",
            "is_httponly INTEGER NOT NULL, last_access_utc INTEGER NOT NULL, has_expires INTEGER NOT NULL, is_persistent INTEGER NOT NULL, priority INTEGER NOT NULL, ",
            "samesite INTEGER NOT NULL, source_scheme INTEGER NOT NULL, source_port INTEGER NOT NULL, last_update_utc INTEGER NOT NULL, source_type INTEGER NOT NULL, ",
            "has_cross_site_ancestor INTEGER NOT NULL)"
        ),
        vec![],
    );
    let names = [
        "SID",
        "HSID",
        "SSID",
        "session",
        "sessionid",
        "auth_token",
        "csrftoken",
        "_ga",
        "remember_me",
        "LOGIN_INFO",
        "c_user",
        "xs",
    ];
    for (host, _) in some_sites(4 + rint(5)) {
        for _ in 0..1 + rint(3) {
            let created = past(120);
            let host = cookie_domain(host);
            cookies.rows.push(vec![
                webkit_time(&created),
                Text(host),
                t(""),
                t(pick(&names)),
                t(""),
                chrome_blob(20 + rint(60)),
                t("/"),
                webkit_time(&(created + TimeDelta::hours(400 * 24))),
                Int(1),
                Int(rint(2)),
                webkit_time(&(created + TimeDelta::hours(rint(500)))),
                Int(1),
                Int(1),
                Int(1),
                Int(rint(3) - 1),
                Int(2),
                Int(443),
                webkit_time(&created),
                Int(0),
                Int(0),
            ]);
        }
    }
    build_sqlite(&[sql_meta(24), cookies], 3 + rint(20) as usize)
}

/// genWebData is a Chromium "Web Data": autofill entries and a saved card.
pub(crate) fn gen_web_data(g: &Gen) -> Vec<u8> {
    let mut autofill = table(
        "autofill",
        "CREATE TABLE autofill (name VARCHAR, value VARCHAR, value_lower VARCHAR, date_created INTEGER DEFAULT 0, date_last_used INTEGER DEFAULT 0, count INTEGER DEFAULT 1)",
        vec![],
    );
    for (k, v) in [
        ("email", g.email.clone()),
        ("username", g.user.clone()),
        ("firstname", g.first.clone()),
        ("lastname", g.last.clone()),
        ("name", format!("{} {}", g.first, g.last)),
    ] {
        let ts = past(300).timestamp();
        autofill.rows.push(vec![
            t(k),
            Text(v.clone()),
            Text(v.to_lowercase()),
            Int(ts),
            Int(ts + rint(5_000_000)),
            Int(1 + rint(30)),
        ]);
    }
    let mut cards = table(
        "credit_cards",
        concat!(
            "CREATE TABLE credit_cards (guid VARCHAR PRIMARY KEY, name_on_card VARCHAR, expiration_month INTEGER, ",
            "expiration_year INTEGER, card_number_encrypted BLOB, date_modified INTEGER NOT NULL DEFAULT 0, origin VARCHAR DEFAULT '', use_count INTEGER NOT NULL DEFAULT 0, ",
            "use_date INTEGER NOT NULL DEFAULT 0, billing_address_id VARCHAR, nickname VARCHAR)"
        ),
        vec![],
    );
    // (A text PRIMARY KEY would need an index; say so only in the name.)
    cards.sql = cards
        .sql
        .replacen("guid VARCHAR PRIMARY KEY", "guid VARCHAR", 1);
    let hx = |n| super::content::hex(&rand_bytes(n));
    let guid = format!("{}-{}-{}-{}-{}", hx(4), hx(2), hx(2), hx(2), hx(6));
    cards.rows.push(vec![
        Text(guid),
        Text(format!("{} {}", g.first, g.last)),
        Int(1 + rint(12)),
        Int(Local::now().year() as i64 + 1 + rint(4)),
        chrome_blob(16),
        Int(past(200).timestamp()),
        t("https://www.amazon.com/"),
        Int(1 + rint(9)),
        Int(past(60).timestamp()),
        t(""),
        t(""),
    ]);
    let keywords = table(
        "keywords",
        concat!(
            "CREATE TABLE keywords (id INTEGER PRIMARY KEY, short_name VARCHAR NOT NULL, keyword VARCHAR NOT NULL, ",
            "favicon_url VARCHAR NOT NULL, url VARCHAR NOT NULL, safe_for_autoreplace INTEGER, originating_url VARCHAR, date_created INTEGER DEFAULT 0, usage_count INTEGER DEFAULT 0)"
        ),
        vec![
            vec![
                Null,
                t("Google"),
                t("google.com"),
                t("https://www.google.com/favicon.ico"),
                t("{google:baseURL}search?q={searchTerms}"),
                Int(1),
                t(""),
                Int(0),
                Int(0),
            ],
            vec![
                Null,
                t("Bing"),
                t("bing.com"),
                t("https://www.bing.com/sa/simg/bing_p_rr_teal_min.ico"),
                t("https://www.bing.com/search?q={searchTerms}"),
                Int(1),
                t(""),
                Int(0),
                Int(0),
            ],
        ],
    );
    // An old version, from before the oldest one Chromium still upgrades:
    // should the real browser move into this fake profile, it starts its Web
    // Data afresh. At 130, with only these tables, the upgrade failed and the
    // browser said "Something went wrong when opening your profile". (Stealers
    // read the tables; none checks the version.)
    build_sqlite(
        &[sql_meta(78), autofill, cards, keywords],
        4 + rint(18) as usize,
    )
}

/// genKey4 is a Firefox key4.db: the salt and the check value its saved
/// passwords are encrypted against, and the key itself.
pub(crate) fn gen_key4(_: &Gen) -> Vec<u8> {
    let mut item2 = vec![
        0x30, 0x81, 0x80, 0x30, 0x66, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05,
        0x0d,
    ];
    item2.extend(rand_bytes(115));
    let meta = table(
        "metaData",
        "CREATE TABLE metaData (id, item1, item2)",
        vec![vec![t("password"), Blob(rand_bytes(20)), Blob(item2)]],
    );
    let mut a11 = vec![0x30, 0x81, 0x90];
    a11.extend(rand_bytes(144));
    let private = table(
        "nssPrivate",
        "CREATE TABLE nssPrivate (id INTEGER PRIMARY KEY, a0, a1, a2, a3, a11, a102, a103, a104)",
        vec![vec![
            Null,
            Blob(vec![0, 0, 0, 4]),
            Blob(vec![1]),
            Blob(vec![0]),
            Null,
            Blob(a11),
            Blob(rand_bytes(16)),
            Blob(vec![1]),
            Blob(vec![1]),
        ]],
    );
    build_sqlite(&[meta, private], 60 + rint(12) as usize) // the real one is ~290 KB, mostly empty
}

/// genMozCookies is a Firefox cookies.sqlite.
pub(crate) fn gen_moz_cookies(_: &Gen) -> Vec<u8> {
    let mut cookies = table(
        "moz_cookies",
        concat!(
            "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT, value TEXT, ",
            "host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, ",
            "sameSite INTEGER DEFAULT 0, rawSameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0)"
        ),
        vec![],
    );
    let names = [
        "SID",
        "session",
        "sessionid",
        "auth_token",
        "csrftoken",
        "remember_me",
        "c_user",
    ];
    for (host, _) in some_sites(4 + rint(5)) {
        let created = past(120);
        let host = cookie_domain(host);
        cookies.rows.push(vec![
            Null,
            t(""),
            t(pick(&names)),
            Text(b64_raw_url(&rand_bytes(24 + rint(40) as usize))),
            Text(host),
            t("/"),
            Int((created + TimeDelta::hours(400 * 24)).timestamp()),
            Int((created + TimeDelta::hours(rint(500))).timestamp_micros()),
            Int(created.timestamp_micros()),
            Int(1),
            Int(rint(2)),
            Int(0),
            Int(0),
            Int(0),
            Int(2),
        ]);
    }
    build_sqlite(&[cookies], 20 + rint(100) as usize)
}
