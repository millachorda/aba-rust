use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use chrono::TimeDelta;

use super::Time;
use super::decide::Facts;
use super::decide_test::{bait_at, read, run, start, watched_all};
use super::report::{plain_text, short};
use crate::alerts::{self, Alert};
use crate::baits;
use crate::netrec::{self, Lapse, QueryResult, Record};
use crate::recorder::{Answer, Coverage};

const STEALER_PID: u32 = 900;

fn discord() -> SocketAddr {
    "162.159.135.232:443".parse().unwrap()
}
fn ip_api() -> SocketAddr {
    "208.95.112.1:80".parse().unwrap()
}
/// when it opened the real Discord token
fn read_at() -> Time {
    start() + TimeDelta::seconds(6)
}
fn secs(n: i64) -> TimeDelta {
    TimeDelta::seconds(n)
}
fn ms(n: i64) -> TimeDelta {
    TimeDelta::milliseconds(n)
}
fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn query(r: &Record, to: Time) -> QueryResult {
    r.query(&netrec::Query {
        members: vec![netrec::Member {
            pid: STEALER_PID,
            start: Some(start()),
        }],
        from: start(),
        to,
    })
}

/// netOf runs a network record that began an hour before the stealer started,
/// with what setup adds, and asks it about the stealer.
fn net_of(setup: impl FnOnce(&Record)) -> QueryResult {
    let r = Record::new();
    r.began(start() - TimeDelta::hours(1), None);
    r.started(STEALER_PID, 1, start(), "stealer.exe");
    setup(&r);
    query(&r, bait_at() + secs(2))
}

fn discord_read() -> Answer {
    let mut cov = watched_all();
    cov.push(Coverage {
        store: "discord".into(),
        name: "your Discord login".into(),
        kind: baits::STORE_SESSION.into(),
        files: 1,
        watched: true,
        since: Some(start() - TimeDelta::hours(1)),
        ..Default::default()
    });
    Answer {
        stores: cov,
        reads: vec![read(
            "discord",
            "your Discord login",
            baits::STORE_SESSION,
            r"C:\u\AppData\Roaming\discord\Local Storage\leveldb\000003.log",
            read_at(),
            STEALER_PID,
            1,
        )],
        ..Default::default()
    }
}

fn net_facts(res: QueryResult) -> Facts {
    Facts {
        recorder_on: true,
        start: Some(start()),
        bait_at: Some(bait_at()),
        res: discord_read(),
        net_on: true,
        net: res,
        frozen: true,
        blocked: true,
        alert_id: "a1".into(),
        ..Default::default()
    }
}

// Answer 1: it opened real data, and the record proves nothing left.
#[test]
fn nothing_sent() {
    let a = run(&net_facts(net_of(|_| {})));
    assert!(
        a.answer == alerts::ANSWER_READ && a.sent == alerts::SENT_NOTHING,
        "answer {} sent {} ({:?}, {:?})",
        a.answer,
        a.sent,
        a.headline,
        a.sent_why
    );
    assert!(
        a.headline.contains(
            "your Discord login, but it was frozen before it sent anything: nothing left this"
        ) && a.headline.contains("you don't need to change anything"),
        "headline = {:?}",
        a.headline
    );
    assert!(
        a.steps.is_empty(),
        "nothing left: no change-your-password steps, got {:?}",
        a.steps
    );
    let all = a.summary.join(" ");
    for want in ["aba kill a1", "cut off from the network", "missed nothing"] {
        assert!(
            all.contains(want),
            "summary lacks {want:?}: {:?}",
            a.summary
        );
    }
    assert_eq!(short(Some(&a)), a.headline);
}

// Sends before it opened anything (a geolocation check) carry none of it:
// still answer 1, and they're mentioned plainly.
#[test]
fn sent_only_before_reading() {
    let res = net_of(|r| {
        r.resolved(
            start() + secs(1),
            STEALER_PID,
            "ip-api.com",
            &[ip_api().ip()],
        );
        r.send(start() + secs(2), STEALER_PID, ip_api(), 0, true, false);
        r.send(start() + secs(2), STEALER_PID, ip_api(), 120, false, false);
    });
    let a = run(&net_facts(res));
    assert_eq!(a.sent, alerts::SENT_NOTHING, "{:?}", a.sent_why);
    assert!(
        a.summary.join(" ").contains(
            "Before it opened anything of yours, it sent about 120 bytes to ip-api.com (208.95.112.1:80)"
        ),
        "summary = {:?}",
        a.summary
    );
    assert!(
        a.sends.len() == 1 && !a.sends[0].after,
        "sends = {:?}",
        a.sends
    );
}

// Answer 2: a connection out after it opened real data, however small.
#[test]
fn sent_after_reading() {
    let res = net_of(|r| {
        r.resolved(read_at(), STEALER_PID, "discord.com", &[discord().ip()]);
        r.send(read_at() + secs(1), STEALER_PID, discord(), 0, true, false);
        r.send(
            read_at() + secs(1),
            STEALER_PID,
            discord(),
            517,
            false,
            false,
        );
        r.send(
            read_at() + ms(1200),
            STEALER_PID,
            discord(),
            2400,
            false,
            false,
        );
    });
    let a = run(&net_facts(res));
    assert!(
        a.answer == alerts::ANSWER_READ && a.sent == alerts::SENT_SOME,
        "answer {} sent {}",
        a.answer,
        a.sent
    );
    assert_eq!(
        a.headline,
        "It opened your Discord login and then connected to discord.com, so assume it was sent. Act on it now."
    );
    assert!(
        a.steps
            .first()
            .is_some_and(|s| s.contains("change your Discord password")),
        "steps = {:?}",
        a.steps
    );
    assert!(
        a.summary.join(" ").contains(
            "After it opened your data, it sent about 2 KB to discord.com (162.159.135.232:443)"
        ),
        "summary = {:?}",
        a.summary
    );
    assert!(
        short(Some(&a)).contains("First: "),
        "short = {:?}",
        short(Some(&a))
    );

    // A connection alone, nothing sent on it yet: still assume it was sent.
    let a = run(&net_facts(net_of(|r| {
        r.send(read_at() + secs(1), STEALER_PID, discord(), 0, true, false)
    })));
    assert!(
        a.sent == alerts::SENT_SOME && a.headline.contains("connected to 162.159.135.232"),
        "connect only: {} {:?}",
        a.sent,
        a.headline
    );
}

// What it started counts as it; loopback (the miner trap's fake pool among
// it) never does; the local network does.
#[test]
fn children_loopback_and_lan() {
    let a = run(&net_facts(net_of(|r| {
        r.send(
            read_at() + secs(1),
            STEALER_PID,
            addr("127.0.0.1:8080"),
            300,
            false,
            false,
        );
        r.send(
            read_at() + secs(1),
            STEALER_PID,
            addr("127.97.98.97:443"),
            300,
            false,
            false,
        );
        r.send(
            read_at() + secs(1),
            STEALER_PID,
            addr("[::1]:443"),
            300,
            false,
            false,
        );
        r.send(
            read_at() + secs(1),
            STEALER_PID,
            addr("224.0.0.251:5353"),
            300,
            false,
            true,
        );
    })));
    assert_eq!(
        a.sent,
        alerts::SENT_NOTHING,
        "loopback and multicast must not count: {:?}",
        a.sends
    );

    let a = run(&net_facts(net_of(|r| {
        r.started(901, STEALER_PID, start() + secs(3), "curl.exe");
        r.started(902, 901, start() + secs(4), "helper.exe");
        r.send(read_at() + secs(2), 902, discord(), 900, false, false);
    })));
    assert!(
        a.sent == alerts::SENT_SOME
            && a.sends.len() == 1
            && a.sends[0].pid == 902
            && a.sends[0].via.contains("started by pid 901"),
        "grandchild: {} {:?}",
        a.sent,
        a.sends
    );
    assert!(
        a.summary
            .join(" ")
            .contains("a program it started (helper.exe) sent about 900 bytes"),
        "summary = {:?}",
        a.summary
    );

    let a = run(&net_facts(net_of(|r| {
        r.send(
            read_at() + secs(1),
            STEALER_PID,
            addr("192.168.89.1:443"),
            4000,
            false,
            false,
        )
    })));
    let all = a.summary.join(" ");
    assert!(
        a.sent == alerts::SENT_SOME
            && a.sends[0].lan
            && all.contains("192.168.89.1:443 on your local network")
            && all.contains("a proxy there passes things on"),
        "LAN: {} {:?} {:?}",
        a.sent,
        a.sends,
        a.summary
    );
}

// A process that had the number before it, or another program's child, isn't
// it.
#[test]
fn other_processes_dont_count() {
    let a = run(&net_facts(net_of(|r| {
        // The program that had PID 900 before it, sending after it exited
        // (its exit is long before the stealer started).
        r.started(STEALER_PID, 1, start() - TimeDelta::hours(1), "old.exe");
        r.exited(
            STEALER_PID,
            start() - TimeDelta::hours(1),
            start() - TimeDelta::minutes(30),
        );
        // Another program, and what it started.
        r.started(500, 1, start() - TimeDelta::minutes(1), "browser.exe");
        r.started(501, 500, start() + secs(1), "child.exe");
        r.send(read_at() + secs(1), 500, discord(), 900, false, false);
        r.send(read_at() + secs(1), 501, discord(), 900, false, false);
    })));
    assert!(
        a.sent == alerts::SENT_NOTHING && a.sends.is_empty(),
        "sent {} {:?}",
        a.sent,
        a.sends
    );
}

// Answer 3: anything that leaves a hole in the record.
#[test]
fn cannot_tell_whether_sent() {
    type Change = Box<dyn Fn(&mut Facts)>;
    let cases: Vec<(&str, Change)> = vec![
        (
            "off",
            Box::new(|f| {
                f.net_on = false;
                f.net_why = "it's switched off (`aba recorder on`)".into();
            }),
        ),
        (
            "began late",
            Box::new(|f| {
                let r = Record::new();
                r.began(read_at() + secs(1), None);
                f.net = query(&r, bait_at());
            }),
        ),
        (
            "lapse",
            Box::new(|f| {
                f.net.lapses = vec![Lapse {
                    from: read_at() + secs(1),
                    to: read_at() + secs(2),
                    why: "Windows dropped some of its reports".into(),
                }];
            }),
        ),
        ("behind", Box::new(|f| f.net.behind = true)),
        ("not frozen", Box::new(|f| f.frozen = false)),
        (
            "forgot",
            Box::new(|f| f.net.forgot = Some(read_at() + secs(1))),
        ),
        (
            "start unknown",
            Box::new(|f| {
                f.start = None;
                f.start_why = "it had exited by the time ABA looked".into();
            }),
        ),
        (
            "browser",
            Box::new(|f| {
                f.busy = BTreeSet::from([STEALER_PID]);
                let r = Record::new();
                r.began(start() - TimeDelta::hours(1), None);
                r.started(STEALER_PID, 1, start(), "msedge.exe");
                r.send(
                    read_at() + secs(1),
                    STEALER_PID,
                    discord(),
                    100,
                    false,
                    false,
                );
                f.net = query(&r, bait_at());
            }),
        ),
    ];
    for (name, change) in cases {
        let mut f = net_facts(net_of(|_| {}));
        change(&mut f);
        let a = run(&f);
        assert!(
            a.sent == alerts::SENT_UNKNOWN && !a.sent_why.is_empty(),
            "{name}: sent {} why {:?}",
            a.sent,
            a.sent_why
        );
        assert!(
            !a.steps.is_empty() && a.headline.contains("Act on it now"),
            "{name}: can't tell must keep the cautious advice: {:?} / {:?}",
            a.headline,
            a.steps
        );
        assert!(
            a.summary
                .join(" ")
                .contains("can't tell whether anything left"),
            "{name}: summary = {:?}",
            a.summary
        );
    }

    // The record beginning after it started, but before it opened anything,
    // is enough.
    let mut f = net_facts(net_of(|_| {}));
    let r = Record::new();
    r.began(start() + secs(3), None);
    f.net = query(&r, bait_at());
    let a = run(&f);
    assert_eq!(
        a.sent,
        alerts::SENT_NOTHING,
        "began before the read: {:?}",
        a.sent_why
    );

    // A lapse before it opened anything doesn't matter.
    let mut f = net_facts(net_of(|_| {}));
    f.net.lapses = vec![Lapse {
        from: start(),
        to: start() + secs(1),
        why: "x".into(),
    }];
    let a = run(&f);
    assert_eq!(
        a.sent,
        alerts::SENT_NOTHING,
        "an early lapse: {:?}",
        a.sent_why
    );
}

// When ABA can't be sure it saw every read (a store it wasn't watching), a
// send counts from the moment it started, not from its first known read.
#[test]
fn unsure_reads_count_from_start() {
    let mut f = net_facts(net_of(|r| {
        r.send(start() + secs(2), STEALER_PID, ip_api(), 120, false, false)
    }));
    f.res.stores[1].watched = false;
    f.res.stores[1].why = "not watched".into();
    let a = run(&f);
    assert!(
        a.answer == alerts::ANSWER_READ && a.sent == alerts::SENT_SOME,
        "answer {} sent {}",
        a.answer,
        a.sent
    );
    assert!(
        a.summary
            .join(" ")
            .contains("While it ran, it sent about 120 bytes to 208.95.112.1:80"),
        "summary = {:?}",
        a.summary
    );
}

// Can't tell what it read, but nothing left: nothing to change either.
#[test]
fn cannot_tell_read_but_nothing_sent() {
    let mut cov = watched_all();
    cov[1].watched = false;
    cov[1].why = "not watched".into();
    let base = |net: QueryResult| Facts {
        recorder_on: true,
        start: Some(start()),
        bait_at: Some(bait_at()),
        res: Answer {
            stores: cov.clone(),
            ..Default::default()
        },
        net_on: true,
        net,
        ..Default::default()
    };
    let mut f = base(net_of(|_| {}));
    f.frozen = true;
    f.alert_id = "a2".into();
    let a = run(&f);
    assert!(
        a.answer == alerts::ANSWER_UNKNOWN && a.sent == alerts::SENT_NOTHING,
        "answer {} sent {} {:?}",
        a.answer,
        a.sent,
        a.sent_why
    );
    assert!(
        a.headline.contains("nothing left this") && a.steps.is_empty(),
        "headline {:?} steps {:?}",
        a.headline,
        a.steps
    );

    let a = run(&base(net_of(|r| {
        r.send(start() + secs(1), STEALER_PID, discord(), 10, false, false)
    })));
    assert!(
        a.sent == alerts::SENT_SOME
            && a.headline
                .contains("connected to 162.159.135.232 while it ran")
            && !a.steps.is_empty(),
        "sent: {} {:?} {:?}",
        a.sent,
        a.headline,
        a.steps
    );
}

#[test]
fn report_says_what_it_sent() {
    let a = run(&net_facts(net_of(|r| {
        r.resolved(read_at(), STEALER_PID, "discord.com", &[discord().ip()]);
        r.send(read_at() + secs(1), STEALER_PID, discord(), 0, true, false);
        r.send(
            read_at() + secs(1),
            STEALER_PID,
            discord(),
            2400,
            false,
            false,
        );
    })));
    let alert = |a| Alert {
        id: "a1".into(),
        autopsy: Some(a),
        ..Default::default()
    };
    let text = plain_text(&alert(a));
    assert!(
        text.contains("What it sent over the network")
            && text.contains("discord.com (162.159.135.232:443)  about 2 KB, 1 connection  pid 900  - after it opened your data"),
        "report:\n{text}"
    );
    let text = plain_text(&alert(run(&net_facts(net_of(|_| {})))));
    assert!(
        text.contains("Nothing left this") && !text.contains("Do this now"),
        "report:\n{text}"
    );
}

// Umbral in the lab: every name answered with one address. Each send is
// named by what it looked up just before, and one connection used before
// and after it opened your data is told apart.
#[test]
fn names_shared_address() {
    let fake: IpAddr = "192.168.89.1".parse().unwrap();
    let at = |port| SocketAddr::new(fake, port);
    let a = run(&net_facts(net_of(|r| {
        r.resolved(start() + secs(1), STEALER_PID, "gstatic.com", &[fake]);
        r.send(start() + secs(1), STEALER_PID, at(443), 600, false, false);
        r.resolved(start() + secs(2), STEALER_PID, "ip-api.com", &[fake]);
        r.send(start() + secs(2), STEALER_PID, at(80), 80, false, false);
        r.resolved(read_at() - ms(300), STEALER_PID, "gstatic.com", &[fake]);
        r.send(read_at() - ms(300), STEALER_PID, at(443), 0, true, false);
        r.resolved(read_at() + ms(100), STEALER_PID, "discord.com", &[fake]);
        r.send(read_at() + ms(110), STEALER_PID, at(443), 0, true, false);
        r.send(read_at() + ms(120), STEALER_PID, at(443), 814, false, false);
    })));
    assert!(
        a.sent == alerts::SENT_SOME && a.headline.contains("connected to discord.com,"),
        "sent {} headline {:?}",
        a.sent,
        a.headline
    );
    let all = a.summary.join(" ");
    for want in [
        "it sent about 600 bytes to gstatic.com (192.168.89.1:443)",
        "it sent about 80 bytes to ip-api.com (192.168.89.1:80)",
        "After it opened your data, it sent about 814 bytes to discord.com (192.168.89.1:443)",
    ] {
        assert!(
            all.contains(want),
            "summary lacks {want:?}: {:?}",
            a.summary
        );
    }
}
