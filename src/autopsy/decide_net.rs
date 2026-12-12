//! Did anything leave this PC before the freeze? From ABA's network record
//! (module `netrec`), three answers:
//!
//!   - Nothing left: only when the record ran unbroken, lost nothing and
//!     caught up, from the moment it first opened real data (or, when ABA
//!     can't be sure that's when, from its start) to the autopsy, and saw no
//!     send at all by it or anything it started in that time.
//!   - It sent something: any connection out of this PC, or any data sent,
//!     after that moment. Not judged by size: a stolen login is a few hundred
//!     bytes, as small as a handshake. Loopback never counts (it stays on
//!     this PC); a device on the local network does (a router or a proxy
//!     passes things on).
//!   - ABA can't tell: everything else, with every reason.
//!
//! Sends before it first opened anything real carry none of it: they're
//! listed, plainly ("it contacted ip-api.com before reading anything").

use super::decide::{Facts, clock, join_names, lower};
use super::report::size;
use super::{PC_WORD, Time};
use crate::alerts::{self, Autopsy, NetSend, StoreRead};
use crate::netrec::Sent;

#[derive(Debug, Default)]
pub(crate) struct NetAnswer {
    pub(crate) state: &'static str,
    /// why ABA can't tell
    pub(crate) why: Vec<String>,
    pub(crate) after: Vec<NetSend>,
    pub(crate) before: Vec<NetSend>,
    pub(crate) all: Vec<NetSend>,
    pub(crate) from: Option<Time>,
    /// from is when it first opened real data
    pub(crate) read: bool,
}

fn conv(s: &Sent, after: bool) -> NetSend {
    NetSend {
        pid: s.pid,
        image: s.image.clone(),
        via: s.via.clone(),
        to: s.remote.map(|r| r.to_string()).unwrap_or_default(),
        name: s.name.clone(),
        lan: s.lan,
        udp: s.udp,
        first: Some(s.first),
        last: Some(s.last),
        bytes: s.bytes,
        conns: s.conns as i64,
        after,
        bytes_after: if after { s.bytes } else { 0 },
    }
}

/// netCheck answers from the network record. certain: the reads are all
/// there is to know (nothing unsure, no leads), so the first of them is when
/// it first had your data.
pub(crate) fn net_check(f: &Facts, reads: &[StoreRead], certain: bool) -> NetAnswer {
    let mut n = NetAnswer::default();
    // held or copied: when it opened it isn't known
    let by_recorder = reads
        .iter()
        .all(|r| r.how.starts_with("the flight recorder"));
    let first = reads.iter().filter_map(|r| r.at).min();
    match first {
        Some(first) if !reads.is_empty() && by_recorder && certain => {
            n.from = Some(first);
            n.read = true;
        }
        _ => n.from = f.start,
    }

    let mut busy = false;
    for s in &f.net.sends {
        let Some(from) = n.from else {
            let ns = conv(s, true);
            n.all.push(ns.clone());
            if f.busy.contains(&s.pid) {
                busy = true;
            } else {
                n.after.push(ns);
            }
            continue;
        };
        let (before, after) = s.split(from);
        if let Some(b) = before {
            let ns = conv(&b, false);
            n.all.push(ns.clone());
            n.before.push(ns);
        }
        if let Some(a) = after {
            let ns = conv(&a, true);
            n.all.push(ns.clone());
            if f.busy.contains(&s.pid) {
                busy = true;
            } else {
                n.after.push(ns);
            }
        }
    }

    if !n.after.is_empty() {
        n.state = alerts::SENT_SOME;
        return n;
    }
    if !f.net_on {
        let why = if f.net_why.is_empty() {
            "it's switched off"
        } else {
            &f.net_why
        };
        n.why.push(format!(
            "ABA's network record, which notes what programs send, wasn't running: {why}."
        ));
    } else if n.from.is_none() {
        let why = if f.start_why.is_empty() {
            "it had exited"
        } else {
            &f.start_why
        };
        n.why.push(format!(
            "ABA doesn't know when it started ({why}), so it can't tell how far back to look."
        ));
    }
    if !f.frozen {
        n.why
            .push("It wasn't frozen, so it could still send things after ABA looked.".into());
    }
    if busy {
        n.why.push("Part of it ran inside a program that had been running normally (your browser), which was sending as usual: ABA can't tell what it sent from what that program sent.".into());
    }
    if f.net_on
        && let Some(from) = n.from
    {
        let since = if n.read {
            "it opened your data"
        } else {
            "it started"
        };
        if f.net.began.is_none_or(|b| b > from) {
            n.why.push(format!(
                "ABA's network record was only running from {} on, after {since}.",
                clock(f.net.began)
            ));
        }
        let (mut said, mut more) = (0, 0);
        for l in &f.net.lapses {
            if l.to < from {
            } else if said == 3 {
                more += 1;
            } else {
                said += 1;
                n.why.push(format!(
                    "Sends may have been missed around {}: {}.",
                    clock(Some(l.to)),
                    l.why
                ));
            }
        }
        if more > 0 {
            n.why.push(format!("… and {more} more moments like that."));
        }
        if let Some(forgot) = f.net.forgot
            && forgot > from
        {
            n.why.push(format!("ABA's network record of what happened before {} is gone (it keeps a few hours), and it was already running then.", clock(Some(forgot))));
        }
        if f.net.behind {
            n.why.push("ABA couldn't make sure its network record had caught up with the last moments before the freeze.".into());
        }
    }
    n.state = if n.why.is_empty() {
        alerts::SENT_NOTHING
    } else {
        alerts::SENT_UNKNOWN
    };
    n
}

/// hosts names where sends went: "discord.com and ip-api.com".
pub(crate) fn hosts(sends: &[NetSend]) -> String {
    let mut names: Vec<String> = Vec::new();
    for s in sends {
        let h = host_of(s);
        if !names.contains(&h) {
            names.push(h);
        }
    }
    if names.len() > 3 {
        return format!(
            "{}, {}, {} and {} more",
            names[0],
            names[1],
            names[2],
            names.len() - 3
        );
    }
    join_names(&names)
}

pub(crate) fn host_of(s: &NetSend) -> String {
    if !s.name.is_empty() {
        return s.name.clone();
    }
    if s.to.is_empty() {
        return "other addresses".into();
    }
    match s.to.rfind(':') {
        Some(i) if i > 0 => s.to[..i].trim_matches(['[', ']']).to_string(),
        _ => s.to.clone(),
    }
}

/// sendLine says what one send was: "it sent about 3 KB to discord.com
/// (162.159.135.232:443) at 14:00:07".
fn send_line(s: &NetSend, after: bool) -> String {
    let who = if s.via.is_empty() {
        "it".to_string()
    } else {
        let img = if s.image.is_empty() {
            format!("pid {}", s.pid)
        } else {
            s.image.clone()
        };
        format!("a program it started ({img})")
    };
    let mut r#where = host_of(s);
    if !s.name.is_empty() && !s.to.is_empty() {
        r#where += &format!(" ({})", s.to);
    } else if !s.to.is_empty() {
        r#where = s.to.clone();
    }
    if s.lan {
        r#where += " on your local network";
    }
    let bytes = if after { s.bytes_after } else { s.bytes };
    let l = if bytes > 0 {
        format!("{who} sent about {} to {where}", amount(bytes))
    } else {
        format!("{who} connected to {where}")
    };
    format!("{l} at {}", clock(s.first))
}

/// netWords adds what the network record says to a, for the answer given.
pub(crate) fn net_words(n: NetAnswer, f: &Facts, a: &mut Autopsy) {
    a.sent = n.state.into();
    a.sent_why = n.why.clone();
    a.sends = n.all.clone();
    a.sends.sort_by_key(|s| s.first);
    if !n.before.is_empty() && n.read {
        let ls: Vec<String> = n.before.iter().map(|s| send_line(s, false)).collect();
        a.summary.push(format!(
            "Before it opened anything of yours, {}. That was before it had your data.",
            ls.join("; ")
        ));
    }
    match n.state {
        alerts::SENT_SOME => {
            let when = if n.read {
                "After it opened your data, "
            } else {
                "While it ran, "
            };
            a.summary
                .push(format!("{when}{}.", first_four(&n.after, true).join("; ")));
            if n.after.iter().any(|s| s.lan) {
                a.summary.push(format!("An address on your local network still counts: it left this {PC_WORD}, and a router or a proxy there passes things on to the internet."));
            }
        }
        alerts::SENT_NOTHING => {
            let since = if n.read {
                "it opened your data"
            } else {
                "it started"
            };
            a.summary.push(format!("From the moment {since} until it was frozen, neither it nor anything it started sent anything over the network: ABA's network record was running the whole time and missed nothing."));
            a.summary.push(frozen_line(f));
            a.summary.push("(ABA sees what this program and the programs it started send; not data it may have handed to another program.)".into());
        }
        alerts::SENT_UNKNOWN => {
            if let Some(w) = n.why.first() {
                a.summary.push(format!(
                    "ABA can't tell whether anything left this {PC_WORD}: {}",
                    lower(w)
                ));
            }
        }
        _ => {}
    }
}

/// The first four sends in words, then how many more.
fn first_four(sends: &[NetSend], after: bool) -> Vec<String> {
    let mut ls = Vec::new();
    for (i, s) in sends.iter().enumerate() {
        if i == 4 {
            ls.push(format!("and {} more", sends.len() - i));
            break;
        }
        ls.push(send_line(s, after));
    }
    ls
}

/// netNeutral says where it connected, for a program that read nothing real:
/// as information, not as a theft.
pub(crate) fn net_neutral(n: NetAnswer, a: &mut Autopsy) {
    a.sent = n.state.into();
    a.sent_why = n.why;
    a.sends = n.all;
    if !a.sends.is_empty() {
        let line = format!("While it ran, {}.", first_four(&a.sends, false).join("; "));
        a.summary.push(line);
    }
}

/// amount is a number of bytes in words.
pub(crate) fn amount(n: i64) -> String {
    if n < 1024 {
        format!("{n} bytes")
    } else {
        size(n)
    }
}

fn frozen_line(f: &Facts) -> String {
    let end = format!(
        "End it (aba kill {}) and delete anything it left behind; there's nothing else to do.",
        f.alert_id
    );
    if f.frozen && f.blocked {
        format!("It's frozen and cut off from the network now, so nothing more can leave. {end}")
    } else if f.frozen {
        format!("It's frozen now, so it can't send anything more. {end}")
    } else {
        end
    }
}
