//! The DNS responder only ever answers for the pool names: Windows sends it
//! nothing else (see `nrpt_windows.rs`), and anything else it's asked it
//! refuses. Its whole job is "pool name -> ADDR", so it's a few dozen lines
//! rather than a DNS library.

use std::net::IpAddr;

use anyhow::bail;

use super::match_pool;

pub(crate) const DNS_TYPE_A: u16 = 1;
pub(crate) const DNS_TYPE_AAAA: u16 = 28;
const DNS_TYPE_ANY: u16 = 255;
pub(crate) const DNS_CLASS_IN: u16 = 1;

pub(crate) const RCODE_FORM_ERR: u16 = 1;
const RCODE_NOT_IMP: u16 = 4;
pub(crate) const RCODE_REFUSED: u16 = 5;

/// TTL of an answer: short, so that switching the trap off is felt at once
/// even by a program that keeps its own cache of names.
const ANSWER_TTL: u32 = 30;

/// What a DNS question asked, for the trap's records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query {
    /// Lower case, no final dot.
    pub name: String,
    pub r#type: u16,
    /// The pool it's a name of ("" if none).
    pub pool: String,
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// Builds the reply to one DNS message `q`, answering pool names with `ip`.
/// It returns an error ("not a DNS query", and no reply) for anything that
/// isn't a question: replies, and messages too short to be one.
pub fn answer(q: &[u8], ip: IpAddr) -> anyhow::Result<(Vec<u8>, Query)> {
    let mut out = Query::default();
    if q.len() < 12 {
        bail!("not a DNS query");
    }
    let flags = be16(q, 2);
    if flags & 0x8000 != 0 {
        bail!("not a DNS query"); // a reply: never answer those (no loops)
    }
    let opcode = flags & 0x7800;
    let reply = |rcode: u16, question: Option<&[u8]>, answer: Option<Vec<u8>>| -> Vec<u8> {
        let mut b = vec![0u8; 12];
        b[..2].copy_from_slice(&q[..2]);
        let f = 0x8000 | opcode | 0x0400 | (flags & 0x0100) | rcode; // QR, AA, RD as asked
        b[2..4].copy_from_slice(&f.to_be_bytes());
        if let Some(question) = question {
            b[4..6].copy_from_slice(&1u16.to_be_bytes());
            b.extend_from_slice(question);
        }
        if let Some(answer) = answer {
            b[6..8].copy_from_slice(&1u16.to_be_bytes());
            b.extend_from_slice(&answer);
        }
        b
    };
    if opcode != 0 {
        return Ok((reply(RCODE_NOT_IMP, None, None), out));
    }
    if be16(q, 4) != 1 {
        return Ok((reply(RCODE_FORM_ERR, None, None), out));
    }
    let Some((name, end)) = read_name(q, 12).filter(|&(_, end)| end + 4 <= q.len()) else {
        return Ok((reply(RCODE_FORM_ERR, None, None), out));
    };
    let question = &q[12..end + 4];
    out.r#type = be16(q, end);
    let class = be16(q, end + 2);
    out.name = name;
    let pool = match_pool(&out.name);
    let Some(pool) = pool.filter(|_| class == DNS_CLASS_IN) else {
        return Ok((reply(RCODE_REFUSED, Some(question), None), out));
    };
    out.pool = pool;
    let t = out.r#type;
    let answer = match ip {
        IpAddr::V4(v4) if t == DNS_TYPE_A || t == DNS_TYPE_ANY => {
            Some(rr(DNS_TYPE_A, &v4.octets()))
        }
        IpAddr::V6(v6)
            if v6.to_ipv4_mapped().is_none() && (t == DNS_TYPE_AAAA || t == DNS_TYPE_ANY) =>
        {
            Some(rr(DNS_TYPE_AAAA, &v6.octets()))
        }
        // Any other type: the name exists, with no record of that type ("NODATA"),
        // so a program asking for IPv6 first goes on to ask for IPv4.
        _ => None,
    };
    Ok((reply(0, Some(question), answer), out))
}

/// One answer record for the question's name (a pointer to offset 12).
fn rr(typ: u16, data: &[u8]) -> Vec<u8> {
    let mut b = vec![0xC0, 0x0C];
    b.extend_from_slice(&typ.to_be_bytes());
    b.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    b.extend_from_slice(&ANSWER_TTL.to_be_bytes());
    b.extend_from_slice(&(data.len() as u16).to_be_bytes());
    b.extend_from_slice(data);
    b
}

/// Reads the uncompressed name at `off` (questions are never compressed) and
/// returns it and where it ends.
fn read_name(b: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut total = 0;
    loop {
        let n = *b.get(off)? as usize;
        off += 1;
        if n == 0 {
            break;
        }
        if n > 63 || off + n > b.len() {
            return None; // a compression pointer, or cut short
        }
        total += n + 1;
        if total > 255 {
            return None;
        }
        labels.push(String::from_utf8_lossy(&b[off..off + n]).to_lowercase());
        off += n;
    }
    Some((labels.join("."), off))
}
