//! The sockets processes own. (Go's `netconn_windows.go`.)

use super::*;
use core::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const UDP_TABLE_OWNER_PID: u32 = 1;
const ERR_INSUFFICIENT: u32 = 122;
const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;

fn tcp_state(s: u32) -> &'static str {
    const STATES: [&str; 12] = [
        "CLOSED",
        "LISTEN",
        "SYN_SENT",
        "SYN_RCVD",
        "ESTABLISHED",
        "FIN_WAIT1",
        "FIN_WAIT2",
        "CLOSE_WAIT",
        "CLOSING",
        "LAST_ACK",
        "TIME_WAIT",
        "DELETE_TCB",
    ];
    s.checked_sub(1)
        .and_then(|i| STATES.get(i as usize))
        .copied()
        .unwrap_or("")
}

type TableFn = unsafe extern "system" fn(*mut c_void, *mut u32, i32, u32, u32, u32) -> u32;

fn table(f: TableFn, name: &str, family: u32, class: u32) -> anyhow::Result<Vec<u8>> {
    let mut size = 16u32 << 10;
    for _ in 0..5 {
        let mut buf = vec![0u8; size as usize];
        // SAFETY: buf holds size bytes.
        let r = unsafe { f(buf.as_mut_ptr().cast(), &mut size, 0, family, class, 0) };
        if r == 0 {
            buf.truncate(size as usize);
            return Ok(buf);
        }
        if r != ERR_INSUFFICIENT {
            bail!("{name}: error {r}");
        }
    }
    bail!("{name}: table keeps growing")
}

fn tcp(family: u32) -> anyhow::Result<Vec<u8>> {
    table(
        ffi::GetExtendedTcpTable,
        "GetExtendedTcpTable",
        family,
        TCP_TABLE_OWNER_PID_ALL,
    )
}

fn udp(family: u32) -> anyhow::Result<Vec<u8>> {
    table(
        ffi::GetExtendedUdpTable,
        "GetExtendedUdpTable",
        family,
        UDP_TABLE_OWNER_PID,
    )
}

/// Network byte order in the low 16 bits.
fn port(v: u32) -> u16 {
    ((v >> 8) & 0xff) as u16 | ((v & 0xff) as u16) << 8
}

/// The rows of a table: its count, then rows of row bytes.
fn rows(b: &[u8], row: usize) -> impl Iterator<Item = &[u8]> {
    let n = if b.len() >= 4 { le32(b, 0) as usize } else { 0 };
    b.get(4..).unwrap_or_default().chunks_exact(row).take(n)
}

fn v4(r: &[u8], at: usize, port_at: usize) -> SocketAddr {
    let a: [u8; 4] = r[at..at + 4].try_into().unwrap();
    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(a)), port(le32(r, port_at)))
}

fn v6(r: &[u8], at: usize, port_at: usize) -> SocketAddr {
    let a: [u8; 16] = r[at..at + 16].try_into().unwrap();
    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(a)), port(le32(r, port_at)))
}

/// Returns sockets owned by any of pids.
pub fn connections(pids: &[u32]) -> anyhow::Result<Vec<Conn>> {
    let want: HashSet<u32> = pids.iter().copied().collect();
    let mut out = Vec::new();
    let mut add =
        |pid: u32, proto: &str, local: SocketAddr, remote: Option<SocketAddr>, state: &str| {
            if want.contains(&pid) {
                out.push(Conn {
                    pid,
                    proto: proto.into(),
                    local: local.to_string(),
                    remote: remote.map(|r| r.to_string()).unwrap_or_default(),
                    state: state.into(),
                });
            }
        };
    if let Ok(b) = tcp(AF_INET) {
        for r in rows(&b, 24) {
            add(
                le32(r, 20),
                "tcp",
                v4(r, 4, 8),
                Some(v4(r, 12, 16)),
                tcp_state(le32(r, 0)),
            );
        }
    }
    if let Ok(b) = tcp(AF_INET6) {
        for r in rows(&b, 56) {
            add(
                le32(r, 52),
                "tcp6",
                v6(r, 0, 20),
                Some(v6(r, 24, 44)),
                tcp_state(le32(r, 48)),
            );
        }
    }
    if let Ok(b) = udp(AF_INET) {
        for r in rows(&b, 12) {
            add(le32(r, 8), "udp", v4(r, 0, 4), None, "");
        }
    }
    if let Ok(b) = udp(AF_INET6) {
        for r in rows(&b, 28) {
            add(le32(r, 24), "udp6", v6(r, 0, 20), None, "");
        }
    }
    Ok(out)
}

/// The process that owns the end of a TCP connection at local talking to
/// remote (both on this PC: a program connected to one of ABA's own
/// listeners). 0 if no such connection is open.
pub fn conn_owner(local: SocketAddr, remote: SocketAddr) -> anyhow::Result<u32> {
    if local.is_ipv4() {
        let b = tcp(AF_INET)?;
        return Ok(rows(&b, 24)
            .find(|r| v4(r, 4, 8) == local && v4(r, 12, 16) == remote)
            .map_or(0, |r| le32(r, 20)));
    }
    let b = tcp(AF_INET6)?;
    Ok(rows(&b, 56)
        .find(|r| v6(r, 0, 20) == local && v6(r, 24, 44) == remote)
        .map_or(0, |r| le32(r, 52)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn conn_owner_finds_this_process() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let _c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        // From the listener's side: who is at the other end?
        let client = s.peer_addr().unwrap();
        let server = s.local_addr().unwrap();
        let pid = conn_owner(client, server);
        assert!(
            matches!(pid, Ok(p) if p == std::process::id()),
            "owner {pid:?}; want {}",
            std::process::id()
        );
        let pid = conn_owner(server, "127.0.0.1:1".parse().unwrap()).unwrap_or(0);
        assert_eq!(pid, 0, "found {pid} for a connection that doesn't exist");
    }

    #[test]
    fn ports_and_states() {
        assert_eq!(port(0x5000), 80);
        assert_eq!(tcp_state(2), "LISTEN");
        assert_eq!(tcp_state(0), "");
        assert_eq!(tcp_state(13), "");
    }
}
