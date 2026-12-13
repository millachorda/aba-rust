//! `aba miners test` and its fake miner (Go: `minertest_windows.go`).

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail};
use clap::{ArgMatches, Command};

use super::clipguard_windows::{
    find_test_alert, print_caught_footer, print_rows, write_test_request,
};
use super::testreader_windows::{TestReader, start_test_copy};
use crate::config::{self, ACTION_FREEZE};
use crate::{engine, minertrap, paths, svcctl, ui};

/// What the fake miner says it mines for: plainly not a wallet.
const TEST_WALLET: &str = "ABA-TEST-not-a-real-wallet";

pub(super) fn commands() -> Vec<Command> {
    // The fake miner of `aba miners test`.
    vec![Command::new("test-miner").hide(true)]
}

pub(super) fn run(name: &str, _m: &ArgMatches) -> Option<anyhow::Result<()>> {
    (name == "test-miner").then(|| fake_miner(Duration::from_secs(120)))
}

/// Looks host's IPv4 addresses up the way any program does, giving up after
/// 5 seconds (Go: `LookupNetIP(ctx, "ip4", host)`). The lookup thread is left
/// to finish on its own.
fn lookup_ip4(host: &str) -> Result<Vec<Ipv4Addr>, String> {
    let (tx, rx) = mpsc::channel();
    let h = host.to_string();
    std::thread::spawn(move || {
        let r = (h.as_str(), 0).to_socket_addrs().map(|it| {
            it.filter_map(|a| match a.ip().to_canonical() {
                IpAddr::V4(v) => Some(v),
                IpAddr::V6(_) => None,
            })
            .collect::<Vec<_>>()
        });
        let _ = tx.send(r);
    });
    match rx.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(ips)) if !ips.is_empty() => Ok(ips),
        Ok(Ok(_)) => Err(format!("lookup {host}: no suitable address found")),
        Ok(Err(e)) => Err(format!("lookup {host}: {e}")),
        Err(_) => Err(format!("lookup {host}: i/o timeout")),
    }
}

/// Looks up the test pool's name the way any program does, and says whether
/// it leads to the trap (and where it leads otherwise).
fn trap_lookup(pool: &str, wait: Duration) -> (bool, String) {
    let deadline = Instant::now() + wait;
    loop {
        let last = match lookup_ip4(pool) {
            Err(e) => e,
            Ok(ips) if ips.len() == 1 && IpAddr::V4(ips[0]) == minertrap::ADDR_IP => {
                return (true, String::new());
            }
            Ok(ips) => {
                let s: Vec<String> = ips.iter().map(|ip| ip.to_string()).collect();
                format!("it leads to {}", s.join(", "))
            }
        };
        if Instant::now() > deadline {
            return (false, last);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Logs in at the trap, the way XMRig does, and waits. It connects only if
/// the pool's name led to the trap: never to a real pool.
fn fake_miner(stay: Duration) -> anyhow::Result<()> {
    // `aba miners test` can only tell the service which process is the test
    // once this one is running. Logging in before that lands would be taken
    // for a real miner (and the test would wait in vain), so wait for it.
    wait_told_is_test(Duration::from_secs(10));
    let pool = test_pool()?;
    let (ok, why) = trap_lookup(&pool, Duration::from_secs(10));
    if !ok {
        bail!("{pool} doesn't lead to the trap ({why}): not connecting");
    }
    let mut c = TcpStream::connect_timeout(
        &SocketAddr::new(minertrap::ADDR_IP, minertrap::TEST_PORT),
        Duration::from_secs(10),
    )?;
    // Built at run time: a miner's login as a literal can trip antivirus signatures.
    let algo = format!("rx/{}", 0);
    let login = serde_json::json!({"id": 1, "jsonrpc": "2.0", "method": "login", "params": {
        "login": TEST_WALLET, "pass": "x", "agent": "ABA test miner (harmless)", "algo": [algo]}});
    let mut b = serde_json::to_vec(&login)?;
    b.push(b'\n');
    c.write_all(&b)?;
    c.set_read_timeout(Some(stay))?;
    let _ = c.read(&mut [0u8; 1]);
    Ok(())
}

/// The real pool name the test looks up, from the installed list (or, while
/// that's missing, the names the redirect in place sends to the trap, as the
/// service does).
fn test_pool() -> anyhow::Result<String> {
    if let Err(e) = minertrap::load_pools() {
        let old = minertrap::installed_pools();
        if old.is_empty() {
            return Err(e);
        }
        minertrap::set_pools(&old);
    }
    Ok(minertrap::test_pool())
}

/// Waits until the pending test request names this process (or the wait is
/// over: then it carries on, and the service sees a miner).
fn wait_told_is_test(wait: Duration) {
    let me = std::process::id();
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        if let Ok(b) = std::fs::read(paths::test_file())
            && let Ok(tr) = serde_json::from_slice::<engine::TestRequest>(&b)
            && tr.pid == me
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn bad(s: &str) {
    println!(
        " {} {}",
        ui::BAD.bold(true).render(ui::ICON_BAD),
        ui::PLAIN.render(s)
    );
}

/// `aba miners test`: a harmless fake miner, caught the way a real one
/// would be.
pub(super) fn run_miner_test() -> anyhow::Result<()> {
    let s = svcctl::status().unwrap_or(svcctl::State::Unknown);
    if s != svcctl::State::Running {
        bail!("the service isn't running ({s}); try `aba doctor --fix`");
    }
    let cfg = config::load_config()?;
    if !cfg.miner_trap {
        bail!("the miner trap is off: switch it on with `aba miners on`");
    }
    let pool = test_pool().map_err(|e| anyhow!("{e:#}; `aba doctor` says more"))?;
    println!();
    println!("{}", ui::banner("safe test"));
    println!();
    println!(
        " {}",
        ui::PLAIN.render(
            "A harmless fake miner in your Temp folder is about to look up a real mining pool,"
        )
    );
    println!(
        " {}",
        ui::PLAIN.render(&format!(
            "{pool}, and log in to mine there. The trap sends it to ABA's fake pool."
        ))
    );
    println!();
    let (ok, why) = trap_lookup(&pool, Duration::from_secs(20));
    if !ok {
        bad(&format!("{pool} doesn't lead to the trap: {why}."));
        println!(
            "   {}",
            ui::DIM.render(&format!(
                "The fake miner wasn't started. `aba doctor` says what's wrong; the log says more: {}",
                paths::log_file()
            ))
        );
        bail!("test failed");
    }
    let b = std::fs::read(std::env::current_exe()?)?;
    let mut miner = start_test_copy(&b, &["test-miner"])?;
    let r = miner_test(&mut miner);
    miner.close_and_remove();
    r
}

fn miner_test(miner: &mut TestReader) -> anyhow::Result<()> {
    let pid = miner.pid;
    write_test_request(pid, false, true)?;
    println!(
        " {}{}",
        ui::GOOD.render(ui::ICON_ARR),
        ui::DIM.render(" Fake miner started…")
    );
    let start = Instant::now();
    let mut found = None;
    while start.elapsed() < Duration::from_secs(40) && found.is_none() {
        std::thread::sleep(Duration::from_millis(200));
        found = find_test_alert(pid);
    }
    miner.close();
    println!();
    let Some(found) = found else {
        let _ = std::fs::remove_file(paths::test_file());
        bad("ABA didn't catch it within 40 seconds.");
        println!(
            "   {}",
            ui::DIM.render(&format!(
                "The log says what happened: {}",
                paths::log_file()
            ))
        );
        bail!("test failed");
    };
    let mut rows = vec![(
        "Caught",
        ui::tier_word(&found.tier) + &ui::DIM.render(": it logged in to mine at the fake pool"),
    )];
    if found.did(&ACTION_FREEZE) {
        rows.push((
            "Frozen",
            ui::GOOD
                .bold(true)
                .render(&format!("{} ms", found.latency_ms))
                + &ui::DIM.render(" after it logged in"),
        ));
    }
    rows.push((
        "Cleaned up",
        ui::DIM.render("the fake miner was killed and deleted; nothing left this PC"),
    ));
    print_rows(&rows);
    print_caught_footer(&found);
    Ok(())
}
