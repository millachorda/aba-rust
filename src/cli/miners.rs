//! ---- miner trap ----

use anyhow::{Context, bail};
use clap::{Arg, ArgMatches, Command};

use super::elevate_windows::require_admin;
use super::minertest_windows::run_miner_test;
use crate::ui::{self, BAD, CODE, DIM, GOOD, ICON_OK, WARN};
use crate::{config, install, minertrap, platform};

/// `aba miners [on|off|test]` (Go minersCmd).
pub(super) fn commands() -> Vec<Command> {
    vec![
        Command::new("miners")
            .about("Detect hidden crypto miners with a fake mining pool")
            .long_about(
                "Hidden crypto miners use your PC to make money for someone else. To be paid, a miner has to\n\
                 reach a mining pool, and nearly all of them use a few dozen public pools. With this on, those\n\
                 pools' names lead to a fake pool on this PC. A program that logs in there to mine is frozen,\n\
                 cut off and you're alerted, with the wallet it mines for and where it came from.\n\n\
                 Only the pools' names are changed, nothing else, and nothing is sent anywhere. The pools'\n\
                 websites don't open while it's on. If you mine on purpose, turn it off.",
            )
            .arg(Arg::new("state").value_name("on|off|test"))
            .disable_help_subcommand(true)
            .subcommand(
                Command::new("test")
                    .about("Watch it catch a harmless fake miner")
                    .long_about(
                        "Starts a harmless fake miner from your Temp folder. It looks up a real mining pool's name, which\n\
                         the trap points at ABA's fake pool, and logs in there. Nothing leaves this PC: it connects only\n\
                         once the name has led to the fake pool.",
                    ),
            ),
    ]
}

/// Runs `name` with its own matches m; None when it isn't one of these.
pub(super) fn run(name: &str, m: &ArgMatches) -> Option<anyhow::Result<()>> {
    match name {
        "miners" => Some(match m.subcommand_name() {
            Some("test") => require_admin().and_then(|()| run_miner_test()),
            _ => miners_cmd(m),
        }),
        _ => None,
    }
}

fn miners_cmd(m: &ArgMatches) -> anyhow::Result<()> {
    if !minertrap::supported() {
        bail!("the miner trap is {}", platform::Unsupported(String::new()));
    }
    require_admin()?;
    let mut cfg = config::load_config()?;
    let Some(state) = m.get_one::<String>("state") else {
        let st = if cfg.miner_trap {
            GOOD.render("on")
        } else {
            BAD.render("off")
        };
        println!(
            "The miner trap is {st}.  {}",
            ui::hint("Change:", "aba miners on|off")
        );
        if cfg.miner_trap {
            match minertrap::load_pools() {
                Err(e) => println!(
                    "{}{}",
                    WARN.render(&format!("{e:#}.")),
                    DIM.render(" See `aba doctor`.")
                ),
                Ok(list) => println!(
                    "{}",
                    DIM.render(&format!(
                        "{} mining pools' names lead to ABA's fake pool on this {}.",
                        list.len(),
                        platform::PC
                    ))
                ),
            }
        }
        return Ok(());
    };
    match state.to_lowercase().as_str() {
        "on" => cfg.miner_trap = true,
        "off" => cfg.miner_trap = false,
        _ => bail!("use `aba miners on` or `aba miners off`"),
    }
    config::save_config(&cfg)?;
    if !cfg.miner_trap {
        // Right away, whatever the service is doing: the names resolve
        // normally again.
        minertrap::remove()
            .1
            .context("removing the miner trap's redirect")?;
        println!(
            "{} Miner trap off{}",
            GOOD.render(ICON_OK),
            DIM.render(": mining pools' names work normally again")
        );
    } else {
        println!(
            "{} Miner trap on{}{}",
            GOOD.render(ICON_OK),
            DIM.render(".  Watch it work: "),
            CODE.render("aba miners test")
        );
    }
    install::reload()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<(Option<String>, Option<String>), clap::Error> {
        let m = Command::new("aba")
            .subcommands(commands())
            .try_get_matches_from(std::iter::once("aba").chain(args.iter().copied()))?;
        let (name, sub) = m.subcommand().unwrap();
        assert_eq!(name, "miners");
        Ok((
            sub.get_one::<String>("state").cloned(),
            sub.subcommand_name().map(String::from),
        ))
    }

    #[test]
    fn miners_takes_a_state_or_test() {
        assert_eq!(parse(&["miners"]).unwrap(), (None, None));
        assert_eq!(parse(&["miners", "on"]).unwrap(), (Some("on".into()), None));
        assert_eq!(
            parse(&["miners", "OFF"]).unwrap(),
            (Some("OFF".into()), None)
        );
        assert_eq!(
            parse(&["miners", "test"]).unwrap(),
            (None, Some("test".into()))
        );
        assert!(parse(&["miners", "on", "off"]).is_err());
        assert!(parse(&["miners", "test", "x"]).is_err());
    }
}
