//! Where each app keeps its data and installs to, on Windows: the Catalog.

use std::sync::{Arc, LazyLock};

use super::content::*;
use super::sqlite::{gen_cookies, gen_key4, gen_login_data, gen_moz_cookies};
use super::*;
use crate::config::UserInfo;
use crate::gofs::j;
use crate::paths;

#[cfg(test)]
thread_local! {
    /// Program Files and Program Files (x86) for a test (Go: t.Setenv), so the
    /// real machine's installed apps never leak into one.
    pub(crate) static TEST_PF: std::cell::RefCell<Option<(String, String)>> = const { std::cell::RefCell::new(None) };
}

pub(crate) fn pf() -> String {
    #[cfg(test)]
    if let Some((p, _)) = TEST_PF.with(|t| t.borrow().clone()) {
        return p;
    }
    env("ProgramW6432", &env("ProgramFiles", r"C:\Program Files"))
}

pub(crate) fn pf86() -> String {
    #[cfg(test)]
    if let Some((_, p)) = TEST_PF.with(|t| t.borrow().clone()) {
        return p;
    }
    env("ProgramFiles(x86)", r"C:\Program Files (x86)")
}

fn env(k: &str, def: &str) -> String {
    match std::env::var(k) {
        Ok(v) if !v.is_empty() => v,
        _ => def.to_string(),
    }
}

/// adminOnly reports whether path is somewhere only administrators can write
/// to (Program Files): what's there was installed, not dropped by a program
/// running as you.
pub(crate) fn admin_only(path: &str) -> bool {
    paths::under(path, &pf()) || paths::under(path, &pf86())
}

/// BrowserUserData returns a decoy browser's "User Data" folder.
pub fn browser_user_data(u: &UserInfo, id: &str) -> String {
    match id {
        "yandex" => j(&[&u.local_app_data, r"Yandex\YandexBrowser\User Data"]),
        "brave" => j(&[&u.local_app_data, r"BraveSoftware\Brave-Browser\User Data"]),
        _ => j(&[&u.local_app_data, r"Vivaldi\User Data"]),
    }
}

fn root(f: impl Fn(&UserInfo) -> String + Send + Sync + 'static) -> Option<PathFn> {
    Some(Arc::new(f))
}

fn list(f: impl Fn(&UserInfo) -> Vec<String> + Send + Sync + 'static) -> Option<PathsFn> {
    Some(Arc::new(f))
}

fn files(f: impl Fn(&UserInfo) -> Vec<FileSpec> + Send + Sync + 'static) -> Option<FilesFn> {
    Some(Arc::new(f))
}

fn strs(xs: &[&str]) -> Vec<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

fn manifest(_: &Gen) -> Vec<u8> {
    b"MANIFEST-000001\n".to_vec()
}

fn spec(
    id: &str,
    name: &str,
    category: &str,
    kind: &str,
    default: bool,
    description: &str,
) -> Spec {
    Spec {
        id: id.into(),
        name: name.into(),
        category: category.into(),
        kind: kind.into(),
        default,
        description: description.into(),
        ..Default::default()
    }
}

/// Catalog lists every bait, in display order.
pub static CATALOG: LazyLock<Vec<Spec>> = LazyLock::new(|| {
    vec![
        // ---- Files ----
        Spec {
            files: files(|u| {
                let (name, alt) = passwords_name(u, "home");
                vec![FileSpec::new(j(&[&u.profile, &name]), true, gen_passwords_txt).alt(alt).text()]
            }),
            ..spec(
                "home-passwords",
                "password list in your home folder",
                "Files",
                KIND_FILE,
                true,
                "Scripts and dev-tool based stealers sweep the home folder.",
            )
        },
        Spec {
            files: files(|u| {
                let (name, alt) = passwords_name(u, "documents");
                vec![FileSpec::new(j(&[&u.documents, &name]), true, gen_passwords_txt).alt(alt).text()]
            }),
            ..spec(
                "documents-passwords",
                "password list in Documents",
                "Files",
                KIND_FILE,
                true,
                "File grabbers sweep Documents for *.txt with names like password/wallet/seed.",
            )
        },
        Spec {
            files: files(|u| {
                let (name, alt) = passwords_name(u, "desktop");
                vec![FileSpec::new(j(&[&u.desktop, &name]), true, gen_passwords_txt).alt(alt).text()]
            }),
            ..spec(
                "desktop-passwords",
                "password list on the Desktop",
                "Files",
                KIND_FILE,
                true,
                "The #1 folder file grabbers look in. You'll see it every day: don't open it.",
            )
        },
        Spec {
            files: files(|u| {
                let (name, alt) = vary_file(
                    u,
                    "seed",
                    &[
                        "wallet recovery phrase.txt",
                        "seed phrase.txt",
                        "metamask seed.txt",
                        "crypto wallet seed.txt",
                        "ledger recovery phrase.txt",
                        "wallet backup seed.txt",
                    ],
                );
                vec![FileSpec::new(j(&[&u.documents, &name]), true, gen_seed_txt).alt(alt).text()]
            }),
            ..spec(
                "seed-phrase",
                "wallet recovery phrase (Documents)",
                "Files",
                KIND_FILE,
                true,
                "Crypto stealers grep for 'seed', 'wallet', 'recovery'.",
            )
        },
        Spec {
            files: files(|u| {
                let (name, alt) =
                    vary_file(u, "codes", &["google backup codes.txt", "2fa backup codes.txt", "backup-codes.txt", "google 2fa codes.txt"]);
                vec![FileSpec::new(j(&[&u.documents, &name]), true, gen_backup_codes).alt(alt).text()]
            }),
            ..spec(
                "backup-codes",
                "2FA backup codes (Documents)",
                "Files",
                KIND_FILE,
                true,
                "Backup codes bypass 2FA, so stealers grab them.",
            )
        },
        Spec {
            files: files(|u| {
                let (name, alt) =
                    vary_file(u, "kdbx", &["Passwords.kdbx", "Database.kdbx", "keepass.kdbx", "Personal.kdbx", "passwords backup.kdbx"]);
                vec![FileSpec::new(j(&[&u.documents, &name]), true, gen_kdbx).alt(alt)]
            }),
            ..spec("keepass", "KeePass database (Documents)", "Files", KIND_FILE, true, "Stealers collect *.kdbx files to crack offline.")
        },
        // ---- Browsers you don't use ----
        Spec {
            root: root(|u| j(&[&u.local_app_data, r"BraveSoftware\Brave-Browser"])),
            markers: list(|u| {
                vec![
                    j(&[&u.local_app_data, r"BraveSoftware\Brave-Browser\Application\brave.exe"]),
                    j(&[&pf(), r"BraveSoftware\Brave-Browser\Application\brave.exe"]),
                    j(&[&pf86(), r"BraveSoftware\Brave-Browser\Application\brave.exe"]),
                ]
            }),
            owner_exes: strs(&["brave.exe"]),
            signer: "Brave Software".into(),
            files: files(|u| chromium_files(&j(&[&u.local_app_data, r"BraveSoftware\Brave-Browser\User Data"]), "")),
            ..spec(
                "brave",
                "Brave browser profile",
                "Browsers",
                KIND_DECOY,
                true,
                "Fake saved passwords + cookies. Nothing legit reads them if you don't use Brave.",
            )
        },
        Spec {
            root: root(|u| j(&[&u.roaming_app_data, "Opera Software"])),
            markers: list(|u| {
                vec![
                    j(&[&u.local_app_data, r"Programs\Opera\opera.exe"]),
                    j(&[&u.local_app_data, r"Programs\Opera\launcher.exe"]),
                    j(&[&u.local_app_data, r"Programs\Opera GX\opera.exe"]),
                    j(&[&pf(), r"Opera\opera.exe"]),
                ]
            }),
            owner_exes: strs(&["opera.exe", "launcher.exe"]),
            signer: "Opera Norway".into(),
            files: files(|u| {
                let d = j(&[&u.roaming_app_data, r"Opera Software\Opera Stable"]);
                vec![
                    FileSpec::new(j(&[&d, "Local State"]), true, gen_local_state),
                    FileSpec::new(j(&[&d, "Default", "Login Data"]), true, gen_login_data),
                    FileSpec::new(j(&[&d, "Default", "Network", "Cookies"]), true, gen_cookies),
                ]
            }),
            ..spec("opera", "Opera browser profile", "Browsers", KIND_DECOY, true, "Fake saved passwords + cookies.")
        },
        Spec {
            root: root(|u| j(&[&u.local_app_data, "Vivaldi"])),
            markers: list(|u| {
                vec![j(&[&u.local_app_data, r"Vivaldi\Application\vivaldi.exe"]), j(&[&pf(), r"Vivaldi\Application\vivaldi.exe"])]
            }),
            owner_exes: strs(&["vivaldi.exe"]),
            signer: "Vivaldi Technologies".into(),
            files: files(|u| chromium_files(&j(&[&u.local_app_data, r"Vivaldi\User Data"]), "")),
            ..spec("vivaldi", "Vivaldi browser profile", "Browsers", KIND_DECOY, true, "Fake saved passwords + cookies.")
        },
        Spec {
            root: root(|u| j(&[&u.local_app_data, "Yandex"])),
            markers: list(|u| vec![j(&[&u.local_app_data, r"Yandex\YandexBrowser\Application\browser.exe"])]),
            owner_exes: strs(&["browser.exe"]),
            signer: "YANDEX".into(),
            files: files(|u| chromium_files(&j(&[&u.local_app_data, r"Yandex\YandexBrowser\User Data"]), "Ya Passman Data")),
            ..spec("yandex", "Yandex browser profile", "Browsers", KIND_DECOY, true, "Yandex's password store is on every stealer's list.")
        },
        Spec {
            caveat: "If you install Firefox later it may pick up this fake profile before ABA retires it.".into(),
            root: root(|u| j(&[&u.roaming_app_data, r"Mozilla\Firefox"])),
            markers: list(|_| vec![j(&[&pf(), r"Mozilla Firefox\firefox.exe"]), j(&[&pf86(), r"Mozilla Firefox\firefox.exe"])]),
            owner_exes: strs(&["firefox.exe"]),
            signer: "Mozilla".into(),
            files: files(|u| {
                let base = j(&[&u.roaming_app_data, r"Mozilla\Firefox"]);
                let profile = firefox_profile(u);
                let prof = j(&[&base, "Profiles", &profile]);
                vec![
                    FileSpec::new(j(&[&base, "profiles.ini"]), false, move |_: &Gen| gen_profiles_ini(&profile)),
                    FileSpec::new(j(&[&prof, "logins.json"]), true, gen_firefox_logins),
                    FileSpec::new(j(&[&prof, "key4.db"]), true, gen_key4),
                    FileSpec::new(j(&[&prof, "cookies.sqlite"]), true, gen_moz_cookies),
                ]
            }),
            ..spec("firefox", "Firefox profile", "Browsers", KIND_DECOY, false, "Fake logins.json + key4.db.")
        },
        // ---- Browsers you do use: a fake profile inside the real one ----
        embedded_profile(
            "chrome-profile",
            "Chrome",
            "chrome.exe",
            "Google",
            Arc::new(|u| j(&[&u.local_app_data, r"Google\Chrome\User Data"])),
            Arc::new(|u| {
                vec![
                    j(&[&pf(), r"Google\Chrome\Application"]),
                    j(&[&pf86(), r"Google\Chrome\Application"]),
                    j(&[&u.local_app_data, r"Google\Chrome\Application"]),
                ]
            }),
        ),
        embedded_profile(
            "edge-profile",
            "Edge",
            "msedge.exe",
            "Microsoft",
            Arc::new(|u| j(&[&u.local_app_data, r"Microsoft\Edge\User Data"])),
            Arc::new(|_| vec![j(&[&pf86(), r"Microsoft\Edge\Application"]), j(&[&pf(), r"Microsoft\Edge\Application"])]),
        ),
        embedded_profile(
            "brave-profile",
            "Brave",
            "brave.exe",
            "Brave Software",
            Arc::new(|u| j(&[&u.local_app_data, r"BraveSoftware\Brave-Browser\User Data"])),
            Arc::new(|u| {
                vec![
                    j(&[&pf(), r"BraveSoftware\Brave-Browser\Application"]),
                    j(&[&pf86(), r"BraveSoftware\Brave-Browser\Application"]),
                    j(&[&u.local_app_data, r"BraveSoftware\Brave-Browser\Application"]),
                ]
            }),
        ),
        embedded_firefox(
            "firefox-profile",
            "Firefox",
            "Mozilla",
            4,
            Arc::new(|u| j(&[&u.roaming_app_data, r"Mozilla\Firefox"])),
            "Profiles",
            Arc::new(|u| {
                vec![
                    j(&[&pf(), r"Mozilla Firefox\firefox.exe"]),
                    j(&[&pf86(), r"Mozilla Firefox\firefox.exe"]),
                    j(&[&u.local_app_data, r"Mozilla Firefox\firefox.exe"]),
                ]
            }),
        ),
        // ---- Wallets ----
        Spec {
            requires_any: strs(DECOY_BROWSERS),
            files: files(|u| {
                let d = j(&[&browser_user_data(u, &u.decoy_browser), "Default", "Local Extension Settings", METAMASK_ID]);
                vec![
                    FileSpec::new(j(&[&d, &ldb_name(u, "metamask", "000003.log", ".log")]), true, gen_metamask_log),
                    FileSpec::new(j(&[&d, "CURRENT"]), true, manifest),
                    FileSpec::new(j(&[&d, "LOCK"]), false, |_: &Gen| Vec::new()),
                    FileSpec::new(j(&[&d, "MANIFEST-000001"]), false, gen_level_db_manifest),
                ]
            }),
            ..spec(
                "metamask",
                "MetaMask wallet (inside a fake browser)",
                "Wallets",
                KIND_DECOY,
                true,
                "The most targeted wallet extension. Lives inside one of the fake browser profiles.",
            )
        },
        Spec {
            root: root(|u| j(&[&u.roaming_app_data, "Exodus"])),
            markers: list(|u| vec![j(&[&u.local_app_data, r"exodus\Exodus.exe"])]),
            owner_exes: strs(&["exodus.exe"]),
            signer: "Exodus Movement".into(),
            files: files(|u| {
                let d = j(&[&u.roaming_app_data, r"Exodus\exodus.wallet"]);
                vec![
                    FileSpec::new(j(&[&d, "seed.seco"]), true, gen_seco),
                    FileSpec::new(j(&[&d, "passphrase.json"]), true, gen_exodus_passphrase),
                    FileSpec::new(j(&[&d, "info.seco"]), true, gen_seco),
                ]
            }),
            ..spec("exodus", "Exodus wallet", "Wallets", KIND_DECOY, true, "Fake seed.seco + passphrase.json.")
        },
        Spec {
            root: root(|u| j(&[&u.roaming_app_data, "Electrum"])),
            markers: list(|_| vec![j(&[&pf86(), r"Electrum\*.exe"]), j(&[&pf(), r"Electrum\*.exe"])]),
            signer: "Electrum".into(),
            files: files(|u| {
                vec![FileSpec::new(j(&[&u.roaming_app_data, r"Electrum\wallets\default_wallet"]), true, gen_electrum_wallet)]
            }),
            ..spec("electrum", "Electrum wallet", "Wallets", KIND_DECOY, true, "Fake default_wallet file.")
        },
        Spec {
            root: root(|u| j(&[&u.roaming_app_data, "atomic"])),
            markers: list(|u| vec![j(&[&u.local_app_data, r"Programs\atomic\Atomic Wallet.exe"])]),
            owner_exes: strs(&["atomic wallet.exe"]),
            signer: "Atomic".into(),
            files: files(|u| {
                let d = j(&[&u.roaming_app_data, r"atomic\Local Storage\leveldb"]);
                vec![
                    FileSpec::new(j(&[&d, &ldb_name(u, "atomic", "000003.log", ".log")]), true, gen_atomic_log),
                    FileSpec::new(j(&[&d, "CURRENT"]), true, manifest),
                ]
            }),
            ..spec("atomic", "Atomic Wallet", "Wallets", KIND_DECOY, true, "Fake wallet storage.")
        },
        // ---- Messaging & gaming ----
        Spec {
            root: root(|u| j(&[&u.roaming_app_data, "Telegram Desktop"])),
            markers: list(|u| vec![j(&[&u.roaming_app_data, r"Telegram Desktop\Telegram.exe"])]),
            owner_exes: strs(&["telegram.exe"]),
            signer: "Telegram".into(),
            files: files(|u| {
                let d = j(&[&u.roaming_app_data, r"Telegram Desktop\tdata"]);
                vec![
                    FileSpec::new(j(&[&d, "key_datas"]), true, gen_tdf),
                    FileSpec::new(j(&[&d, "D877F783D5D3EF8C", "maps"]), true, gen_tdf),
                    FileSpec::new(j(&[&d, "D877F783D5D3EF8Cs"]), true, gen_tdf),
                ]
            }),
            ..spec("telegram", "Telegram Desktop session", "Apps", KIND_DECOY, true, "Stolen tdata = logged-in Telegram account.")
        },
        Spec {
            root: root(|u| j(&[&u.roaming_app_data, "discord"])),
            markers: list(|u| {
                vec![
                    j(&[&u.local_app_data, r"Discord\Update.exe"]),
                    j(&[&u.local_app_data, r"DiscordPTB\Update.exe"]),
                    j(&[&u.local_app_data, r"DiscordCanary\Update.exe"]),
                ]
            }),
            owner_exes: strs(&["discord.exe", "update.exe"]),
            signer: "Discord".into(),
            files: files(|u| {
                let d = j(&[&u.roaming_app_data, r"discord\Local Storage\leveldb"]);
                vec![
                    FileSpec::new(j(&[&d, &ldb_name(u, "discord", "000005.ldb", ".ldb")]), true, gen_discord_ldb),
                    FileSpec::new(j(&[&d, "CURRENT"]), true, manifest),
                    FileSpec::new(j(&[&d, "LOCK"]), false, |_: &Gen| Vec::new()),
                ]
            }),
            ..spec("discord", "Discord token store", "Apps", KIND_DECOY, true, "Token grabbers read Discord's Local Storage.")
        },
        Spec {
            root: root(|u| j(&[&u.roaming_app_data, "FileZilla"])),
            markers: list(|_| {
                vec![j(&[&pf(), r"FileZilla FTP Client\filezilla.exe"]), j(&[&pf86(), r"FileZilla FTP Client\filezilla.exe"])]
            }),
            owner_exes: strs(&["filezilla.exe"]),
            signer: "Tim Kosse".into(),
            files: files(|u| {
                let d = j(&[&u.roaming_app_data, "FileZilla"]);
                vec![
                    FileSpec::new(j(&[&d, "sitemanager.xml"]), true, gen_site_manager).text(),
                    FileSpec::new(j(&[&d, "recentservers.xml"]), true, gen_recent_servers).text(),
                ]
            }),
            ..spec("filezilla", "FileZilla saved servers", "Apps", KIND_DECOY, true, "Saved FTP/SFTP logins.")
        },
        // ---- Cloud & dev credentials ----
        Spec {
            root: root(|u| j(&[&u.profile, ".aws"])),
            markers: list(|_| vec![j(&[&pf(), r"Amazon\AWSCLIV2\aws.exe"])]),
            owner_exes: strs(&["aws.exe"]),
            signer: "Amazon".into(),
            // Every AWS SDK looks here on startup (OpenCode, Claude Code, VS Code, Terraform…).
            shared_sdk: true,
            files: files(|u| {
                vec![
                    FileSpec::new(j(&[&u.profile, ".aws", "credentials"]), true, gen_aws_credentials).text(),
                    FileSpec::new(j(&[&u.profile, ".aws", "config"]), false, gen_aws_config).text(),
                ]
            }),
            ..spec(
                "aws",
                "AWS credentials (~/.aws)",
                "Credentials",
                KIND_CANARY,
                true,
                "With canary tokens on, these keys email you if anyone ever uses them.",
            )
        },
        Spec {
            since: 4,
            // The file itself stands for "the app": if it's there, git's store is in use.
            root: root(|u| j(&[&u.profile, ".git-credentials"])),
            files: files(|u| vec![FileSpec::new(j(&[&u.profile, ".git-credentials"]), true, gen_git_credentials).text()]),
            ..spec(
                "git-credentials",
                "saved git passwords (~/.git-credentials)",
                "Credentials",
                KIND_DECOY,
                true,
                "Where git keeps passwords in plain text when told to. Git for Windows uses the Credential Manager instead; stealers look here anyway.",
            )
        },
        Spec {
            caveat: "Goes in your real .ssh folder. ssh never reads this file name, but tools that scan .ssh will trip it.".into(),
            files: files(|u| {
                // The first name is the one installs from before per-install names had.
                let (name, alt) = vary_file(
                    u,
                    "ssh",
                    &["id_rsa_backup_2023", "id_rsa.bak", "id_rsa.old", "id_rsa_backup", "id_rsa.orig", "old_id_rsa", "id_rsa_work"],
                );
                vec![FileSpec::new(j(&[&u.profile, ".ssh", &name]), true, gen_ssh_key).alt(alt)]
            }),
            ..spec("ssh-backup", "Old SSH key backup (~/.ssh)", "Credentials", KIND_FILE, false, "Grabbers copy the whole .ssh folder.")
        },
    ]
});
