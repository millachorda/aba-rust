//! Package install puts ABA on the machine (and takes it off again).
//! Every step is idempotent, so re-running install reconfigures in place.
//!
//! The plan (program files, settings, baits, service) lives in this file.
//! install_windows.rs has the steps and lookups that are Windows' own: who the
//! user is and where their folders are, what has to be switched on for bait
//! opens to be noticed, putting `aba` on the PATH, and deleting a program
//! that's still running. appentry_windows.rs is the "Installed apps" entry and
//! the Start menu shortcuts.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use chrono::{Duration, Local};
use windows::Win32::Security::Cryptography::{BCRYPT_SHA1_ALG_HANDLE, BCryptHash};

use crate::baits;
use crate::config::{self, Action, BaitConfig, Config, PhoneConfig, Secrets, Tier, UserInfo};
use crate::{
    canary, gofs, minertrap, netguard, netshield, paths, platform, procinfo, respond, svcctl, undo,
    watchdog,
};

mod appentry_windows;
mod install_windows;

pub use appentry_windows::*;
pub use install_windows::*;

#[cfg(test)]
mod appentry_windows_test;
#[cfg(test)]
mod delete_windows_test;

/// Options chosen in the wizard (or flags).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Options {
    /// catalog IDs
    pub baits: Vec<String>,
    /// extra file paths
    pub custom_baits: Vec<String>,
    pub preset: String,
    /// when preset == "custom"
    pub responses: BTreeMap<Tier, Vec<Action>>,
    pub learning_days: i64,
    pub phone: PhoneConfig,
    pub phone_min_tier: Tier,
    /// non-empty: create canary tokens
    pub canary_email: String,
    pub clean_recent: bool,
    /// reconfigure: don't reset an active learning period
    pub keep_learning: bool,
    /// install signed releases automatically
    pub auto_update: bool,
    /// ClipboardBait and MinerTrap switch those traps on or off. None leaves
    /// them as they are (off on a first install): nothing switches one on
    /// unless someone chose it.
    pub clipboard_bait: Option<bool>,
    pub miner_trap: Option<bool>,
    /// this build's version, shown where the system lists installed programs
    pub version: String,
}

/// What a step's `run` does: returns an optional detail line. (Go returns the
/// detail and the error together; the UI only shows the detail on success.)
pub type StepFn = Box<dyn FnMut() -> anyhow::Result<String> + Send>;

/// Step is one unit of work, shown with a spinner by the UI.
pub struct Step {
    pub name: String,
    pub run: StepFn,
    /// failure is a warning, not fatal
    pub soft: bool,
}

impl Step {
    fn new(
        name: impl Into<String>,
        run: impl FnMut() -> anyhow::Result<String> + Send + 'static,
    ) -> Step {
        Step {
            name: name.into(),
            run: Box::new(run),
            soft: false,
        }
    }
    fn soft(mut self) -> Step {
        self.soft = true;
        self
    }
}

/// `(detail, err)` of Go's steps: the detail only counts when there's no error.
fn detail(d: impl Into<String>, r: anyhow::Result<()>) -> anyhow::Result<String> {
    r.map(|()| d.into())
}

/// CustomID derives a stable ID for a custom bait path.
pub fn custom_id(path: &str) -> String {
    let p = paths::clean_lexical(path).to_lowercase();
    let mut h = [0u8; 20];
    // SAFETY: SHA-1 pseudo-handle (Windows 10+) and valid slices.
    let st = unsafe { BCryptHash(BCRYPT_SHA1_ALG_HANDLE, None, p.as_bytes(), &mut h) };
    assert!(st.is_ok(), "BCryptHash(SHA1): {st:?}");
    format!("custom-{}", hex(&h[..4]))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// 8 random bytes in hex: an install's bait-name variant.
fn new_variant() -> String {
    let mut b = [0u8; 8];
    crate::clipbait::rand_bytes(&mut b);
    hex(&b)
}

/// What the steps of one install share (Go's closures share local variables).
#[derive(Default)]
struct Shared {
    u: UserInfo,
    cfg: Config,
    sec: Secrets,
}

/// Steps returns the install plan.
pub fn steps(o: Options) -> Vec<Step> {
    let sh = Arc::new(Mutex::new(Shared::default()));
    let self_exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    // What phone alerts were set to before, to only send a test when they change.
    let prev_phone = config::load_secrets().map(|s| s.phone).unwrap_or_default();
    let o = Arc::new(o);

    let mut steps = Vec::new();
    {
        let sh = sh.clone();
        steps.push(Step::new(
            format!("Checking this {}", platform::PC),
            move || {
                if !procinfo::self_elevated() {
                    bail!("installing needs administrator rights");
                }
                let u = current_user()?;
                let d = format!("protecting {} · {}", u.name, u.profile);
                sh.lock().unwrap().u = u;
                Ok(d)
            },
        ));
    }
    steps.extend(cleanup_steps());
    steps.push(Step::new("Stopping the running service", || {
        if matches!(svcctl::status(), Ok(svcctl::State::NotInstalled)) {
            return Ok("first install".into());
        }
        detail("paused while files are replaced", svcctl::stop())
    }));
    {
        let self_exe = self_exe.clone();
        steps.push(Step::new("Installing program files", move || {
            fs::create_dir_all(paths::install_dir())?;
            for dst in [paths::installed_cli(), paths::installed_service()] {
                if paths::same(&self_exe, &dst) {
                    continue;
                }
                copy_file(&self_exe, &dst).with_context(|| dst.clone())?;
            }
            install_pools(&self_exe)?;
            Ok(paths::install_dir())
        }));
    }
    {
        let self_dir = gofs::dir(&self_exe);
        steps.push(
            Step::new("Adding the ABA window and tray icon", move || {
                place_app(&self_dir, &paths::install_dir(), &Autostart::system())
            })
            .soft(),
        );
    }
    steps.push(Step::new("Locking down the data folder", || {
        // SYSTEM + Administrators only: it lists every bait (see config::lock_data_dir).
        detail("only admins can read or change it", config::lock_data_dir())
    }));
    {
        let (sh, o) = (sh.clone(), o.clone());
        steps.push(Step::new("Saving your settings", move || {
            let mut g = sh.lock().unwrap();
            save_settings(&mut g, &o)
        }));
    }
    steps.extend(detection_steps());
    if !o.canary_email.is_empty() {
        let (sh, o) = (sh.clone(), o.clone());
        steps.push(
            Step::new("Creating canary tokens", move || {
                let mut g = sh.lock().unwrap();
                create_canaries(&mut g, &o.canary_email)
            })
            .soft(),
        );
    }
    {
        let sh = sh.clone();
        steps.push(Step::new("Planting baits", move || {
            let g = sh.lock().unwrap();
            plant_baits(&g.cfg, &g.sec)
        }));
    }
    steps.push(Step::new("Starting the background service", || {
        // Start fresh in the event log: reads made by this installer must not be replayed as alerts.
        let _ = config::update_state(|st| {
            st.bookmark.clear();
            Ok(())
        });
        svcctl::install_or_update(&paths::installed_service())?;
        detail(
            format!(
                "\"{}\", starts with {}",
                paths::SERVICE_DISPLAY_NAME,
                platform::os_name()
            ),
            svcctl::start(),
        )
    }));
    steps.push(
        Step::new("Adding aba to your PATH", || {
            detail("", add_to_path(&paths::install_dir()))
        })
        .soft(),
    );
    // (Go's permissionSteps: nothing on Windows.)
    steps.extend(app_steps(o.version.clone()));
    if o.phone.enabled() && o.phone != prev_phone {
        let phone = o.phone.clone();
        steps.push(
            Step::new("Sending a test to your phone", move || {
                if let Err(e) = send_test(&phone) {
                    bail!(
                        "couldn't reach {}: {e:#} (check the settings with `aba configure`, retry with `aba phone test`)",
                        phone.describe()
                    );
                }
                Ok(format!("sent via {}: check your phone", phone.describe()))
            })
            .soft(),
        );
    }
    steps
}

/// The "Saving your settings" step.
fn save_settings(sh: &mut Shared, o: &Options) -> anyhow::Result<String> {
    let mut cfg = config::load_config().unwrap_or_else(|_| config::default());
    // This install's own bait names: chosen once, when the first baits are
    // planted. An install that already has baits keeps the names it has.
    let mut variant = std::mem::take(&mut cfg.user.variant);
    let embedded = std::mem::take(&mut cfg.user.embedded);
    let mut names = std::mem::take(&mut cfg.user.names);
    if variant.is_empty() && our_baits().is_empty() {
        variant = new_variant();
        names = BTreeMap::new(); // picked for the old variant's names
    }
    cfg.user = sh.u.clone();
    (cfg.user.variant, cfg.user.embedded, cfg.user.names) = (variant, embedded, names);
    let now = Local::now();
    if cfg.installed_at.is_none() {
        cfg.installed_at = Some(now);
    }
    if o.preset == "custom" {
        cfg.preset = "custom".into();
        cfg.responses = o.responses.clone();
    } else {
        cfg.apply_preset(&o.preset)?;
    }
    if !(o.keep_learning && cfg.learning(now)) {
        cfg.learning_until = None;
        if o.learning_days > 0 {
            cfg.learning_until = Some(now + Duration::days(o.learning_days));
        }
    }
    if !o.phone_min_tier.as_str().is_empty() {
        cfg.phone_min_tier = o.phone_min_tier.clone();
    }
    cfg.clean_recent = o.clean_recent;
    cfg.auto_update = o.auto_update;
    if let Some(on) = o.clipboard_bait {
        cfg.clipboard_bait = on;
    }
    if let Some(on) = o.miner_trap {
        cfg.miner_trap = on;
    }
    if !minertrap::supported() {
        cfg.miner_trap = false;
    }
    if !cfg.miner_trap {
        // The service puts the redirect in place when the trap is on;
        // off, there must be none, service or not. (The service
        // removes it too, and `aba doctor` says if any is left.)
        let _ = minertrap::remove();
    }
    cfg.version = config::CURRENT_CONFIG_VERSION;
    cfg.baits = Vec::new();
    let selected: HashSet<String> = o.baits.iter().cloned().collect();
    cfg.user.decoy_browser = baits::choose_host(&selected);
    let planted = our_baits();
    for a in baits::plan(&cfg.user, &planted) {
        if selected.contains(&a.spec.id) && a.available {
            cfg.baits.push(BaitConfig {
                id: a.spec.id.clone(),
                ..Default::default()
            });
            place_embedded(&mut cfg, &a.spec, &planted);
            settle_names(&mut cfg, &a.spec, &planted);
        }
    }
    for p in &o.custom_baits {
        let p = paths::clean_lexical(p);
        cfg.baits.push(BaitConfig {
            id: custom_id(&p),
            path: p,
        });
    }
    let mut sec = config::load_secrets().unwrap_or_default();
    sec.phone = o.phone.clone();
    config::save_secrets(&sec)?;
    let upd = if cfg.auto_update {
        "automatic updates"
    } else {
        "manual updates"
    };
    let d = format!(
        "{} · {} baits · {}{}",
        cfg.preset_name(),
        cfg.baits.len(),
        upd,
        traps_summary(&cfg)
    );
    let r = config::save_config(&cfg);
    sh.cfg = cfg;
    sh.sec = sec;
    detail(d, r)
}

/// The "Creating canary tokens" step. canary::create blocks for up to 30 s a
/// token (Go: one 60 s context for both).
fn create_canaries(sh: &mut Shared, email: &str) -> anyhow::Result<String> {
    let n = make_canary_tokens(&mut sh.cfg, &mut sh.sec, email)?;
    Ok(format!("{n} token(s), alerts go to {email}"))
}

/// MakeCanaryTokens makes the kinds of token there isn't one of yet, saves
/// them with the settings, and returns how many there are.
pub fn make_canary_tokens(
    cfg: &mut Config,
    sec: &mut Secrets,
    email: &str,
) -> anyhow::Result<usize> {
    cfg.canary_enabled = true;
    sec.canary.email = email.to_string();
    let have: HashSet<String> = sec.canary.tokens.iter().map(|t| t.kind.clone()).collect();
    let mut warnings = Vec::new();
    let pc = platform::PC;
    let want = [
        (
            "aws_keys",
            format!(
                "A Better Antivirus: someone used the AWS keys from a decoy ~/.aws/credentials file. Treat that {pc} as compromised."
            ),
            "aws",
        ),
        (
            "web",
            format!(
                "A Better Antivirus: someone opened the link from a decoy passwords.txt. Treat that {pc} as compromised."
            ),
            "passwords",
        ),
    ];
    for (kind, memo, bait) in want {
        if have.contains(kind) {
            continue;
        }
        match canary::create(kind, email, &memo, bait) {
            Ok(t) => {
                sec.canary.tokens.push(t);
            }
            Err(e) => warnings.push(format!("{e:#}")),
        }
    }
    config::save_secrets(sec)?;
    config::save_config(cfg)?;
    if !warnings.is_empty() {
        bail!("{}", warnings.join("; "));
    }
    Ok(sec.canary.tokens.len())
}

/// ClipboardBaitSupported reports whether the clipboard bait works here
/// (package clipbait: Windows only for now). The miner trap's is
/// minertrap::supported.
pub fn clipboard_bait_supported() -> bool {
    true
}

/// TrapsSummary is " · clippers and miners caught" (or one of them, or
/// nothing), for the "Saving your settings" line.
pub fn traps_summary(cfg: &Config) -> &'static str {
    match (cfg.clipboard_bait, cfg.miner_trap) {
        (true, true) => " · clipper and miner traps on",
        (true, false) => " · clipper trap on",
        (false, true) => " · miner trap on",
        (false, false) => "",
    }
}

/// SendTest sends a test alert through the given phone settings.
pub fn send_test(p: &PhoneConfig) -> anyhow::Result<()> {
    let cache = config::load_state()
        .map(|st| st.dial_cache)
        .unwrap_or_default();
    send_notify(p, cache)
}

/// Go: `notify.NewSender(p, notify.NewDialCache(cache)).Send(ctx, notify.Message{...})`
/// with a 30 s context.
fn send_notify(p: &PhoneConfig, cache: BTreeMap<String, Vec<String>>) -> anyhow::Result<()> {
    let snd = crate::notify::new_sender(p.clone(), crate::notify::new_dial_cache(cache));
    crate::httpx::with_deadline(None, std::time::Duration::from_secs(30), |c| {
        snd.send(
            c,
            crate::notify::Message {
                title: "A Better Antivirus is set up".into(),
                body: format!(
                    "Phone alerts work: if something takes the bait on your {}, you'll hear about it here.",
                    platform::PC
                ),
                priority: 3,
            },
        )
    })
}

/// ourBaits returns IDs of baits currently in state (so our own decoy folders
/// don't count as "the real app is installed").
fn our_baits() -> HashSet<String> {
    config::load_state()
        .map(|st| {
            st.baits
                .into_iter()
                .filter(|(_, b)| b.status != "retired")
                .map(|(id, _)| id)
                .collect()
        })
        .unwrap_or_default()
}

/// placeEmbedded settles which folder a bait inside a real app gets (one the
/// app isn't using), unless it's planted already.
fn place_embedded(cfg: &mut Config, spec: &baits::Spec, planted: &HashSet<String>) {
    let placed = cfg
        .user
        .embedded
        .get(&spec.id)
        .is_some_and(|s| !s.is_empty());
    if spec.inside.is_none() || (planted.contains(&spec.id) && placed) {
        return;
    }
    let f = baits::free_profile(spec, &cfg.user);
    cfg.user.embedded.insert(spec.id.clone(), f);
}

/// settleNames gives a bait that isn't planted yet file names nothing of yours
/// has (see baits::settle): a file of your own is never taken for a bait.
fn settle_names(cfg: &mut Config, spec: &baits::Spec, planted: &HashSet<String>) {
    if !planted.contains(&spec.id) {
        baits::settle(spec, &mut cfg.user, &HashSet::new());
    }
}

/// AddCatalogBait switches on one bait from the catalog (`aba bait add
/// chrome-profile`) without going through setup again.
pub fn add_catalog_bait(cfg: &mut Config, id: &str) -> anyhow::Result<()> {
    let Some(spec) = baits::by_id(id) else {
        bail!("no bait {id:?} in the catalog (see `aba bait catalog`)");
    };
    let mut selected: HashSet<String> = HashSet::from([id.to_string()]);
    for b in &cfg.baits {
        if b.id == id {
            bail!("{id} is already planted");
        }
        selected.insert(b.id.clone());
    }
    let planted = our_baits();
    if cfg.user.decoy_browser.is_empty() {
        cfg.user.decoy_browser = baits::choose_host(&selected);
    }
    for a in baits::plan(&cfg.user, &planted) {
        if a.spec.id == id && !a.available {
            bail!(
                "{} doesn't fit this {}: {}",
                spec.name,
                platform::PC,
                a.reason
            );
        }
    }
    place_embedded(cfg, &spec, &planted);
    settle_names(cfg, &spec, &planted);
    cfg.baits.push(BaitConfig {
        id: id.to_string(),
        ..Default::default()
    });
    // (cfg.version stays as it is: it says which baits setup has offered you,
    // and adding one by hand doesn't mean you've seen the others.)
    config::save_config(cfg)
}

/// RenameBaits gives this install a new set of bait names (see baits: every
/// install has its own), removes the baits whose names changed and plants
/// them again under the new ones. Baits you added yourself keep their path.
pub fn rename_baits(cfg: &mut Config) -> anyhow::Result<String> {
    cfg.user.variant = new_variant();
    // The new names, kept off files of your own (see baits::settle). ABA's own
    // baits, still under their old names, aren't in the way.
    cfg.user.names = BTreeMap::new();
    let mut ours = HashSet::new();
    if let Ok(st) = config::load_state() {
        for bs in st.baits.values() {
            for f in &bs.files {
                ours.insert(paths::key(&f.path));
            }
        }
    }
    let mut custom: HashMap<String, bool> = HashMap::new();
    for bc in cfg.baits.clone() {
        custom.insert(bc.id.clone(), !bc.path.is_empty());
        if let Some(spec) = baits::by_id(&bc.id).filter(|_| bc.path.is_empty()) {
            baits::settle(&spec, &mut cfg.user, &ours);
        }
    }
    config::save_config(cfg)?;
    let mut moved = 0;
    config::update_state(|st| {
        // Baits that live inside another one first (see plant_baits).
        for dependents_first in [true, false] {
            let ids: Vec<String> = st.baits.keys().cloned().collect();
            for id in ids {
                let Some(spec) = baits::by_id(&id) else {
                    continue;
                };
                let bs = st.baits.get_mut(&id).expect("listed above");
                if custom.get(&id).copied().unwrap_or(false)
                    || bs.status == "retired"
                    || !spec.requires_any.is_empty() != dependents_first
                    || !baits::moved(bs, &spec, &cfg.user)
                {
                    continue;
                }
                if baits::remove(bs).is_err() {
                    continue; // stays where it is, and on record: see plant_baits
                }
                st.baits.remove(&id);
                moved += 1;
            }
        }
        Ok(())
    })?;
    sync_baits(cfg)?;
    Ok(format!("{moved} baits renamed"))
}

/// ReplantBait takes a bait away and plants it again under the same name with
/// new fake content, and so any bait that lives inside it (MetaMask in a decoy
/// browser). Only files ABA made, as ABA left them, are ever touched.
pub fn replant_bait(cfg: &Config, id: &str) -> anyhow::Result<String> {
    if !cfg.baits.iter().any(|b| b.id == id) {
        bail!("no bait {id:?}");
    }
    let mut taken = Vec::new();
    let mut failed = None;
    config::update_state(|st| {
        // What did go is saved even if the rest couldn't: syncing plants it again.
        failed = take_away(st, &cfg.user, id, &mut taken).err();
        Ok(())
    })?;
    let synced = sync_baits(cfg);
    match (failed, synced) {
        (Some(e), Err(s)) => bail!("{e:#}; and planting again: {s:#}"),
        (Some(e), Ok(_)) => return Err(e),
        (None, r) => r?,
    };
    let st = config::load_state()?;
    if st.baits.get(id).is_none_or(|b| b.status != "ok") {
        bail!(
            "{id} was taken away but couldn't be planted again: aba doctor --fix tries once more"
        );
    }
    Ok(format!(
        "planted again with fresh fake content: {}",
        taken.join(", ")
    ))
}

/// Removes bait id and those living inside it, checking all of them before
/// the first is touched; taken gets the ones that are gone.
fn take_away(
    st: &mut config::State,
    u: &config::UserInfo,
    id: &str,
    taken: &mut Vec<String>,
) -> anyhow::Result<()> {
    let why = crate::appapi::baits::replantable(st.baits.get(id));
    if !why.is_empty() {
        bail!("{id} wasn't replanted: {why}");
    }
    let host = baits::browser_user_data(u, id);
    // Dependents go first so their files don't keep the host's folders alive.
    let mut ids: Vec<String> = st
        .baits
        .iter()
        .filter(|(d, b)| {
            d.as_str() != id
                && b.status != "retired"
                && baits::by_id(d).is_some_and(|s| s.requires_any.iter().any(|r| r == id))
                && b.files
                    .first()
                    .is_some_and(|f| paths::under(&f.path, &host))
        })
        .map(|(d, _)| d.clone())
        .collect();
    for d in &ids {
        let why = crate::appapi::baits::replantable(st.baits.get(d));
        if !why.is_empty() {
            bail!("{id} wasn't replanted: {d}, which lives inside it: {why}");
        }
    }
    ids.push(id.to_string());
    for d in ids {
        if let Err(e) = baits::remove(st.baits.get_mut(&d).expect("checked above")) {
            bail!(
                "couldn't take {d} away to plant it again ({e:#}); what's left of it stays as it is, try again in a moment"
            );
        }
        st.baits.remove(&d);
        taken.push(d);
    }
    Ok(())
}

/// SyncBaits makes the planted baits match cfg.baits (create new, remove deselected).
pub fn sync_baits(cfg: &Config) -> anyhow::Result<String> {
    let sec = config::load_secrets().unwrap_or_default();
    plant_baits(cfg, &sec)
}

fn plant_baits(cfg: &Config, sec: &Secrets) -> anyhow::Result<String> {
    let (mut created, mut removed, mut n) = (0, 0, 0);
    let mut errs: Vec<String> = Vec::new();
    config::update_state(|st| {
        let mut g = baits::gen_from_persona(&st.persona);
        st.persona = g.persona();
        for t in &sec.canary.tokens {
            g.canary.insert(t.kind.clone(), t.data.clone());
        }
        let want: HashMap<&str, &BaitConfig> =
            cfg.baits.iter().map(|b| (b.id.as_str(), b)).collect();
        // Remove baits that are no longer selected, and dependents (MetaMask)
        // whose host browser changed. Dependents go first so their files don't
        // keep the host's folders alive.
        let host = baits::browser_user_data(&cfg.user, &cfg.user.decoy_browser);
        let drop = |id: &str, bs: &config::BaitState| {
            if !want.contains_key(id) {
                return true;
            }
            match baits::by_id(id) {
                Some(spec) if !spec.requires_any.is_empty() && !bs.files.is_empty() => {
                    !paths::under(&bs.files[0].path, &host)
                }
                _ => false,
            }
        };
        for dependents_first in [true, false] {
            let ids: Vec<String> = st.baits.keys().cloned().collect();
            for id in ids {
                let spec = baits::by_id(&id).unwrap_or_default();
                let bs = st.baits.get_mut(&id).expect("listed above");
                if !spec.requires_any.is_empty() != dependents_first || !drop(&id, bs) {
                    continue;
                }
                if let Err(e) = baits::remove(bs) {
                    // Keep it on record (and watched) rather than leave a decoy
                    // nobody knows about: the next change to the baits, or
                    // `aba bait remove` again, tries once more.
                    errs.push(format!(
                        "couldn't take away bait {id} ({e:#}); it stays in place for now, try again in a moment"
                    ));
                    continue;
                }
                st.baits.remove(&id);
                if !want.contains_key(id.as_str()) {
                    removed += 1;
                }
            }
        }
        // Create new ones (and re-assert existing ones).
        for b in &cfg.baits {
            let Some(spec) = baits::spec_for(b) else {
                continue;
            };
            if let Some(old) = st.baits.get_mut(&b.id) {
                if old.status == "retired" {
                    continue; // the real app moved in: never plant fake data over it again
                }
                let probs = baits::check(old);
                if !probs.is_empty() {
                    let _ = baits::repair(old, &spec, &cfg.user, &g, &probs);
                }
                continue;
            }
            if !baits::installed_marker(&spec, &cfg.user).is_empty() {
                continue; // installed since the plan was made
            }
            let (bs, r) = baits::create(&spec, &cfg.user, &g);
            if let Err(e) = r {
                errs.push(format!("{e:#}"));
                if bs.files.is_empty() {
                    continue;
                }
            }
            st.baits.insert(b.id.clone(), bs);
            created += 1;
        }
        n = cfg
            .baits
            .iter()
            .filter(|b| st.baits.get(&b.id).is_some_and(|bs| bs.status != "retired"))
            .count();
        Ok(())
    })?;
    if !errs.is_empty() {
        bail!("{}", errs.join("; "));
    }
    let mut out = format!("{n} in place");
    if created > 0 && created != n {
        out += &format!(", {created} new");
    }
    if removed > 0 {
        out += &format!(", {removed} removed");
    }
    Ok(out)
}

/// installPools installs the miner trap's list of mining pools that came with
/// the program (next to it: ABA-Setup.exe and a release's download put it
/// there). Without one an install keeps the list it has, or the service
/// fetches its own release's (see minertrap::POOLS_FILE_NAME).
fn install_pools(self_exe: &str) -> anyhow::Result<()> {
    if !minertrap::supported() {
        return Ok(());
    }
    let src = gofs::j(&[&gofs::dir(self_exe), minertrap::POOLS_FILE_NAME]);
    let b = match fs::read(&src) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        _ if paths::same(&src, &minertrap::pools_file()) => return Ok(()),
        r => r?,
    };
    minertrap::parse_pools(&b).with_context(|| src.clone())?;
    copy_file(&src, &minertrap::pools_file())
}

/// CopyFile installs src at dst, moving a running dst out of the way first.
pub fn copy_file(src: &str, dst: &str) -> anyhow::Result<()> {
    let mut input = fs::File::open(src)?;
    let tmp = format!("{dst}.new");
    let _ = fs::remove_file(&tmp);
    {
        let mut out = fs::File::create(&tmp)?;
        io::copy(&mut input, &mut out)?;
        out.sync_all()?;
    }
    // The old binary may be running (e.g. this is `aba install` from PATH);
    // it can be renamed out of the way while it runs (Windows allows that too).
    // Old copies can still be in use (e.g. an alert popup nobody clicked), so
    // each gets a unique name and is deleted now or at the next reboot.
    for o in gofs::glob(&format!("{dst}.old*")) {
        let _ = go_remove(&o);
    }
    if fs::metadata(dst).is_ok() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let old = format!("{dst}.old-{nanos}");
        fs::rename(dst, &old)?;
        schedule_delete(&old);
    }
    fs::rename(&tmp, dst)?;
    Ok(())
}

/// Port-only: place_app installs aba-app.exe (ABA's window and tray icon) from
/// next to the installing aba.exe, set to start at sign-in, unless an
/// `aba-app.off` next to it (or left in the program folder by an earlier
/// install) says to leave it out. Upstream's install.ps1 relies on the same
/// two names next to aba.exe.
fn place_app(self_dir: &str, inst_dir: &str, run: &Autostart) -> anyhow::Result<String> {
    let exists = |p: &str| fs::metadata(p).is_ok_and(|m| m.is_file());
    let installed = gofs::j(&[inst_dir, paths::APP_EXE]);
    let off_here = gofs::j(&[self_dir, paths::APP_OFF]);
    let off_there = gofs::j(&[inst_dir, paths::APP_OFF]);
    if exists(&off_here) || exists(&off_there) {
        if !exists(&off_there) {
            // Remembered, so the next install leaves it out too.
            fs::write(&off_there, "leave the app out\r\n")?;
        }
        if exists(&installed) {
            schedule_delete(&installed);
        }
        run.remove()?;
        return Ok(format!("left out ({})", paths::APP_OFF));
    }
    let src = gofs::j(&[self_dir, paths::APP_EXE]);
    if !paths::same(self_dir, inst_dir) && exists(&src) {
        copy_file(&src, &installed).with_context(|| installed.clone())?;
    }
    if !exists(&installed) {
        return Ok("not included in this copy of ABA".into());
    }
    run.set(&installed)?;
    Ok("opens at sign-in, in the tray".into())
}

/// Port-only: remove_app_window takes aba-app.exe out of sign-in and closes it,
/// so nothing holds the program folder while it's deleted.
fn remove_app_window(app: &str, run: &Autostart) -> anyhow::Result<String> {
    run.remove()?;
    if let Ok(snap) = procinfo::snapshot() {
        for &pid in snap.keys() {
            if procinfo::image_path(pid).is_ok_and(|img| paths::same(&img, app)) {
                let _ = procinfo::kill(pid);
            }
        }
    }
    Ok(String::new())
}

/// Go's `os.Remove`: a file, or an empty folder.
fn go_remove(p: &str) -> io::Result<()> {
    fs::remove_file(p).or_else(|e| fs::remove_dir(p).map_err(|_| e))
}

/// Go's `os.RemoveAll`: nothing there is not an error.
fn remove_all(p: &str) -> io::Result<()> {
    match fs::remove_dir_all(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotADirectory => fs::remove_file(p),
        r => r,
    }
}

// ---- Uninstall ----

/// UninstallSteps removes ABA. Alerts and logs are kept unless purge.
pub fn uninstall_steps(purge: bool) -> Vec<Step> {
    let canary_links: Arc<Mutex<Vec<String>>> = Arc::default();
    let mut steps = vec![
        Step::new("Stopping and removing the service", || {
            detail("", svcctl::delete())
        }),
        Step::new("Removing the \"ABA isn't running\" warning", || {
            detail("", watchdog::remove())
        })
        .soft(),
        Step::new("Removing the miner trap", || {
            let (n, r) = minertrap::remove();
            if n == 0 && r.is_ok() {
                return Ok("it wasn't on".into());
            }
            detail("mining pools' names resolve normally again", r)
        }),
        // Left behind, Windows would keep asking a DNS server that's gone.
        Step::new("Taking NetShield out", || {
            let on = netshield::disengage()?;
            netshield::remove_lists()?;
            Ok(if on {
                "name lookups go straight to your DNS servers again"
            } else {
                "it wasn't on"
            }
            .into())
        }),
        Step::new("Deleting ABA's ransomware-undo copies", || {
            if config::load_state()?.undo.is_none() {
                return Ok("it wasn't on".into());
            }
            let u = undo::Undo::real();
            let _l = u.lock(std::time::Duration::from_secs(30))?;
            u.turn_off()
        })
        .soft(),
        Step::new("Releasing frozen processes and network blocks", || {
            let rep = respond::release("");
            let _ = netguard::remove_all();
            Ok(rep.lines.join("; "))
        })
        .soft(),
    ];
    {
        let canary_links = canary_links.clone();
        steps.push(Step::new("Removing baits", move || {
            if let Ok(s) = config::load_secrets() {
                let mut l = canary_links.lock().unwrap();
                l.extend(s.canary.tokens.into_iter().map(|t| t.manage_url));
            }
            let mut n = 0;
            let r = config::update_state(|st| {
                // Baits that live inside another one (MetaMask inside a fake
                // browser) first: a folder ABA made is only removed once it's
                // empty, so the browser's goes after what's inside it.
                let mut ids: Vec<String> = st.baits.keys().cloned().collect();
                let inside =
                    |id: &str| baits::by_id(id).is_some_and(|s| !s.requires_any.is_empty());
                ids.sort_by_key(|id| !inside(id));
                for id in ids {
                    if let Some(mut bs) = st.baits.remove(&id) {
                        let _ = baits::remove(&mut bs);
                    }
                    n += 1;
                }
                Ok(())
            });
            detail(format!("{n} removed"), r)
        }));
    }
    steps.extend(restore_steps());
    steps.push(
        Step::new("Removing from PATH", || {
            detail("", remove_from_path(&paths::install_dir()))
        })
        .soft(),
    );
    steps.extend(remove_app_steps());
    steps.push(
        Step::new("Removing the ABA window and tray icon", || {
            remove_app_window(&paths::installed_app(), &Autostart::system())
        })
        .soft(),
    );
    steps.push(Step::new("Deleting program files", delete_program_files).soft());
    steps.push(Step::new("Cleaning up data", move || {
        if purge {
            return detail(
                "everything deleted",
                remove_all(&paths::data_dir()).map_err(Into::into),
            );
        }
        for f in [
            paths::config_file(),
            paths::state_file(),
            paths::secrets_file(),
            paths::test_file(),
            paths::clipboard_test_file(),
            paths::public_status_file(),
        ] {
            let _ = fs::remove_file(f);
        }
        let mut msg = format!("kept alert history in {}", paths::data_dir());
        let links = canary_links.lock().unwrap();
        if !links.is_empty() {
            msg += &format!(". Deactivate your canary tokens at: {}", links.join(" , "));
        }
        Ok(msg)
    }));
    steps
}

/// Reload asks the running service to re-read its configuration.
pub fn reload() -> anyhow::Result<()> {
    svcctl::send(svcctl::Signal::Reload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uninstall_takes_out_what_the_service_left() {
        let names: Vec<String> = uninstall_steps(false).into_iter().map(|s| s.name).collect();
        let at = |n: &str| names.iter().position(|x| x == n).expect(n);
        let stopped = at("Stopping and removing the service");
        for n in [
            "Removing the \"ABA isn't running\" warning",
            "Removing the miner trap",
            "Taking NetShield out",
            "Deleting ABA's ransomware-undo copies",
        ] {
            // Not before: the service would put them back.
            assert!(stopped < at(n) && at(n) < at("Cleaning up data"), "{n}");
        }
    }

    #[test]
    fn replant_takes_only_untouched_baits() {
        let d = config::test_dir("replant");
        let u = config::UserInfo {
            local_app_data: d.display().to_string(),
            ..Default::default()
        };
        let host = baits::browser_user_data(&u, "vivaldi");
        fs::create_dir_all(&host).unwrap();
        let bait = |name: &str| {
            let path = gofs::j(&[&host, name]);
            fs::write(&path, "fake").unwrap();
            let m = fs::metadata(&path).unwrap();
            config::BaitState {
                status: "ok".into(),
                files: vec![config::BaitFile {
                    path,
                    created: true,
                    size: 4,
                    mod_time: Some(m.modified().unwrap().into()),
                    ..Default::default()
                }],
                ..Default::default()
            }
        };
        let mut st = config::new_state();
        st.baits.insert("vivaldi".into(), bait("Login Data"));
        st.baits.insert("metamask".into(), bait("wallet"));
        st.baits.insert("aws".into(), bait("credentials"));

        // Something rewrote the wallet inside: nothing at all is touched.
        let wallet = st.baits["metamask"].files[0].path.clone();
        fs::write(&wallet, "real data").unwrap();
        let mut taken = Vec::new();
        let e = take_away(&mut st, &u, "vivaldi", &mut taken).unwrap_err();
        assert!(e.to_string().contains("metamask, which lives inside it"));
        assert!(taken.is_empty() && st.baits.len() == 3);
        assert_eq!(fs::read(&wallet).unwrap(), b"real data");

        st.baits.insert("metamask".into(), bait("wallet"));
        take_away(&mut st, &u, "vivaldi", &mut taken).unwrap();
        assert_eq!(taken, ["metamask", "vivaldi"]);
        assert!(!fs::exists(&wallet).unwrap());
        assert_eq!(st.baits.keys().collect::<Vec<_>>(), ["aws"]);
        assert!(take_away(&mut st, &u, "vivaldi", &mut taken).is_err());
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn custom_id_is_go_s() {
        // sha1 of the cleaned, lowercased path, first 4 bytes: computed with .NET SHA1.
        assert_eq!(
            custom_id(r"C:\Users\X\.\Secret.txt"),
            custom_id(r"c:\users\x\secret.txt")
        );
        assert_eq!(custom_id(r"c:\users\x\secret.txt"), EXPECTED_ID);
    }
    const EXPECTED_ID: &str = "custom-3d61f83c";

    #[test]
    fn copy_file_replaces_dst_and_moves_the_old_one_away() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("src.exe").to_string_lossy().into_owned();
        let dst = d.path().join("dst.exe").to_string_lossy().into_owned();
        fs::write(&src, b"new").unwrap();
        fs::write(&dst, b"old").unwrap();
        copy_file(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"new");
        assert!(
            gofs::glob(&format!("{dst}.old*")).is_empty(),
            "old copy not in use: deleted now"
        );
        assert!(fs::metadata(format!("{dst}.new")).is_err());
    }

    #[test]
    fn traps_summary_lines() {
        let mut c = Config::default();
        assert_eq!(traps_summary(&c), "");
        c.miner_trap = true;
        assert_eq!(traps_summary(&c), " · miner trap on");
        c.clipboard_bait = true;
        assert_eq!(traps_summary(&c), " · clipper and miner traps on");
    }

    /// Port-only. The Run value goes to a throwaway `HKCU\Software\ABA-test-*`
    /// key, deleted on drop (even when an assert fails); files in a temp folder.
    struct TestRun(Autostart);
    impl Drop for TestRun {
        fn drop(&mut self) {
            let _ = crate::regkey::delete_key(self.0.root, &self.0.key_path);
        }
    }
    fn test_run(name: &str) -> TestRun {
        TestRun(Autostart {
            root: windows::Win32::System::Registry::HKEY_CURRENT_USER,
            key_path: format!(r"Software\ABA-test-{}-{name}", std::process::id()),
        })
    }

    #[test]
    fn place_app_copies_it_and_starts_it_at_sign_in() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("download").to_string_lossy().into_owned();
        let inst = d
            .path()
            .join("File Access Monitor")
            .to_string_lossy()
            .into_owned();
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&inst).unwrap();
        let run = test_run("place");
        let installed = gofs::j(&[&inst, paths::APP_EXE]);

        // No app next to aba.exe: nothing to do, nothing registered.
        assert_eq!(
            place_app(&src, &inst, &run.0).unwrap(),
            "not included in this copy of ABA"
        );
        assert_eq!(run.0.get(), None);

        fs::write(gofs::j(&[&src, paths::APP_EXE]), b"app v1").unwrap();
        assert_eq!(
            place_app(&src, &inst, &run.0).unwrap(),
            "opens at sign-in, in the tray"
        );
        assert_eq!(fs::read(&installed).unwrap(), b"app v1");
        assert_eq!(run.0.get(), Some(format!("\"{installed}\" --tray")));

        // Reinstalling from the program folder itself keeps it and its entry.
        assert_eq!(
            place_app(&inst, &inst, &run.0).unwrap(),
            "opens at sign-in, in the tray"
        );

        // aba-app.off next to the installer: left out, removed, remembered.
        fs::write(gofs::j(&[&src, paths::APP_OFF]), b"x").unwrap();
        assert_eq!(
            place_app(&src, &inst, &run.0).unwrap(),
            "left out (aba-app.off)"
        );
        assert!(
            fs::metadata(&installed).is_err(),
            "the installed app is removed"
        );
        assert_eq!(run.0.get(), None);
        assert!(fs::metadata(gofs::j(&[&inst, paths::APP_OFF])).is_ok());

        // A later install without the marker still leaves it out.
        fs::remove_file(gofs::j(&[&src, paths::APP_OFF])).unwrap();
        assert_eq!(
            place_app(&src, &inst, &run.0).unwrap(),
            "left out (aba-app.off)"
        );
        assert!(fs::metadata(&installed).is_err());
    }

    #[test]
    fn remove_app_window_clears_the_run_value() {
        let run = test_run("remove");
        // Nothing there yet: not an error.
        remove_app_window(r"C:\nowhere\aba-app.exe", &run.0).unwrap();
        run.0.set(r"C:\nowhere\aba-app.exe").unwrap();
        assert!(run.0.get().is_some());
        remove_app_window(r"C:\nowhere\aba-app.exe", &run.0).unwrap();
        assert_eq!(run.0.get(), None);
    }
}
