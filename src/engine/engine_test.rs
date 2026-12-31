//! Go: `engine_windows_test.go`. The fake Ops and the setup helpers here are
//! shared by the other test files.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};

use super::*;
use crate::alerts::{self, Alert};
use crate::autopsy::Case;
use crate::config::{
    self, ACTION_BLOCK_PROGRAM, ACTION_FREEZE, BaitFile, BaitState, Config, IgnoreRule,
    TIER_CRITICAL, TIER_WARN, UserInfo,
};
use crate::detect::{Access, Op};
use crate::evtlog::ObjectAccess;
use crate::procinfo::{Ancestor, BrowserInstance};
use crate::provenance::Provenance;

#[derive(Default)]
pub(super) struct FakeState {
    pub sigs: HashMap<String, Provenance>,
    pub suspended: Vec<u32>,
    pub resumed: Vec<u32>,
    pub killed: Vec<u32>,
    pub blocked: Vec<String>,
    pub isolated: i32,
    pub saved: HashMap<String, Alert>,
    pub desktop: Vec<String>,
    pub phone: Vec<String>,
    pub retired: Vec<String>,
    /// bait touches counted: quiet or not
    pub touched: Vec<bool>,
    pub test: Option<TestRequest>,
    pub images: HashMap<u32, String>,
    pub hashes: HashMap<String, String>,
    pub cmdlines: HashMap<u32, String>,
    pub injected: HashMap<u32, String>,
    pub elevated: HashMap<u32, bool>,
    /// exited: no session, no create time
    pub gone: HashMap<u32, bool>,
    /// Verify takes this long (signature checks can be slow)
    pub slow_sig: Duration,
    /// How many verify calls have started (tests wait on it instead of sleeping)
    pub verifying: usize,
    pub held: Vec<u32>,
    pub parents: HashMap<u32, Vec<Ancestor>>,
    /// image -> pids running it
    pub running: HashMap<String, Vec<u32>>,
    pub side_dll: HashMap<u32, String>,
    /// autopsy (if set) is what Autopsy returns; cases and told record the
    /// autopsies asked for and the ones notified.
    pub autopsy: Option<alerts::Autopsy>,
    pub cases: Vec<Case>,
    pub told: Vec<String>,
    /// pendingAtAutopsy: whether a test request was still there when each
    /// autopsy began.
    pub pending_at_autopsy: Vec<bool>,
    /// browsers: the browser instance each process belongs to (none: it has
    /// exited); visible: whether that instance shows a window (absent:
    /// unknown); on_visible runs when the engine asks.
    pub browsers: HashMap<u32, BrowserInstance>,
    /// by main pid
    pub visible: HashMap<u32, bool>,
    pub on_visible: Option<Arc<dyn Fn() + Send + Sync>>,
    /// window checks
    pub asked: i32,
}

#[derive(Default)]
pub(super) struct Fake {
    s: Mutex<FakeState>,
    /// Its own lock: the engine's state updates ask the fake other things.
    state: Mutex<config::State>,
}

impl Fake {
    pub(super) fn s(&self) -> MutexGuard<'_, FakeState> {
        self.s.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub(super) fn st(&self) -> MutexGuard<'_, config::State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Ops for Fake {
    fn image_path(&self, pid: u32) -> anyhow::Result<String> {
        self.s()
            .images
            .get(&pid)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("n/a"))
    }
    fn create_time(&self, pid: u32) -> i64 {
        if self.s().gone.get(&pid).copied().unwrap_or(false) {
            0
        } else {
            1
        }
    }
    fn verify(&self, path: &str) -> Provenance {
        let (d, sig) = {
            let mut s = self.s();
            s.verifying += 1;
            (s.slow_sig, s.sigs.get(path).cloned().unwrap_or_default())
        };
        std::thread::sleep(d);
        sig
    }
    fn suspend_tree(&self, pid: u32) -> (Vec<u32>, Option<anyhow::Error>) {
        self.s().suspended.push(pid);
        (vec![pid, pid + 1], None)
    }
    fn resume(&self, pids: &[u32]) {
        self.s().resumed.extend(pids);
    }
    fn kill_tree(&self, pid: u32) -> anyhow::Result<()> {
        self.s().killed.push(pid);
        Ok(())
    }
    fn forensics(&self, _pid: u32, _p: &mut alerts::Process) {}
    fn block_program(&self, path: &str) -> anyhow::Result<()> {
        self.s().blocked.push(path.to_string());
        Ok(())
    }
    fn isolate(&self) -> anyhow::Result<()> {
        self.s().isolated += 1;
        Ok(())
    }
    fn disable_adapters(&self) -> (Vec<String>, Option<anyhow::Error>) {
        (vec!["Wi-Fi".into()], None)
    }
    fn save_alert(&self, a: &Alert) -> anyhow::Result<()> {
        self.s().saved.insert(a.id.clone(), a.clone());
        Ok(())
    }
    fn update_state(
        &self,
        f: &mut dyn FnMut(&mut config::State) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        // (The engine's closures ask the fake for create times and images:
        // a clone, so its lock isn't held meanwhile.)
        let mut st = self.st().clone();
        let r = f(&mut st);
        *self.st() = st;
        r
    }
    fn notify_desktop(&self, a: &Alert) {
        self.s().desktop.push(a.id.clone());
    }
    fn notify_phone(&self, a: &Alert) {
        self.s().phone.push(a.id.clone());
    }
    fn retire_decoy(&self, bait_id: &str, _why: &str) {
        self.s().retired.push(bait_id.to_string());
    }
    fn touched(&self, _t: chrono::DateTime<chrono::Local>, quiet: bool) {
        self.s().touched.push(quiet);
    }
    fn pending_test(&self) -> Option<TestRequest> {
        self.s().test.clone()
    }
    fn user_session(&self, pid: u32) -> bool {
        !self.s().gone.get(&pid).copied().unwrap_or(false)
    }
    fn is_self(&self, image: &str) -> bool {
        image.to_lowercase().ends_with(r"\aba.exe")
    }
    fn elevated(&self, pid: u32) -> bool {
        pid == 777 || self.s().elevated.get(&pid).copied().unwrap_or(false)
    }
    fn hash(&self, image: &str) -> String {
        self.s().hashes.get(image).cloned().unwrap_or_default()
    }
    fn command_line(&self, pid: u32) -> String {
        self.s().cmdlines.get(&pid).cloned().unwrap_or_default()
    }
    fn injected_code(&self, pid: u32) -> (String, bool) {
        match self.s().injected.get(&pid) {
            Some(d) => (d.clone(), true),
            None => (String::new(), false),
        }
    }
    fn side_loaded(&self, pid: u32, _image: &str) -> (String, bool) {
        match self.s().side_dll.get(&pid) {
            Some(d) => (d.clone(), true),
            None => (String::new(), false),
        }
    }
    fn hold(&self, pids: &[u32]) {
        self.s().held.extend(pids);
    }
    fn ancestors(&self, pid: u32) -> Vec<Ancestor> {
        self.s().parents.get(&pid).cloned().unwrap_or_default()
    }
    fn suspend_more(&self, root: u32, already: &[u32]) -> Vec<u32> {
        if already.contains(&root) {
            return Vec::new();
        }
        self.s().suspended.push(root);
        vec![root]
    }
    fn running_image(&self, path: &str) -> Vec<u32> {
        self.s().running.get(path).cloned().unwrap_or_default()
    }
    fn clear_test(&self) {
        self.s().test = None;
    }
    fn logf(&self, _args: fmt::Arguments<'_>) {}
    fn autopsy(&self, c: Case) -> Option<alerts::Autopsy> {
        let mut s = self.s();
        s.cases.push(c);
        let pending = s.test.is_some();
        s.pending_at_autopsy.push(pending);
        s.autopsy.clone()
    }
    fn notify_autopsy(&self, a: &Alert) {
        self.s().told.push(a.id.clone());
    }
    fn browser(&self, pid: u32, _image: &str) -> anyhow::Result<BrowserInstance> {
        let s = self.s();
        match s.browsers.get(&pid) {
            Some(b) if !s.gone.get(&pid).copied().unwrap_or(false) => Ok(b.clone()),
            _ => Err(anyhow::Error::new(procinfo::ErrGone)),
        }
    }
    fn visible_window(&self, pids: &[u32]) -> (bool, bool) {
        let cb = {
            let mut s = self.s();
            s.asked += 1;
            s.on_visible.clone()
        };
        if let Some(cb) = cb {
            cb();
        }
        let s = self.s();
        for b in s.browsers.values() {
            if pids.first() == Some(&b.main) {
                return match s.visible.get(&b.main) {
                    Some(&v) => (v, true),
                    None => (false, false),
                };
            }
        }
        (false, false)
    }
}

pub(super) const DESKTOP_BAIT: &str = r"C:\Users\bob\Desktop\passwords.txt";
pub(super) const DISCORD_BAIT: &str =
    r"C:\Users\bob\AppData\Roaming\discord\Local Storage\leveldb\000005.ldb";
pub(super) const AWS_BAIT: &str = r"C:\Users\bob\.aws\credentials";
pub(super) const CHROME_BAIT: &str =
    r"C:\Users\bob\AppData\Local\Google\Chrome\User Data\Default\Login Data";
pub(super) const METAMASK_BAIT: &str = r"C:\Users\bob\AppData\Local\Google\Chrome\User Data\Default\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn\000003.log";
pub(super) const STEALER: &str = r"C:\Users\bob\AppData\Local\Temp\x\stealer.exe";

pub(super) fn bait_state(id: &str, name: &str, files: &[&str]) -> BaitState {
    BaitState {
        id: id.into(),
        name: name.into(),
        files: files
            .iter()
            .map(|p| BaitFile {
                path: p.to_string(),
                audit: true,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

pub(super) fn setup(preset: &str) -> (Engine, Arc<Fake>) {
    let f = Arc::new(Fake::default());
    let e = Engine::new(f.clone(), 999);
    let mut cfg = config::default();
    cfg.apply_preset(preset).unwrap();
    cfg.user = UserInfo {
        profile: r"C:\Users\bob".into(),
        desktop: r"C:\Users\bob\Desktop".into(),
        documents: r"C:\Users\bob\Documents".into(),
        local_app_data: r"C:\Users\bob\AppData\Local".into(),
        roaming_app_data: r"C:\Users\bob\AppData\Roaming".into(),
        ..Default::default()
    };
    let mut st = config::State::default();
    st.baits.insert(
        "desktop-passwords".into(),
        bait_state(
            "desktop-passwords",
            "passwords.txt on the Desktop",
            &[DESKTOP_BAIT],
        ),
    );
    st.baits.insert(
        "discord".into(),
        bait_state("discord", "Discord token store", &[DISCORD_BAIT]),
    );
    for (id, path) in [
        ("aws", AWS_BAIT),
        ("chrome", CHROME_BAIT),
        ("metamask", METAMASK_BAIT),
    ] {
        st.baits
            .insert(id.into(), bait_state(id, &format!("{id} data"), &[path]));
    }
    e.configure(Arc::new(cfg), &st);
    (e, f)
}

/// Changes the engine's config in place (Go's `e.cfg.X = ...`).
pub(super) fn cfg(e: &Engine, f: impl FnOnce(&mut Config)) {
    let mut g = e.lock();
    if let Some(c) = g.cfg.as_mut() {
        f(Arc::make_mut(c));
    }
}

pub(super) fn cur_cfg(e: &Engine) -> Config {
    (*e.lock().cfg.clone().unwrap()).clone()
}

/// Go's `e.Configure(e.cfg, st)`.
pub(super) fn reconfigure(e: &Engine, st: &config::State) {
    let c = e.lock().cfg.clone().unwrap();
    e.configure(c, st);
}

pub(super) fn instant_freeze(e: &Engine) {
    cfg(e, |c| c.instant_freeze = true);
}

/// ev is a bait access the way the Windows event log reports it: mask is the
/// 4663 access mask (1 read, 2 write, 0x20 execute, 0x10000 delete).
pub(super) fn ev(pid: u32, image: &str, obj: &str, mask: u32) -> Access {
    ObjectAccess {
        process_id: pid,
        process_name: image.into(),
        object_name: obj.into(),
        access_mask: mask,
        time: Some(Local::now()),
        ..Default::default()
    }
    .access()
    .0
}

pub(super) fn now() -> DateTime<Local> {
    Local::now()
}

pub(super) fn only(f: &Fake) -> Option<Alert> {
    f.s().saved.values().next().cloned()
}

/// lastAlert returns the most severe alert (the latest, in these tests).
pub(super) fn last_alert(f: &Fake) -> Option<Alert> {
    let mut last: Option<Alert> = None;
    for a in f.s().saved.values() {
        if last.as_ref().is_none_or(|l| a.tier.rank() > l.tier.rank()) {
            last = Some(a.clone());
        }
    }
    last
}

pub(super) fn signed(f: &Fake, image: &str, signer: &str) {
    f.s().sigs.insert(
        image.into(),
        Provenance {
            signed: true,
            valid: true,
            signer: signer.into(),
            ..Default::default()
        },
    );
}

pub(super) fn image(f: &Fake, pid: u32, img: &str) {
    f.s().images.insert(pid, img.into());
}

pub(super) fn test_request(f: &Fake, pid: u32) {
    f.s().test = Some(TestRequest {
        pid,
        ..Default::default()
    });
}

pub(super) fn state_with_all() -> config::State {
    let mut st = config::State::default();
    for (id, path) in [
        ("desktop-passwords", DESKTOP_BAIT),
        ("discord", DISCORD_BAIT),
        ("aws", AWS_BAIT),
        ("chrome", CHROME_BAIT),
        ("metamask", METAMASK_BAIT),
    ] {
        st.baits
            .insert(id.into(), bait_state(id, &format!("{id} data"), &[path]));
    }
    st
}

pub(super) fn has(p: &[u32], pid: u32) -> bool {
    p.contains(&pid)
}

// The autopsy runs once the alert is out, with what it needs copied out of
// the alert, and only a read of real data is notified again.
#[test]
fn autopsy_after_the_alert() {
    let (e, f) = setup("balanced");
    f.s().autopsy = Some(alerts::Autopsy {
        answer: alerts::ANSWER_READ.into(),
        headline: "It opened your Chrome.".into(),
        ..Default::default()
    });
    e.handle_access(&ev(100, STEALER, DESKTOP_BAIT, 1));
    for _ in 0..100 {
        if !f.s().told.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let s = f.s();
    assert!(
        s.cases.len() == 1
            && s.cases[0].pid == 100
            && s.cases[0].image == STEALER
            && !s.cases[0].frozen.is_empty(),
        "cases = {:?}",
        s.cases
    );
    assert!(
        s.told.len() == 1 && s.desktop.len() == 1,
        "told {:?}, desktop {:?}",
        s.told,
        s.desktop
    );
    for a in s.saved.values() {
        assert!(
            a.autopsy
                .as_ref()
                .is_some_and(|x| x.answer == alerts::ANSWER_READ),
            "saved alert has no autopsy: {:?}",
            a.autopsy
        );
    }
    drop(s);

    // A signed program merely noted: no autopsy.
    let (e, f) = setup("balanced");
    let signed_img = r"C:\Program Files\Backup\backup.exe";
    signed(&f, signed_img, "Backup Inc");
    e.handle_access(&ev(200, signed_img, DESKTOP_BAIT, 1));
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        f.s().cases.is_empty(),
        "an autopsy of a program that wasn't caught"
    );
}

// A test's request is cleared before its autopsy starts: the autopsy takes a
// second or two, `aba test` returns as soon as it has its alert, and the next
// test (`aba clipboard test` right after it) writes a request of its own that
// a late clear would wipe.
#[test]
fn test_request_cleared_before_its_autopsy() {
    let (e, f) = setup("balanced");
    f.s().autopsy = Some(alerts::Autopsy {
        answer: alerts::ANSWER_NO_SIGN.into(),
        ..Default::default()
    });
    test_request(&f, 100);
    e.handle_access(&ev(
        100,
        r"C:\Users\bob\AppData\Local\Temp\aba-test-1.exe",
        DESKTOP_BAIT,
        1,
    ));
    let s = f.s();
    assert_eq!(
        s.pending_at_autopsy.len(),
        1,
        "autopsies of the test reader"
    );
    assert!(
        !s.pending_at_autopsy[0],
        "the test request was still there when the autopsy began"
    );
}

#[test]
fn stealer_is_frozen_and_blocked() {
    let (e, f) = setup("balanced");
    e.handle_access(&ev(100, STEALER, DESKTOP_BAIT, 1));
    let a = only(&f).unwrap();
    assert!(
        a.tier == TIER_CRITICAL && a.did(&ACTION_FREEZE) && a.did(&ACTION_BLOCK_PROGRAM),
        "alert: {a:?}"
    );
    {
        let s = f.s();
        assert!(
            s.resumed.is_empty() && s.blocked.len() == 1 && s.isolated == 0,
            "ops: resumed={:?} blocked={:?} isolated={}",
            s.resumed,
            s.blocked,
            s.isolated
        );
        let st = f.st();
        assert!(
            st.frozen.len() == 2
                && st.blocked.len() == 1
                && s.phone.len() == 1
                && s.desktop.len() == 1,
            "state/notify: {st:?} phone={:?}",
            s.phone
        );
    }
    // The same stealer reading a second bait joins the same alert, no new responses.
    e.handle_access(&ev(100, STEALER, DISCORD_BAIT, 1));
    let a = only(&f).unwrap();
    let s = f.s();
    assert!(
        s.saved.len() == 1 && a.baits.len() == 2 && s.suspended.len() == 1 && s.desktop.len() == 1,
        "aggregation failed: alerts={} baits={} suspends={}",
        s.saved.len(),
        a.baits.len(),
        s.suspended.len()
    );
}

// A process the system ran to do a stealer's work (on macOS, Finder's helper
// copying a file for it) is frozen with the stealer, and only then.
#[test]
fn helpers_frozen_only_with_a_stealer() {
    let (e, f) = setup("balanced");
    image(&f, 300, r"C:\Windows\System32\helper.exe");
    let mut a = ev(100, STEALER, DESKTOP_BAIT, 1);
    a.helpers = vec![300];
    e.handle_access(&a);
    let al = only(&f);
    assert!(
        al.as_ref().is_some_and(|al| al.tier == TIER_CRITICAL) && has(&f.s().suspended, 300),
        "the helper of a stealer wasn't frozen: suspended={:?} alert={al:?}",
        f.s().suspended
    );

    let (e, f) = setup("balanced");
    let code = r"C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe";
    signed(&f, code, "Microsoft Corporation");
    image(&f, 301, r"C:\Windows\System32\helper.exe");
    let mut a = ev(200, code, DESKTOP_BAIT, 1);
    a.helpers = vec![301];
    e.handle_access(&a);
    assert!(
        !has(&f.s().suspended, 301),
        "the helper of an ordinary program was frozen: {:?}",
        f.s().suspended
    );
}

#[test]
fn signed_user_folder_app_is_unfrozen() {
    let (e, f) = setup("balanced");
    let img = r"C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe";
    signed(&f, img, "Microsoft Corporation");
    e.handle_access(&ev(200, img, DESKTOP_BAIT, 1));
    let a = only(&f).unwrap();
    let s = f.s();
    assert!(
        a.tier == TIER_WARN
            && s.suspended.len() == 1
            && s.resumed.len() == 2
            && f.st().frozen.is_empty()
            && s.blocked.is_empty(),
        "tier={} suspended={:?} resumed={:?} blocked={:?}",
        a.tier,
        s.suspended,
        s.resumed,
        s.blocked
    );
}

#[test]
fn strict_isolates() {
    let (e, f) = setup("strict");
    e.handle_access(&ev(
        300,
        r"C:\Users\bob\Downloads\crack.exe",
        DESKTOP_BAIT,
        1,
    ));
    assert!(
        f.s().isolated == 1
            && only(&f).unwrap().tier == TIER_CRITICAL
            && f.st().isolation.is_some(),
        "isolated={} state={:?}",
        f.s().isolated,
        f.st().isolation
    );
}

#[test]
fn learning_mode_still_stops_critical() {
    let (e, f) = setup("strict");
    cfg(&e, |c| {
        c.learning_until = Some(now() + chrono::TimeDelta::hours(1))
    });
    e.handle_access(&ev(
        300,
        r"C:\Users\bob\Downloads\crack.exe",
        DESKTOP_BAIT,
        1,
    ));
    let a = only(&f).unwrap();
    assert!(
        !f.s().suspended.is_empty() && f.s().isolated == 1 && !a.learning,
        "critical reader must be stopped even while learning: {a:?}"
    );
}

#[test]
fn learning_mode_holds_back_warn() {
    let (e, f) = setup("strict"); // strict freezes warn-tier readers
    cfg(&e, |c| {
        c.learning_until = Some(now() + chrono::TimeDelta::hours(1))
    });
    let img = r"C:\Users\bob\AppData\Local\Programs\SyncTool\sync.exe";
    signed(&f, img, "Sync Corp");
    e.handle_access(&ev(300, img, DESKTOP_BAIT, 1));
    let a = only(&f).unwrap();
    assert!(
        a.tier == TIER_WARN && f.st().frozen.is_empty() && a.actions.is_empty() && a.learning,
        "learning mode should only alert on warn: {a:?}"
    );
    assert_eq!(
        f.s().desktop.len(),
        1,
        "learning alerts must still reach the desktop (one-click trust)"
    );
}

#[test]
fn signed_sdk_read_of_aws_is_not_an_alert() {
    let (e, f) = setup("balanced");
    let mut st = config::State::default();
    st.baits.insert(
        "aws".into(),
        bait_state("aws", "AWS credentials", &[AWS_BAIT]),
    );
    reconfigure(&e, &st);
    let oc = r"C:\Users\bob\AppData\Roaming\npm\node_modules\@opencode\cli\bin\opencode.exe";
    signed(&f, oc, "Anomaly Innovations, Inc");
    e.handle_access(&ev(400, oc, AWS_BAIT, 1));
    assert!(
        f.s().saved.is_empty(),
        "signed SDK user reading ~/.aws must not alert: {:?}",
        only(&f)
    );
    e.handle_access(&ev(401, STEALER, AWS_BAIT, 1));
    let a = only(&f);
    assert!(
        a.as_ref().is_some_and(|a| a.tier == TIER_CRITICAL),
        "unsigned reader of ~/.aws must still be critical: {a:?}"
    );
}

#[test]
fn repeat_alerts_dont_pop_up_again() {
    let (e, f) = setup("balanced"); // warn = alert only
    let img = r"C:\Users\bob\AppData\Local\Programs\Tool\tool.exe";
    signed(&f, img, "Tool Inc");
    e.handle_access(&ev(500, img, DESKTOP_BAIT, 1));
    e.handle_access(&ev(501, img, DESKTOP_BAIT, 1));
    {
        let s = f.s();
        assert!(
            s.saved.len() == 2 && s.desktop.len() == 1,
            "want 2 alerts saved, 1 notified; got {} saved, {} notified",
            s.saved.len(),
            s.desktop.len()
        );
    }
    e.handle_access(&ev(502, STEALER, DESKTOP_BAIT, 1));
    assert_eq!(
        f.s().desktop.len(),
        2,
        "a different program must still notify"
    );
}

#[test]
fn ignored_and_unrelated_events() {
    let (e, f) = setup("strict");
    e.handle_access(&ev(
        1,
        r"C:\Users\bob\Downloads\x.exe",
        r"C:\not\a\bait.txt",
        1,
    ));
    e.handle_access(&ev(
        999,
        r"C:\Program Files\File Access Monitor\famsvc.exe",
        DESKTOP_BAIT,
        1,
    )); // ourselves
    let def = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MsMpEng.exe";
    signed(&f, def, "Microsoft Corporation");
    e.handle_access(&ev(5, def, DESKTOP_BAIT, 1));
    let s = f.s();
    assert!(
        s.saved.is_empty() && s.suspended.is_empty(),
        "should be silent: alerts={} suspended={:?}",
        s.saved.len(),
        s.suspended
    );
}

#[test]
fn decoy_owner_retires() {
    let (e, f) = setup("strict");
    let img = r"C:\Users\bob\AppData\Local\Discord\app-1.0.9172\Discord.exe";
    signed(&f, img, "Discord Inc.");
    e.handle_access(&ev(400, img, DISCORD_BAIT, 1));
    let a = only(&f).unwrap();
    let s = f.s();
    assert!(
        a.kind == alerts::KIND_DECOY_RETIRED
            && s.retired.len() == 1
            && f.st().frozen.is_empty()
            && s.isolated == 0,
        "alert={a:?} retired={:?}",
        s.retired
    );
}

#[test]
fn test_mode_never_cuts_network() {
    let (e, f) = setup("strict");
    test_request(&f, 500);
    e.handle_access(&ev(
        500,
        r"C:\Users\bob\AppData\Local\Temp\aba-test-reader.exe",
        DESKTOP_BAIT,
        1,
    ));
    let a = only(&f).unwrap();
    let s = f.s();
    assert!(
        a.test
            && s.isolated == 0
            && s.blocked.is_empty()
            && a.did(&ACTION_FREEZE)
            && s.killed.len() == 1
            && s.test.is_none(),
        "test alert={a:?} isolated={} blocked={:?} killed={:?}",
        s.isolated,
        s.blocked,
        s.killed
    );
}

// A program that looks legitimate deleting a bait (you in Explorer, a
// cleaner, a sync client): the bait is put back and you're told, nothing more.
#[test]
fn delete_by_a_legitimate_program_only_notifies() {
    let (e, f) = setup("strict");
    let tool = r"C:\Program Files\Tidy\tidy.exe";
    signed(&f, tool, "Tidy Software Ltd");
    e.handle_access(&ev(600, tool, DESKTOP_BAIT, 0x10000));
    let a = only(&f).unwrap();
    assert!(
        a.kind == alerts::KIND_DELETE
            && a.tier != TIER_CRITICAL
            && a.actions.is_empty()
            && f.s().suspended.is_empty(),
        "delete: {a:?} suspended={:?}",
        f.s().suspended
    );
}

// One that would be stopped for reading a bait is stopped for destroying it
// too: a wiper, or ransomware that deletes what it has encrypted a copy of.
#[test]
fn delete_by_an_untrusted_program_is_stopped() {
    let (e, f) = setup("balanced");
    e.handle_access(&ev(
        600,
        r"C:\Users\bob\Downloads\x.exe",
        DESKTOP_BAIT,
        0x10000,
    ));
    let a = only(&f).unwrap();
    assert!(
        a.kind == alerts::KIND_DELETE
            && a.tier == TIER_CRITICAL
            && a.did(&ACTION_FREEZE)
            && f.s().suspended.len() == 1,
        "delete: {a:?} suspended={:?}",
        f.s().suspended
    );
    assert!(
        a.title
            .starts_with("Possible wiper or ransomware: x.exe deleted your bait"),
        "title: {:?}",
        a.title
    );
}

pub(super) const DOCS_BAIT: &str = r"C:\Users\bob\Documents\passwords.txt";
pub(super) const SEED_BAIT: &str = r"C:\Users\bob\Documents\recovery phrase.txt";

fn with_docs_state() -> config::State {
    let mut st = state_with_all();
    st.baits.insert(
        "documents-passwords".into(),
        bait_state(
            "documents-passwords",
            "passwords.txt in Documents",
            &[DOCS_BAIT],
        ),
    );
    st
}

// A script host deleting one bait is you, at a prompt or in a script of your
// own: reported, never frozen (your terminal would freeze). Deleting your
// documents in folder after folder is a wiper, whoever signed the script host.
#[test]
fn a_script_deleting_folder_after_folder_is_stopped() {
    let (e, f) = setup("balanced");
    reconfigure(&e, &with_docs_state());
    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    signed(&f, ps, "Microsoft Windows");
    e.handle_access(&ev(1700, ps, DESKTOP_BAIT, 0x10000));
    let a = last_alert(&f);
    {
        let s = f.s();
        assert!(
            a.as_ref()
                .is_some_and(|a| a.kind == alerts::KIND_DELETE && !a.did(&ACTION_FREEZE))
                && s.suspended.len() == s.resumed.len() / 2,
            "one delete by a script host: {a:?} (suspended {:?}, resumed {:?})",
            s.suspended,
            s.resumed
        );
    }
    instant_freeze(&e);
    image(&f, 1700, ps);
    let (ok, why) = e.decide_instant_op_why(1700, DESKTOP_BAIT, Op::Delete);
    assert!(
        !ok,
        "a script host deleting one bait was frozen in the open: {why}"
    );
    e.handle_access(&ev(1700, ps, DOCS_BAIT, 0x10000));
    // A second alert, and this one stops it. (Both are critical: a script
    // host always is. Only this one acts.)
    let s = f.s();
    let stopped = s.saved.values().find(|x| x.did(&ACTION_FREEZE));
    assert!(
        s.saved.len() == 2
            && stopped.is_some_and(|x| x.tier == TIER_CRITICAL
                && x.summary
                    .contains("deleted files of yours in 2 different folders")),
        "deletes in two folders by a script host: {} alert(s), the one that froze: {stopped:?}",
        s.saved.len()
    );
}

// Opening a bait only to write to it is what ransomware does to a file. An
// untrusted program is stopped for it like for a read.
#[test]
fn overwrite_by_an_untrusted_program_is_stopped() {
    let locker = r"C:\Users\bob\AppData\Local\Temp\x\locker.exe";
    let (e, f) = setup("balanced");
    e.handle_access(&ev(610, locker, DESKTOP_BAIT, 0x2));
    let a = only(&f).unwrap();
    assert!(
        a.kind == alerts::KIND_WRITE
            && a.tier == TIER_CRITICAL
            && a.did(&ACTION_FREEZE)
            && f.s().suspended.len() == 1,
        "write: {a:?}"
    );
    assert!(
        a.title
            .starts_with("Possible ransomware: locker.exe changed your bait")
            && a.baits[0].access == "write",
        "title {:?}, access {:?}",
        a.title,
        a.baits[0].access
    );
    // Caught inside the open by instant freeze: it says what it went to do.
    let (e, f) = setup("balanced");
    image(&f, 611, locker);
    e.handle_open_op(611, DESKTOP_BAIT, Op::Write, now(), &[611]);
    let a = only(&f);
    assert!(
        a.as_ref().is_some_and(|a| a
            .title
            .starts_with("Possible ransomware: locker.exe went to overwrite your bait")),
        "instant: {a:?}"
    );
}

// Inside the open, where instant freeze decides: an untrusted program going
// to delete a bait is held, a signed one isn't (not even where warnings
// freeze), and deleting several apps' data doesn't make a sweep of it.
#[test]
fn instant_decision_knows_what_the_open_asked_for() {
    let (e, f) = setup("strict");
    instant_freeze(&e);
    image(&f, 700, r"C:\Users\bob\Downloads\x.exe");
    let (ok, why) = e.decide_instant_op_why(700, DESKTOP_BAIT, Op::Delete);
    assert!(
        ok,
        "an untrusted program going to delete a bait was let through: {why}"
    );
    let tool = r"C:\Program Files\Tidy\tidy.exe";
    image(&f, 701, tool);
    signed(&f, tool, "Tidy Software Ltd");
    reconfigure(&e, &state_with_all());
    for b in [DESKTOP_BAIT, DISCORD_BAIT, CHROME_BAIT, METAMASK_BAIT] {
        let (ok, why) = e.decide_instant_op_why(701, b, Op::Delete);
        assert!(!ok, "a signed cleaner deleting {b} was frozen: {why}");
    }
    // Going to overwrite documents in a second folder is held, signed or not.
    let (e, f) = setup("balanced");
    instant_freeze(&e);
    reconfigure(&e, &with_docs_state());
    image(&f, 702, tool);
    signed(&f, tool, "Tidy Software Ltd");
    let (ok, why) = e.decide_instant_op_why(702, DESKTOP_BAIT, Op::Write);
    assert!(!ok, "one overwrite by a signed program was frozen: {why}");
    let (ok, why) = e.decide_instant_op_why(702, DOCS_BAIT, Op::Write);
    assert!(ok, "a second folder's overwrite was let through: {why}");
}

// Windows doesn't always say what an open asked for, so a program caught
// inside its open is reported as having opened the bait. When the event log
// then says it overwrote or deleted it, the alert says so.
#[test]
fn an_instant_catch_learns_what_the_program_went_on_to_do() {
    let img = r"C:\Users\bob\AppData\Local\Temp\x\locker.exe";
    for (mask, kind, access, title) in [
        (
            0x2,
            alerts::KIND_WRITE,
            "write",
            "Possible ransomware: locker.exe went to overwrite your bait",
        ),
        (
            0x10000,
            alerts::KIND_DELETE,
            "delete",
            "Possible wiper or ransomware: locker.exe went to delete your bait",
        ),
    ] {
        // The event arrives once the alert is on record.
        let (e, f) = setup("balanced");
        instant_freeze(&e);
        image(&f, 620, img);
        let (ok, why) = e.decide_instant_why(620, DESKTOP_BAIT);
        assert!(ok, "not frozen in the open: {why}");
        e.handle_open(620, DESKTOP_BAIT, now(), &[620]);
        let a = only(&f);
        assert!(
            a.as_ref().is_some_and(
                |a| a.kind == alerts::KIND_READ && a.title.contains("opened your bait")
            ),
            "the instant alert: {a:?}"
        );
        e.handle_access(&ev(620, img, DESKTOP_BAIT, mask));
        let a = only(&f).unwrap();
        assert!(
            f.s().saved.len() == 1
                && a.kind == kind
                && a.title == title
                && a.baits.len() == 2
                && a.baits[1].access == access,
            "after the event: {} alert(s), kind {}, title {:?}, baits {:?}",
            f.s().saved.len(),
            a.kind,
            a.title,
            a.baits
        );
        // The popup said "opened your bait": you're told what it really is.
        assert_eq!(
            f.s().desktop.len(),
            2,
            "told twice: as an open, then as {kind}"
        );
        // Told twice (Windows logs each handle), it's there once.
        e.handle_access(&ev(620, img, DESKTOP_BAIT, mask));
        assert_eq!(only(&f).unwrap().baits.len(), 2, "the same thing twice");

        // The event arrives while the alert is still being made.
        let (e, f) = setup("balanced");
        instant_freeze(&e);
        image(&f, 621, img);
        let (ok, why) = e.decide_instant_why(621, DESKTOP_BAIT);
        assert!(ok, "not frozen in the open: {why}");
        e.handle_access(&ev(621, img, DESKTOP_BAIT, mask));
        assert!(f.s().saved.is_empty(), "the event made an alert of its own");
        e.handle_open(621, DESKTOP_BAIT, now(), &[621]);
        let a = only(&f);
        assert!(
            f.s().saved.len() == 1
                && a.as_ref()
                    .is_some_and(|a| a.kind == kind && a.title == title),
            "the event came first: {a:?}"
        );
    }
}

// A program that rewrites your documents in one folder after another is
// ransomware whatever it is: signed, trusted by you, anything but the
// system's own sync (OneDrive puts your folders back file by file).
#[test]
fn rewriting_folder_after_folder_is_ransomware() {
    let with_docs = || {
        let (e, f) = setup("balanced");
        let mut st = with_docs_state();
        st.baits.insert(
            "seed-phrase".into(),
            bait_state("seed-phrase", "recovery phrase", &[SEED_BAIT]),
        );
        reconfigure(&e, &st);
        (e, f)
    };
    let tool = r"C:\Program Files\Tool\tool.exe";
    let no_critical = |f: &Fake, what: &str| {
        for a in f.s().saved.values() {
            assert!(a.tier != TIER_CRITICAL, "{what}: {a:?}");
        }
    };

    let (e, f) = with_docs();
    signed(&f, tool, "Tool Inc");
    e.handle_access(&ev(1600, tool, DESKTOP_BAIT, 0x2));
    let a = last_alert(&f);
    assert!(
        a.as_ref().is_some_and(|a| a.tier != TIER_CRITICAL) && f.s().suspended.is_empty(),
        "one overwrite by a signed program: {a:?}"
    );
    e.handle_access(&ev(1600, tool, DOCS_BAIT, 0x2));
    let a = last_alert(&f).unwrap();
    assert!(
        a.tier == TIER_CRITICAL
            && a.did(&ACTION_FREEZE)
            && a.summary.contains("2 different folders"),
        "overwrites in two folders: {a:?}"
    );
    assert!(
        a.title.starts_with("Possible ransomware: "),
        "title: {:?}",
        a.title
    );

    // Two files in the same folder: an editor saving two documents.
    let (e, f) = with_docs();
    signed(&f, tool, "Tool Inc");
    e.handle_access(&ev(1601, tool, DOCS_BAIT, 0x2));
    e.handle_access(&ev(1601, tool, SEED_BAIT, 0x2));
    no_critical(&f, "two files in one folder");

    // Reading in two folders isn't rewriting them (a backup, a search).
    let (e, f) = with_docs();
    signed(&f, tool, "Tool Inc");
    e.handle_access(&ev(1602, tool, DESKTOP_BAIT, 1));
    e.handle_access(&ev(1602, tool, DOCS_BAIT, 1));
    no_critical(&f, "reads in two folders");

    // OneDrive restoring Desktop and Documents writes in both.
    let (e, f) = with_docs();
    let od = r"C:\Users\bob\AppData\Local\Microsoft\OneDrive\OneDrive.exe";
    signed(&f, od, "Microsoft Corporation");
    e.handle_access(&ev(1603, od, DESKTOP_BAIT, 0x2));
    e.handle_access(&ev(1603, od, DOCS_BAIT, 0x2));
    // (It lives in a folder anyone can write to, so it's held for the moment
    // its signature takes to check, like any reader from there, and let go.)
    for a in f.s().saved.values() {
        assert!(
            a.tier != TIER_CRITICAL && !a.did(&ACTION_FREEZE),
            "OneDrive writing in two folders: {a:?}"
        );
    }
    let s = f.s();
    // the fake freezes two processes a time
    assert_eq!(
        s.resumed.len(),
        2 * s.suspended.len(),
        "OneDrive left frozen: suspended {:?}, resumed {:?}",
        s.suspended,
        s.resumed
    );
    drop(s);

    // An app's own data doesn't count: only your documents do.
    let (e, f) = with_docs();
    signed(&f, tool, "Tool Inc");
    e.handle_access(&ev(1604, tool, DISCORD_BAIT, 0x2));
    e.handle_access(&ev(1604, tool, CHROME_BAIT, 0x2));
    no_critical(&f, "two apps' data rewritten");
}

#[test]
fn protected_processes_never_frozen() {
    let (e, f) = setup("strict");
    // explorer.exe unsigned (prelim) would be "warn" -> strict freezes warn; must refuse.
    e.handle_access(&ev(700, r"C:\Windows\explorer.exe", DESKTOP_BAIT, 1));
    assert!(
        f.s().suspended.is_empty(),
        "froze explorer: {:?}",
        f.s().suspended
    );
}

#[test]
fn instant_freeze_decisions() {
    let (e, f) = setup("balanced");
    instant_freeze(&e);
    let code = r"C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe";
    image(&f, 100, STEALER);
    image(&f, 200, code);
    image(&f, 300, r"C:\Windows\explorer.exe");
    signed(&f, code, "Microsoft Corporation");

    assert!(
        e.decide_instant(100, DESKTOP_BAIT),
        "unsigned program in Temp should be frozen mid-open"
    );
    assert!(
        !e.decide_instant(200, DESKTOP_BAIT),
        "signed app should be let through (warn = notify only on balanced)"
    );
    assert!(
        !e.decide_instant(300, DESKTOP_BAIT),
        "explorer must never be frozen"
    );
    assert!(!e.decide_instant(100, r"C:\not\a\bait.txt"), "only baits");
    assert!(!e.decide_instant(999, DESKTOP_BAIT), "never ourselves");
    cfg(&e, |c| {
        c.learning_until = Some(now() + chrono::TimeDelta::hours(1))
    });
    image(&f, 101, STEALER);
    assert!(
        e.decide_instant(101, DESKTOP_BAIT),
        "learning mode must still freeze critical readers"
    );
    cfg(&e, |c| {
        c.learning_until = None;
        c.instant_freeze = false;
    });
    assert!(
        !e.decide_instant(100, DESKTOP_BAIT),
        "instant freeze switched off"
    );
    test_request(&f, 100);
    assert!(
        e.decide_instant(100, DESKTOP_BAIT),
        "`aba test` always demonstrates the freeze"
    );
}

#[test]
fn handle_open_uses_the_pre_freeze() {
    let (e, f) = setup("balanced");
    image(&f, 100, STEALER);
    e.handle_open(
        100,
        DESKTOP_BAIT,
        now() - chrono::TimeDelta::milliseconds(70),
        &[100],
    );
    let a = only(&f).unwrap();
    assert!(
        a.instant
            && a.tier == TIER_CRITICAL
            && a.did(&ACTION_FREEZE)
            && a.did(&ACTION_BLOCK_PROGRAM),
        "alert: {a:?}"
    );
    assert!(
        f.s().suspended.is_empty(),
        "already frozen mid-open; must not suspend again (suspend counts stack): {:?}",
        f.s().suspended
    );
    let st = f.st();
    assert!(
        st.frozen.len() == 1 && st.frozen[0].pid == 100,
        "state should record the pre-frozen pid: {:?}",
        st.frozen
    );
    assert!(
        a.title.contains("opened") && a.summary.contains("instant freeze"),
        "title/summary: {:?} / {:?}",
        a.title,
        a.summary
    );
}

#[test]
fn event_log_path_does_not_double_freeze_instant_catch() {
    let (e, f) = setup("balanced");
    image(&f, 100, STEALER);
    assert!(
        e.decide_instant(100, DESKTOP_BAIT),
        "should be claimed and frozen by the instant path"
    );
    e.handle_open(100, DESKTOP_BAIT, now(), &[100]);
    // The same read then arrives through the event log.
    e.handle_access(&ev(100, STEALER, DESKTOP_BAIT, 1));
    assert!(
        f.s().suspended.is_empty() && f.s().saved.len() == 1,
        "double handling: suspended={:?} alerts={}",
        f.s().suspended,
        f.s().saved.len()
    );
    // A failed instant freeze must hand the process back to the normal path.
    image(&f, 101, STEALER);
    e.decide_instant(101, DESKTOP_BAIT);
    e.unclaim(101);
    e.handle_access(&ev(101, STEALER, DESKTOP_BAIT, 1));
    let suspended = f.s().suspended.clone();
    assert_eq!(
        suspended.len(),
        1,
        "unclaimed process should be frozen by the normal path: {suspended:?}"
    );
}

#[test]
fn instant_skips_self() {
    let (e, f) = setup("balanced");
    image(&f, 100, r"D:\a\build\dist\aba.exe"); // ABA's own CLI run from a build folder (CI hang)
    f.s().elevated.insert(100, true); // ABA's tooling that touches baits runs as administrator
    let (ok, why) = e.decide_instant_why(100, DESKTOP_BAIT);
    assert!(
        !ok,
        "ABA must never instant-freeze itself (e.g. `aba doctor`): {why}"
    );
    test_request(&f, 100);
    assert!(
        e.decide_instant(100, DESKTOP_BAIT),
        "`aba test` reader (a copy of ABA) must still be frozen"
    );
}

// Lab, real stealers: one asks for administrator rights, another takes them
// without a prompt (through ComputerDefaults.exe). Both then went through the
// baits as administrator, and instant freeze let every open through for that
// reason alone: they were frozen by the event log, about a second after
// their first bait read. Running as administrator is judged like anything
// else now: frozen inside the open, as the event log would freeze it a moment
// later.
#[test]
fn instant_freezes_elevated_stealers() {
    let (e, f) = setup("balanced");
    instant_freeze(&e);
    let first = format!(r"C:\Users\bob\Downloads\{}.exe", "Umb".to_string() + "ral");
    image(&f, 777, &first); // unsigned, elevated
    let (ok, why) = e.decide_instant_why(777, CHROME_BAIT);
    assert!(
        ok,
        "an unsigned stealer from Downloads, elevated: frozen inside the open, got {why}"
    );
    let blank = r"C:\Users\bob\Downloads\synapse_x_cracked.exe";
    image(&f, 778, blank);
    f.s().elevated.insert(778, true);
    f.s().sigs.insert(
        blank.into(),
        Provenance {
            signed: true,
            valid: false,
            error: "The digital signature of the object did not verify.".into(),
            ..Default::default()
        },
    );
    let (ok, why) = e.decide_instant_why(778, METAMASK_BAIT);
    assert!(
        ok,
        "a stealer with a broken signature, elevated: frozen inside the open, got {why}"
    );

    // The event log, a moment later, doesn't freeze either one a second time.
    e.handle_open(777, CHROME_BAIT, now(), &[777]);
    let n = f.s().suspended.len();
    e.handle_access(&ev(777, &first, CHROME_BAIT, 1));
    let suspended = f.s().suspended.clone();
    assert_eq!(suspended.len(), n, "frozen twice: {suspended:?}");
}

// An administrator's tool is judged by what it is, as the event log judges
// it: a signed one isn't frozen inside the open, and its reads of several
// apps' data don't make it a sweeper (backup and admin tools go through
// everything).
#[test]
fn instant_leaves_signed_admin_tools_alone() {
    let (e, f) = setup("balanced");
    instant_freeze(&e);
    let adm = r"C:\Program Files\Tool\tool.exe";
    image(&f, 1001, adm);
    signed(&f, adm, "Tool Inc");
    f.s().elevated.insert(1001, true);
    for b in [
        DISCORD_BAIT,
        CHROME_BAIT,
        METAMASK_BAIT,
        AWS_BAIT,
        DESKTOP_BAIT,
    ] {
        let (ok, why) = e.decide_instant_why(1001, b);
        assert!(
            !ok,
            "a signed admin tool opening {b}: not frozen, got {why}"
        );
    }
    let p = e.sweep_suspect(DESKTOP_BAIT, &[1001]);
    assert_eq!(p, 0, "an admin tool isn't a sweep suspect");
    // An admin PowerShell (CI's own e2e script cleaning up a hard link to a
    // bait): Windows didn't say the open was a delete, so it arrives as a
    // read. Part of Windows, elevated: left to the event log, never frozen
    // inside the open.
    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    image(&f, 1002, ps);
    signed(&f, ps, "Microsoft Windows");
    f.s().elevated.insert(1002, true);
    let (ok, why) = e.decide_instant_why(1002, DISCORD_BAIT);
    assert!(
        !ok,
        "an admin PowerShell opening a bait: left to the event log, got {why}"
    );
    assert!(f.s().suspended.is_empty(), "froze {:?}", f.s().suspended);
}

#[test]
fn test_reader_leaves_frozen_list() {
    let (e, f) = setup("balanced");
    test_request(&f, 500);
    e.handle_access(&ev(
        500,
        r"C:\Users\bob\AppData\Local\Temp\aba-test-1.exe",
        DESKTOP_BAIT,
        1,
    ));
    assert!(
        f.s().killed.len() == 1 && f.st().frozen.is_empty(),
        "killed={:?} frozen={:?}: the killed test reader must not stay on the frozen list",
        f.s().killed,
        f.st().frozen
    );
}

// Resume a frozen process, it opens another bait within the aggregation
// window: the new instant freeze must get its own alert and state record, or
// `aba release` would never know about it.
#[test]
fn instant_refreeze_is_tracked() {
    let (e, f) = setup("balanced");
    image(&f, 100, STEALER);
    e.decide_instant(100, DESKTOP_BAIT);
    e.handle_open(100, DESKTOP_BAIT, now(), &[100]);
    f.st().frozen.clear(); // user resumed it (`aba resume`), a while later
    e.lock().claimed.insert(100, Instant::now() - CLAIM_DEDUPE);
    e.decide_instant(100, DESKTOP_BAIT);
    e.handle_open(100, DISCORD_BAIT, now(), &[100]);
    assert!(
        f.s().saved.len() == 2 && f.st().frozen.len() == 1,
        "second freeze untracked: alerts={} frozen={:?}",
        f.s().saved.len(),
        f.st().frozen
    );
}

#[test]
fn sweep_catches_injected_trusted_app() {
    let (e, f) = setup("balanced");
    // You trusted OpenCode for ~/.aws. Code injected into it then goes after
    // Discord and Chrome: the trust doesn't cover those, and reading three
    // apps' data is a sweep, so it's stopped whatever it is.
    let oc = r"C:\Users\bob\AppData\Roaming\npm\node_modules\opencode-ai\bin\opencode.exe";
    signed(&f, oc, "Anomaly Innovations, Inc.");
    cfg(&e, |c| {
        c.ignore = vec![IgnoreRule {
            path: r"C:\Users\*\AppData\Roaming\npm\**\opencode.exe".into(),
            signer: "Anomaly".into(),
            baits: vec!["aws".into()],
            ..Default::default()
        }]
    });
    reconfigure(&e, &state_with_all());
    e.handle_access(&ev(800, oc, AWS_BAIT, 1));
    assert!(
        f.s().saved.is_empty(),
        "trusted read of ~/.aws should be silent"
    );
    e.handle_access(&ev(800, oc, DISCORD_BAIT, 1));
    let a = only(&f);
    assert!(
        a.as_ref().is_some_and(|a| a.tier == TIER_WARN),
        "second bait: {a:?}"
    );
    e.handle_access(&ev(800, oc, CHROME_BAIT, 1));
    let a = last_alert(&f).unwrap();
    assert!(
        a.tier == TIER_CRITICAL
            && a.verdict.swept.len() == 3
            && a.did(&ACTION_FREEZE)
            && a.did(&ACTION_BLOCK_PROGRAM),
        "sweep must be critical and stopped: {a:?}"
    );
    assert!(
        a.summary.contains("3 different apps"),
        "summary: {}",
        a.summary
    );
}

#[test]
fn sweep_by_windows_program() {
    let (e, f) = setup("balanced");
    let exp = r"C:\Windows\explorer.exe";
    signed(&f, exp, "Microsoft Windows");
    for b in [DISCORD_BAIT, CHROME_BAIT, METAMASK_BAIT] {
        e.handle_access(&ev(900, exp, b, 1));
    }
    let a = last_alert(&f).unwrap();
    assert!(
        a.tier == TIER_CRITICAL && a.verdict.swept.len() == 3,
        "explorer sweeping baits: {a:?}"
    );
    let s = f.s();
    assert!(
        s.suspended.is_empty() && s.blocked.len() == 1,
        "explorer is never frozen, but its network is cut: suspended={:?} blocked={:?}",
        s.suspended,
        s.blocked
    );
}

#[test]
fn sweep_not_for_admin_tools_or_exempt_programs() {
    let (e, f) = setup("balanced");
    let bb = r"C:\Program Files\Backblaze\bztransmit64.exe";
    signed(&f, bb, "Backblaze, Inc.");
    cfg(&e, |c| {
        c.ignore = vec![IgnoreRule {
            path: bb.into(),
            signer: "Backblaze".into(),
            ..Default::default()
        }]
    }); // all baits
    reconfigure(&e, &state_with_all());
    let adm = r"C:\Program Files\Tool\tool.exe";
    signed(&f, adm, "Tool Inc");
    f.s().elevated.insert(1001, true);
    for b in [DISCORD_BAIT, CHROME_BAIT, METAMASK_BAIT, AWS_BAIT] {
        e.handle_access(&ev(1000, bb, b, 1));
        e.handle_access(&ev(1001, adm, b, 1));
    }
    for a in f.s().saved.values() {
        assert!(a.tier != TIER_CRITICAL, "not a sweep: {a:?}");
    }
    // (The backup tool may be paused for the moment its signature is checked.)
    assert!(
        f.st().frozen.is_empty() && f.s().blocked.is_empty(),
        "left frozen/blocked: {:?} {:?}",
        f.st().frozen,
        f.s().blocked
    );
}

#[test]
fn instant_sweep() {
    let (e, f) = setup("balanced");
    instant_freeze(&e);
    let code = r"C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe";
    image(&f, 200, code);
    signed(&f, code, "Microsoft Corporation");
    assert!(
        !(e.decide_instant(200, DISCORD_BAIT) || e.decide_instant(200, CHROME_BAIT)),
        "a signed app opening one or two baits is only a warning in balanced"
    );
    assert!(
        e.decide_instant(200, METAMASK_BAIT),
        "third app's bait in a row: freeze before it reads"
    );
}

#[test]
fn sweep_suspect() {
    let (e, f) = setup("balanced");
    instant_freeze(&e);
    let find = r"C:\Windows\System32\find.exe";
    image(&f, 300, find);
    image(&f, 301, find);
    signed(&f, find, "Microsoft Windows");
    assert_eq!(
        e.sweep_suspect(METAMASK_BAIT, &[300]),
        0,
        "nothing read yet: no suspect"
    );
    e.decide_instant(300, DISCORD_BAIT);
    assert_eq!(
        e.sweep_suspect(METAMASK_BAIT, &[300, 301]),
        0,
        "one app's data so far: no suspect"
    );
    e.decide_instant(300, CHROME_BAIT);
    e.decide_instant(301, CHROME_BAIT);
    assert_eq!(
        e.sweep_suspect(DISCORD_BAIT, &[300]),
        0,
        "opening an app it already read isn't a third app"
    );
    assert_eq!(
        e.sweep_suspect(METAMASK_BAIT, &[301, 300, 999]),
        300,
        "the program that read two other apps is the suspect"
    );
    assert!(
        e.decide_instant(300, METAMASK_BAIT),
        "deciding on the suspect: freeze before it reads the third app's data"
    );
    assert_eq!(
        e.sweep_suspect(r"C:\not\a\bait.txt", &[300]),
        0,
        "not a bait"
    );
}

#[test]
fn injected_windows_program_is_critical() {
    let (e, f) = setup("balanced");
    let np = r"C:\Windows\System32\notepad.exe";
    signed(&f, np, "Microsoft Windows");
    e.handle_access(&ev(1100, np, DESKTOP_BAIT, 1));
    let a = only(&f).unwrap();
    assert_eq!(a.tier, TIER_WARN, "clean notepad opening a bait: {a:?}");
    f.s().injected.insert(1200, "it's running a whole program from memory that isn't backed by any file on disk (412 KB): code was injected into it".into());
    e.handle_access(&ev(1200, np, DISCORD_BAIT, 1));
    let a = last_alert(&f).unwrap();
    assert!(
        a.tier == TIER_CRITICAL && a.did(&ACTION_FREEZE) && a.summary.contains("injected"),
        "injected notepad: {a:?}"
    );
    // A trust rule doesn't skip the check.
    let (e2, f2) = setup("balanced");
    signed(&f2, np, "Microsoft Windows");
    cfg(&e2, |c| {
        c.ignore = vec![IgnoreRule {
            path: np.into(),
            signer: "Microsoft".into(),
            ..Default::default()
        }]
    });
    reconfigure(&e2, &state_with_all());
    f2.s().injected.insert(1300, "injected".into());
    e2.handle_access(&ev(1300, np, DISCORD_BAIT, 1));
    let a = only(&f2);
    assert!(
        a.as_ref().is_some_and(|a| a.tier == TIER_CRITICAL),
        "trusted but injected: {a:?}"
    );
}

#[test]
fn script_host_repeats_still_notify() {
    let (e, f) = setup("balanced");
    let py = r"C:\Python312\python.exe";
    signed(&f, py, "Python Software Foundation");
    e.handle_access(&ev(1400, py, DESKTOP_BAIT, 1));
    e.handle_access(&ev(1401, py, DESKTOP_BAIT, 1));
    assert_eq!(
        f.s().desktop.len(),
        2,
        "each script run through python.exe must notify"
    );
}

#[test]
fn your_files_count_as_one_in_a_sweep() {
    let (e, f) = setup("balanced");
    let mut st = with_docs_state();
    st.baits.insert(
        "seed-phrase".into(),
        bait_state("seed-phrase", "recovery phrase", &[SEED_BAIT]),
    );
    reconfigure(&e, &st);
    // OneDrive syncing Desktop and Documents reads all of those: not a sweep.
    let od = r"C:\Users\bob\AppData\Local\Microsoft\OneDrive\OneDrive.exe";
    signed(&f, od, "Microsoft Corporation");
    for b in [DESKTOP_BAIT, DOCS_BAIT, SEED_BAIT] {
        e.handle_access(&ev(1500, od, b, 1));
    }
    for a in f.s().saved.values() {
        assert!(
            a.tier != TIER_CRITICAL,
            "syncing your documents is not a sweep: {a:?}"
        );
    }
    // Your files plus two apps' data is.
    e.handle_access(&ev(1500, od, DISCORD_BAIT, 1));
    e.handle_access(&ev(1500, od, CHROME_BAIT, 1));
    let a = last_alert(&f).unwrap();
    assert!(
        a.tier == TIER_CRITICAL && a.verdict.swept.len() == 3,
        "files + 2 apps: {a:?}"
    );
}

#[test]
fn concurrent_guards_freeze_once() {
    let (e, f) = setup("balanced");
    instant_freeze(&e);
    image(&f, 100, STEALER);
    // Two baits' guards fire at the same instant and both point at pid 100.
    let n = std::thread::scope(|s| {
        let hs: Vec<_> = [DESKTOP_BAIT, DISCORD_BAIT]
            .into_iter()
            .map(|b| {
                let e = &e;
                s.spawn(move || e.decide_instant(100, b))
            })
            .collect();
        hs.into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count()
    });
    assert_eq!(
        n, 1,
        "frozen {n} times; must be exactly once (suspensions stack)"
    );
}

#[test]
fn sweep_by_process_that_already_exited() {
    // A fast Windows program (or a stealer that grabs everything and quits)
    // is gone by the time the audit events arrive: no session to look up.
    // The account it read as decides: a user, not a service.
    let (e, f) = setup("balanced");
    let find = r"C:\Windows\System32\find.exe";
    signed(&f, find, "Microsoft Windows");
    f.s().gone.insert(1600, true);
    for b in [DESKTOP_BAIT, DISCORD_BAIT, CHROME_BAIT] {
        let mut x = ev(1600, find, b, 1);
        x.user_id = "S-1-5-21-1111-2222-3333-1001".into();
        e.handle_access(&x);
    }
    let a = last_alert(&f);
    assert!(
        a.as_ref().is_some_and(|a| a.tier == TIER_CRITICAL
            && a.verdict.swept.len() == 3
            && a.did(&ACTION_BLOCK_PROGRAM)),
        "exited sweeper: {a:?}"
    );
    // The same from a service account is not a sweep.
    let (e2, f2) = setup("balanced");
    signed(&f2, find, "Microsoft Windows");
    f2.s().gone.insert(1700, true);
    for b in [DESKTOP_BAIT, DISCORD_BAIT, CHROME_BAIT] {
        let mut x = ev(1700, find, b, 1);
        x.user_id = "S-1-5-18".into();
        e2.handle_access(&x);
    }
    for a in f2.s().saved.values() {
        assert!(
            a.tier != TIER_CRITICAL,
            "SYSTEM reader treated as a user sweep: {a:?}"
        );
    }
}

#[test]
fn instant_and_event_log_never_both_freeze() {
    // The instant path is still checking the signature (slow) when Windows
    // has already logged the read: the event-log path must wait for that
    // decision instead of freezing the process a second time.
    let (e, f) = setup("balanced");
    instant_freeze(&e);
    image(&f, 100, STEALER);
    f.s().slow_sig = Duration::from_millis(150);
    let got = std::thread::scope(|s| {
        let h = s.spawn(|| e.decide_instant(100, DESKTOP_BAIT));
        // Go sleeps 30 ms here; under parallel test load that can lose the race,
        // so wait until the instant path is inside its (slow) signature check.
        let t0 = std::time::Instant::now();
        while f.s().verifying == 0 && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(1));
        }
        e.handle_access(&ev(100, STEALER, DESKTOP_BAIT, 1));
        h.join().unwrap()
    });
    assert!(got, "instant path should freeze it");
    assert!(
        f.s().suspended.is_empty() && f.s().saved.is_empty(),
        "event-log path froze/alerted too: suspended={:?} alerts={}",
        f.s().suspended,
        f.s().saved.len()
    );

    // The other way round: the event-log path froze it first, so a late
    // instant decision for the same process declines.
    let (e2, f2) = setup("balanced");
    instant_freeze(&e2);
    image(&f2, 200, STEALER);
    e2.handle_access(&ev(200, STEALER, DESKTOP_BAIT, 1));
    assert_eq!(f2.s().suspended.len(), 1, "event-log path should freeze");
    assert!(
        !e2.decide_instant(200, DISCORD_BAIT),
        "instant path froze a process the event-log path already froze"
    );
}
