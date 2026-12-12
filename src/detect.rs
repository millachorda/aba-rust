//! The shape of what a watcher tells the engine: "this program touched that
//! bait" (Go: `internal/detect`). It says nothing about how the operating
//! system noticed.
//!
//! On Windows an oplock on every bait (module `instant`) pauses the opener
//! inside its open, and the Security event log (module `evtlog`) reports the
//! read a moment later, as a backup.
//!
//! So a watcher talks to the engine in one of two ways, depending on whether
//! the opener is being held at that moment:
//!
//!   - Held (it's paused inside the open and can't read yet): ask
//!     `engine::decide_instant` whether it should be frozen now. If so, freeze
//!     it, let the open go through and report with `engine::handle_open`,
//!     passing what was frozen. If not, let it through; unless another watcher
//!     will report the read anyway, report it with `engine::handle_access`.
//!   - Not held (the access already happened): report an Access with
//!     `engine::handle_access`. The engine freezes the program itself if its
//!     verdict calls for it.

use chrono::{DateTime, Local};

/// What was done to the bait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(i32)]
pub enum Op {
    /// Opened to get at its contents (reading, or mapping or executing it,
    /// which reads without asking for read access).
    #[default]
    Read = 1,
    /// Deleted, or renamed away.
    Delete = 2,
    /// Replaced the wallet address ABA put on the clipboard with another one:
    /// a clipper (see module `clipbait`). Path is empty and Swap says what
    /// happened.
    Swap = 3,
    /// Opened to change its contents without reading them (overwrite,
    /// truncate, append). Nothing has a reason to rewrite a bait; ransomware
    /// and wipers rewrite everything.
    Write = 4,
    /// Logged in to mine cryptocurrency at the fake mining pool ABA's miner
    /// trap runs on this PC (see module `minertrap`). Path is empty and Mine
    /// says what it asked for.
    Mine = 5,
}

/// What a clipper did to the clipboard bait.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Swap {
    /// The kind of address the bait imitated.
    pub coin: String,
    /// The fake address ABA put on the clipboard.
    pub bait: String,
    /// What the program put there instead: the attacker's address ("" if it
    /// only wiped it).
    pub replacement: String,
    /// How the program was pinned down.
    pub how: String,
    /// How quickly it swapped.
    pub latency_ms: i64,
    /// The bait was a real address whose key ABA holds.
    pub keyed: bool,
}

/// What a program caught by the miner trap asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mine {
    /// The pool name it wanted ("" if it can't be told).
    pub pool: String,
    /// It said so (in TLS); otherwise Pool is the name looked up just before.
    pub pool_sure: bool,
    pub port: i32,
    pub tls: bool,
    /// The login it sent ("login", "mining.authorize", ...).
    pub method: String,
    /// The wallet it mines for.
    pub wallet: String,
    pub pass: String,
    /// The miner's own name and version.
    pub agent: String,
    pub algo: Vec<String>,
}

/// One program touching one bait.
#[derive(Debug, Clone, Default)]
pub struct Access {
    /// When it happened (`None` is Go's zero time).
    pub time: Option<DateTime<Local>>,
    pub op: Op,
    /// The bait file.
    pub path: String,
    /// Set when the program reached it under another name (a hard link to the
    /// bait): the name it actually used.
    pub alias: String,

    pub pid: u32,
    /// The program's executable as the watcher reported it ("" if it didn't).
    /// While the process is alive the engine asks the operating system which
    /// file is really running, and goes by that.
    pub image: String,
    /// The account it ran as, for display.
    pub user: String,
    /// The same account as a SID: once the process is gone, that's what tells
    /// a person's program from a service.
    pub user_id: String,

    /// Processes the operating system ran to do this program's work for it.
    /// They're frozen with the program when it's frozen as a stealer, and
    /// left alone otherwise.
    pub helpers: Vec<u32>,

    /// `Op::Swap` only.
    pub swap: Option<Swap>,
    /// `Op::Mine` only.
    pub mine: Option<Mine>,
}
