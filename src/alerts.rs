//! Package alerts defines detections and stores them as JSON files in the data dir.
//!
//! The files are read by `aba-app.exe` and by the `report` command: field
//! names, order and `omitempty` follow the Go structs exactly.

use std::fmt::Display;
use std::io::ErrorKind;

use anyhow::{Context, anyhow};
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

use crate::classify::Verdict;
use crate::config::{ACTION_BLOCK_PROGRAM, ACTION_FREEZE, ACTION_ISOLATE, Action, Tier};
use crate::gojson::{gotime, marshal_indent, null_default};
use crate::origin::Origin;
use crate::procinfo::{Conn, Parent};
use crate::provenance::Provenance;
use crate::{paths, platform, procinfo};

// Kinds of alert.
/// a bait was read
pub const KIND_READ: &str = "read";
/// a bait was deleted or renamed
pub const KIND_DELETE: &str = "delete";
/// a bait was opened to be changed (overwritten), not read
pub const KIND_WRITE: &str = "write";
/// a bait vanished without a delete event
pub const KIND_BAIT_MISSING: &str = "bait-missing";
/// a bait's audit rule was stripped
pub const KIND_AUDIT_REMOVED: &str = "audit-removed";
/// file auditing was switched off system-wide
pub const KIND_AUDIT_DISABLED: &str = "audit-disabled";
/// the real app got installed; decoy removed
pub const KIND_DECOY_RETIRED: &str = "decoy-retired";
/// something tried to switch part of ABA off
pub const KIND_TAMPER: &str = "tamper";
pub const KIND_TEST: &str = "test";
/// a program swapped the wallet address ABA put on the clipboard
pub const KIND_CLIPPER: &str = "clipper";
/// a program logged in to mine at the miner trap's fake pool
pub const KIND_MINER: &str = "miner";

/// StatusNoted is the status of an alert ABA noted quietly: a read by a program
/// that looks legitimate, about which nothing was done. It's in the history,
/// but no popup or phone alert went out and nothing waits for an answer.
/// ("open" waits for one; "resolved" got one.)
pub const STATUS_NOTED: &str = "noted";

fn is_false(b: &bool) -> bool {
    !*b
}
fn is_zero_i64(n: &i64) -> bool {
    *n == 0
}
fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}

/// Mine is a caught miner's login: what the popup and phone alert show.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Mine {
    #[serde(rename = "pool", skip_serializing_if = "String::is_empty")]
    pub pool: String,
    #[serde(rename = "wallet", skip_serializing_if = "String::is_empty")]
    pub wallet: String,
    #[serde(rename = "agent", skip_serializing_if = "String::is_empty")]
    pub agent: String,
}

impl Mine {
    /// Lines are the miner's details, one fact per line. (Go's nil receiver:
    /// `mine.as_ref().map(Mine::lines).unwrap_or_default()`.)
    pub fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.wallet.is_empty() {
            out.push(format!("Wallet it mines for: {}", self.wallet));
        }
        if !self.agent.is_empty() {
            out.push(format!("Miner: {}", self.agent));
        }
        out
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BaitHit {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "path")]
    pub path: String,
    /// read | delete | write | swap | mine
    #[serde(rename = "access")]
    pub access: String,
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Process {
    #[serde(rename = "pid")]
    pub pid: u32,
    #[serde(rename = "image")]
    pub image: String,
    #[serde(rename = "commandLine", skip_serializing_if = "String::is_empty")]
    pub command_line: String,
    /// the folder it ran in, where the system shows that
    #[serde(rename = "dir", skip_serializing_if = "String::is_empty")]
    pub dir: String,
    #[serde(rename = "user", skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(rename = "sha256", skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(rename = "signature")]
    pub signature: Provenance,
    /// too big to hash
    #[serde(rename = "tooBig", skip_serializing_if = "is_false")]
    pub too_big: bool,
    #[serde(
        rename = "parents",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub parents: Vec<Parent>,
    #[serde(
        rename = "connections",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub connections: Vec<Conn>,
    #[serde(
        rename = "treePids",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub tree_pids: Vec<u32>,
    #[serde(rename = "exited", skip_serializing_if = "is_false")]
    pub exited: bool,
    /// Origin is where it was downloaded from, as the browser marked the file
    /// (or the script it ran, or what started it). The program could have
    /// written that mark itself: it's a lead, not proof.
    #[serde(rename = "origin", skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    /// Hosted is what a host program (rundll32, a script host...) was told
    /// to run: the file or code that really did it.
    #[serde(rename = "hosted", skip_serializing_if = "Option::is_none")]
    pub hosted: Option<Hosted>,
    /// What it had loaded (DLLs), for the report.
    #[serde(
        rename = "modules",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub modules: Vec<Module>,
    #[serde(rename = "modulesMore", skip_serializing_if = "is_zero_i64")]
    pub modules_more: i64,
    #[serde(rename = "modulesIncomplete", skip_serializing_if = "is_false")]
    pub modules_incomplete: bool,
}

/// Hosted is what a host program was told to run (Go: alerts.Hosted).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hosted {
    /// dll, cpl, com, script, file, url, code
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "path", skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(rename = "entry", skip_serializing_if = "String::is_empty")]
    pub entry: String,
    #[serde(rename = "via", skip_serializing_if = "String::is_empty")]
    pub via: String,
    #[serde(rename = "code", skip_serializing_if = "String::is_empty")]
    pub code: String,
    #[serde(rename = "clsid", skip_serializing_if = "String::is_empty")]
    pub clsid: String,
    #[serde(rename = "remote", skip_serializing_if = "is_false")]
    pub remote: bool,
    #[serde(rename = "missing", skip_serializing_if = "is_false")]
    pub missing: bool,
    #[serde(rename = "bait", skip_serializing_if = "String::is_empty")]
    pub bait: String,
    #[serde(rename = "skip", skip_serializing_if = "String::is_empty")]
    pub skip: String,
    #[serde(rename = "linkedBefore", skip_serializing_if = "String::is_empty")]
    pub linked_before: String,
    #[serde(rename = "unchecked", skip_serializing_if = "is_false")]
    pub unchecked: bool,
    #[serde(rename = "sha256", skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(rename = "signature", skip_serializing_if = "Option::is_none")]
    pub signature: Option<Provenance>,
    #[serde(rename = "origin", skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}

/// Module is a DLL the caught program had loaded (Go: alerts.Module).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Module {
    #[serde(rename = "path")]
    pub path: String,
    /// why it wasn't looked at
    #[serde(rename = "skip", skip_serializing_if = "String::is_empty")]
    pub skip: String,
    #[serde(rename = "sha256", skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(rename = "signature")]
    pub signature: Provenance,
}

/// Takedown is how asking to shut down one of the thief's addresses went
/// (Go: alerts.Takedown).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Takedown {
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "value")]
    pub value: String,
    #[serde(rename = "state")]
    pub state: String,
    #[serde(rename = "words")]
    pub words: String,
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
    #[serde(
        rename = "retryAt",
        with = "gotime",
        skip_serializing_if = "Option::is_none"
    )]
    pub retry_at: Option<DateTime<Local>>,
}

/// ClientFix is a chat client ABA found tampered with, and what it did
/// about it (Go: alerts.ClientFix).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientFix {
    #[serde(rename = "client")]
    pub client: String,
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "found")]
    pub found: String,
    #[serde(rename = "mod", skip_serializing_if = "String::is_empty")]
    pub r#mod: String,
    #[serde(
        rename = "loads",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub loads: Vec<String>,
    #[serde(
        rename = "links",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub links: Vec<String>,
    #[serde(
        rename = "changed",
        with = "gotime",
        skip_serializing_if = "Option::is_none"
    )]
    pub changed: Option<DateTime<Local>>,
    #[serde(rename = "restored")]
    pub restored: bool,
    #[serde(rename = "problem", skip_serializing_if = "String::is_empty")]
    pub problem: String,
    #[serde(rename = "evidence", skip_serializing_if = "String::is_empty")]
    pub evidence: String,
    #[serde(rename = "sha256", skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
}

/// SecurityNote names a security product (Go: alerts.SecurityNote).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityNote {
    #[serde(rename = "of")]
    pub of: String,
    #[serde(rename = "noun", skip_serializing_if = "String::is_empty")]
    pub noun: String,
    #[serde(rename = "name", skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(rename = "signer")]
    pub signer: String,
    #[serde(rename = "vendor")]
    pub vendor: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionResult {
    #[serde(rename = "action")]
    pub action: Action,
    #[serde(rename = "ok")]
    pub ok: bool,
    #[serde(rename = "detail", skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Alert {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "tier")]
    pub tier: Tier,
    #[serde(rename = "title")]
    pub title: String,
    #[serde(rename = "summary", skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(rename = "learning", skip_serializing_if = "is_false")]
    pub learning: bool,
    #[serde(rename = "test", skip_serializing_if = "is_false")]
    pub test: bool,
    #[serde(
        rename = "baits",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub baits: Vec<BaitHit>,
    #[serde(rename = "process", skip_serializing_if = "Option::is_none")]
    pub process: Option<Process>,
    #[serde(rename = "verdict")]
    pub verdict: Verdict,
    #[serde(
        rename = "actions",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub actions: Vec<ActionResult>,
    /// event logged -> first response
    #[serde(rename = "latencyMs", skip_serializing_if = "is_zero_i64")]
    pub latency_ms: i64,
    /// event logged -> ABA received it
    #[serde(rename = "deliveryMs", skip_serializing_if = "is_zero_i64")]
    pub delivery_ms: i64,
    /// caught the moment it opened the bait (instant freeze), not via the event log
    #[serde(rename = "instant", skip_serializing_if = "is_false")]
    pub instant: bool,
    /// open | resolved
    #[serde(rename = "status")]
    pub status: String,
    #[serde(rename = "note", skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// Autopsy is what ABA found out about the caught program while it was
    /// frozen: what real things it had opened, what it staged, where it was
    /// sending. Filled in a moment after the alert went out (see package autopsy).
    #[serde(rename = "autopsy", skip_serializing_if = "Option::is_none")]
    pub autopsy: Option<Autopsy>,
    /// Mine is what a program caught by the miner trap asked for.
    #[serde(rename = "mine", skip_serializing_if = "Option::is_none")]
    pub mine: Option<Mine>,
    /// When what it changed was put back (Go's omitzero).
    #[serde(
        rename = "undone",
        with = "gotime",
        skip_serializing_if = "Option::is_none"
    )]
    pub undone: Option<DateTime<Local>>,
    /// The to-do steps you ticked, by step key.
    #[serde(
        rename = "ticks",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub ticks: Vec<String>,
    #[serde(
        rename = "takedowns",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub takedowns: Vec<Takedown>,
}

// The three answers an autopsy gives to "did it take my real data?".
/// it opened real things: here they are, act now
pub const ANSWER_READ: &str = "read";
/// no sign it did, over everything ABA was watching
pub const ANSWER_NO_SIGN: &str = "no-sign";
/// ABA can't tell, and says why
pub const ANSWER_UNKNOWN: &str = "cannot-tell";

// The three answers to "did anything leave this PC before it was frozen?",
// from ABA's network record.
/// the record proves nothing it ran sent anything once it had your data
pub const SENT_NOTHING: &str = "nothing";
/// it (or something it started) connected out after opening your data
pub const SENT_SOME: &str = "sent";
/// ABA can't tell, and says why
pub const SENT_UNKNOWN: &str = "cannot-tell";

/// Autopsy is what ABA found out about a caught program while it was frozen.
/// Everything in it is something ABA saw; where it couldn't see, it says so.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Autopsy {
    #[serde(rename = "started", with = "gotime")]
    pub started: Option<DateTime<Local>>,
    // Go's omitempty never drops a time.Time.
    #[serde(rename = "finished", with = "gotime")]
    pub finished: Option<DateTime<Local>>,

    #[serde(rename = "answer")]
    pub answer: String,
    #[serde(rename = "headline")]
    pub headline: String,
    /// a few lines that explain the answer
    #[serde(
        rename = "summary",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub summary: Vec<String>,
    /// what to do about what it read (or may have)
    #[serde(
        rename = "steps",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub steps: Vec<String>,
    /// why ABA can't tell, when it can't
    #[serde(
        rename = "unsure",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub unsure: Vec<String>,
    /// things that point to a theft without proving it
    #[serde(
        rename = "leads",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub leads: Vec<String>,
    /// Sent answers whether anything left this PC before the freeze (one of
    /// the SENT_* constants; "" when it wasn't looked at), sent_why why ABA
    /// can't tell when it can't, and sends what the network record saw it
    /// send.
    #[serde(rename = "sent", skip_serializing_if = "String::is_empty")]
    pub sent: String,
    #[serde(
        rename = "sentWhy",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub sent_why: Vec<String>,
    #[serde(
        rename = "sends",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub sends: Vec<NetSend>,

    /// when the first of its processes started
    #[serde(rename = "processStart", with = "gotime")]
    pub process_start: Option<DateTime<Local>>,
    #[serde(rename = "baitAt", with = "gotime")]
    pub bait_at: Option<DateTime<Local>>,
    #[serde(
        rename = "reads",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub reads: Vec<StoreRead>,
    #[serde(
        rename = "watched",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub watched: Vec<StoreWatch>,
    #[serde(
        rename = "openFiles",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub open_files: Vec<FileSeen>,
    #[serde(
        rename = "staged",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub staged: Vec<Staged>,
    /// the folders looked through for staged files
    #[serde(
        rename = "stagedWhere",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub staged_where: Vec<String>,
    /// Unpacked are folders of the program's own code that appeared while it
    /// ran (a self-unpacking program's libraries): counted, not listed.
    #[serde(
        rename = "unpacked",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub unpacked: Vec<Unpacked>,
    /// Left is what it left behind that will start it again (a copy of itself
    /// in a startup folder…), in words.
    #[serde(
        rename = "left",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub left: Vec<String>,
    #[serde(
        rename = "addresses",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub addresses: Vec<Address>,

    /// bytes of its memory looked through
    #[serde(rename = "memoryScanned", skip_serializing_if = "is_zero_i64")]
    pub memory_scanned: i64,
    #[serde(rename = "attackerWallet", skip_serializing_if = "String::is_empty")]
    pub attacker_wallet: String,
    /// what the wallet is ("" means a clipper's swapped-in one)
    #[serde(rename = "walletNote", skip_serializing_if = "String::is_empty")]
    pub wallet_note: String,
    /// the folder the evidence was saved to
    #[serde(rename = "evidence", skip_serializing_if = "String::is_empty")]
    pub evidence: String,
    /// the evidence includes a copy of its memory
    #[serde(rename = "memoryImage", skip_serializing_if = "is_false")]
    pub memory_image: bool,
    /// what couldn't be looked at, and why
    #[serde(
        rename = "notes",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub notes: Vec<String>,
    #[serde(
        rename = "clients",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub clients: Vec<ClientFix>,
}

/// StoreRead is a real store's file the program opened, for certain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoreRead {
    #[serde(rename = "store")]
    pub store: String,
    /// "your Chrome"
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "at", with = "gotime")]
    pub at: Option<DateTime<Local>>,
    #[serde(rename = "count", skip_serializing_if = "is_zero_i64")]
    pub count: i64,
    #[serde(rename = "pid", skip_serializing_if = "is_zero_u32")]
    pub pid: u32,
    #[serde(rename = "image", skip_serializing_if = "String::is_empty")]
    pub image: String,
    /// how ABA knows: "the flight recorder saw it open it", "it has it open"
    #[serde(rename = "how")]
    pub how: String,
}

/// NetSend is what one of the program's processes sent to one address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetSend {
    #[serde(rename = "pid")]
    pub pid: u32,
    #[serde(rename = "image", skip_serializing_if = "String::is_empty")]
    pub image: String,
    /// "started by pid 812": a program it started
    #[serde(rename = "via", skip_serializing_if = "String::is_empty")]
    pub via: String,
    /// address:port; "" for more addresses than ABA keeps apart
    #[serde(rename = "to")]
    pub to: String,
    #[serde(rename = "name", skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// on the local network
    #[serde(rename = "lan", skip_serializing_if = "is_false")]
    pub lan: bool,
    #[serde(rename = "udp", skip_serializing_if = "is_false")]
    pub udp: bool,
    #[serde(rename = "first", with = "gotime")]
    pub first: Option<DateTime<Local>>,
    #[serde(rename = "last", with = "gotime")]
    pub last: Option<DateTime<Local>>,
    #[serde(rename = "bytes")]
    pub bytes: i64,
    #[serde(rename = "conns", skip_serializing_if = "is_zero_i64")]
    pub conns: i64,
    /// After: some of it was sent after it opened your data (or, when ABA
    /// doesn't know when that was, while it ran), roughly bytes_after bytes.
    #[serde(rename = "after")]
    pub after: bool,
    #[serde(rename = "bytesAfter", skip_serializing_if = "is_zero_i64")]
    pub bytes_after: i64,
}

/// StoreWatch is how well one real store was watched while the program ran.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoreWatch {
    #[serde(rename = "store")]
    pub store: String,
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "kind", skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(rename = "watched")]
    pub watched: bool,
    #[serde(rename = "absent", skip_serializing_if = "is_false")]
    pub absent: bool,
    #[serde(rename = "since", with = "gotime")]
    pub since: Option<DateTime<Local>>,
    #[serde(rename = "why", skip_serializing_if = "String::is_empty")]
    pub why: String,
}

/// FileSeen is a file the program has open.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileSeen {
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "pid")]
    pub pid: u32,
    /// "a bait", "your real Chrome's file"
    #[serde(rename = "what", skip_serializing_if = "String::is_empty")]
    pub what: String,
}

/// Staged is a file that appeared while the program ran, where stealers put
/// what they collect.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Staged {
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "size")]
    pub size: i64,
    #[serde(rename = "appeared", with = "gotime")]
    pub appeared: Option<DateTime<Local>>,
    /// the program has it open: certainly its
    #[serde(rename = "heldOpen", skip_serializing_if = "is_false")]
    pub held_open: bool,
    #[serde(rename = "what", skip_serializing_if = "String::is_empty")]
    pub what: String,
    /// zip, tar…
    #[serde(rename = "archive", skip_serializing_if = "String::is_empty")]
    pub archive: String,
    #[serde(
        rename = "entries",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub entries: Vec<ArchiveEntry>,
    /// entries not listed
    #[serde(rename = "more", skip_serializing_if = "is_zero_i64")]
    pub more: i64,
    /// its copy in the evidence folder
    #[serde(rename = "saved", skip_serializing_if = "String::is_empty")]
    pub saved: String,
}

/// Unpacked is a folder of a program's own code that appeared while it ran.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Unpacked {
    #[serde(rename = "dir")]
    pub dir: String,
    #[serde(rename = "files")]
    pub files: i64,
    #[serde(rename = "size")]
    pub size: i64,
}

/// ArchiveEntry is one file inside a staged archive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArchiveEntry {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "size")]
    pub size: i64,
    #[serde(rename = "what", skip_serializing_if = "String::is_empty")]
    pub what: String,
}

/// Address is somewhere the program may have been sending to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Address {
    /// telegram-bot, discord-webhook, url, connection
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "value")]
    pub value: String,
    /// memory, file, memory+file, connection
    #[serde(rename = "where")]
    pub r#where: String,
}

/// NewID returns a sortable, unique alert ID.
pub fn new_id(t: DateTime<Local>) -> String {
    use windows::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut b = [0u8; 2];
    // SAFETY: b is a valid writable buffer; no algorithm handle with the
    // system-preferred RNG flag. Go ignores rand.Read's error too.
    let _ = unsafe { BCryptGenRandom(None, &mut b, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    format!("{}-{:02x}{:02x}", t.format("%Y%m%d-%H%M%S"), b[0], b[1])
}

impl Takedown {
    /// Done: the address can't be used any more (Go: alerts.Takedown.Done).
    pub fn done(&self) -> bool {
        self.state == "deleted" || self.state == "already-gone"
    }
}

impl Alert {
    /// TakedownOf is how the takedown of x went, if one was tried.
    pub fn takedown_of(&self, x: &Address) -> Option<&Takedown> {
        self.takedowns
            .iter()
            .find(|t| t.kind == x.kind && t.value == x.value)
    }

    /// SetTakedown records t, over an earlier try at the same address.
    pub fn set_takedown(&mut self, t: Takedown) {
        match self
            .takedowns
            .iter_mut()
            .find(|x| x.kind == t.kind && x.value == t.value)
        {
            Some(x) => *x = t,
            None => self.takedowns.push(t),
        }
    }

    pub fn did(&self, act: &Action) -> bool {
        self.actions.iter().any(|r| &r.action == act && r.ok)
    }

    /// `err` is Go's `error`: `None` for success. An anyhow error is written
    /// with its whole chain (`{:#}`), like Go's wrapped `Error()`.
    pub fn add_action(&mut self, act: Action, err: Option<&dyn Display>, detail: &str) {
        let mut r = ActionResult {
            action: act,
            ok: err.is_none(),
            detail: detail.to_string(),
            time: Some(Local::now()),
        };
        if let Some(e) = err {
            r.detail = format!("{detail} {e:#}").trim().to_string();
        }
        self.actions.push(r);
    }

    /// ExeName is the reader's file name, or a placeholder. An alert without a
    /// process is one ABA raises itself (a decoy retired, a bait put back).
    pub fn exe_name(&self) -> String {
        let Some(p) = &self.process else {
            return "ABA".to_string();
        };
        if p.image.is_empty() {
            if p.pid == 4 {
                return "System (kernel / network share)".to_string();
            }
            return "unknown process".to_string();
        }
        procinfo::base_name(&p.image)
    }
}

/// BrowserName is what people call the browser whose executable is image
/// ("Chrome" for chrome.exe), or else the executable's name. image may be a
/// Windows path on any system (an alert shown elsewhere, a test), so both
/// separators count: no browser's file name has either.
pub fn browser_name(image: &str) -> String {
    let base = image.rsplit(['\\', '/']).next().unwrap_or(image);
    let lower = base.to_lowercase();
    match lower.strip_suffix(".exe").unwrap_or(&lower) {
        "chrome" | "google-chrome" | "google chrome" => "Chrome",
        "msedge" | "microsoft-edge" | "microsoft edge" => "Edge",
        "brave" | "brave-browser" | "brave browser" => "Brave",
        "firefox" | "firefox-bin" | "firefox-esr" => "Firefox",
        _ => base,
    }
    .to_string()
}

fn file(dir: &str, id: &str) -> String {
    paths::join(&[dir, &format!("{id}.json")])
}

/// SaveFromService is how the service saves an alert, every time, including
/// again later (an autopsy finished, more of what the program did): it keeps
/// what was written to the alert's file meanwhile by you, through the CLI
/// (`aba resume`, `kill`, `release`, `trust`, a popup's answer). See Merge.
pub fn save_from_service(a: &Alert) -> anyhow::Result<()> {
    save_from_service_in(&paths::alerts_dir(), a)
}

fn save_from_service_in(dir: &str, a: &Alert) -> anyhow::Result<()> {
    if let Ok(b) = std::fs::read(file(dir, &a.id))
        && let Ok(disk) = serde_json::from_slice::<Alert>(&b)
    {
        return save_in(dir, &merge(Some(&disk), a));
    }
    save_in(dir, a)
}

/// Merge is the service's copy of an alert (svc) saved over the one on disk:
/// the service's copy, plus what the CLI wrote to the file meanwhile. The
/// service adds to an alert (what it found, did and saw), the CLI resolves it.
/// So:
///   - a resolution on disk (status "resolved" and its note) stays;
///   - the actions are both lists together (the CLI adds "killed by you");
///   - the bait hits are both lists together;
///   - the steps ticked off and the takedowns are the disk's: only the CLI
///     writes them;
///   - an autopsy only on disk stays, and the evidence folder the CLI saved
///     (see respond.Preserve) is kept in the service's autopsy;
///
/// and everything else is the service's.
pub fn merge(disk: Option<&Alert>, svc: &Alert) -> Alert {
    let Some(disk) = disk else {
        return svc.clone();
    };
    let mut out = svc.clone();
    if disk.status == "resolved" && out.status != "resolved" {
        out.status = disk.status.clone();
        out.note = disk.note.clone();
    }
    for d in &disk.actions {
        let seen = svc.actions.iter().any(|s| {
            s.action == d.action && s.ok == d.ok && s.detail == d.detail && s.time == d.time
        });
        if !seen {
            out.actions.push(d.clone());
        }
    }
    for d in &disk.baits {
        let seen = svc
            .baits
            .iter()
            .any(|s| equal_fold(&s.path, &d.path) && s.access == d.access);
        if !seen {
            out.baits.push(d.clone());
        }
    }
    out.ticks = disk.ticks.clone();
    out.takedowns = disk.takedowns.clone();
    match (&mut out.autopsy, &disk.autopsy) {
        (None, _) => out.autopsy = disk.autopsy.clone(),
        (Some(ap), Some(da)) if ap.evidence.is_empty() && !da.evidence.is_empty() => {
            ap.evidence = da.evidence.clone();
            ap.memory_image = da.memory_image;
        }
        _ => {}
    }
    out
}

/// Go's `strings.EqualFold`.
// shortcut: full lowercasing, not Unicode simple folding; differs only for
// rare characters (Kelvin sign, final sigma) that bait paths never hold.
fn equal_fold(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Save writes the alert (admin only).
pub fn save(a: &Alert) -> anyhow::Result<()> {
    save_in(&paths::alerts_dir(), a)
}

fn save_in(dir: &str, a: &Alert) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    let b = marshal_indent(a)?;
    let f = file(dir, &a.id);
    let tmp = format!("{f}.tmp");
    std::fs::write(&tmp, b)?;
    std::fs::rename(&tmp, &f)?;
    Ok(())
}

/// Load reads an alert by full ID or unique prefix/suffix.
pub fn load(id: &str) -> anyhow::Result<Alert> {
    load_in(&paths::alerts_dir(), id)
}

fn load_in(dir: &str, id: &str) -> anyhow::Result<Alert> {
    let b = match std::fs::read(file(dir, id)) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let all = ids(dir).unwrap_or_default();
            let matches: Vec<&String> = all
                .iter()
                .filter(|x| x.starts_with(id) || x.ends_with(id))
                .collect();
            match matches.as_slice() {
                [] => return Err(anyhow!("no alert {id:?}")),
                [one] => std::fs::read(file(dir, one))?,
                _ => {
                    return Err(anyhow!(
                        "{id:?} matches {} alerts; be more specific",
                        matches.len()
                    ));
                }
            }
        }
        r => r?,
    };
    serde_json::from_slice(&b).with_context(|| format!("alert {id}"))
}

fn ids(dir: &str) -> anyhow::Result<Vec<String>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut out: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            e.file_name()
                .to_str()
                .and_then(|n| n.strip_suffix(".json"))
                .map(str::to_string)
        })
        .collect();
    out.sort_by(|a, b| b.cmp(a));
    Ok(out)
}

/// List returns up to limit alerts, newest first (limit <= 0: all).
pub fn list(limit: i64) -> anyhow::Result<Vec<Alert>> {
    list_in(&paths::alerts_dir(), limit)
}

fn list_in(dir: &str, limit: i64) -> anyhow::Result<Vec<Alert>> {
    let mut out = Vec::new();
    for id in ids(dir)? {
        if limit > 0 && out.len() as i64 >= limit {
            break;
        }
        if let Ok(a) = load_in(dir, &id) {
            out.push(a);
        }
    }
    Ok(out)
}

/// Counts returns how many alerts there are, and how many of the latest 100
/// are still open.
pub fn counts() -> (usize, usize) {
    counts_in(&paths::alerts_dir())
}

fn counts_in(dir: &str) -> (usize, usize) {
    let all = ids(dir).unwrap_or_default();
    let open = all
        .iter()
        .take(100)
        .filter(|id| load_in(dir, id).is_ok_and(|a| a.status == "open"))
        .count();
    (all.len(), open)
}

/// Update loads, modifies and saves an alert.
pub fn update(id: &str, f: impl FnOnce(&mut Alert)) -> anyhow::Result<Alert> {
    update_in(&paths::alerts_dir(), id, f)
}

fn update_in(dir: &str, id: &str, f: impl FnOnce(&mut Alert)) -> anyhow::Result<Alert> {
    let mut a = load_in(dir, id)?;
    f(&mut a);
    save_in(dir, &a)?;
    Ok(a)
}

/// Checklist is what to do after a critical detection.
pub fn checklist(a: &Alert) -> Vec<String> {
    let pc = platform::PC;
    let mut steps: Vec<String> = if a.kind == KIND_MINER {
        // A miner costs you electricity and speed, not data; but what
        // brought it often brought a stealer too, and it comes back by
        // itself if what starts it stays.
        vec![
            "If you didn't start a miner yourself: kill it (Yes in the alert, or `aba kill` with the alert's number).".into(),
            "Miners come back by themselves. Look in Task Scheduler and in Settings > Apps > Startup for anything you don't recognise, and in the alert for where the program came from.".into(),
            "What brings a miner (a cracked game, a cheat, a \"free\" tool) often brings a stealer too. From another device, change your important passwords, email first.".into(),
            "You can report the wallet in the alert to the mining pool it wanted: pools block wallets that malware mines for.".into(),
            platform::CLEANUP_STEP.into(),
        ]
    } else if a.kind == KIND_CLIPPER {
        // A clipper changes what you paste; it doesn't need to read files.
        // What it costs you is a payment sent to the wrong wallet.
        vec![
            format!("Don't send crypto from this {pc} until it's cleaned. Anywhere you must paste an address, compare every character with the real one on another device."),
            "From another device, check your recent crypto transfers. One sent to an address you don't recognise went to the attacker: contact the exchange's or wallet's support right away.".into(),
            "Clippers often come with a stealer. From another device (your phone), change your passwords, email first, and move crypto to a NEW wallet created on a clean device.".into(),
            platform::CLEANUP_STEP.into(),
        ]
    } else {
        vec![
            format!("Keep this {pc} offline. Don't log in to anything from it until it's cleaned."),
            format!("From another device (your phone), change your passwords: email first (it resets everything else), then banking, then anything saved in this {pc}'s browsers."),
            "Log out everywhere: stolen browser cookies keep sessions alive after a password change. Use 'Sign out of all devices' for Google, Microsoft, Discord, Steam, Telegram (Settings > Devices > Terminate all), social media.".into(),
            format!("Crypto: move funds to a NEW wallet created on a clean device. Treat every seed phrase this {pc} has ever seen as burned."),
            "Turn on 2FA with an authenticator app (not SMS) for important accounts.".into(),
            platform::CLEANUP_STEP.into(),
        ]
    };
    if let Some(p) = &a.process
        && !p.sha256.is_empty()
    {
        steps.push(format!(
            "Look the file up on VirusTotal from another device: https://www.virustotal.com/gui/file/{}",
            p.sha256
        ));
    }
    steps
}

/// ShortID is the last part of an alert's ID: what commands about it are
/// typed with (Load finds the alert from it).
pub fn short_id(id: &str) -> &str {
    match id.rfind('-') {
        Some(i) if i > 0 => &id[i + 1..],
        _ => id,
    }
}

/// NextSteps are the commands that answer an alert that's still open, each
/// with what it does, in the order they're offered: the same list the
/// terminal (`aba alerts show`) and the full report page show. None for an
/// alert that's answered, a test, or one that isn't about a program reading.
pub fn next_steps(a: &Alert) -> Vec<[String; 2]> {
    if a.status == "resolved" || a.process.is_none() || a.test || a.kind != KIND_READ {
        return Vec::new();
    }
    let id = short_id(&a.id);
    let held = a.did(&ACTION_FREEZE) || a.did(&ACTION_BLOCK_PROGRAM);
    let row = |c: String, w: String| [c, w];
    let mut rows = Vec::new();
    if a.verdict.keep_running {
        // The browser you're using: nothing to kill, and it's never
        // trusted for a fake profile.
        if a.did(&ACTION_BLOCK_PROGRAM) {
            rows.push(row(
                format!("aba resume {id}"),
                format!(
                    "give {} its internet back (nothing gets trusted)",
                    browser_name(&a.exe_name())
                ),
            ));
        }
    } else if a.verdict.host {
        if held {
            rows.push(row(
                format!("aba kill {id}"),
                "end that browser and what started it".into(),
            ));
            rows.push(row(
                format!("aba resume {id}"),
                "not sure: let them run again, without trusting them".into(),
            ));
        }
    } else {
        if held {
            rows.push(row(
                format!("aba kill {id}"),
                "it's malware: end it (it stays cut off)".into(),
            ));
        }
        rows.push(row(
            format!("aba trust {id}"),
            "it's yours: undo everything and stop alerting about it".into(),
        ));
        if held {
            rows.push(row(
                format!("aba resume {id}"),
                "not sure: let it run again, without trusting it".into(),
            ));
        }
    }
    if a.did(&ACTION_ISOLATE) {
        rows.push(row(
            "aba release".into(),
            format!("reconnect the {} when it's safe", platform::PC),
        ));
    }
    rows
}

#[cfg(test)]
mod tests;
