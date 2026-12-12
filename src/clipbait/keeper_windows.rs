//! The clipboard keeper: saving and putting back the person's clipboard from
//! a program running as them (`aba clipboard-keeper save|restore`, started by
//! the Guard through `as_user`) (Go: `keeper_windows.go`).
//!
//! Why: the Guard runs as SYSTEM, and as SYSTEM, Windows hands it only the
//! plain text of what most programs copy. The rest (a browser's or an
//! editor's HTML, the new Notepad's OLE formats) comes back as "Element not
//! found", though it's there and the person's own programs read it fine. The
//! Guard won't put a bait over what it couldn't put back, so without the
//! keeper it would skip nearly every real copy.
//!
//! The keeper only ever handles the person's own clipboard, and anything else
//! running as them could read or change that anyway: tampering with it can't
//! fake a catch, or hide a clipper, which is all the Guard's (and SYSTEM's) job.

use std::io::{Read, Write};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use windows::Win32::System::Threading::TerminateProcess;
use windows::Win32::UI::WindowsAndMessaging::{MsgWaitForMultipleObjects, QS_ALLINPUT};

use super::guard_windows::{
    ClipFormat, MAX_SAVED_BYTES, Skipped, State, destroy_window, make_window, pump, read_clipboard,
    write_clipboard,
};
use crate::gojson;

const KEEPER_TIMEOUT: Duration = Duration::from_secs(10);

fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// What goes between the Guard and the keeper, one JSON object each way.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct KeeperMsg {
    /// save: the clipboard's sequence number when read
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(super) seq: u32,
    /// save: what was read; restore: what to put back
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "gojson::null_default"
    )]
    pub(super) formats: Vec<KeeperFormat>,
    /// restore: what may be replaced
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "gojson::null_default"
    )]
    pub(super) baits: Vec<String>,
    /// save: why it can't be put back exactly (see Skipped)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) skip: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(super) done: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) error: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct KeeperFormat {
    pub(super) id: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) name: String,
    #[serde(with = "bytes")]
    pub(super) data: Vec<u8>,
}

/// Go's `[]byte` in JSON: base64, and `null` for a nil (here: empty) slice.
mod bytes {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        if b.is_empty() {
            return s.serialize_none();
        }
        s.serialize_str(&STANDARD.encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        match Option::<String>::deserialize(d)? {
            None => Ok(Vec::new()),
            Some(s) => STANDARD.decode(s).map_err(serde::de::Error::custom),
        }
    }
}

impl From<&ClipFormat> for KeeperFormat {
    fn from(f: &ClipFormat) -> Self {
        KeeperFormat {
            id: f.id,
            name: f.name.clone(),
            data: f.data.clone(),
        }
    }
}

impl From<KeeperFormat> for ClipFormat {
    fn from(f: KeeperFormat) -> Self {
        ClipFormat {
            id: f.id,
            name: f.name,
            data: f.data,
        }
    }
}

/// `aba clipboard-keeper <op>`: op "save" writes what's on the clipboard to
/// out; "restore" reads what to put back from input, and does.
pub fn run_keeper(op: &str, input: impl Read, mut out: impl Write) -> anyhow::Result<()> {
    // Its own window: putting things on the clipboard takes one.
    let hwnd = make_window();
    if hwnd.is_invalid() {
        anyhow::bail!("clipbait: could not create a window");
    }
    let mut m = KeeperMsg::default();
    match op {
        "save" => match read_clipboard(hwnd) {
            Ok((saved, at)) => {
                m.seq = at;
                m.done = true;
                m.formats = saved.iter().map(KeeperFormat::from).collect();
            }
            Err(e) => match e.downcast_ref::<Skipped>() {
                Some(skipped) => m.skip = skipped.0.clone(),
                None => m.error = format!("{e:#}"),
            },
        },
        "restore" => {
            let limited = input.take(4 * MAX_SAVED_BYTES as u64);
            match serde_json::Deserializer::from_reader(limited)
                .into_iter::<KeeperMsg>()
                .next()
            {
                Some(Ok(req)) => {
                    let saved: Vec<ClipFormat> =
                        req.formats.into_iter().map(ClipFormat::from).collect();
                    let baits = req.baits;
                    if write_clipboard(hwnd, &saved, |s| baits.iter().any(|b| b == s)) {
                        m.done = true;
                    } else {
                        m.error = "couldn't open the clipboard".into();
                    }
                }
                Some(Err(e)) => m.error = format!("reading what to put back: {e}"),
                None => m.error = "reading what to put back: EOF".into(),
            }
        }
        _ => {
            destroy_window(hwnd);
            anyhow::bail!("clipbait: no such keeper job {op:?}");
        }
    }
    destroy_window(hwnd);
    let mut line = gojson::marshal(&m)?;
    line.push('\n');
    out.write_all(line.as_bytes())?;
    Ok(())
}

impl State {
    pub(super) fn keeper_save(&mut self) -> anyhow::Result<(Vec<ClipFormat>, u32)> {
        let m = self.run_keeper("save", Vec::new())?;
        if !m.skip.is_empty() {
            return Err(Skipped(m.skip).into());
        }
        Ok((m.formats.into_iter().map(ClipFormat::from).collect(), m.seq))
    }

    pub(super) fn keeper_restore(&mut self) -> anyhow::Result<()> {
        let req = KeeperMsg {
            baits: self.baits.clone(),
            formats: self.saved.iter().map(KeeperFormat::from).collect(),
            ..Default::default()
        };
        let input = gojson::marshal(&req)?.into_bytes();
        self.run_keeper("restore", input)?;
        Ok(())
    }

    /// Starts the keeper as the person, hands it input, and returns its
    /// answer. It keeps answering the Guard's window meanwhile: putting the
    /// clipboard back empties a clipboard the Guard owns, and Windows tells
    /// the Guard's window before that can go on.
    fn run_keeper(&mut self, op: &str, input: Vec<u8>) -> anyhow::Result<KeeperMsg> {
        let as_user = self
            .cfg
            .as_user
            .clone()
            .context("clipbait: no way to start the keeper")?;
        let mut h = as_user(&["clipboard-keeper", op]).context("starting the keeper")?;
        let out = match h.out.try_clone() {
            Ok(out) => out,
            Err(e) => {
                h.stop();
                return Err(e.into());
            }
        };
        let (tx, got) = mpsc::channel();
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let r = out.take(4 * MAX_SAVED_BYTES as u64).read_to_end(&mut b);
            let _ = tx.send(r.map(|_| b));
        });
        let stdin = h.r#in.take();
        std::thread::spawn(move || {
            if let Some(mut w) = stdin
                && !input.is_empty()
            {
                let _ = w.write_all(&input);
            } // dropped: the keeper's input is closed
        });
        let deadline = Instant::now() + KEEPER_TIMEOUT;
        let r = loop {
            match got.try_recv() {
                Ok(Err(e)) => break Err(e.into()),
                Ok(Ok(b)) => break parse_answer(&b),
                Err(_) => {}
            }
            if Instant::now() > deadline {
                // SAFETY: the helper's own process handle.
                let _ = unsafe { TerminateProcess(h.process(), 1) };
                break Err(anyhow::anyhow!("the keeper didn't answer in time"));
            }
            // SAFETY: no handles; waits for input to this thread's windows.
            unsafe { MsgWaitForMultipleObjects(None, false, 10, QS_ALLINPUT) };
            pump();
        };
        h.stop();
        r
    }
}

fn parse_answer(b: &[u8]) -> anyhow::Result<KeeperMsg> {
    let m: KeeperMsg = match serde_json::from_slice(b) {
        Ok(m) => m,
        Err(_) => {
            let mut s = String::from_utf8_lossy(b).into_owned();
            if s.len() > 200 {
                let mut cut = 200;
                while !s.is_char_boundary(cut) {
                    cut -= 1;
                }
                s.truncate(cut);
                s.push('…');
            }
            anyhow::bail!("the keeper said {s:?}");
        }
    };
    if !m.error.is_empty() {
        anyhow::bail!("{}", m.error);
    }
    Ok(m)
}
