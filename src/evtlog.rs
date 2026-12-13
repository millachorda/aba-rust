//! Subscribes to Windows event log channels (pull model) with bookmarks so no
//! event is missed across service restarts, and parses the Security 4663
//! "object access" events that bait reads produce.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Mutex;

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Local};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_EVT_QUERY_RESULT_INVALID_POSITION, ERROR_EVT_QUERY_RESULT_STALE,
    ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, HANDLE, WAIT_OBJECT_0,
    WIN32_ERROR,
};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtCreateBookmark, EvtNext, EvtRender, EvtRenderBookmark,
    EvtRenderEventXml, EvtSubscribe, EvtSubscribeStartAfterBookmark, EvtSubscribeToFutureEvents,
    EvtUpdateBookmark,
};
use windows::Win32::System::Threading::{
    CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects,
};
use windows::core::{HSTRING, PCWSTR};

use crate::detect::{Access, Op};
use crate::winsec;

fn is(e: &windows::core::Error, code: WIN32_ERROR) -> bool {
    e.code() == code.to_hresult()
}

fn evt_close(h: EVT_HANDLE) {
    if !h.is_invalid() {
        unsafe { EvtClose(h).ok() };
    }
}

/// Streams raw event XML from a channel.
pub struct Subscription {
    sub: EVT_HANDLE,
    signal: HANDLE,
    /// Set by `cancel`: Go's `ctx` for `Run`.
    stop: HANDLE,
    bookmark: EVT_HANDLE,

    /// Rendered after each batch, so readers never touch the handle concurrently.
    last_bm: Mutex<String>,
}

// The handles are plain kernel/wevtapi handles, usable from any thread; `run`
// is the only one that touches `sub` and `bookmark`.
unsafe impl Send for Subscription {}
unsafe impl Sync for Subscription {}

/// Starts a subscription. If `bookmark_xml` is non-empty, delivery resumes
/// right after it (events that happened while we were stopped are replayed);
/// otherwise only future events are delivered.
pub fn subscribe(channel: &str, query: &str, bookmark_xml: &str) -> Result<Subscription> {
    let signal = unsafe { CreateEventW(None, true, true, PCWSTR::null())? };
    let mut s = Subscription {
        sub: EVT_HANDLE::default(),
        signal,
        stop: HANDLE::default(),
        bookmark: EVT_HANDLE::default(),
        last_bm: Mutex::new(bookmark_xml.to_string()),
    };
    s.stop = unsafe { CreateEventW(None, true, false, PCWSTR::null())? };
    let mut resume = !bookmark_xml.is_empty();
    let bm_text = HSTRING::from(bookmark_xml);
    let bm_arg = if resume {
        PCWSTR(bm_text.as_ptr())
    } else {
        PCWSTR::null()
    };
    let bm = match unsafe { EvtCreateBookmark(bm_arg) } {
        Err(_) if resume => {
            // Corrupt bookmark: start fresh rather than fail.
            resume = false;
            s.last_bm
                .get_mut()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            unsafe { EvtCreateBookmark(PCWSTR::null()) }
        }
        r => r,
    };
    s.bookmark = bm.context("EvtCreateBookmark")?;

    let ch = HSTRING::from(channel);
    let q = HSTRING::from(query);
    let sub = |bm: Option<EVT_HANDLE>, flags: u32| unsafe {
        EvtSubscribe(None, Some(signal), &ch, &q, bm, None, None, flags)
    };
    let mut h = if resume {
        sub(Some(s.bookmark), EvtSubscribeStartAfterBookmark.0)
    } else {
        sub(None, EvtSubscribeToFutureEvents.0)
    };
    if h.is_err() && resume {
        // e.g. the log was cleared and the bookmark points nowhere.
        h = sub(None, EvtSubscribeToFutureEvents.0);
    }
    s.sub = h.with_context(|| format!("EvtSubscribe({channel})"))?;
    Ok(s)
}

impl Subscription {
    pub fn close(&mut self) {
        evt_close(self.sub);
        evt_close(self.bookmark);
        for h in [self.signal, self.stop] {
            if !h.is_invalid() {
                unsafe { CloseHandle(h).ok() };
            }
        }
        self.sub = EVT_HANDLE::default();
        self.bookmark = EVT_HANDLE::default();
        self.signal = HANDLE::default();
        self.stop = HANDLE::default();
    }

    /// Makes `run` return (now or as soon as it's called): Go cancels its
    /// `ctx`. It stays cancelled.
    pub fn cancel(&self) {
        unsafe { SetEvent(self.stop).ok() };
    }

    /// Delivers each event's XML to `f` until `cancel`. After `f` returns the
    /// bookmark advances past that event. Returns `Ok` once cancelled (Go
    /// returns `ctx.Err()`).
    pub fn run(&self, mut f: impl FnMut(&str)) -> Result<()> {
        let mut events = [0isize; 64];
        loop {
            let ev = unsafe { WaitForMultipleObjects(&[self.signal, self.stop], false, INFINITE) };
            if ev.0 == WAIT_OBJECT_0.0 + 1 {
                return Ok(());
            }
            if ev != WAIT_OBJECT_0 {
                return Err(windows::core::Error::from_thread().into());
            }
            loop {
                let mut n = 0u32;
                if let Err(e) = unsafe { EvtNext(self.sub, &mut events, 0, 0, &mut n) } {
                    if is(&e, ERROR_NO_MORE_ITEMS) || is(&e, ERROR_TIMEOUT) {
                        break;
                    }
                    if is(&e, ERROR_EVT_QUERY_RESULT_STALE)
                        || is(&e, ERROR_EVT_QUERY_RESULT_INVALID_POSITION)
                    {
                        return Err(
                            anyhow!(e).context("event subscription went stale (log cleared?)")
                        );
                    }
                    return Err(anyhow!(e).context("EvtNext"));
                }
                for &raw in &events[..n as usize] {
                    let h = EVT_HANDLE(raw);
                    if let Ok(x) = render(h, EvtRenderEventXml.0) {
                        f(&x);
                    }
                    unsafe { EvtUpdateBookmark(self.bookmark, h).ok() };
                    evt_close(h);
                }
                if n > 0
                    && let Ok(x) = render(self.bookmark, EvtRenderBookmark.0)
                {
                    *self.last_bm.lock().unwrap_or_else(|e| e.into_inner()) = x;
                }
            }
            unsafe { ResetEvent(self.signal).ok() };
        }
    }

    /// Returns the current position, to persist and pass to `subscribe` later.
    pub fn bookmark_xml(&self) -> String {
        self.last_bm
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.close();
    }
}

fn render(h: EVT_HANDLE, flag: u32) -> Result<String> {
    let mut buf = vec![0u16; 4096];
    loop {
        let (mut used, mut props) = (0u32, 0u32);
        let r = unsafe {
            EvtRender(
                None,
                h,
                flag,
                (buf.len() * 2) as u32,
                Some(buf.as_mut_ptr().cast()),
                &mut used,
                &mut props,
            )
        };
        match r {
            Ok(()) => {
                let s = &buf[..(used / 2) as usize];
                let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
                return Ok(String::from_utf16_lossy(&s[..end]));
            }
            Err(e) if is(&e, ERROR_INSUFFICIENT_BUFFER) && (used / 2) as usize > buf.len() => {
                buf = vec![0; (used / 2) as usize + 1];
            }
            Err(e) => return Err(anyhow!(e).context("EvtRender")),
        }
    }
}

// ---- Event XML parsing ----

/// A parsed event with named EventData fields.
#[derive(Debug, Clone)]
pub struct Event {
    pub id: i64,
    pub record_id: u64,
    pub time: DateTime<Local>,
    pub channel: String,
    pub data: BTreeMap<String, String>,
}

/// Character data of an element, as Go's `xml:",chardata"`.
fn chardata(n: roxmltree::Node) -> String {
    n.children().filter_map(|c| c.text()).collect()
}

/// Go's `encoding/xml` number fields: empty is 0, otherwise it must parse.
fn num<T: FromStr + Default>(s: &str) -> Result<T>
where
    T::Err: std::error::Error + Send + Sync + 'static,
{
    if s.is_empty() {
        return Ok(T::default());
    }
    Ok(s.trim().parse()?)
}

/// Child elements with this local name (Go ignores the namespace).
fn child<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Vec<roxmltree::Node<'a, 'i>> {
    n.children()
        .filter(|c| c.is_element() && c.tag_name().name() == name)
        .collect()
}

pub fn parse(x: &str) -> Result<Event> {
    let doc = roxmltree::Document::parse(x)?;
    let root = doc.root_element();
    let mut e = Event {
        id: 0,
        record_id: 0,
        time: Local::now(),
        channel: String::new(),
        data: BTreeMap::new(),
    };
    let mut time = "";
    // Go's decoder fills the same field again for each repeated element; the
    // last one wins.
    for sys in child(root, "System") {
        for c in sys.children().filter(|c| c.is_element()) {
            match c.tag_name().name() {
                "EventID" => e.id = num(&chardata(c))?,
                "EventRecordID" => e.record_id = num(&chardata(c))?,
                "TimeCreated" => time = c.attribute("SystemTime").unwrap_or(""),
                "Channel" => e.channel = chardata(c),
                _ => {}
            }
        }
    }
    if let Ok(t) = DateTime::parse_from_rfc3339(time) {
        e.time = t.with_timezone(&Local);
    }
    for ed in child(root, "EventData") {
        for d in child(ed, "Data") {
            e.data.insert(
                d.attribute("Name").unwrap_or("").to_string(),
                chardata(d).trim().to_string(),
            );
        }
    }
    Ok(e)
}

/// A decoded Security 4663 event.
#[derive(Debug, Clone, Default)]
pub struct ObjectAccess {
    pub record_id: u64,
    /// `None` is Go's zero time; `as_object_access` always sets it.
    pub time: Option<DateTime<Local>>,
    pub object_name: String,
    pub object_type: String,
    pub process_id: u32,
    pub process_name: String,
    pub user: String,
    pub user_sid: String,
    pub access_mask: u32,
    /// Set when `object_name` was reached under another name (a hard link to
    /// a bait): the name the program actually used. `object_name` is the bait.
    pub alias: String,
}

impl Event {
    /// Decodes a 4663 event.
    pub fn as_object_access(&self) -> Option<ObjectAccess> {
        if self.id != 4663 {
            return None;
        }
        let get = |k: &str| self.data.get(k).cloned().unwrap_or_default();
        let mut user = get("SubjectUserName");
        if !user.is_empty() {
            let d = get("SubjectDomainName");
            if !d.is_empty() {
                user = format!("{d}\\{user}");
            }
        }
        Some(ObjectAccess {
            record_id: self.record_id,
            time: Some(self.time),
            object_name: get("ObjectName"),
            object_type: get("ObjectType"),
            process_id: parse_num(&get("ProcessId")) as u32,
            process_name: get("ProcessName"),
            user,
            user_sid: get("SubjectUserSid"),
            access_mask: parse_num(&get("AccessMask")) as u32,
            alias: String::new(),
        })
    }
}

impl ObjectAccess {
    /// The event in the form the engine takes. `ok` is false for an access
    /// that neither reads, changes nor deletes (attributes, permissions…): nothing
    /// to report. Windows logs each kind of access as it's first used, so a
    /// program that reads a bait and then overwrites it produces a read and a
    /// write.
    pub fn access(&self) -> (Access, bool) {
        let mut a = Access {
            time: self.time,
            path: self.object_name.clone(),
            alias: self.alias.clone(),
            pid: self.process_id,
            image: self.process_name.clone(),
            user: self.user.clone(),
            user_id: self.user_sid.clone(),
            ..Default::default()
        };
        a.op = if winsec::access_mask_is_read(self.access_mask) {
            Op::Read
        } else if winsec::access_mask_is_write(self.access_mask) {
            Op::Write
        } else if winsec::access_mask_is_delete(self.access_mask) {
            Op::Delete
        } else {
            return (a, false);
        };
        (a, true)
    }
}

fn parse_num(s: &str) -> u64 {
    let s = s.trim();
    if s.len() >= 2 && s.as_bytes()[..2].eq_ignore_ascii_case(b"0x") {
        return u64::from_str_radix(&s[2..], 16).unwrap_or(0);
    }
    s.parse().unwrap_or(0)
}

/// The XPath subscription filter for bait access events.
pub const BAIT_QUERY: &str = "*[System[EventID=4663]]";

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Datelike;
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    const SAMPLE_4663: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4663</EventID><Version>1</Version><Level>0</Level><Task>12800</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='2026-11-16T22:12:53.5145880Z'/><EventRecordID>482913</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='9480'/><Channel>Security</Channel><Computer>DESKTOP-7Q2M1</Computer><Security/></System><EventData><Data Name='SubjectUserSid'>S-1-5-21-1-2-3-1001</Data><Data Name='SubjectUserName'>bob</Data><Data Name='SubjectDomainName'>DESKTOP-7Q2M1</Data><Data Name='SubjectLogonId'>0x3c8a1</Data><Data Name='ObjectServer'>Security</Data><Data Name='ObjectType'>File</Data><Data Name='ObjectName'>C:\\Users\\bob\\Desktop\\passwords.txt</Data><Data Name='HandleId'>0x1f84</Data><Data Name='AccessList'>%%4416
				</Data><Data Name='AccessMask'>0x1</Data><Data Name='ProcessId'>0x9eb8</Data><Data Name='ProcessName'>C:\\Program Files (x86)\\Microsoft\\Copilot\\Application\\copilotapp.exe</Data><Data Name='ResourceAttributes'>S:AI</Data></EventData></Event>";

    #[test]
    fn parse_4663() {
        let e = parse(SAMPLE_4663).unwrap();
        let oa = e.as_object_access().expect("not 4663");
        assert!(
            oa.process_id == 40632
                && oa.access_mask == 1
                && oa.record_id == 482913
                && oa.object_name == r"C:\Users\bob\Desktop\passwords.txt"
                && oa.user == r"DESKTOP-7Q2M1\bob"
                && oa.process_name.ends_with("copilotapp.exe")
                && oa.time.unwrap().year() == 2026,
            "bad decode: {oa:?}"
        );
        assert_eq!(e.data["AccessList"], "%%4416");
        let (a, ok) = oa.access();
        assert!(ok);
        assert_eq!((a.op, a.pid), (Op::Read, 40632));
        let (a, ok) = ObjectAccess {
            access_mask: 0x40000, // WRITE_DAC
            process_id: 7,
            ..Default::default()
        }
        .access();
        assert!(!ok);
        assert_eq!(a.pid, 7);
    }

    #[test]
    fn parse_errors_and_defaults() {
        assert!(parse("<Event><System>").is_err());
        assert!(parse("<Event><System><EventID>x</EventID></System></Event>").is_err());
        let e = parse("<Event><System><EventID>4624</EventID></System></Event>").unwrap();
        assert!(e.as_object_access().is_none());
        assert_eq!(parse_num("0X1F"), 31);
        assert_eq!(parse_num(" 12 "), 12);
        assert_eq!(parse_num("junk"), 0);
        assert_eq!(parse_num("a€"), 0, "a multi-byte character at byte 1");
    }

    /// Subscribes and cancels without writing anything: the Application log
    /// is readable without admin, and the query matches no provider. A
    /// corrupt bookmark starts fresh.
    #[test]
    fn subscribe_and_cancel() {
        let q = "*[System[Provider[@Name='ABATest-never-written']]]";
        let sub = Arc::new(subscribe("Application", q, "not a bookmark").unwrap());
        assert_eq!(sub.bookmark_xml(), "");
        let s2 = sub.clone();
        let t = std::thread::spawn(move || s2.run(|_| panic!("no events expected")));
        std::thread::sleep(Duration::from_millis(100));
        sub.cancel();
        t.join().unwrap().unwrap();
    }

    struct Source(HANDLE);
    impl Source {
        fn info(&self, msg: &str) {
            use windows::Win32::System::EventLog::{EVENTLOG_INFORMATION_TYPE, ReportEventW};
            let m = HSTRING::from(msg);
            unsafe {
                ReportEventW(
                    self.0,
                    EVENTLOG_INFORMATION_TYPE,
                    0,
                    1,
                    None,
                    0,
                    Some(&[PCWSTR(m.as_ptr())]),
                    None,
                )
                .unwrap()
            };
        }
    }
    impl Drop for Source {
        fn drop(&mut self) {
            unsafe { windows::Win32::System::EventLog::DeregisterEventSource(self.0).ok() };
        }
    }

    fn start(sub: &Arc<Subscription>) -> (mpsc::Receiver<String>, std::thread::JoinHandle<()>) {
        let (tx, rx) = mpsc::channel();
        let s = sub.clone();
        let t = std::thread::spawn(move || {
            s.run(|x| {
                tx.send(x.to_string()).ok();
            })
            .ok();
        });
        (rx, t)
    }

    /// Exercises the real subscription + bookmark path on the Application
    /// log, which non-admin users can write to. Writes to the real log, so
    /// VM only.
    #[test]
    #[ignore = "VM only"]
    fn subscribe_application_log() {
        use windows::Win32::System::EventLog::RegisterEventSourceW;
        let src = "ABATest";
        let l =
            Source(unsafe { RegisterEventSourceW(PCWSTR::null(), &HSTRING::from(src)) }.unwrap());
        let marker = format!(
            "aba-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let query = format!("*[System[Provider[@Name='{src}']]]");

        let sub = Arc::new(subscribe("Application", &query, "").unwrap());
        let (got, t) = start(&sub);
        std::thread::sleep(Duration::from_millis(200));
        let start_at = Instant::now();
        l.info(&marker);
        loop {
            let x = got
                .recv_timeout(Duration::from_secs(10))
                .expect("event not delivered");
            if !x.contains(&marker) {
                continue;
            }
            println!("event delivered in {:?}", start_at.elapsed());
            // The bookmark moves past an event once f has returned and the
            // batch is done, a moment after f hands it to us here.
            let wait = Instant::now();
            let mut bm = sub.bookmark_xml();
            while !bm.contains("RecordId") && wait.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(10));
                bm = sub.bookmark_xml();
            }
            assert!(bm.contains("RecordId"), "bookmark not advanced: {bm:?}");
            // Close only once run has returned: Windows reuses a closed
            // handle's value.
            sub.cancel();
            t.join().unwrap();
            drop(sub);
            // Resuming from the bookmark must not replay the same event.
            l.info(&format!("{marker}-2"));
            let sub2 = Arc::new(subscribe("Application", &query, &bm).unwrap());
            let (got2, t2) = start(&sub2);
            let x = got2.recv_timeout(Duration::from_secs(5));
            sub2.cancel();
            t2.join().unwrap();
            let x = x.expect("event written while unsubscribed was not replayed from bookmark");
            assert!(
                x.contains(&format!("{marker}-2")),
                "replayed wrong event after bookmark: {x}"
            );
            return;
        }
    }
}
