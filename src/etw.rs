//! The little of Event Tracing for Windows ABA needs (Go: `internal/etw`): a
//! private real-time session with a few providers enabled (only the events
//! asked for, filtered by Windows before they're written), read as they come.
//!
//! Only one session is read per process at a time, like the Go version (whose
//! callbacks were global). Here the callbacks Windows calls run on the thread
//! inside `Session::read`, so the handler lives in a thread-local for that
//! call instead of in the session.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use anyhow::{Context, anyhow, bail};
use chrono::{DateTime, Local, TimeZone};
use windows::Win32::Foundation::{
    ERROR_CANCELLED, ERROR_SUCCESS, ERROR_WMI_INSTANCE_NOT_FOUND, WIN32_ERROR,
};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, ENABLE_TRACE_PARAMETERS,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_FILTER_DESCRIPTOR, EVENT_RECORD, EVENT_TRACE_CONTROL,
    EVENT_TRACE_CONTROL_FLUSH, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2,
    OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE,
    ProcessTrace, StartTraceW, WNODE_FLAG_TRACED_GUID,
};
use windows::core::{GUID, HSTRING, PWSTR};

const FILTER_TYPE_EVENT_ID: u32 = 0x8000_0200;
const CLIENT_CONTEXT_SYSTEM_TIME: u32 = 2;
const INVALID_PROCESS_HANDLE: u64 = u64::MAX;

/// One event, as Windows writes it.
pub type EventRecord = EVENT_RECORD;

/// The event's payload. It's only valid during the callback.
pub fn data(e: &EventRecord) -> &[u8] {
    if e.UserData.is_null() || e.UserDataLength == 0 {
        return &[];
    }
    // SAFETY: Windows hands over UserDataLength bytes at UserData for the
    // duration of the callback, which bounds the returned borrow.
    unsafe { std::slice::from_raw_parts(e.UserData as *const u8, e.UserDataLength as usize) }
}

/// When the event happened (the session runs on system time).
pub fn time(e: &EventRecord) -> Option<DateTime<Local>> {
    file_time(e.EventHeader.TimeStamp)
}

/// Converts a Windows FILETIME count to a time (`None` for Go's zero time).
pub fn file_time(ft: i64) -> Option<DateTime<Local>> {
    if ft <= 0 {
        return None;
    }
    let ns = (ft as i128 - 116_444_736_000_000_000) * 100;
    Some(Local.timestamp_nanos(ns as i64))
}

/// The "provider" of the notices Windows sends a real-time consumer when
/// events were lost.
const LOST_EVENT_GUID: GUID = GUID::from_values(
    0x6A399AE0,
    0x4BC6,
    0x4DE9,
    [0x87, 0x0B, 0x36, 0x57, 0xF8, 0x94, 0x7E, 0x7E],
);

/// A provider to enable, and which of its events.
#[derive(Debug, Clone, Default)]
pub struct Provider {
    pub guid: GUID,
    pub level: u8,
    pub keywords: u64,
    /// Only these (none: all).
    pub event_ids: Vec<u16>,
}

/// What `Session::read` calls.
pub trait Handler {
    fn on_event(&mut self, e: &EventRecord);
    /// Windows dropped events (a notice in the stream, or a counter that went up).
    fn on_lost(&mut self, _at: Option<DateTime<Local>>, _why: &str) {}
}

/// A running real-time session.
pub struct Session {
    name: String,
    handle: CONTROLTRACE_HANDLE,
    trace: AtomicU64,
    /// Buffers delivered so far.
    buffers: AtomicU64,
}

/// `EVENT_TRACE_PROPERTIES` with room after it for the session's name.
#[repr(C)]
struct PropsBuf {
    p: EVENT_TRACE_PROPERTIES,
    name: [u16; 1024],
    file: [u16; 1024],
}

fn new_props() -> Box<PropsBuf> {
    // SAFETY: all-zero is a valid PropsBuf (plain integers and arrays).
    let mut b: Box<PropsBuf> = Box::new(unsafe { std::mem::zeroed() });
    b.p.Wnode.BufferSize = size_of::<PropsBuf>() as u32;
    b.p.LoggerNameOffset = std::mem::offset_of!(PropsBuf, name) as u32;
    b.p.LogFileNameOffset = std::mem::offset_of!(PropsBuf, file) as u32;
    b
}

fn win32(code: WIN32_ERROR) -> windows::core::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(code.into())
    }
}

fn control(
    handle: CONTROLTRACE_HANDLE,
    name: &str,
    code: EVENT_TRACE_CONTROL,
) -> windows::core::Result<Box<PropsBuf>> {
    let mut b = new_props();
    // SAFETY: b is a properly sized EVENT_TRACE_PROPERTIES buffer.
    win32(unsafe { ControlTraceW(handle, &HSTRING::from(name), &mut b.p, code) })?;
    Ok(b)
}

/// Stops a session left over from an earlier run (the service was killed
/// before it could stop it): sessions outlive the process that started them.
pub fn stop_by_name(name: &str) -> windows::core::Result<()> {
    match control(
        CONTROLTRACE_HANDLE::default(),
        name,
        EVENT_TRACE_CONTROL_STOP,
    ) {
        Err(e) if e.code() == ERROR_WMI_INSTANCE_NOT_FOUND.to_hresult() => Ok(()),
        r => r.map(|_| ()),
    }
}

static READING: AtomicBool = AtomicBool::new(false);

struct Reader {
    handler: *mut dyn Handler,
    buffers: *const AtomicU64,
}

thread_local! {
    static CURRENT: RefCell<Option<Reader>> = const { RefCell::new(None) };
}

unsafe extern "system" fn event_cb(e: *mut EVENT_RECORD) {
    let _ = std::panic::catch_unwind(|| {
        CURRENT.with(|c| {
            let c = c.borrow();
            let (Some(r), false) = (c.as_ref(), e.is_null()) else {
                return;
            };
            // SAFETY: Windows passes a valid record; the handler outlives the read.
            let (e, h) = unsafe { (&*e, &mut *r.handler) };
            if e.EventHeader.ProviderId == LOST_EVENT_GUID {
                h.on_lost(
                    time(e),
                    "Windows dropped some of its reports (it was too busy)",
                );
            } else {
                h.on_event(e);
            }
        })
    });
}

unsafe extern "system" fn buffer_cb(_l: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    CURRENT.with(|c| {
        if let Some(r) = c.borrow().as_ref() {
            // SAFETY: the counter lives in the session being read.
            unsafe { &*r.buffers }.fetch_add(1, Ordering::Relaxed);
        }
    });
    1
}

impl Session {
    /// Starts a real-time session named name with providers enabled.
    pub fn start(name: &str, providers: &[Provider]) -> anyhow::Result<Session> {
        if READING.load(Ordering::SeqCst) {
            bail!("another ETW session is already being read in this process");
        }
        let _ = stop_by_name(name);
        let mut b = new_props();
        b.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        b.p.Wnode.ClientContext = CLIENT_CONTEXT_SYSTEM_TIME;
        b.p.BufferSize = 64; // KB
        b.p.MinimumBuffers = 4;
        b.p.MaximumBuffers = 64;
        b.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        b.p.FlushTimer = 1; // seconds
        if let Ok(g) = GUID::new() {
            b.p.Wnode.Guid = g;
        }
        let mut handle = CONTROLTRACE_HANDLE::default();
        // SAFETY: b is a properly sized EVENT_TRACE_PROPERTIES buffer.
        win32(unsafe { StartTraceW(&mut handle, &HSTRING::from(name), &mut b.p) })
            .context("starting the trace session")?;
        let s = Session {
            name: name.to_string(),
            handle,
            trace: AtomicU64::new(0),
            buffers: AtomicU64::new(0),
        };
        for p in providers {
            if let Err(e) = s.enable(p) {
                let _ = s.stop();
                return Err(e);
            }
        }
        Ok(s)
    }

    fn enable(&self, p: &Provider) -> anyhow::Result<()> {
        let mut params = ENABLE_TRACE_PARAMETERS {
            Version: 2,
            ..Default::default()
        };
        // EVENT_FILTER_EVENT_ID: FilterIn, Reserved, Count, then the IDs.
        let mut filter = Vec::new();
        let mut desc = EVENT_FILTER_DESCRIPTOR::default();
        if !p.event_ids.is_empty() {
            filter.extend_from_slice(&[1, 0]);
            filter.extend_from_slice(&(p.event_ids.len() as u16).to_le_bytes());
            for id in &p.event_ids {
                filter.extend_from_slice(&id.to_le_bytes());
            }
            desc.Ptr = filter.as_ptr() as u64;
            desc.Size = filter.len() as u32;
            desc.Type = FILTER_TYPE_EVENT_ID;
            params.EnableFilterDesc = &mut desc;
            params.FilterDescCount = 1;
        }
        // SAFETY: params, desc and filter outlive the call.
        let r = unsafe {
            EnableTraceEx2(
                self.handle,
                &p.guid,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                p.level,
                p.keywords,
                0,
                0,
                Some(&params),
            )
        };
        win32(r).with_context(|| format!("enabling provider {:?}", p.guid))
    }

    /// Reads the session's events until it's stopped, calling the handler for
    /// each. It blocks.
    pub fn read(&self, handler: &mut dyn Handler) -> anyhow::Result<()> {
        if READING.swap(true, Ordering::SeqCst) {
            bail!("another ETW session is already being read in this process");
        }
        struct Done;
        impl Drop for Done {
            fn drop(&mut self) {
                CURRENT.with(|c| *c.borrow_mut() = None);
                READING.store(false, Ordering::SeqCst);
            }
        }
        let _done = Done;
        // SAFETY: the handler outlives this call, which is the only time the
        // callbacks (run on this thread, inside ProcessTrace) can use it.
        let handler: *mut (dyn Handler + '_) = handler;
        let handler: *mut (dyn Handler + 'static) = unsafe { std::mem::transmute(handler) };
        CURRENT.with(|c| {
            *c.borrow_mut() = Some(Reader {
                handler,
                buffers: &self.buffers,
            })
        });
        let mut name: Vec<u16> = self.name.encode_utf16().chain([0]).collect();
        // SAFETY: zeroed is a valid EVENT_TRACE_LOGFILEW (pointers null, callbacks None).
        let mut lf: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
        lf.LoggerName = PWSTR(name.as_mut_ptr());
        lf.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.Anonymous2.EventRecordCallback = Some(event_cb);
        lf.BufferCallback = Some(buffer_cb);
        // SAFETY: lf and name live until CloseTrace.
        let h = unsafe { OpenTraceW(&mut lf) };
        if h.Value == INVALID_PROCESS_HANDLE {
            return Err(anyhow!(windows::core::Error::from_thread()))
                .context("opening the trace session");
        }
        self.trace.store(h.Value, Ordering::SeqCst);
        // SAFETY: h was opened above.
        let r = unsafe { ProcessTrace(&[h], None, None) };
        let _ = unsafe { CloseTrace(PROCESSTRACE_HANDLE { Value: h.Value }) };
        if r != ERROR_SUCCESS && r != ERROR_CANCELLED {
            return Err(anyhow!(windows::core::Error::from(r)))
                .context("reading the trace session");
        }
        Ok(())
    }

    /// How many buffers of events have been handed to the handler so far.
    pub fn delivered(&self) -> u64 {
        self.buffers.load(Ordering::Relaxed)
    }

    /// Asks Windows to hand over what it has collected so far, now.
    pub fn flush(&self) -> windows::core::Result<()> {
        control(self.handle, &self.name, EVENT_TRACE_CONTROL_FLUSH).map(|_| ())
    }

    /// How many events and buffers Windows has dropped in this session so far.
    pub fn losses(&self) -> windows::core::Result<(u32, u32)> {
        let b = control(self.handle, &self.name, EVENT_TRACE_CONTROL_QUERY)?;
        Ok((b.p.EventsLost, b.p.RealTimeBuffersLost + b.p.LogBuffersLost))
    }

    /// Stops the session; `read` returns.
    pub fn stop(&self) -> windows::core::Result<()> {
        control(self.handle, &self.name, EVENT_TRACE_CONTROL_STOP).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Diagnostics::Etw::{
        EVENT_HEADER, EVENT_TRACE, TRACE_LOGFILE_HEADER,
    };

    // The structures must be laid out as Windows' own (64-bit). Rewritten
    // intention: Go declared them by hand; here they come from the `windows`
    // crate, so this checks the crate's types and our PropsBuf.
    #[test]
    fn layouts() {
        assert_eq!(size_of::<EVENT_TRACE_PROPERTIES>(), 120);
        assert_eq!(size_of::<EVENT_TRACE_LOGFILEW>(), 448);
        assert_eq!(size_of::<TRACE_LOGFILE_HEADER>(), 280);
        assert_eq!(size_of::<EVENT_TRACE>(), 88);
        assert_eq!(size_of::<EVENT_RECORD>(), 112);
        assert_eq!(size_of::<EVENT_HEADER>(), 80);
        assert_eq!(size_of::<ENABLE_TRACE_PARAMETERS>(), 48);
        assert_eq!(std::mem::offset_of!(EVENT_TRACE_LOGFILEW, Anonymous2), 424);
        assert_eq!(
            std::mem::offset_of!(EVENT_TRACE_LOGFILEW, BufferCallback),
            400
        );
        assert_eq!(std::mem::offset_of!(EVENT_RECORD, UserData), 96);
        assert_eq!(std::mem::offset_of!(PropsBuf, name), 120);
    }

    #[test]
    fn file_time_conversion() {
        assert_eq!(file_time(0), None);
        let t = file_time(116_444_736_000_000_000 + 10_000_000).unwrap();
        assert_eq!(t.timestamp(), 1);
        // Garbage from an ETW payload: any value converts, none panics.
        for ft in [1, i64::MAX] {
            assert!(file_time(ft).is_some(), "{ft}");
        }
    }
}
