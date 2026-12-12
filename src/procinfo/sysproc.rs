//! Every process and thread on the system as the kernel lists them
//! (NtQuerySystemInformation, SystemProcessInformation): one call, no handle
//! to any process needed. Package instant reads it to find who is stuck inside
//! an open of a bait; Browser reads it to tell whether a browser was created
//! suspended and never ran. (Go's `sysproc_windows.go` and `threadctx_windows_*.go`.)

use super::*;

/// One thread as the kernel lists it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SysThread {
    pub pid: u32,
    pub tid: u32,
    /// 100 ns units.
    pub kernel_time: i64,
    /// 100 ns units: time spent running its own (user-mode) code.
    pub user_time: i64,
    /// FILETIME.
    pub create_time: i64,
    /// Tick count when its current wait began.
    pub wait_time: u32,
    pub ctx_switches: u32,
    /// ThreadState: 5 = waiting.
    pub state: u32,
    /// KWAIT_REASON: 0 = Executive, 5 = Suspended.
    pub wait_reason: u32,
}

/// One process as the kernel lists it, with its threads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SysProcess {
    pub pid: u32,
    pub ppid: u32,
    pub create_time: i64,
    pub threads: Vec<SysThread>,
}

/// Thread states and wait reasons (KTHREAD_STATE, KWAIT_REASON).
pub const THREAD_WAITING: u32 = 5;
pub const WAIT_EXECUTIVE: u32 = 0;
pub const WAIT_SUSPENDED: u32 = 5;

pub(crate) const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC0000004;
const SYSTEM_PROCESS_INFO: u32 = 5;

// x64 / arm64 layouts of SYSTEM_PROCESS_INFORMATION / SYSTEM_THREAD_INFORMATION.
const SPI_SIZE: usize = 0x100;
const SPI_THREADS: usize = 0x04;
const SPI_CREATE_TIME: usize = 0x20;
const SPI_PID: usize = 0x50;
const SPI_PPID: usize = 0x58;
const STI_SIZE: usize = 0x50;
const STI_KERNEL_TIME: usize = 0x00;
const STI_USER_TIME: usize = 0x08;
const STI_CREATE_TIME: usize = 0x10;
const STI_WAIT_TIME: usize = 0x18;
const STI_TID: usize = 0x30;
const STI_CTX_SWITCH: usize = 0x40;
const STI_STATE: usize = 0x44;
const STI_WAIT_REASON: usize = 0x48;

/// Lists the processes keep accepts (None: all), with their threads, in the
/// order the kernel keeps them: a process's first thread first.
pub fn system_processes(keep: Option<&dyn Fn(u32) -> bool>) -> anyhow::Result<Vec<SysProcess>> {
    let mut size = 1u32 << 20;
    let mut buf;
    let mut i = 0;
    loop {
        buf = vec![0u8; size as usize];
        let mut ret = 0u32;
        // SAFETY: buf holds size bytes.
        let r = unsafe {
            ffi::NtQuerySystemInformation(
                SYSTEM_PROCESS_INFO,
                buf.as_mut_ptr().cast(),
                size,
                &mut ret,
            )
        };
        if r == 0 {
            break;
        }
        if r as u32 != STATUS_INFO_LENGTH_MISMATCH || i > 6 {
            bail!("NtQuerySystemInformation failed");
        }
        size *= 2;
        if ret > size {
            size = ret + (64 << 10);
        }
        i += 1;
    }
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + SPI_SIZE <= buf.len() {
        let base = &buf[off..];
        let next = le32(base, 0);
        let pid = le64(base, SPI_PID) as u32;
        if keep.is_none_or(|k| k(pid)) {
            let mut p = SysProcess {
                pid,
                ppid: le64(base, SPI_PPID) as u32,
                create_time: le64(base, SPI_CREATE_TIME) as i64,
                threads: Vec::new(),
            };
            let n = le32(base, SPI_THREADS) as usize;
            let mut i = 0;
            while i < n && SPI_SIZE + (i + 1) * STI_SIZE <= base.len() {
                let t = &base[SPI_SIZE + i * STI_SIZE..];
                p.threads.push(SysThread {
                    pid,
                    tid: le64(t, STI_TID) as u32,
                    kernel_time: le64(t, STI_KERNEL_TIME) as i64,
                    user_time: le64(t, STI_USER_TIME) as i64,
                    create_time: le64(t, STI_CREATE_TIME) as i64,
                    wait_time: le32(t, STI_WAIT_TIME),
                    ctx_switches: le32(t, STI_CTX_SWITCH),
                    state: le32(t, STI_STATE),
                    wait_reason: le32(t, STI_WAIT_REASON),
                });
                i += 1;
            }
            out.push(p);
        }
        if next == 0 {
            break;
        }
        off += next as usize;
    }
    Ok(out)
}

pub(crate) fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

pub(crate) fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

impl SysProcess {
    /// The thread a process was created with: the oldest one (the kernel
    /// lists threads oldest first, which settles a tie).
    pub fn first_thread(&self) -> Option<SysThread> {
        let mut it = self.threads.iter();
        let mut first = *it.next()?;
        for t in it {
            if t.create_time < first.create_time {
                first = *t;
            }
        }
        Some(first)
    }
}

impl SysThread {
    /// Reports whether t looks suspended without ever having run code of its
    /// own: it waits because it's suspended, and the kernel never counted any
    /// time running its program's code. (That count goes by clock ticks, so a
    /// thread that ran only a few milliseconds before being suspended can show
    /// none either: created_suspended also looks at where the thread is.)
    pub fn never_ran(&self) -> bool {
        self.state == THREAD_WAITING && self.wait_reason == WAIT_SUSPENDED && self.user_time == 0
    }
}

/// Reports whether pid's first thread was created suspended and has never
/// run: it's suspended (see never_ran) and still sits where every thread
/// starts, with the context Windows gave it when it was created. A process ABA
/// (or anything else) suspended after it had run is somewhere in its own code
/// by then.
pub fn created_suspended(pid: u32) -> anyhow::Result<bool> {
    let ps = system_processes(Some(&|p| p == pid))?;
    let Some(p) = ps.first() else {
        return Err(ErrGone.into());
    };
    match p.first_thread() {
        Some(t) if t.never_ran() => Ok(at_thread_start(t.tid).unwrap_or(true)),
        _ => Ok(false),
    }
}

/// Reports whether the suspended thread tid is still where every thread
/// begins (ntdll's RtlUserThreadStart, with the context Windows gave it when
/// it was created): it has never run. None when that can't be read (no
/// access).
#[cfg(target_arch = "x86_64")]
pub(crate) fn at_thread_start(tid: u32) -> Option<bool> {
    use windows::Win32::System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_CONTROL_AMD64, GetThreadContext,
    };
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Threading::{
        OpenThread, THREAD_GET_CONTEXT, THREAD_QUERY_LIMITED_INFORMATION,
    };
    use windows::core::{s, w};

    // CONTEXT must be 16-byte aligned.
    #[repr(C, align(16))]
    struct Aligned(CONTEXT);

    // SAFETY: plain Win32 calls; ctx is aligned and sized for GetThreadContext.
    unsafe {
        let ntdll = GetModuleHandleW(w!("ntdll.dll")).ok()?;
        let start = GetProcAddress(ntdll, s!("RtlUserThreadStart"))? as usize;
        let h = Owned(
            OpenThread(
                THREAD_GET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION,
                false,
                tid,
            )
            .ok()?,
        );
        let mut ctx: Box<Aligned> = Box::new(std::mem::zeroed());
        ctx.0.ContextFlags = CONTEXT_CONTROL_AMD64;
        GetThreadContext(h.0, &mut ctx.0).ok()?;
        Some(ctx.0.Rip as usize == start)
    }
}

/// Reads a thread's instruction pointer on x64 only; elsewhere never_ran goes
/// by its state and times alone.
#[cfg(not(target_arch = "x86_64"))]
pub(crate) fn at_thread_start(_tid: u32) -> Option<bool> {
    None
}
