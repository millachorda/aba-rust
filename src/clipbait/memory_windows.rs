//! Looking for an address in another program's memory (Go: `memory_windows.go`).

use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_GUARD, PAGE_NOACCESS, VirtualQueryEx,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

/// Reports whether process pid has any of needles in its own memory, as
/// UTF-16 (how the clipboard hands text over) or UTF-8. Every program that
/// read the bait off the clipboard got a copy of it, and a clipper also has
/// the address it swapped in; that narrows down who to pause.
///
/// Only private memory is read (where a program's own data lives, not the
/// files it has mapped), and at most MAX_SCAN bytes of it.
pub(super) fn holds(pid: u32, needles: &[&str]) -> bool {
    const CHUNK: usize = 1 << 20;
    const MAX_SCAN: usize = 1 << 30;
    let mut pats: Vec<memchr::memmem::Finder<'static>> = Vec::new();
    let mut longest = 0;
    for n in needles.iter().filter(|n| !n.is_empty()) {
        let u16: Vec<u8> = n.encode_utf16().flat_map(u16::to_le_bytes).collect();
        longest = longest.max(u16.len());
        pats.push(memchr::memmem::Finder::new(n.as_bytes()).into_owned());
        pats.push(memchr::memmem::Finder::new(&u16).into_owned());
    }
    if pats.is_empty() {
        return false;
    }
    // SAFETY: plain open; closed below.
    let Ok(h) = (unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, pid) })
    else {
        return false;
    };
    let no_access = PAGE_NOACCESS | PAGE_GUARD;
    let mut buf = vec![0u8; CHUNK + longest];
    let mut scanned = 0usize;
    let mut addr = 0usize;
    let found = 'scan: loop {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: valid handle and out struct of the size given.
        let n = unsafe {
            VirtualQueryEx(
                h,
                Some(addr as *const _),
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if n == 0 {
            break false;
        }
        let base = mbi.BaseAddress as usize;
        let next = base + mbi.RegionSize;
        if mbi.State == MEM_COMMIT
            && mbi.Type == MEM_PRIVATE
            && mbi.Protect.0 != 0
            && (mbi.Protect & no_access).0 == 0
        {
            // Overlap the chunks so a match across a boundary isn't missed.
            let mut off = 0usize;
            while off < mbi.RegionSize {
                let n = (mbi.RegionSize - off).min(buf.len());
                let mut got = 0usize;
                // SAFETY: buf holds at least n bytes.
                let _ = unsafe {
                    ReadProcessMemory(
                        h,
                        (base + off) as *const _,
                        buf.as_mut_ptr().cast(),
                        n,
                        Some(&mut got),
                    )
                };
                let data = &buf[..got];
                if pats.iter().any(|p| p.find(data).is_some()) {
                    break 'scan true;
                }
                scanned += got;
                if scanned > MAX_SCAN {
                    break 'scan false;
                }
                off += CHUNK;
            }
        }
        if next <= addr {
            break false;
        }
        addr = next;
    };
    // SAFETY: our handle.
    let _ = unsafe { CloseHandle(h) };
    found
}
