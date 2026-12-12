//! Code in a process that isn't from its own files: injected memory and
//! sideloaded DLLs. (Go's `inject_windows.go`.)

use super::*;
use core::ffi::c_void;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, VirtualQueryEx,
};
use windows::Win32::System::ProcessStatus::{
    EnumProcessModulesEx, GetModuleBaseNameW, GetModuleFileNameExW, LIST_MODULES_ALL,
};
use windows::Win32::System::Threading::{PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

/// Hooks, trampolines and thunks that other software (overlays, shell
/// extensions, security tools) puts into processes are small: a page here, a
/// 64 KB block there. An injected stealer is a whole program, typically
/// hundreds of KB in one block, so judge per allocation, not in total.
const INJECTED_MIN: usize = 256 << 10;

/// Modules that mark processes that legitimately generate code at run time
/// (.NET, Java, script engines): their private executable memory proves nothing.
const JIT_MODULES: &[&str] = &[
    "clr.dll",
    "coreclr.dll",
    "clrjit.dll",
    "mscorwks.dll",
    "mscorjit.dll",
    "jvm.dll",
    "mono-2.0-bdwgc.dll",
    "mono.dll",
    "libcef.dll",
    "v8.dll",
    "chakra.dll",
    "jscript9.dll",
    "edgehtml.dll",
    "luajit.dll",
];

/// Walks a process's memory regions, from address 0 up.
pub(crate) fn regions(h: &Owned, mut f: impl FnMut(&MEMORY_BASIC_INFORMATION) -> bool) {
    let mut addr = 0usize;
    loop {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: mbi is sized for the call.
        let n = unsafe {
            VirtualQueryEx(
                h.0,
                Some(addr as *const c_void),
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if n == 0 || !f(&mbi) {
            return;
        }
        let next = mbi.BaseAddress as usize + mbi.RegionSize;
        if next <= addr {
            return;
        }
        addr = next;
    }
}

/// Looks inside a running process for executable memory that isn't backed by
/// any file on disk: the footprint of injected or "hollowed" code (a stealer
/// running inside a legitimate program). It reports a short description when
/// it finds some. Processes that host a JIT compiler are skipped
/// (found=false), since generating code is their normal behaviour.
pub fn injected_code(pid: u32) -> (String, bool) {
    let Ok(h) = open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ) else {
        return (String::new(), false);
    };
    if !hosts_jit(&h).is_empty() {
        return (String::new(), false);
    }

    let exec_mask =
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    let mut blocks: HashMap<usize, usize> = HashMap::new(); // allocation base -> executable bytes
    let mut with_pe = 0;
    regions(&h, |mbi| {
        if mbi.State == MEM_COMMIT
            && mbi.Type == MEM_PRIVATE
            && (mbi.Protect & exec_mask).0 != 0
            && (mbi.Protect & PAGE_GUARD).0 == 0
        {
            *blocks.entry(mbi.AllocationBase as usize).or_default() += mbi.RegionSize;
            let mut hdr = [0u8; 2];
            let mut n = 0usize;
            // SAFETY: hdr is writable for 2 bytes.
            let ok = unsafe {
                ReadProcessMemory(
                    h.0,
                    mbi.BaseAddress,
                    hdr.as_mut_ptr().cast(),
                    2,
                    Some(&mut n),
                )
                .is_ok()
            };
            if ok && n == 2 && hdr == *b"MZ" {
                with_pe += 1;
            }
        }
        true
    });
    let biggest = blocks.values().copied().max().unwrap_or(0);
    if with_pe == 0 && biggest < INJECTED_MIN {
        return (String::new(), false);
    }
    if with_pe > 0 {
        return (
            format!(
                "it's running a whole program from memory that isn't backed by any file on disk ({} KB): code was injected into it",
                biggest >> 10
            ),
            true,
        );
    }
    (
        format!(
            "it's running {} KB of code that isn't from any file on disk: code was injected into it",
            biggest >> 10
        ),
        true,
    )
}

/// The modules loaded in a process (at most max).
fn modules(h: &Owned, max: usize) -> Vec<HMODULE> {
    let mut mods = vec![HMODULE::default(); max];
    let mut need = 0u32;
    // SAFETY: mods holds max handles.
    let ok = unsafe {
        EnumProcessModulesEx(
            h.0,
            mods.as_mut_ptr(),
            (max * size_of::<HMODULE>()) as u32,
            &mut need,
            LIST_MODULES_ALL,
        )
    };
    if ok.is_err() {
        return Vec::new();
    }
    mods.truncate((need as usize / size_of::<HMODULE>()).min(max));
    mods
}

/// Looks for a DLL loaded from the program's own folder (or below it) that
/// signed() rejects, and returns the first one. That's DLL sideloading: a
/// genuine, signed program started from a folder the attacker controls loads
/// whatever DLL sits next to it, and the stealer is that DLL. DLLs from
/// elsewhere (Windows, Program Files, an editor's extensions) are not looked at.
pub fn side_loaded(pid: u32, image: &str, signed: impl Fn(&str) -> bool) -> (String, bool) {
    let Ok(h) = open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ) else {
        return (String::new(), false);
    };
    let mods = modules(&h, 2048);
    if mods.is_empty() {
        return (String::new(), false);
    }
    let dir = image[..image.rfind(['\\', '/']).map_or(0, |i| i + 1)].to_lowercase();
    if dir.len() < 4 {
        return (String::new(), false);
    }
    let mut buf = vec![0u16; 32768];
    let mut seen = HashSet::new();
    for m in mods {
        // SAFETY: buf is writable.
        let n = unsafe { GetModuleFileNameExW(Some(h.0), Some(m), &mut buf) } as usize;
        if n == 0 {
            continue;
        }
        let p = String::from_utf16_lossy(&buf[..n.min(buf.len())]);
        let lp = p.to_lowercase();
        if seen.contains(&lp) || !lp.starts_with(&dir) || same_path(&p, image) {
            continue;
        }
        seen.insert(lp);
        if !signed(&p) {
            return (p, true);
        }
    }
    (String::new(), false)
}

/// Returns the name of a JIT module loaded in the process, if any ("" if none).
fn hosts_jit(h: &Owned) -> String {
    let mut buf = [0u16; 260];
    for m in modules(h, 1024) {
        // SAFETY: buf is writable.
        let n = unsafe { GetModuleBaseNameW(h.0, Some(m), &mut buf) } as usize;
        if n == 0 {
            continue;
        }
        let name = String::from_utf16_lossy(&buf[..n.min(buf.len())]).to_lowercase();
        if JIT_MODULES.contains(&name.as_str()) {
            return name;
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::super::tests::{spawn, temp_dir};
    use super::*;
    use std::process::Command;
    use std::sync::Mutex;
    use std::time::Duration;
    use windows::Win32::System::Memory::{
        MEM_RELEASE, MEM_RESERVE, PAGE_PROTECTION_FLAGS, PAGE_READWRITE, VirtualAlloc, VirtualFree,
        VirtualProtect,
    };

    /// The tests that look at this process's own memory, one at a time: one
    /// plants an injected-looking block the other must not see.
    static OWN_MEMORY: Mutex<()> = Mutex::new(());

    #[test]
    fn injected_code_clean_windows_process() {
        // Go also logs what explorer.exe looks like; left out: it reads the
        // memory of a process the test didn't start.
        let c = spawn(Command::new(r"C:\Windows\System32\PING.EXE").args(["-n", "6", "127.0.0.1"]));
        std::thread::sleep(Duration::from_millis(500));
        let (d, found) = injected_code(c.pid());
        assert!(!found, "clean ping.exe flagged: {d}");
    }

    #[test]
    fn injected_code_finds_private_executable_memory() {
        let _one = OWN_MEMORY.lock().unwrap_or_else(|e| e.into_inner());
        let pid = std::process::id();
        let (d, found) = injected_code(pid);
        if found {
            println!("note: test process already has unbacked code: {d}");
        }
        let size = 128usize << 10;
        // SAFETY: memory of this process, allocated, written and freed here.
        unsafe {
            let addr = VirtualAlloc(None, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            assert!(!addr.is_null());
            *(addr as *mut [u8; 2]) = *b"MZ";
            let mut old = PAGE_PROTECTION_FLAGS::default();
            VirtualProtect(addr, size, PAGE_EXECUTE_READ, &mut old).unwrap();
            let (d, found) = injected_code(pid);
            VirtualFree(addr, 0, MEM_RELEASE).unwrap();
            assert!(
                found && d.contains("whole program"),
                "injected region not found: {d:?}"
            );
            println!("{d}");
        }
    }

    #[test]
    fn injected_code_ignores_small_hooks() {
        let _one = OWN_MEMORY.lock().unwrap_or_else(|e| e.into_inner());
        let pid = std::process::id();
        // Ten 4 KB trampolines and one 64 KB thunk block, like explorer.exe
        // with a few shell extensions and overlays: not an injected program.
        let mut sizes = vec![64usize << 10];
        sizes.extend([4usize << 10; 10]);
        // SAFETY: memory of this process, allocated and freed here.
        unsafe {
            let allocs: Vec<_> = sizes
                .iter()
                .map(|&s| VirtualAlloc(None, s, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ))
                .collect();
            assert!(allocs.iter().all(|a| !a.is_null()));
            let (d, found) = injected_code(pid);
            for a in allocs {
                let _ = VirtualFree(a, 0, MEM_RELEASE);
            }
            assert!(!found, "small hooks flagged as injection: {d}");
        }
    }

    // DLL sideloading, for real: a Windows program copied into a folder
    // together with a DLL it loads by name picks that DLL up from next to itself.
    #[test]
    fn side_loaded_finds_the_dll_next_to_the_program() {
        let sys = format!(
            r"{}\System32\",
            std::env::var("SystemRoot").unwrap_or(r"C:\Windows".into())
        );
        let (_dir, dir) = temp_dir("sideload");
        for f in ["PING.EXE", "IPHLPAPI.DLL"] {
            if let Err(e) = std::fs::copy(format!("{sys}{f}"), format!(r"{dir}\{f}")) {
                println!("skipped: {e}");
                return;
            }
        }
        let image = format!(r"{dir}\PING.EXE");
        let c = spawn(Command::new(&image).args(["-n", "8", "127.0.0.1"]));
        std::thread::sleep(Duration::from_millis(700));
        let pid = c.pid();

        let asked = Mutex::new(Vec::new());
        let (dll, found) = side_loaded(pid, &image, |p| {
            asked.lock().unwrap().push(p.to_string());
            false
        });
        let asked = asked.into_inner().unwrap();
        if !found || !dll.eq_ignore_ascii_case(&format!(r"{dir}\IPHLPAPI.DLL")) {
            println!(
                "skipped: ping didn't load the DLL from its own folder here (found={found} {dll:?}, asked about {asked:?})"
            );
            return;
        }
        // Only DLLs from the program's own folder are looked at: nothing from Windows.
        for p in &asked {
            assert!(
                p.to_lowercase().starts_with(&dir.to_lowercase()),
                "looked at a DLL outside the program's folder: {p}"
            );
        }
        // Properly signed, it's not sideloading.
        let (dll, found) = side_loaded(pid, &image, |_| true);
        assert!(
            !found,
            "a signed DLL next to the program was reported: {dll}"
        );
        // The real one, where Windows keeps it: everything next to it is signed.
        let plain = spawn(Command::new(format!("{sys}PING.EXE")).args(["-n", "4", "127.0.0.1"]));
        std::thread::sleep(Duration::from_millis(400));
        let (dll, found) = side_loaded(plain.pid(), &format!("{sys}PING.EXE"), |p| {
            crate::provenance::verify(p).valid
        });
        assert!(
            !found,
            "the real ping.exe in System32 was reported as sideloaded: {dll}"
        );
    }
}
