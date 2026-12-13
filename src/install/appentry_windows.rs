//! ABA's entry in Windows' "Installed apps" list and its Start menu shortcut.
//!
//! ABA writes and removes both itself, so they exist whichever way it was
//! installed (the setup program, the PowerShell command, `aba install`) and
//! `aba uninstall` always takes them away again. Uninstalling from Windows'
//! list simply runs `aba uninstall`.

use std::fs;
use std::io;

use anyhow::{Context, anyhow};
use chrono::Local;
use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize, IPersistFile,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE,
};
use windows::Win32::UI::Shell::{FOLDERID_CommonPrograms, IShellLinkW, ShellLink};
use windows::core::{HSTRING, Interface};

use super::Step;
use super::install_windows::known_folder;
use crate::regkey::{Key, delete_key, not_exist};
use crate::{gofs, paths};

/// AppName is what ABA is called in Windows' "Installed apps" list and in the
/// Start menu. The service, the program folder and the data folder keep their
/// low-profile names (see package paths); this is the one place a person goes
/// looking for ABA by name.
pub const APP_NAME: &str = "A Better Antivirus";

const APP_PUBLISHER: &str = "A Better Antivirus contributors";
// Port-only: the "Installed apps" link points at this port, not upstream (whose issues it is not).
const APP_URL: &str = "https://github.com/millachorda/aba-rust";

/// Windows lists whatever has a key under here. The key's own name is never shown.
fn uninstall_key_path() -> String {
    format!(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{}",
        paths::SERVICE_NAME
    )
}

/// appEntry is where the two things live. Tests point it somewhere harmless.
pub(super) struct AppEntry {
    pub(super) root: HKEY,
    pub(super) key_path: String,
    /// the Start menu's Programs folder
    pub(super) menu_dir: String,
    /// the installed aba.exe
    pub(super) exe: String,
    /// the installed aba-app.exe: the main shortcut opens it when it's there
    pub(super) app: String,
    /// the program folder
    pub(super) dir: String,
}

fn system_app_entry() -> anyhow::Result<AppEntry> {
    // The Start menu everyone on this PC shares: like Program Files, only
    // administrators can change it, so nothing running as you can repoint the
    // shortcut at something else.
    let menu = known_folder(&FOLDERID_CommonPrograms);
    if menu.is_empty() {
        return Err(anyhow!("find the Start menu folder"));
    }
    Ok(AppEntry {
        root: HKEY_LOCAL_MACHINE,
        key_path: uninstall_key_path(),
        menu_dir: menu,
        exe: paths::installed_cli(),
        app: paths::installed_app(),
        dir: paths::install_dir(),
    })
}

/// appSteps put ABA where people look for an installed program: Windows'
/// "Installed apps" list and the Start menu. remove_app_steps undo it on uninstall.
pub(super) fn app_steps(version: String) -> Vec<Step> {
    vec![
        Step::new(
            "Adding ABA to Installed apps and the Start menu",
            move || register_app(&version).map(|()| format!("listed as \"{APP_NAME}\"")),
        )
        .soft(),
    ]
}

pub(super) fn remove_app_steps() -> Vec<Step> {
    vec![
        Step::new(
            "Removing ABA from Installed apps and the Start menu",
            || unregister_app().map(|()| String::new()),
        )
        .soft(),
    ]
}

/// RegisterApp lists ABA under Installed apps and adds the Start menu shortcut
/// (which opens the dashboard). Safe to repeat.
pub fn register_app(version: &str) -> anyhow::Result<()> {
    system_app_entry()?.register(version)
}

/// RefreshApp runs after an update: it puts the new version number in the
/// Installed apps entry. An install from before ABA had such an entry gets the
/// entry and the shortcut now. A shortcut you deleted yourself stays deleted.
pub fn refresh_app(version: &str) -> anyhow::Result<()> {
    system_app_entry()?.refresh(version)
}

/// UnregisterApp removes the Installed apps entry and the shortcut.
pub fn unregister_app() -> anyhow::Result<()> {
    system_app_entry()?.unregister()
}

/// ReportsName is the Start menu entry that opens every report ABA wrote
/// about a program it caught (`aba reports`).
pub const REPORTS_NAME: &str = "ABA reports";

/// reportsMade is set on the Installed apps entry once ABA has made the
/// reports shortcut, so an update doesn't put it back after you deleted it.
const REPORTS_MADE: &str = "ABAReportsShortcut";

/// UninstallCommand is what Windows runs when you pick Uninstall in its list.
/// It asks before removing anything and keeps its window open at the end, so
/// you can read what happened (--elevated-pause, the same flag ABA gives itself
/// when it reopens as administrator). The quiet form is for scripts.
pub fn uninstall_command(exe: &str, quiet: bool) -> String {
    if quiet {
        format!("\"{exe}\" uninstall --yes")
    } else {
        format!("\"{exe}\" uninstall --elevated-pause")
    }
}

impl AppEntry {
    pub(super) fn shortcut(&self) -> String {
        gofs::j(&[&self.menu_dir, &format!("{APP_NAME}.lnk")])
    }

    pub(super) fn reports_shortcut(&self) -> String {
        gofs::j(&[&self.menu_dir, &format!("{REPORTS_NAME}.lnk")])
    }

    fn add_reports_shortcut(&self) -> anyhow::Result<()> {
        create_shortcut(
            &self.reports_shortcut(),
            &self.exe,
            "reports",
            &self.dir,
            "Every program ABA caught, and what it did, in your web browser",
        )?;
        let k = Key::open(self.root, &self.key_path, KEY_SET_VALUE)?;
        k.set_dword(REPORTS_MADE, 1)?;
        Ok(())
    }

    pub(super) fn registered(&self) -> bool {
        Key::open(self.root, &self.key_path, KEY_QUERY_VALUE).is_ok()
    }

    pub(super) fn register(&self, version: &str) -> anyhow::Result<()> {
        self.write_key(version)?;
        fs::create_dir_all(&self.menu_dir)?;
        // Port-only: the window when it's installed, else the terminal dashboard.
        let target = if fs::metadata(&self.app).is_ok_and(|m| m.is_file()) {
            &self.app
        } else {
            &self.exe
        };
        create_shortcut(
            &self.shortcut(),
            target,
            "",
            &self.dir,
            "See whether you're protected and what touched your baits",
        )?;
        self.add_reports_shortcut()
    }

    pub(super) fn refresh(&self, version: &str) -> anyhow::Result<()> {
        if !self.registered() {
            return self.register(version);
        }
        self.write_key(version)?;
        // An install from before there were reports gets their shortcut now, once.
        let k = Key::open(self.root, &self.key_path, KEY_QUERY_VALUE)?;
        let made = k.get_integer(REPORTS_MADE).is_ok();
        drop(k);
        if made {
            return Ok(());
        }
        fs::create_dir_all(&self.menu_dir)?;
        self.add_reports_shortcut()
    }

    pub(super) fn write_key(&self, version: &str) -> anyhow::Result<()> {
        let k = Key::create_with(self.root, &self.key_path, KEY_QUERY_VALUE | KEY_SET_VALUE)?;
        for (name, v) in [
            ("DisplayName", APP_NAME.to_string()),
            (
                "DisplayVersion",
                version.strip_prefix('v').unwrap_or(version).to_string(),
            ),
            ("Publisher", APP_PUBLISHER.to_string()),
            ("URLInfoAbout", APP_URL.to_string()),
            ("InstallLocation", self.dir.clone()),
            ("DisplayIcon", self.exe.clone()),
            ("UninstallString", uninstall_command(&self.exe, false)),
            ("QuietUninstallString", uninstall_command(&self.exe, true)),
        ] {
            k.set_string(name, &v)?;
        }
        // Changing settings and repairing are `aba configure` and `aba doctor --fix`:
        // there's nothing for Windows' Modify and Repair buttons to run.
        for name in ["NoModify", "NoRepair"] {
            k.set_dword(name, 1)?;
        }
        let kb = dir_size_kb(&self.dir);
        if kb > 0 {
            k.set_dword("EstimatedSize", kb)?;
        }
        // The day ABA was first listed; an update or a repair doesn't move it.
        if k.get_string_value("InstallDate").is_err() {
            k.set_string("InstallDate", &Local::now().format("%Y%m%d").to_string())?;
        }
        Ok(())
    }

    pub(super) fn unregister(&self) -> anyhow::Result<()> {
        let mut errs: Vec<String> = Vec::new();
        if let Err(e) = delete_key(self.root, &self.key_path)
            && !not_exist(&e)
        {
            errs.push(e.to_string());
        }
        for lnk in [self.shortcut(), self.reports_shortcut()] {
            if let Err(e) = fs::remove_file(&lnk)
                && e.kind() != io::ErrorKind::NotFound
            {
                errs.push(format!("remove {lnk}: {e}"));
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(errs.join("\n"))) // errors.Join
        }
    }
}

/// dirSizeKB adds up the files directly in dir (the program folder holds just
/// the two copies of ABA; downloaded updates in its subfolder don't count).
fn dir_size_kb(dir: &str) -> u32 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let total: u64 = entries
        .flatten()
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum();
    (total / 1024) as u32
}

// ---- writing a .lnk ----
//
// Windows only offers this through COM (IShellLink + IPersistFile).

/// COM started on this thread for as long as it lives.
pub(super) struct Com {
    started: bool,
}

impl Com {
    pub(super) fn init() -> anyhow::Result<Com> {
        // SAFETY: plain COM call; balanced by Drop.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        // S_FALSE (this thread had COM started already) still counts as a
        // start, so it gets its matching stop.
        if hr.is_ok() {
            return Ok(Com { started: true });
        }
        // RPC_E_CHANGED_MODE: started by someone else in another mode, which
        // works just as well for this.
        if hr == RPC_E_CHANGED_MODE {
            return Ok(Com { started: false });
        }
        Err(windows::core::Error::from(hr)).context("start COM")
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.started {
            // SAFETY: matches the CoInitializeEx in init.
            unsafe { CoUninitialize() };
        }
    }
}

/// createShortcut writes a shortcut at lnk that starts target with args in workDir.
fn create_shortcut(
    lnk: &str,
    target: &str,
    args: &str,
    work_dir: &str,
    description: &str,
) -> anyhow::Result<()> {
    let _com = Com::init().context("create shortcut")?;
    // SAFETY: COM calls on interfaces that live (and are released) within this scope,
    // before _com stops COM.
    unsafe {
        let link: IShellLinkW =
            CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).context("create shortcut")?;
        link.SetPath(&HSTRING::from(target))
            .context("create shortcut")?;
        link.SetArguments(&HSTRING::from(args))
            .context("create shortcut")?;
        link.SetWorkingDirectory(&HSTRING::from(work_dir))
            .context("create shortcut")?;
        link.SetDescription(&HSTRING::from(description))
            .context("create shortcut")?;
        let file: IPersistFile = link.cast().context("create shortcut")?;
        file.Save(&HSTRING::from(lnk), true)
            .with_context(|| format!("create shortcut {lnk}"))?;
    }
    Ok(())
}

/// Port-only: where aba-app.exe is set to start at sign-in (in the tray).
/// Under HKCU of whoever installs: with UAC that's the person signed in.
pub(super) const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// Port-only: whether aba-app.exe starts at sign-in, for the window's own
/// setting (the HKCU of whoever runs it).
pub fn app_autostart() -> bool {
    Autostart::system().get().is_some()
}

/// Port-only: the window's "Start at sign-in" switch: sets or removes the
/// same value `aba install` sets.
pub fn set_app_autostart(app: &str, on: bool) -> anyhow::Result<()> {
    let a = Autostart::system();
    if on { a.set(app) } else { a.remove() }
}

/// Autostart is the "start at sign-in" value. Tests point it somewhere harmless.
pub(super) struct Autostart {
    pub(super) root: HKEY,
    pub(super) key_path: String,
}

impl Autostart {
    pub(super) fn system() -> Autostart {
        Autostart {
            root: HKEY_CURRENT_USER,
            key_path: RUN_KEY.into(),
        }
    }

    /// The command line it runs: the app, closed to the tray.
    pub(super) fn command(app: &str) -> String {
        format!("\"{app}\" --tray")
    }

    pub(super) fn set(&self, app: &str) -> anyhow::Result<()> {
        let k = Key::create_with(self.root, &self.key_path, KEY_SET_VALUE)?;
        k.set_string(APP_NAME, &Autostart::command(app))?;
        Ok(())
    }

    pub(super) fn get(&self) -> Option<String> {
        Key::open(self.root, &self.key_path, KEY_QUERY_VALUE)
            .ok()?
            .get_string(APP_NAME)
    }

    /// remove: gone already is fine.
    pub(super) fn remove(&self) -> anyhow::Result<()> {
        let k = match Key::open(self.root, &self.key_path, KEY_SET_VALUE) {
            Ok(k) => k,
            Err(e) if not_exist(&e) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        match k.delete_value(APP_NAME) {
            Err(e) if !not_exist(&e) => Err(e.into()),
            _ => Ok(()),
        }
    }
}
