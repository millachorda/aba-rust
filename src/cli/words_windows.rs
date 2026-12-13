//! The CLI's words that describe how Windows does things.

pub(super) struct Words {
    pub watched_by: &'static str,
    pub welcome_watch: &'static str,
    pub welcome_note: &'static str,
    pub test_nothing_leaves: &'static str,
    pub test_network: &'static str,
    pub uninstall_short: &'static str,
    pub uninstall_desc: &'static str,
    pub uninstall_done: &'static str,
    pub signed: &'static str,
    pub unsigned: &'static str,
    pub learn_warning: &'static str,
    pub no_rules: &'static str,
    pub ignore_example: &'static str,
    pub tricks: &'static str,
    pub catalog_short: &'static str,
    pub rename_short: &'static str,
    pub instant_long: &'static str,
    pub demo_title: &'static str,
    pub demo_summary: &'static str,
    pub demo_bait: &'static str,
    pub demo_image: &'static str,
}

/// `watchedBy` is a Go format string ("%d planted, ..."): fill it with this.
pub(super) fn watched_by(n: usize) -> String {
    WORDS.watched_by.replacen("%d", &n.to_string(), 1)
}

pub(super) const WORDS: Words = Words {
    watched_by: "%d planted, watched by Windows' own file auditing",
    welcome_watch: "Watches them with Windows' own file auditing",
    welcome_note: "no driver, no scanning, no slowdown",
    test_nothing_leaves: "You'll watch it get frozen and see the alert popup. Nothing leaves your PC.",
    test_network: "exactly the way a stealer would. Nothing leaves your PC and your network isn't touched.",
    uninstall_short: "Remove it and every bait, restoring Windows",
    uninstall_desc: "Removes the service, every bait and any network blocks, and puts Windows' audit setting\nback the way it was.",
    uninstall_done: " Windows' settings are back to how they were.",
    signed: "  signed: ",
    unsigned: "  UNSIGNED",
    learn_warning: "Only ignore software you recognise. Unsigned programs are almost never safe to ignore.",
    no_rules: "No ignore rules (Defender and Windows Search are always ignored).",
    ignore_example: r#"  aba ignore add "C:\Program Files\Backblaze\bztransmit64.exe" --signer Backblaze"#,
    tricks: "--allow-tricks needs --signer for a program outside Program Files and Windows: anything could be put at that path later",
    catalog_short: "Every bait ABA knows and whether it fits this PC",
    rename_short: "Give the baits new file names, this PC's own",
    instant_long: "Instant freeze holds every bait with a Windows oplock. When a program opens one, Windows\n\
pauses it inside the open; ABA works out who it is and, if it's suspicious, freezes it\n\
before it reads anything. The normal detection keeps running as a backup.",
    demo_title: "Possible stealer: FreeRobux.exe read your bait",
    demo_summary: r"DEMO: unsigned program running from a user-writable folder (C:\Users\you\Downloads): typical of stealers",
    demo_bait: r"C:\Users\you\Desktop\passwords.txt",
    demo_image: r"C:\Users\you\Downloads\FreeRobux.exe",
};
