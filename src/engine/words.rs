//! Go: `words_windows.go`.

/// disguiseWhy: a copy of ABA's own program read a bait without the rights
/// ABA's tooling always has.
pub(super) const DISGUISE_WHY: &str = "it's a copy of ABA's own program reading a bait without admin rights: ABA never does that, so something is using it as a disguise";
pub(super) const AS_ADMIN: &str = " runs as administrator";
/// instantJudgesAdmins: on Windows a stealer often gets administrator
/// rights without you noticing (a silent UAC bypass, or one prompt you
/// clicked through), so the instant path judges elevated programs too.
pub(super) const INSTANT_JUDGES_ADMINS: bool = true;
