// STUB (cli core branch): the real file comes from the "views" agent at merge.

/// Screen is one rendered terminal screen for design review.
pub struct Screen {
    pub name: String,
    pub ansi: String,
}

/// Previews renders every screen people see, from sample data.
pub fn previews() -> Vec<Screen> {
    // What the real preview.rs uses from the core.
    let _ = (
        super::root::new_root,
        super::root::render_welcome,
        super::root::root_help,
        super::install::render_done_card,
        super::commands::render_test_result,
    );
    Vec::new()
}
