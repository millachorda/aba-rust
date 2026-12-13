// STUB (cli core branch): the real file comes from the "views" agent at merge.

/// Screen is one rendered terminal screen for design review.
pub struct Screen {
    pub name: String,
    pub ansi: String,
}

/// Previews renders every screen people see, from sample data.
pub fn previews() -> Vec<Screen> {
    Vec::new()
}
