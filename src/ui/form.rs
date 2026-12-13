//! The forms ABA asks questions with: what Go gets from charmbracelet/huh
//! with ABA's `Theme()` and `KeyMap()` (type-to-filter off), reduced to the
//! fields ABA uses. A form is a pure state machine (`update` with a key,
//! `view` for the screen); `run` drives it in the terminal.

use std::io::Write;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use super::theme::{FAINT, INK, JAW, LEAF, MUTED, SHADE, Style, TEXT, cells, width, wrap};

/// The user pressed ctrl+c (huh.ErrUserAborted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrUserAborted;

impl std::fmt::Display for ErrUserAborted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("user aborted")
    }
}

impl std::error::Error for ErrUserAborted {}

/// Where a form is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormState {
    Normal,
    Completed,
    Aborted,
}

/// One choice of a Select or MultiSelect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectOption {
    pub key: String,
    pub value: String,
    pub selected: bool,
}

/// NewOption: label and value.
pub fn option(key: impl Into<String>, value: impl Into<String>) -> SelectOption {
    SelectOption {
        key: key.into(),
        value: value.into(),
        selected: false,
    }
}

impl SelectOption {
    pub fn selected(mut self, s: bool) -> SelectOption {
        self.selected = s;
        self
    }
}

/// A field's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Str(String),
    Bool(bool),
    List(Vec<String>),
}

type DescFn = Box<dyn Fn(&Form) -> String>;
type HideFn = Box<dyn Fn(&Form) -> bool>;

enum Validator {
    Str(fn(&str) -> Result<(), &'static str>),
    List(fn(&[String]) -> Result<(), &'static str>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Note,
    Select,
    MultiSelect,
    Confirm,
    Input,
}

/// One question (or a note) on a form.
pub struct Field {
    kind: Kind,
    key: String,
    title: String,
    desc: String,
    desc_fn: Option<DescFn>,
    options: Vec<SelectOption>,
    value: Value,
    affirmative: String,
    negative: String,
    placeholder: String,
    password: bool,
    height: usize,
    validate: Option<Validator>,
    err: Option<&'static str>,
    cursor: usize,
    /// Input: cursor position in characters
    pos: usize,
}

impl Field {
    fn new(kind: Kind, key: &str, title: &str, value: Value) -> Field {
        Field {
            kind,
            key: key.into(),
            title: title.into(),
            desc: String::new(),
            desc_fn: None,
            options: Vec::new(),
            value,
            affirmative: "Yes".into(),
            negative: "No".into(),
            placeholder: String::new(),
            password: false,
            height: 0,
            validate: None,
            err: None,
            cursor: 0,
            pos: 0,
        }
    }
    pub fn note(title: &str) -> Field {
        Field::new(Kind::Note, "", title, Value::Str(String::new()))
    }
    pub fn select(key: &str, title: &str) -> Field {
        Field::new(Kind::Select, key, title, Value::Str(String::new()))
    }
    pub fn multi_select(key: &str, title: &str) -> Field {
        Field::new(Kind::MultiSelect, key, title, Value::List(Vec::new()))
    }
    pub fn confirm(key: &str, title: &str) -> Field {
        Field::new(Kind::Confirm, key, title, Value::Bool(false))
    }
    pub fn input(key: &str, title: &str) -> Field {
        Field::new(Kind::Input, key, title, Value::Str(String::new()))
    }
    pub fn description(mut self, s: impl Into<String>) -> Field {
        self.desc = s.into();
        self
    }
    /// DescriptionFunc: worked out again on every screen.
    pub fn description_fn(mut self, f: impl Fn(&Form) -> String + 'static) -> Field {
        self.desc_fn = Some(Box::new(f));
        self
    }
    pub fn options(mut self, o: Vec<SelectOption>) -> Field {
        self.options = o;
        self
    }
    pub fn value(mut self, v: Value) -> Field {
        self.value = v;
        self
    }
    pub fn affirmative(mut self, s: &str) -> Field {
        self.affirmative = s.into();
        self
    }
    pub fn negative(mut self, s: &str) -> Field {
        self.negative = s.into();
        self
    }
    pub fn placeholder(mut self, s: &str) -> Field {
        self.placeholder = s.into();
        self
    }
    /// EchoMode(EchoModePassword).
    pub fn password(mut self) -> Field {
        self.password = true;
        self
    }
    pub fn height(mut self, h: usize) -> Field {
        self.height = h;
        self
    }
    pub fn validate(mut self, f: fn(&str) -> Result<(), &'static str>) -> Field {
        self.validate = Some(Validator::Str(f));
        self
    }
    pub fn validate_list(mut self, f: fn(&[String]) -> Result<(), &'static str>) -> Field {
        self.validate = Some(Validator::List(f));
        self
    }

    /// Lines up the cursor (Select) and the ticks (MultiSelect) with the value.
    fn init(&mut self) {
        match (&self.kind, &mut self.value) {
            (Kind::Select, Value::Str(v)) => {
                self.cursor = self.options.iter().position(|o| o.value == *v).unwrap_or(0);
            }
            (Kind::MultiSelect, Value::List(v)) => {
                for o in &mut self.options {
                    o.selected = o.selected || v.contains(&o.value);
                }
                *v = selected_values(&self.options);
            }
            (Kind::Input, Value::Str(v)) => self.pos = v.chars().count(),
            _ => {}
        }
    }

    fn check(&self) -> Result<(), &'static str> {
        match (&self.validate, &self.value) {
            (Some(Validator::Str(f)), Value::Str(v)) => f(v),
            (Some(Validator::List(f)), Value::List(v)) => f(v),
            _ => Ok(()),
        }
    }
}

fn selected_values(o: &[SelectOption]) -> Vec<String> {
    o.iter()
        .filter(|o| o.selected)
        .map(|o| o.value.clone())
        .collect()
}

/// A page of the form, skipped while its hide function says so.
pub struct Group {
    fields: Vec<Field>,
    hide: Option<HideFn>,
}

impl Group {
    pub fn new(fields: Vec<Field>) -> Group {
        Group { fields, hide: None }
    }
    /// WithHideFunc.
    pub fn hide(mut self, f: impl Fn(&Form) -> bool + 'static) -> Group {
        self.hide = Some(Box::new(f));
        self
    }
}

/// A form: groups shown one at a time.
pub struct Form {
    groups: Vec<Group>,
    group: usize,
    field: usize,
    state: FormState,
    width: usize,
}

impl Form {
    pub fn new(groups: Vec<Group>) -> Form {
        let mut f = Form {
            groups,
            group: 0,
            field: 0,
            state: FormState::Normal,
            width: 0,
        };
        for g in &mut f.groups {
            for x in &mut g.fields {
                x.init();
            }
        }
        match (0..f.groups.len()).find(|&g| f.visible(g)) {
            Some(g) => f.focus_group(g, false),
            None => f.state = FormState::Completed,
        }
        f
    }

    /// WithWidth.
    pub fn width(mut self, w: usize) -> Form {
        self.width = w;
        self
    }

    pub fn state(&self) -> FormState {
        self.state
    }

    fn get(&self, key: &str) -> Option<&Value> {
        self.groups
            .iter()
            .flat_map(|g| &g.fields)
            .find(|f| f.kind != Kind::Note && f.key == key)
            .map(|f| &f.value)
    }

    /// A Select's or an Input's answer ("" if there's no such field).
    pub fn str(&self, key: &str) -> String {
        match self.get(key) {
            Some(Value::Str(s)) => s.clone(),
            _ => String::new(),
        }
    }

    /// A Confirm's answer (false if there's no such field).
    pub fn bool(&self, key: &str) -> bool {
        matches!(self.get(key), Some(Value::Bool(true)))
    }

    /// A MultiSelect's answer.
    pub fn list(&self, key: &str) -> Vec<String> {
        match self.get(key) {
            Some(Value::List(v)) => v.clone(),
            _ => Vec::new(),
        }
    }

    /// Sets an answer as if it had been chosen (previews).
    pub fn set(&mut self, key: &str, v: Value) {
        for f in self.groups.iter_mut().flat_map(|g| &mut g.fields) {
            if f.kind != Kind::Note && f.key == key {
                f.value = v.clone();
                f.init();
            }
        }
    }

    fn visible(&self, g: usize) -> bool {
        self.groups[g].hide.as_ref().is_none_or(|h| !h(self))
    }

    fn focusable(&self, g: usize) -> Vec<usize> {
        (0..self.groups[g].fields.len())
            .filter(|&i| self.groups[g].fields[i].kind != Kind::Note)
            .collect()
    }

    fn focus_group(&mut self, g: usize, last: bool) {
        self.group = g;
        let f = self.focusable(g);
        self.field = if last { f.last() } else { f.first() }
            .copied()
            .unwrap_or(0);
    }

    fn cur(&mut self) -> &mut Field {
        &mut self.groups[self.group].fields[self.field]
    }

    /// NextGroup: on to the next group that isn't hidden, or done.
    pub fn next_group(&mut self) {
        match (self.group + 1..self.groups.len()).find(|&g| self.visible(g)) {
            Some(g) => self.focus_group(g, false),
            None => self.state = FormState::Completed,
        }
    }

    fn prev_group(&mut self) {
        if let Some(g) = (0..self.group).rev().find(|&g| self.visible(g)) {
            self.focus_group(g, true);
        }
    }

    fn next_field(&mut self) {
        // huh sets a Select's value from the cursor on the way out too.
        let f = self.cur();
        if f.kind == Kind::Select && !f.options.is_empty() {
            f.value = Value::Str(f.options[f.cursor].value.clone());
        }
        if let Err(e) = self.cur().check() {
            self.cur().err = Some(e);
            return;
        }
        self.cur().err = None;
        match self
            .focusable(self.group)
            .into_iter()
            .find(|&i| i > self.field)
        {
            Some(i) => self.field = i,
            None => self.next_group(),
        }
    }

    fn prev_field(&mut self) {
        match self
            .focusable(self.group)
            .into_iter()
            .rev()
            .find(|&i| i < self.field)
        {
            Some(i) => self.field = i,
            None => self.prev_group(),
        }
    }

    /// Update handles one key press.
    pub fn update(&mut self, k: KeyEvent) {
        if self.state != FormState::Normal {
            return;
        }
        // AltGr arrives as ctrl+alt (Windows): that's a character ("@" on many
        // layouts), not a shortcut.
        let altgr = k
            .modifiers
            .contains(KeyModifiers::CONTROL | KeyModifiers::ALT);
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL) && !altgr;
        if ctrl && k.code == KeyCode::Char('c') {
            self.state = FormState::Aborted;
            return;
        }
        match k.code {
            KeyCode::BackTab => return self.prev_field(),
            KeyCode::Tab => return self.next_field(),
            _ => {}
        }
        let f = self.cur();
        match f.kind {
            Kind::Note => {
                if k.code == KeyCode::Enter {
                    self.next_field();
                }
            }
            Kind::Select | Kind::MultiSelect => {
                let n = f.options.len();
                let multi = f.kind == Kind::MultiSelect;
                match k.code {
                    KeyCode::Up | KeyCode::Char('k') if !ctrl => {
                        f.cursor = f.cursor.saturating_sub(1)
                    }
                    KeyCode::Char('k' | 'p') if ctrl => f.cursor = f.cursor.saturating_sub(1),
                    KeyCode::Down | KeyCode::Char('j') if !ctrl => {
                        f.cursor = (f.cursor + 1).min(n.saturating_sub(1))
                    }
                    KeyCode::Char('j' | 'n') if ctrl => {
                        f.cursor = (f.cursor + 1).min(n.saturating_sub(1))
                    }
                    KeyCode::Home | KeyCode::Char('g') => f.cursor = 0,
                    KeyCode::End | KeyCode::Char('G') => f.cursor = n.saturating_sub(1),
                    KeyCode::Char(' ' | 'x') if multi && n > 0 => {
                        f.options[f.cursor].selected ^= true;
                        f.value = Value::List(selected_values(&f.options));
                    }
                    KeyCode::Char('a') if multi && ctrl => {
                        let all = f.options.iter().all(|o| o.selected);
                        f.options.iter_mut().for_each(|o| o.selected = !all);
                        f.value = Value::List(selected_values(&f.options));
                    }
                    KeyCode::Enter => return self.next_field(),
                    _ => {}
                }
                // A Select's value follows the cursor (descriptions depend on it).
                if !multi && n > 0 {
                    f.value = Value::Str(f.options[f.cursor].value.clone());
                }
            }
            Kind::Confirm => match k.code {
                KeyCode::Left | KeyCode::Right | KeyCode::Char('h' | 'l') => {
                    if let Value::Bool(b) = &mut f.value {
                        *b = !*b;
                    }
                }
                KeyCode::Char('y' | 'Y') => {
                    f.value = Value::Bool(true);
                    self.next_field();
                }
                KeyCode::Char('n' | 'N') => {
                    f.value = Value::Bool(false);
                    self.next_field();
                }
                KeyCode::Enter => self.next_field(),
                _ => {}
            },
            Kind::Input => {
                let Value::Str(v) = &mut f.value else { return };
                let mut chars: Vec<char> = v.chars().collect();
                match k.code {
                    KeyCode::Enter => return self.next_field(),
                    KeyCode::Char('a') if ctrl => f.pos = 0,
                    KeyCode::Char('e') if ctrl => f.pos = chars.len(),
                    KeyCode::Char('u') if ctrl => {
                        chars.drain(..f.pos);
                        f.pos = 0;
                    }
                    KeyCode::Char('k') if ctrl => chars.truncate(f.pos),
                    KeyCode::Char(c)
                        if altgr
                            || !k
                                .modifiers
                                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                    {
                        chars.insert(f.pos, c);
                        f.pos += 1;
                    }
                    KeyCode::Backspace if f.pos > 0 => {
                        f.pos -= 1;
                        chars.remove(f.pos);
                    }
                    KeyCode::Delete if f.pos < chars.len() => {
                        chars.remove(f.pos);
                    }
                    KeyCode::Left => f.pos = f.pos.saturating_sub(1),
                    KeyCode::Right => f.pos = (f.pos + 1).min(chars.len()),
                    KeyCode::Home => f.pos = 0,
                    KeyCode::End => f.pos = chars.len(),
                    _ => {}
                }
                let new: String = chars.into_iter().collect();
                if *v != new {
                    *v = new;
                    f.err = None;
                }
            }
        }
    }

    fn is_first(&self) -> bool {
        self.focusable(self.group).first() == Some(&self.field)
            && !(0..self.group).any(|g| self.visible(g))
    }

    fn is_last(&self) -> bool {
        self.focusable(self.group).last() == Some(&self.field)
            && !(self.group + 1..self.groups.len()).any(|g| self.visible(g))
    }

    /// View draws the current group, its errors and the key help.
    pub fn view(&self) -> String {
        if self.state != FormState::Normal {
            return String::new();
        }
        let w = if self.width > 0 { self.width } else { width() };
        let inner = w.saturating_sub(3).max(10);
        let g = &self.groups[self.group];
        let mut parts = Vec::new();
        for (i, f) in g.fields.iter().enumerate() {
            let focused = i == self.field && f.kind != Kind::Note;
            parts.push(self.field_view(f, focused, inner));
        }
        let mut out = parts.join("\n\n");
        let errs: Vec<String> = g
            .fields
            .iter()
            .filter_map(|f| f.err)
            .map(|e| Style::new().fg(JAW).render(e))
            .collect();
        if !errs.is_empty() {
            out += &format!("\n\n{}", errs.join("\n"));
        }
        out += &format!("\n\n{}\n", self.help());
        out
    }

    fn field_view(&self, f: &Field, focused: bool, inner: usize) -> String {
        let mut lines: Vec<String> = Vec::new();
        let title = if f.kind == Kind::Note {
            Style::new()
                .fg(LEAF)
                .bold(true)
                .margin_bottom(1)
                .render(&f.title)
        } else if focused {
            Style::new().fg(TEXT).bold(true).render(&f.title)
        } else {
            Style::new().fg(MUTED).render(&f.title)
        };
        let err = if f.err.is_some() {
            Style::new().fg(JAW).render(" *")
        } else {
            String::new()
        };
        if !f.title.is_empty() {
            lines.push(title + &err);
        }
        let desc = match &f.desc_fn {
            Some(d) => d(self),
            None => f.desc.clone(),
        };
        if !desc.is_empty() {
            lines.push(Style::new().fg(MUTED).render(&wrap(&desc, inner)));
        }
        let selector = |on: bool| {
            if on && focused {
                Style::new().fg(LEAF).bold(true).render("› ")
            } else {
                "  ".to_string()
            }
        };
        match f.kind {
            Kind::Note => {}
            Kind::Select => {
                for (i, o) in f.options.iter().enumerate() {
                    if i == f.cursor {
                        lines.push(selector(true) + &Style::new().fg(TEXT).render(&o.key));
                    } else {
                        lines.push(format!("  {}", Style::new().fg(MUTED).render(&o.key)));
                    }
                }
            }
            Kind::MultiSelect => {
                let rows = if f.height > 2 {
                    f.height - 2
                } else {
                    f.options.len()
                };
                // shortcut: the list scrolls so the cursor stays on the last
                // visible row (huh keeps a viewport offset).
                let off = f.cursor.saturating_sub(rows.saturating_sub(1));
                for (i, o) in f.options.iter().enumerate().skip(off).take(rows) {
                    let (pre, st) = if o.selected {
                        (
                            Style::new().fg(LEAF).bold(true).render("✓ "),
                            Style::new().fg(TEXT),
                        )
                    } else {
                        (Style::new().fg(FAINT).render("· "), Style::new().fg(MUTED))
                    };
                    lines.push(selector(i == f.cursor) + &pre + &st.render(&o.key));
                }
            }
            Kind::Confirm => {
                let on = matches!(f.value, Value::Bool(true));
                let button = Style::new().padding(0, 2).margin_right(1);
                let focus = button.fg(INK).bg(LEAF).bold(true);
                let blur = button.fg(MUTED).bg(SHADE);
                let (y, n) = if on { (focus, blur) } else { (blur, focus) };
                lines.push(y.render(&f.affirmative) + &n.render(&f.negative));
            }
            Kind::Input => {
                let Value::Str(v) = &f.value else {
                    return String::new();
                };
                let shown: Vec<char> = if f.password {
                    v.chars().map(|_| '*').collect()
                } else {
                    v.chars().collect()
                };
                let mut line = Style::new().fg(LEAF).render("> ");
                if shown.is_empty() && !f.placeholder.is_empty() {
                    let mut p = f.placeholder.chars();
                    let first = p.next().map(String::from).unwrap_or_default();
                    if focused {
                        line += &Style::new().fg(LEAF).reverse().render(&first);
                    } else {
                        line += &Style::new().fg(FAINT).render(&first);
                    }
                    line += &Style::new().fg(FAINT).render(p.as_str());
                } else {
                    let text =
                        |s: &[char]| Style::new().fg(TEXT).render(&s.iter().collect::<String>());
                    line += &text(&shown[..f.pos.min(shown.len())]);
                    if focused {
                        let at = shown.get(f.pos).map_or(" ".to_string(), char::to_string);
                        line += &Style::new().fg(LEAF).reverse().render(&at);
                        line += &text(&shown[(f.pos + 1).min(shown.len())..]);
                    } else {
                        line += &text(&shown[f.pos.min(shown.len())..]);
                    }
                }
                lines.push(line);
            }
        }
        let body = lines.join("\n");
        let mark = if focused {
            Style::new().fg(LEAF).render("┃")
        } else {
            " ".to_string()
        };
        body.split('\n')
            .map(|l| format!("{mark}  {l}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn help(&self) -> String {
        let f = &self.groups[self.group].fields[self.field];
        let next = if self.is_last() { "submit" } else { "next" };
        let mut keys: Vec<(&str, &str)> = match f.kind {
            Kind::Select => vec![("↑", "up"), ("↓", "down")],
            Kind::MultiSelect => vec![("x", "toggle"), ("↑", "up"), ("↓", "down")],
            Kind::Confirm => vec![("←/→", "toggle")],
            _ => vec![],
        };
        if !self.is_first() {
            keys.push(("shift+tab", "back"));
        }
        keys.push(("enter", next));
        if f.kind == Kind::Confirm {
            keys.push(("y", f.affirmative.as_str()));
            keys.push(("n", f.negative.as_str()));
        }
        let key = Style::new().fg(MUTED);
        let desc = Style::new().fg(FAINT);
        keys.iter()
            .map(|(k, d)| format!("{} {}", key.render(k), desc.render(d)))
            .collect::<Vec<_>>()
            .join(&desc.render(" • "))
    }

    /// Run asks the questions in the terminal. Err(ErrUserAborted) on ctrl+c.
    pub fn run(&mut self) -> anyhow::Result<()> {
        let _raw = RawMode::on()?;
        let mut r = Inline::default();
        while self.state == FormState::Normal {
            r.draw(&self.view())?;
            if let Event::Key(k) = event::read()?
                && k.kind != KeyEventKind::Release
            {
                self.update(k);
            }
        }
        // huh leaves nothing on screen once the form is done.
        r.draw("")?;
        if self.state == FormState::Aborted {
            return Err(ErrUserAborted.into());
        }
        Ok(())
    }
}

/// Raw keyboard input and a hidden cursor while it lives.
pub(crate) struct RawMode;

impl RawMode {
    pub(crate) fn on() -> anyhow::Result<RawMode> {
        crossterm::terminal::enable_raw_mode()?;
        let _ = crossterm::execute!(std::io::stdout(), crossterm::cursor::Hide);
        Ok(RawMode)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = crossterm::execute!(std::io::stdout(), crossterm::cursor::Show);
        let _ = crossterm::terminal::disable_raw_mode();
    }
}

/// Redraws a view in place, below the cursor (bubbletea's inline renderer).
#[derive(Default)]
pub(crate) struct Inline {
    lines: usize,
}

impl Inline {
    pub(crate) fn draw(&mut self, view: &str) -> std::io::Result<()> {
        let mut out = String::from("\r");
        if self.lines > 0 {
            out += &format!("\x1b[{}F", self.lines);
        }
        out += "\x1b[J";
        out += &view.replace('\n', "\r\n");
        // Lines too long for the terminal take more than one row.
        let cols = crossterm::terminal::size().map_or(0, |s| s.0 as usize);
        self.lines = view
            .split('\n')
            .enumerate()
            .map(|(i, l)| {
                let extra = cells(l).saturating_sub(1).checked_div(cols).unwrap_or(0);
                extra + usize::from(i > 0)
            })
            .sum();
        let mut o = std::io::stdout();
        o.write_all(out.as_bytes())?;
        o.flush()
    }
}

#[cfg(test)]
pub(crate) fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}
