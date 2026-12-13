//! The step runner: install and uninstall steps with live progress.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::anyhow;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};

use super::form::{Inline, RawMode};
use super::theme::{
    BAD, BOLD, DIM, FAINTER, GOOD, ICON_BAD, ICON_OK, ICON_WARN, LEAF, PLAIN, Style, WARN, bar,
    cells, is_tty, width,
};
use crate::install::Step;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StepState {
    Pending,
    Running,
    Done,
    Warned,
    Failed,
}

#[derive(Clone, Debug)]
pub(crate) struct StepRow {
    pub(crate) name: String,
    pub(crate) state: StepState,
    pub(crate) detail: String,
    pub(crate) took: Duration,
}

impl StepRow {
    pub(crate) fn new(name: &str) -> StepRow {
        StepRow {
            name: name.to_string(),
            state: StepState::Pending,
            detail: String::new(),
            took: Duration::ZERO,
        }
    }
}

/// bubbles' spinner.MiniDot, 12 frames a second.
const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// renderSteps draws the title, a progress bar and one line per step:
/// the step on the left, what it did on the right (wrapped below if long).
pub(crate) fn render_steps(
    title: &str,
    rows: &[StepRow],
    spin: &str,
    ended: Duration,
    failed_run: bool,
) -> String {
    let w = width().saturating_sub(2);
    let done_n = rows
        .iter()
        .filter(|r| matches!(r.state, StepState::Done | StepState::Warned))
        .count();
    let count = if !ended.is_zero() && !failed_run {
        format!("done in {:.1}s", ended.as_secs_f64())
    } else {
        format!("{done_n}/{}", rows.len())
    };
    let mut b = format!(" {}\n", BOLD.render(title));
    let bar_w = w.saturating_sub(3 + cells(&count)).min(60);
    b += &format!(
        " {}  {}\n\n",
        bar(done_n, rows.len(), bar_w),
        DIM.render(&count)
    );

    let name_w = rows.iter().map(|r| cells(&r.name)).max().unwrap_or(0);
    for r in rows {
        let name = format!("{}{}", r.name, " ".repeat(name_w - cells(&r.name)));
        let (icon, name) = match r.state {
            StepState::Pending => (FAINTER.render("·"), FAINTER.render(&name)),
            StepState::Running => (spin.to_string(), PLAIN.render(&name)),
            StepState::Done => (GOOD.render(ICON_OK), PLAIN.render(&name)),
            StepState::Warned => (WARN.render(ICON_WARN), PLAIN.render(&name)),
            StepState::Failed => (BAD.render(ICON_BAD), BAD.render(&name)),
        };
        let line = format!(" {icon} {name}");
        let mut detail = r.detail.clone();
        if r.state == StepState::Done && r.took > Duration::from_millis(1500) {
            if !detail.is_empty() {
                detail += " · ";
            }
            detail += &format!("{:.1}s", r.took.as_secs_f64());
        }
        let style = match r.state {
            StepState::Failed => BAD,
            StepState::Warned => WARN,
            _ => DIM,
        };
        let room = w as isize - cells(&line) as isize - 3;
        if detail.is_empty() || r.state == StepState::Pending {
            b += &format!("{line}\n");
        } else if cells(&detail) as isize <= room {
            b += &format!("{line}   {}\n", style.render(&detail));
        } else {
            b += &format!(
                "{line}\n{}\n",
                Style::new()
                    .padding_left(5)
                    .width(w)
                    .render(&style.render(&detail))
            );
        }
    }
    b
}

/// What the worker thread reports about one step.
struct StepDone {
    detail: anyhow::Result<String>,
    soft: bool,
    took: Duration,
}

/// RunSteps executes steps with live progress. Without a TTY it prints plainly.
pub fn run_steps(title: &str, mut steps: Vec<Step>) -> anyhow::Result<()> {
    if steps.is_empty() {
        return Ok(());
    }
    if !is_tty() {
        println!("{title}");
        for s in &mut steps {
            match (s.run)() {
                Ok(d) => println!("{ICON_OK} {} {d}", s.name),
                Err(e) if s.soft => println!("{ICON_WARN} {}: {e:#}", s.name),
                Err(e) => {
                    println!("{ICON_BAD} {}: {e:#}", s.name);
                    return Err(e.context(s.name.clone()));
                }
            }
        }
        return Ok(());
    }
    let mut rows: Vec<StepRow> = steps.iter().map(|s| StepRow::new(&s.name)).collect();
    rows[0].state = StepState::Running;
    let (tx, rx) = mpsc::channel();
    // The steps run on their own thread, one after the other, while this one
    // draws; a failed step that isn't soft ends the run.
    std::thread::spawn(move || {
        for mut s in steps {
            let t = Instant::now();
            let detail = (s.run)();
            let stop = detail.is_err() && !s.soft;
            let msg = StepDone {
                detail,
                soft: s.soft,
                took: t.elapsed(),
            };
            if tx.send(msg).is_err() || stop {
                return;
            }
        }
    });

    // Raw input only to catch ctrl+c; without it the run just can't be cancelled.
    let raw = RawMode::on().ok();
    let started = Instant::now();
    let mut ended = Duration::ZERO;
    let mut err: Option<anyhow::Error> = None;
    let mut cur = 0;
    let mut frame = 0;
    let mut screen = Inline::default();
    let spin = |f: usize| Style::new().fg(LEAF).render(SPINNER[f % SPINNER.len()]);
    loop {
        screen.draw(&render_steps(
            title,
            &rows,
            &spin(frame),
            ended,
            err.is_some(),
        ))?;
        if cur >= rows.len() || err.is_some() {
            break;
        }
        let tick = Duration::from_millis(83);
        if raw.is_some() {
            if event::poll(tick)?
                && let Event::Key(k) = event::read()?
                && k.kind != KeyEventKind::Release
                && k.code == KeyCode::Char('c')
                && k.modifiers.contains(KeyModifiers::CONTROL)
            {
                err = Some(anyhow!("cancelled"));
                continue;
            }
        } else {
            std::thread::sleep(tick);
        }
        frame += 1;
        while let Ok(msg) = rx.try_recv() {
            let r = &mut rows[cur];
            r.took = msg.took;
            match msg.detail {
                Ok(d) => {
                    r.detail = d;
                    r.state = StepState::Done;
                }
                Err(e) if msg.soft => {
                    r.state = StepState::Warned;
                    r.detail = format!("{e:#}");
                }
                Err(e) => {
                    r.state = StepState::Failed;
                    r.detail = format!("{e:#}");
                    err = Some(e.context(r.name.clone()));
                    ended = started.elapsed();
                    break;
                }
            }
            cur += 1;
            if cur >= rows.len() {
                ended = started.elapsed();
                break;
            }
            rows[cur].state = StepState::Running;
        }
    }
    drop(raw);
    match err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}
