//! Previews of the setup screens (Cargo feature `preview`, Go build tag
//! `preview`).

use std::time::Duration;

use super::form::FormState;
use super::steps::{StepRow, StepState, render_steps};
use super::theme::GOOD;
use super::wizard::{WizardInput, new_wizard};

/// PreviewWizard renders every page the wizard would show for the given mode
/// ("recommended", "custom", "keep"), with phone set to phone_kind.
pub fn preview_wizard(r#in: WizardInput, mode: &str, phone_kind: &str) -> Vec<String> {
    let mut w = new_wizard(r#in);
    w.set_mode(mode, phone_kind);
    let f = &mut w.form;
    let mut views: Vec<String> = Vec::new();
    for _ in 0..40 {
        let v = f.view();
        if !views.contains(&v) {
            views.push(v.clone());
        }
        f.next_group();
        if f.state() != FormState::Normal || f.view() == v {
            break;
        }
    }
    views
}

/// PreviewStep is one row for PreviewSteps: state is pending, running, done,
/// warned or failed.
#[derive(Clone, Debug, Default)]
pub struct PreviewStep {
    pub name: String,
    pub state: String,
    pub detail: String,
}

/// PreviewSteps renders the progress view.
pub fn preview_steps(title: &str, steps: &[PreviewStep], ended: Duration) -> String {
    let rows: Vec<StepRow> = steps
        .iter()
        .map(|s| StepRow {
            state: match s.state.as_str() {
                "running" => StepState::Running,
                "done" => StepState::Done,
                "warned" => StepState::Warned,
                "failed" => StepState::Failed,
                _ => StepState::Pending,
            },
            detail: s.detail.clone(),
            ..StepRow::new(&s.name)
        })
        .collect();
    render_steps(title, &rows, &GOOD.render("⠹"), ended, false)
}
