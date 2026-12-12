use super::*;
use crate::alerts::{ANSWER_READ, Autopsy, Process, SENT_NOTHING, SENT_SOME};

fn autopsied(sent: &str) -> Alert {
    Alert {
        id: "20261126-180431-2962".into(),
        process: Some(Process {
            pid: 1,
            image: "Umbral.exe".into(),
            ..Default::default()
        }),
        autopsy: Some(Autopsy {
            answer: ANSWER_READ.into(),
            sent: sent.into(),
            headline: "It opened your Discord token store and then connected to discord.com, so assume it was sent.".into(),
            summary: vec!["Your Discord token store: 000005.ldb at 18:04:31.".into()],
            steps: vec!["Change your Discord password.".into()],
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// The autopsy popup has a "Show full report" button that opens the report
/// of the very alert it shows; Close opens nothing.
#[test]
fn autopsy_popup_opens_the_full_report() {
    for click in [true, false] {
        let (mut title, mut headline, mut text, mut icon) =
            (String::new(), String::new(), String::new(), 0);
        let mut shown: Option<String> = None;
        let a = autopsied(SENT_SOME);
        show_autopsy_with(
            &a,
            &mut |ti, h, tx, ic| {
                (title, headline, text, icon) = (ti.into(), h.into(), tx.into(), ic);
                click
            },
            &mut |a| {
                shown = Some(a.id.clone());
                Ok(())
            },
        );
        let ap = a.autopsy.as_ref().unwrap();
        assert!(
            headline == ap.headline && title.contains("Umbral.exe") && icon == MB_ICON_ERROR,
            "popup: title {title:?}, headline {headline:?}, icon {icon:#x}"
        );
        for want in [
            "000005.ldb",
            "1. Change your Discord password.",
            "The full report shows everything",
            report::WHERE,
        ] {
            assert!(text.contains(want), "popup text lacks {want:?}:\n{text}");
        }
        assert!(
            !text.contains("aba autopsy"),
            "the popup still sends people to a terminal command:\n{text}"
        );
        if click {
            assert_eq!(
                shown.as_deref(),
                Some(a.id.as_str()),
                "Show full report didn't open this alert's report"
            );
        } else {
            assert!(shown.is_none(), "Close opened the report");
        }
    }
    // Stopped before it sent anything: a warning, not an error.
    let mut icon = 0;
    show_autopsy_with(
        &autopsied(SENT_NOTHING),
        &mut |_, _, _, ic| {
            icon = ic;
            false
        },
        &mut |_| Ok(()),
    );
    assert_eq!(icon, MB_ICON_WARNING, "nothing sent: want a warning");
    // No autopsy, no popup.
    show_autopsy_with(
        &Alert {
            id: "x".into(),
            ..Default::default()
        },
        &mut |_, _, _, _| panic!("asked without an autopsy"),
        &mut |_| Ok(()),
    );
}
