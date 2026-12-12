#![cfg(feature = "preview")]
//! Go: `preview.go` (build tag `preview`).

use crate::classify::Verdict;
use crate::detect::Mine;

/// MineVerdictForPreview is a miner's verdict, for the screen previews.
pub fn mine_verdict_for_preview(m: Option<&Mine>, image: &str) -> Verdict {
    super::mine_verdict(m, image, true)
}
