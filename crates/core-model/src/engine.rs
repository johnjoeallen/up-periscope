use serde::{Deserialize, Serialize};

use crate::IncompleteReason;

/// What happened to one analysis engine in one analysis (P1§6). Every engine
/// that was selected has exactly one status; "zero findings" is only ever
/// reported for `Performed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum EngineStatus {
    Performed,
    /// Not run, deliberately (for example no files in a supported language).
    Skipped(String),
    /// Results were reused from a previous identical run.
    Cached,
    Failed(String),
    /// The tool could not be found or started.
    Unavailable(String),
    TimedOut,
}

impl EngineStatus {
    /// Whether this status means the engine's results can be trusted.
    #[must_use]
    pub const fn produced_results(&self) -> bool {
        matches!(self, Self::Performed | Self::Cached)
    }

    /// Why a *required* engine in this status makes an analysis incomplete,
    /// or `None` if it does not. A skipped engine is not a failure: it was
    /// not applicable.
    #[must_use]
    pub fn incomplete_reason(&self, engine: &str) -> Option<IncompleteReason> {
        match self {
            Self::Performed | Self::Cached | Self::Skipped(_) => None,
            Self::Failed(why) => Some(IncompleteReason::EngineFailed(format!("{engine}: {why}"))),
            Self::Unavailable(why) => Some(IncompleteReason::EngineUnavailable(format!(
                "{engine}: {why}"
            ))),
            Self::TimedOut => Some(IncompleteReason::EngineTimedOut(engine.to_owned())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_performed_and_cached_produce_results() {
        assert!(EngineStatus::Performed.produced_results());
        assert!(EngineStatus::Cached.produced_results());
        for s in [
            EngineStatus::Skipped("x".into()),
            EngineStatus::Failed("x".into()),
            EngineStatus::Unavailable("x".into()),
            EngineStatus::TimedOut,
        ] {
            assert!(!s.produced_results());
        }
    }

    #[test]
    fn failures_make_a_required_engine_incomplete_but_skips_do_not() {
        assert!(EngineStatus::Failed("boom".into())
            .incomplete_reason("e")
            .is_some());
        assert!(EngineStatus::Unavailable("no".into())
            .incomplete_reason("e")
            .is_some());
        assert!(EngineStatus::TimedOut.incomplete_reason("e").is_some());
        assert!(EngineStatus::Skipped("n/a".into())
            .incomplete_reason("e")
            .is_none());
        assert!(EngineStatus::Performed.incomplete_reason("e").is_none());
    }
}
