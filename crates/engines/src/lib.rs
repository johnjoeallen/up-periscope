//! The analysis-engine framework (P1§5–6).
//!
//! An [`EngineDef`] declares an external tool's capabilities and how to run
//! and parse it. The runner executes it with a scrubbed environment, a
//! timeout and an output cap, and reports an explicit [`core_model::EngineStatus`].
//! A failed, unavailable or timed-out engine is never reported as having
//! found nothing.

mod builtin;
mod language;
mod orchestrate;
mod run;
mod spec;

pub use builtin::{builtin_engines, gitleaks, opengrep, ruff, shellcheck};
pub use language::{detect_languages, Language};
pub use orchestrate::{run_all, Outcome};
pub use run::{run_engine, EngineRun, RunContext};
pub use spec::{EngineDef, OutputMode, Parser};

#[cfg(test)]
mod tests;
