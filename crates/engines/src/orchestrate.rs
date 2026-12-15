use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use core_model::{Completeness, EngineStatus, Finding, IncompleteReason};

use crate::language::detect_languages;
use crate::run::{run_engine, EngineRun, RunContext};
use crate::spec::EngineDef;

#[derive(Debug)]
pub struct Outcome {
    /// One entry per selected engine, in the order given.
    pub runs: Vec<EngineRun>,
    pub completeness: Completeness,
}

impl Outcome {
    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.runs.iter().flat_map(|r| r.findings.iter())
    }
}

/// Runs every applicable engine, at most `concurrency` at a time, and works
/// out whether the evidence is complete (P1§6).
///
/// `required` lists engine ids the policy demands. A required engine that
/// failed, timed out, is unavailable, produced partly unreadable output or
/// is unknown makes the analysis incomplete. A required engine that was
/// skipped as not applicable does not.
#[must_use]
pub fn run_all(
    defs: &[EngineDef],
    required: &[&str],
    ctx: &RunContext,
    concurrency: usize,
) -> Outcome {
    let languages = detect_languages(&ctx.files);
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, EngineRun)>> = Mutex::new(Vec::new());

    std::thread::scope(|scope| {
        for _ in 0..concurrency.clamp(1, defs.len().max(1)) {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some(def) = defs.get(i) else { break };
                let run = if def.languages.is_empty()
                    || def.languages.iter().any(|l| languages.contains(l))
                {
                    run_engine(def, ctx)
                } else {
                    skipped(def, "no files in a supported language")
                };
                results.lock().expect("results lock").push((i, run));
            });
        }
    });

    let mut runs = results.into_inner().expect("results lock");
    runs.sort_by_key(|(i, _)| *i);
    let runs: Vec<EngineRun> = runs.into_iter().map(|(_, r)| r).collect();

    let mut reasons: Vec<IncompleteReason> = Vec::new();
    let known: BTreeSet<&str> = defs.iter().map(|d| d.id.as_str()).collect();
    for id in required {
        if !known.contains(id) {
            reasons.push(IncompleteReason::EngineUnavailable(format!(
                "{id}: required engine is not configured"
            )));
        }
    }
    for run in &runs {
        if !required.contains(&run.engine.as_str()) {
            continue;
        }
        if let Some(r) = run.status.incomplete_reason(&run.engine) {
            reasons.push(r);
        } else if !run.issues.is_empty() {
            reasons.push(IncompleteReason::EngineFailed(format!(
                "{}: {} result(s) could not be imported",
                run.engine,
                run.issues.len()
            )));
        }
    }
    let completeness = if reasons.is_empty() {
        Completeness::Complete
    } else {
        Completeness::Incomplete(reasons)
    };
    Outcome { runs, completeness }
}

fn skipped(def: &EngineDef, why: &str) -> EngineRun {
    EngineRun {
        engine: def.id.clone(),
        version: None,
        status: EngineStatus::Skipped(why.to_owned()),
        findings: Vec::new(),
        issues: Vec::new(),
        warnings: Vec::new(),
        duration: std::time::Duration::ZERO,
        exit_code: None,
        stderr_tail: String::new(),
    }
}
