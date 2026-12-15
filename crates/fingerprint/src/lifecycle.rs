//! Finding lifecycle and new-code classification (P1§8–9).
//!
//! Given the findings of a *baseline* analysis and of the current one, say for
//! every current finding whether it was introduced, made worse, or already
//! existed, and which baseline findings are gone. This is pure: it never reads
//! files or the clock, and it never guesses. If the baseline is not usable the
//! caller must not call this, because "everything is new" would be a lie.

use std::collections::{BTreeMap, BTreeSet};

use core_model::{Finding, Severity};
use serde::Serialize;

use crate::matcher::{match_findings, Confidence, MatchError, MatchOptions};

/// Why a finding counts as new-code debt, or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Not present in the baseline.
    Introduced,
    /// Not in the baseline, but the same finding was resolved earlier and has come back.
    Reopened,
    /// Present in the baseline with a lower severity.
    Worsened,
    /// Present in the baseline, and the code it points at was changed.
    Affected,
    /// Present in the baseline, and nothing nearby changed. Existing debt, but
    /// see the note on [`Touch`]: this is not proof of innocence.
    Existing,
}

/// How the finding's location relates to the change between baseline and now.
///
/// A finding outside the changed lines is **not** automatically old debt: a
/// change elsewhere can alter callers, contracts or configuration. `File` and
/// `None` are therefore reported, not hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Touch {
    /// A changed line is within the finding's range.
    Lines,
    /// The file changed, but not those lines.
    File,
    /// The file did not change.
    None,
    /// There is no location, or no diff was available to compare against.
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct Classified {
    pub origin: Origin,
    /// How it was matched to the baseline; `None` for new findings. An
    /// `uncertain` confidence means the match is a best guess.
    pub matched: Option<Confidence>,
    pub previous_severity: Option<Severity>,
    pub touch: Touch,
}

impl Classified {
    /// Whether this finding is attributable to the change under review.
    #[must_use]
    pub const fn is_new_code(&self) -> bool {
        matches!(
            self.origin,
            Origin::Introduced | Origin::Reopened | Origin::Worsened
        )
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LifecycleCounts {
    pub introduced: usize,
    pub reopened: usize,
    pub worsened: usize,
    pub affected: usize,
    pub existing: usize,
    pub resolved: usize,
    /// Matches that are only a best guess.
    pub uncertain_matches: usize,
}

#[derive(Debug, Serialize)]
pub struct LifecycleReport {
    /// One entry per current finding, in the same order.
    pub classes: Vec<Classified>,
    /// Indices into the baseline findings with no counterpart now: resolved.
    pub resolved: Vec<usize>,
    pub counts: LifecycleCounts,
}

#[derive(Debug, Default, Clone)]
pub struct ClassifyOptions<'a> {
    /// Renamed files between baseline and now (old -> new).
    pub renames: BTreeMap<String, String>,
    /// Lines added or changed between baseline and now, by path now.
    /// `None` when no diff is available.
    pub changed_lines: Option<&'a BTreeMap<String, Vec<u32>>>,
    /// Files changed between baseline and now. Needed alongside the lines,
    /// because a file with only deletions has no changed lines.
    pub changed_files: Option<&'a BTreeSet<String>>,
    /// Findings that were resolved at some earlier point. A new finding that
    /// *confirmed*-matches one of these is reopened, not introduced.
    pub previously_resolved: &'a [Finding],
}

/// # Errors
/// Fails if any finding lacks a fingerprint.
pub fn classify(
    baseline: &[Finding],
    current: &[Finding],
    opts: &ClassifyOptions<'_>,
) -> Result<LifecycleReport, MatchError> {
    let m = match_findings(
        baseline,
        current,
        &MatchOptions {
            renames: opts.renames.clone(),
        },
    )?;

    let mut classes: Vec<Option<Classified>> = vec![None; current.len()];
    let mut counts = LifecycleCounts {
        resolved: m.gone.len(),
        ..LifecycleCounts::default()
    };

    for pair in &m.matched {
        let (prev, cur) = (&baseline[pair.previous], &current[pair.current]);
        let touch = touch_of(cur, opts);
        let origin = if cur.severity > prev.severity {
            counts.worsened += 1;
            Origin::Worsened
        } else if touch == Touch::Lines {
            counts.affected += 1;
            Origin::Affected
        } else {
            counts.existing += 1;
            Origin::Existing
        };
        if matches!(pair.confidence, Confidence::Uncertain(_)) {
            counts.uncertain_matches += 1;
        }
        classes[pair.current] = Some(Classified {
            origin,
            matched: Some(pair.confidence),
            previous_severity: Some(prev.severity),
            touch,
        });
    }

    // New findings: reopened if they confirmed-match something resolved earlier.
    let new: Vec<Finding> = m.new.iter().map(|&i| current[i].clone()).collect();
    let reopened: BTreeSet<usize> = if opts.previously_resolved.is_empty() || new.is_empty() {
        BTreeSet::new()
    } else {
        let r = match_findings(opts.previously_resolved, &new, &MatchOptions::default())?;
        r.matched
            .iter()
            .filter(|p| matches!(p.confidence, Confidence::Confirmed(_)))
            .map(|p| m.new[p.current])
            .collect()
    };
    for &i in &m.new {
        let origin = if reopened.contains(&i) {
            counts.reopened += 1;
            Origin::Reopened
        } else {
            counts.introduced += 1;
            Origin::Introduced
        };
        classes[i] = Some(Classified {
            origin,
            matched: None,
            previous_severity: None,
            touch: touch_of(&current[i], opts),
        });
    }

    Ok(LifecycleReport {
        classes: classes
            .into_iter()
            .map(|c| c.expect("every finding is matched or new"))
            .collect(),
        resolved: m.gone,
        counts,
    })
}

fn touch_of(f: &Finding, opts: &ClassifyOptions<'_>) -> Touch {
    let (Some(loc), Some(files)) = (&f.location, opts.changed_files) else {
        return Touch::Unknown;
    };
    if !files.contains(&loc.path) {
        return Touch::None;
    }
    let hit = opts
        .changed_lines
        .and_then(|l| l.get(&loc.path))
        .is_some_and(|lines| {
            lines
                .iter()
                .any(|&n| n >= loc.start_line && n <= loc.end_line)
        });
    if hit {
        Touch::Lines
    } else {
        Touch::File
    }
}
