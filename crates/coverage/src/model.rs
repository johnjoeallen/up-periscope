use std::collections::BTreeMap;

use core_model::Measurement;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Lcov,
    Cobertura,
    Jacoco,
    GoCover,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CoverageError {
    #[error("unrecognised coverage report format")]
    Unrecognised,
    #[error("report is {0} bytes, over the limit")]
    TooLarge(usize),
    #[error("{0:?} report contains no coverage data")]
    Empty(Format),
    #[error("malformed {format:?} report{at}: {message}")]
    Malformed {
        format: Format,
        at: String,
        message: String,
    },
}

impl CoverageError {
    pub(crate) fn line(format: Format, line: usize, message: impl Into<String>) -> Self {
        Self::Malformed {
            format,
            at: format!(" at line {line}"),
            message: message.into(),
        }
    }

    pub(crate) fn msg(format: Format, message: impl Into<String>) -> Self {
        Self::Malformed {
            format,
            at: String::new(),
            message: message.into(),
        }
    }
}

/// Coverage of one source file. Only *executable* lines appear in `lines`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FileCoverage {
    /// Line number -> execution count.
    pub lines: BTreeMap<u32, u64>,
    /// Line number -> (covered, total) branches on that line.
    pub branches: BTreeMap<u32, (u32, u32)>,
    /// Function identity -> execution count.
    pub functions: BTreeMap<String, u64>,
}

impl FileCoverage {
    pub(crate) fn add_line(&mut self, line: u32, hits: u64) {
        let e = self.lines.entry(line).or_insert(0);
        *e = e.saturating_add(hits);
    }

    pub(crate) fn add_function(&mut self, name: String, hits: u64) {
        let e = self.functions.entry(name).or_insert(0);
        *e = e.saturating_add(hits);
    }

    pub(crate) fn add_branches(&mut self, line: u32, covered: u32, total: u32) {
        let e = self.branches.entry(line).or_insert((0, 0));
        e.0 += covered;
        e.1 += total;
    }

    pub(crate) fn merge(&mut self, other: &Self) {
        for (l, h) in &other.lines {
            self.add_line(*l, *h);
        }
        for (f, h) in &other.functions {
            self.add_function(f.clone(), *h);
        }
        // Branch identities are not comparable between tools, so take the
        // larger observation per line: a lower bound on the true merged
        // coverage, never an overstatement.
        for (l, (c, t)) in &other.branches {
            let e = self.branches.entry(*l).or_insert((0, 0));
            e.0 = e.0.max(*c);
            e.1 = e.1.max(*t);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    /// Path as written in the report (normalised to `/`); see `validate`.
    pub files: BTreeMap<String, FileCoverage>,
    /// Whether any input carried branch / function data at all. A report
    /// without it has *unavailable* branch coverage, not 0%.
    pub has_branch_data: bool,
    pub has_function_data: bool,
}

impl Report {
    /// Merges another report in. Line and function hits add up, so merging
    /// the unit and integration runs of one revision gives their union.
    pub fn merge(&mut self, other: &Self) {
        for (path, cov) in &other.files {
            self.files.entry(path.clone()).or_default().merge(cov);
        }
        self.has_branch_data |= other.has_branch_data;
        self.has_function_data |= other.has_function_data;
    }

    #[must_use]
    pub fn summary(&self) -> Summary {
        let mut lines = Counts::default();
        let mut branches = Counts::default();
        let mut functions = Counts::default();
        for f in self.files.values() {
            lines.total += f.lines.len() as u64;
            lines.covered += f.lines.values().filter(|h| **h > 0).count() as u64;
            for (c, t) in f.branches.values() {
                branches.covered += u64::from(*c);
                branches.total += u64::from(*t);
            }
            functions.total += f.functions.len() as u64;
            functions.covered += f.functions.values().filter(|h| **h > 0).count() as u64;
        }
        Summary {
            lines,
            branches: self.has_branch_data.then_some(branches),
            functions: self.has_function_data.then_some(functions),
        }
    }

    /// Line coverage of the given changed lines only (new-code coverage,
    /// P1§9). Lines that are not executable are ignored.
    #[must_use]
    pub fn lines_coverage(&self, changed: &BTreeMap<String, Vec<u32>>) -> Counts {
        let mut c = Counts::default();
        for (path, lines) in changed {
            let Some(f) = self.files.get(path) else {
                continue;
            };
            for l in lines {
                if let Some(h) = f.lines.get(l) {
                    c.total += 1;
                    c.covered += u64::from(*h > 0);
                }
            }
        }
        c
    }
}

/// Covered and total items. Percentages are always derived from these, never
/// averaged across files or modules (P2§9).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub covered: u64,
    pub total: u64,
}

impl Counts {
    /// `covered / total` as a percentage; unavailable when nothing is measurable.
    #[must_use]
    pub fn percent(&self) -> Measurement<f64> {
        if self.total == 0 {
            return Measurement::Unavailable;
        }
        #[allow(clippy::cast_precision_loss)]
        Measurement::Value(100.0 * self.covered as f64 / self.total as f64)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub lines: Counts,
    /// `None` when no input carried branch data.
    pub branches: Option<Counts>,
    pub functions: Option<Counts>,
}

impl Summary {
    #[must_use]
    pub fn line_percent(&self) -> Measurement<f64> {
        self.lines.percent()
    }

    #[must_use]
    pub fn branch_percent(&self) -> Measurement<f64> {
        self.branches
            .map_or(Measurement::Unavailable, |c| c.percent())
    }

    #[must_use]
    pub fn function_percent(&self) -> Measurement<f64> {
        self.functions
            .map_or(Measurement::Unavailable, |c| c.percent())
    }
}

pub(crate) fn normalise_path(raw: &str) -> String {
    let p = raw.trim().replace('\\', "/");
    let p = p.strip_prefix("file://").unwrap_or(&p);
    p.trim_start_matches("./").to_owned()
}
