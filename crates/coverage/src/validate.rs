use std::collections::BTreeMap;

use serde::Serialize;

use crate::model::Report;

/// A file of the analysed revision.
#[derive(Debug, Clone)]
pub struct RepoFile {
    pub path: String,
    pub line_count: u32,
}

/// Why part of a report could not be trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "issue", rename_all = "snake_case")]
pub enum Issue {
    /// The report names a file that is not in the analysed revision.
    UnknownFile { path: String },
    /// The report path fits several files in the revision.
    AmbiguousFile {
        path: String,
        candidates: Vec<String>,
    },
    /// The report has a line past the end of the file: it was generated from
    /// different source than the revision under analysis.
    LineOutOfRange {
        path: String,
        line: u32,
        file_lines: u32,
    },
}

#[derive(Debug)]
pub struct Validated {
    /// Coverage for the files that matched, re-keyed by repository path.
    pub report: Report,
    pub issues: Vec<Issue>,
}

impl Validated {
    /// Whether every part of the report matched the revision. Anything else
    /// means the coverage numbers are partial or from another revision.
    #[must_use]
    pub fn is_consistent(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Maps report paths onto the revision's files and checks line numbers.
///
/// Only matched files appear in the returned report. Unmatched, ambiguous and
/// out-of-range entries are listed as issues rather than ignored.
#[must_use]
pub fn validate(report: &Report, files: &[RepoFile]) -> Validated {
    let lines: BTreeMap<&str, u32> = files
        .iter()
        .map(|f| (f.path.as_str(), f.line_count))
        .collect();
    let mut out = Report {
        files: BTreeMap::new(),
        has_branch_data: report.has_branch_data,
        has_function_data: report.has_function_data,
    };
    let mut issues = Vec::new();

    for (reported, cov) in &report.files {
        let path = match resolve(reported, files) {
            Resolved::One(p) => p,
            Resolved::None => {
                issues.push(Issue::UnknownFile {
                    path: reported.clone(),
                });
                continue;
            }
            Resolved::Many(candidates) => {
                issues.push(Issue::AmbiguousFile {
                    path: reported.clone(),
                    candidates,
                });
                continue;
            }
        };
        let file_lines = lines[path.as_str()];
        let mut ok = true;
        for line in cov.lines.keys().chain(cov.branches.keys()) {
            if *line > file_lines {
                issues.push(Issue::LineOutOfRange {
                    path: path.clone(),
                    line: *line,
                    file_lines,
                });
                ok = false;
                break;
            }
        }
        if ok {
            out.files.entry(path).or_default().merge(cov);
        }
    }
    Validated {
        report: out,
        issues,
    }
}

enum Resolved {
    One(String),
    None,
    Many(Vec<String>),
}

fn resolve(reported: &str, files: &[RepoFile]) -> Resolved {
    if let Some(f) = files.iter().find(|f| f.path == reported) {
        return Resolved::One(f.path.clone());
    }
    let reported = reported.trim_start_matches('/');
    // The report path is longer (absolute, or has a build prefix): the
    // longest repo path that is its suffix wins.
    let suffix_of_report: Vec<&RepoFile> = files
        .iter()
        .filter(|f| reported == f.path || reported.ends_with(&format!("/{}", f.path)))
        .collect();
    if let Some(best) = suffix_of_report.iter().map(|f| f.path.len()).max() {
        let top: Vec<_> = suffix_of_report
            .into_iter()
            .filter(|f| f.path.len() == best)
            .collect();
        return if top.len() == 1 {
            Resolved::One(top[0].path.clone())
        } else {
            Resolved::Many(top.iter().map(|f| f.path.clone()).collect())
        };
    }
    // The report path is shorter (relative to a source root, e.g. a Java
    // package path): it must identify exactly one file.
    let suffix_of_repo: Vec<String> = files
        .iter()
        .filter(|f| f.path.ends_with(&format!("/{reported}")))
        .map(|f| f.path.clone())
        .collect();
    match suffix_of_repo.len() {
        0 => Resolved::None,
        1 => Resolved::One(suffix_of_repo.into_iter().next().expect("one")),
        _ => Resolved::Many(suffix_of_repo),
    }
}
