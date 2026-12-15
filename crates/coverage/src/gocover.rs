use std::collections::BTreeMap;

use crate::model::{normalise_path, CoverageError, Format, Report};

const F: Format = Format::GoCover;

/// `mode: set|count|atomic`, then `file:startLine.col,endLine.col numStmt count`.
/// A block marks every line it spans; a line's count is the largest count of
/// any block covering it.
pub(crate) fn parse(data: &[u8]) -> Result<Report, CoverageError> {
    let text =
        std::str::from_utf8(data).map_err(|e| CoverageError::msg(F, format!("not UTF-8: {e}")))?;
    let mut lines = text.lines().enumerate();
    match lines.next() {
        Some((_, l)) if l.trim().starts_with("mode:") => {}
        _ => return Err(CoverageError::line(F, 1, "missing \"mode:\" header")),
    }
    let mut per_file: BTreeMap<String, BTreeMap<u32, u64>> = BTreeMap::new();
    for (i, raw) in lines {
        let n = i + 1;
        let l = raw.trim();
        if l.is_empty() {
            continue;
        }
        let bad = |m: &str| CoverageError::line(F, n, m.to_owned());
        let (name, rest) = l
            .rsplit_once(':')
            .ok_or_else(|| bad("expected file:range"))?;
        let mut parts = rest.split_whitespace();
        let range = parts.next().ok_or_else(|| bad("missing range"))?;
        parts.next().ok_or_else(|| bad("missing statement count"))?;
        let count: u64 = parts
            .next()
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| bad("invalid count"))?;
        let (start, end) = range
            .split_once(',')
            .ok_or_else(|| bad("range needs start,end"))?;
        let line_of = |p: &str| -> Result<u32, CoverageError> {
            p.split('.')
                .next()
                .and_then(|x| x.parse().ok())
                .ok_or_else(|| bad("invalid line number"))
        };
        let (s, e) = (line_of(start)?, line_of(end)?);
        if s == 0 || e < s {
            return Err(bad("invalid line range"));
        }
        let entry = per_file.entry(normalise_path(name)).or_default();
        for ln in s..=e {
            let c = entry.entry(ln).or_insert(0);
            *c = (*c).max(count);
        }
    }
    let mut report = Report::default();
    for (path, lines) in per_file {
        report.files.insert(
            path,
            crate::model::FileCoverage {
                lines,
                ..Default::default()
            },
        );
    }
    Ok(report)
}
