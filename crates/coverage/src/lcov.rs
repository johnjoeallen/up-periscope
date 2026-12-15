use crate::model::{normalise_path, CoverageError, FileCoverage, Format, Report};

const F: Format = Format::Lcov;

/// Path, its coverage, and the FN / FNDA records seen so far.
type Record = (String, FileCoverage, Vec<(String, u32)>, Vec<(String, u64)>);

pub(crate) fn parse(data: &[u8]) -> Result<Report, CoverageError> {
    let text =
        std::str::from_utf8(data).map_err(|e| CoverageError::msg(F, format!("not UTF-8: {e}")))?;
    let mut report = Report::default();
    let mut current: Option<Record> = None;

    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with("TN:") {
            continue;
        }
        if let Some(path) = line.strip_prefix("SF:") {
            if current.is_some() {
                return Err(CoverageError::line(F, n, "SF: inside an unfinished record"));
            }
            current = Some((
                normalise_path(path),
                FileCoverage::default(),
                Vec::new(),
                Vec::new(),
            ));
            continue;
        }
        if line == "end_of_record" {
            let (path, mut cov, fns, fnda) = current
                .take()
                .ok_or_else(|| CoverageError::line(F, n, "end_of_record outside a record"))?;
            for (name, _line) in fns {
                let hits = fnda.iter().find(|(f, _)| *f == name).map_or(0, |(_, h)| *h);
                cov.add_function(name, hits);
                report.has_function_data = true;
            }
            if !cov.branches.is_empty() {
                report.has_branch_data = true;
            }
            report.files.entry(path).or_default().merge(&cov);
            continue;
        }
        let Some((tag, value)) = line.split_once(':') else {
            return Err(CoverageError::line(
                F,
                n,
                format!("unrecognised line {line:?}"),
            ));
        };
        let Some((_, cov, fns, fnda)) = current.as_mut() else {
            return Err(CoverageError::line(F, n, format!("{tag}: before any SF:")));
        };
        match tag {
            "DA" => {
                let mut p = value.split(',');
                let ln = num::<u32>(p.next(), n, "line number")?;
                let hits = num::<u64>(p.next(), n, "hit count")?;
                if ln == 0 {
                    return Err(CoverageError::line(F, n, "line numbers start at 1"));
                }
                cov.add_line(ln, hits);
            }
            "FN" => {
                let (l, name) = value
                    .split_once(',')
                    .ok_or_else(|| CoverageError::line(F, n, "FN needs line,name"))?;
                fns.push((name.to_owned(), num::<u32>(Some(l), n, "function line")?));
            }
            "FNDA" => {
                let (h, name) = value
                    .split_once(',')
                    .ok_or_else(|| CoverageError::line(F, n, "FNDA needs hits,name"))?;
                fnda.push((name.to_owned(), num::<u64>(Some(h), n, "function hits")?));
            }
            "BRDA" => {
                let mut p = value.split(',');
                let ln = num::<u32>(p.next(), n, "line number")?;
                p.next();
                p.next();
                let taken = match p.next() {
                    Some("-") => 0,
                    other => num::<u64>(other, n, "branch taken count")?,
                };
                cov.add_branches(ln, u32::from(taken > 0), 1);
            }
            // Summary and other records (LF, LH, FNF, FNH, BRF, BRH, VER…) are
            // recomputed from the detail records, so they are ignored.
            _ => {}
        }
    }
    if current.is_some() {
        return Err(CoverageError::msg(
            F,
            "report ends inside a record (truncated?)",
        ));
    }
    Ok(report)
}

fn num<T: std::str::FromStr>(v: Option<&str>, line: usize, what: &str) -> Result<T, CoverageError> {
    v.and_then(|s| s.trim().parse().ok())
        .ok_or_else(|| CoverageError::line(F, line, format!("invalid {what}")))
}
