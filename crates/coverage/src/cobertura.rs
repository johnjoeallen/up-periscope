use quick_xml::events::Event;
use quick_xml::Reader;

use crate::model::{normalise_path, CoverageError, FileCoverage, Format, Report};
use crate::xml::{attr, number, required};

const F: Format = Format::Cobertura;

pub(crate) fn parse(data: &[u8]) -> Result<Report, CoverageError> {
    let mut reader = Reader::from_reader(data);
    reader.config_mut().trim_text(true);
    let mut report = Report::default();
    let mut buf = Vec::new();

    let mut file: Option<String> = None;
    let mut method: Option<(String, Option<u64>)> = None;
    let mut saw_root = false;
    let mut depth = 0usize;

    loop {
        let ev = reader
            .read_event_into(&mut buf)
            .map_err(|e| CoverageError::msg(F, e.to_string()))?;
        match &ev {
            Event::Start(_) => depth += 1,
            Event::End(_) => depth = depth.saturating_sub(1),
            _ => {}
        }
        match ev {
            Event::Start(ref e) | Event::Empty(ref e) => {
                let is_empty = matches!(ev, Event::Empty(_));
                match e.local_name().as_ref() {
                    b"coverage" => saw_root = true,
                    b"class" => {
                        let path = normalise_path(&required(e, "filename", F)?);
                        report.files.entry(path.clone()).or_default();
                        file = Some(path);
                    }
                    b"method" if !is_empty => {
                        let sig = attr(e, "signature", F)?.unwrap_or_default();
                        method = Some((format!("{}{sig}", required(e, "name", F)?), None));
                    }
                    b"line" => {
                        let Some(path) = file.as_ref() else {
                            return Err(CoverageError::msg(F, "<line> outside a <class>"));
                        };
                        let number: u32 = number(e, "number", F)?;
                        let hits: u64 = number_u64(e, "hits")?;
                        if let Some((_, first)) = method.as_mut() {
                            // A method's hit count is its first line's.
                            first.get_or_insert(hits);
                        } else {
                            let cov = report.files.get_mut(path).expect("inserted at <class>");
                            cov.add_line(number, hits);
                            if attr(e, "branch", F)?.as_deref() == Some("true") {
                                if let Some((c, t)) = attr(e, "condition-coverage", F)?
                                    .as_deref()
                                    .and_then(branches)
                                {
                                    cov.add_branches(number, c, t);
                                    report.has_branch_data = true;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            Event::End(e) => match e.local_name().as_ref() {
                b"method" => {
                    if let (Some((name, Some(hits))), Some(path)) = (method.take(), file.as_ref()) {
                        let cov: &mut FileCoverage =
                            report.files.get_mut(path).expect("inserted at <class>");
                        cov.add_function(name, hits);
                        report.has_function_data = true;
                    }
                    method = None;
                }
                b"class" => file = None,
                _ => {}
            },
            Event::Eof => {
                if depth != 0 {
                    return Err(CoverageError::msg(
                        F,
                        "report ends inside an element (truncated?)",
                    ));
                }
                break;
            }
            _ => {}
        }
        buf.clear();
    }
    if !saw_root {
        return Err(CoverageError::msg(F, "no <coverage> root element"));
    }
    Ok(report)
}

fn number_u64(e: &quick_xml::events::BytesStart<'_>, key: &str) -> Result<u64, CoverageError> {
    number(e, key, F)
}

/// "50% (1/2)" -> (covered, total).
fn branches(s: &str) -> Option<(u32, u32)> {
    let inner = s.split_once('(')?.1.strip_suffix(')')?;
    let (c, t) = inner.split_once('/')?;
    Some((c.trim().parse().ok()?, t.trim().parse().ok()?))
}
