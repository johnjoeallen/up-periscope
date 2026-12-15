use quick_xml::events::Event;
use quick_xml::Reader;

use crate::model::{normalise_path, CoverageError, Format, Report};
use crate::xml::{attr, number, required};

const F: Format = Format::Jacoco;

pub(crate) fn parse(data: &[u8]) -> Result<Report, CoverageError> {
    let mut reader = Reader::from_reader(data);
    reader.config_mut().trim_text(true);
    let mut report = Report::default();
    let mut buf = Vec::new();

    let mut package = String::new();
    let mut class_file: Option<String> = None;
    let mut class_name = String::new();
    let mut method: Option<String> = None;
    let mut file: Option<String> = None;
    let mut saw_root = false;
    let mut depth = 0usize;

    let join = |pkg: &str, name: &str| {
        normalise_path(&if pkg.is_empty() {
            name.to_owned()
        } else {
            format!("{pkg}/{name}")
        })
    };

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
            Event::Start(ref e) | Event::Empty(ref e) => match e.local_name().as_ref() {
                b"report" => saw_root = true,
                b"package" => package = required(e, "name", F)?,
                b"class" => {
                    class_name = required(e, "name", F)?;
                    class_file = attr(e, "sourcefilename", F)?.map(|n| join(&package, &n));
                }
                b"method" => {
                    method = Some(format!(
                        "{class_name}.{}{}",
                        required(e, "name", F)?,
                        attr(e, "desc", F)?.unwrap_or_default()
                    ));
                }
                b"sourcefile" => {
                    let path = join(&package, &required(e, "name", F)?);
                    report.files.entry(path.clone()).or_default();
                    file = Some(path);
                }
                b"line" => {
                    let Some(path) = file.as_ref() else {
                        return Err(CoverageError::msg(F, "<line> outside a <sourcefile>"));
                    };
                    let nr: u32 = number(e, "nr", F)?;
                    let (mi, ci): (u64, u64) = (number(e, "mi", F)?, number(e, "ci", F)?);
                    let (mb, cb): (u32, u32) = (number(e, "mb", F)?, number(e, "cb", F)?);
                    if mi + ci > 0 {
                        let cov = report
                            .files
                            .get_mut(path)
                            .expect("inserted at <sourcefile>");
                        cov.add_line(nr, ci);
                        if mb + cb > 0 {
                            cov.add_branches(nr, cb, mb + cb);
                            report.has_branch_data = true;
                        }
                    }
                }
                b"counter" if method.is_some() => {
                    if attr(e, "type", F)?.as_deref() == Some("METHOD") {
                        let covered: u64 = number(e, "covered", F)?;
                        if let (Some(name), Some(path)) = (method.as_ref(), class_file.as_ref()) {
                            report
                                .files
                                .entry(path.clone())
                                .or_default()
                                .add_function(name.clone(), covered);
                            report.has_function_data = true;
                        }
                    }
                }
                _ => {}
            },
            Event::End(e) => match e.local_name().as_ref() {
                b"method" => method = None,
                b"class" => {
                    class_file = None;
                    method = None;
                }
                b"sourcefile" => file = None,
                b"package" => package.clear(),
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
        return Err(CoverageError::msg(F, "no <report> root element"));
    }
    Ok(report)
}
