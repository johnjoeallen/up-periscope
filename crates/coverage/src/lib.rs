//! Coverage report ingestion (P1§13).
//!
//! Reports from different tools are parsed into one model, merged, validated
//! against the analysed revision's files, and summarised. Nothing here lets a
//! missing, malformed or mismatched report look like a good result:
//! unparseable input is an error, report paths that do not exist in the
//! revision and line numbers beyond a file's end are reported as issues, and
//! a kind of coverage a report does not carry (say branches) is unavailable,
//! never zero.

mod cobertura;
mod gocover;
mod jacoco;
mod lcov;
mod model;
mod validate;
mod xml;

pub use model::{Counts, CoverageError, FileCoverage, Format, Report, Summary};
pub use validate::{validate, Issue, RepoFile, Validated};

const MAX_REPORT_BYTES: usize = 256 * 1024 * 1024;

/// Recognises a report's format from its content.
#[must_use]
pub fn detect_format(data: &[u8]) -> Option<Format> {
    let head = String::from_utf8_lossy(&data[..data.len().min(4096)]);
    let first = head.lines().map(str::trim).find(|l| !l.is_empty())?;
    if first.starts_with("mode:") {
        return Some(Format::GoCover);
    }
    if first.starts_with("TN:") || first.starts_with("SF:") {
        return Some(Format::Lcov);
    }
    if first.starts_with('<') {
        // The root element decides; skip the XML declaration, DOCTYPE and comments.
        let mut rest: &str = &head;
        while let Some(i) = rest.find('<') {
            rest = &rest[i + 1..];
            if rest.starts_with('?') || rest.starts_with('!') {
                continue;
            }
            if rest.starts_with("coverage") {
                return Some(Format::Cobertura);
            }
            if rest.starts_with("report") {
                return Some(Format::Jacoco);
            }
            return None;
        }
    }
    None
}

/// Parses a report in a known format.
///
/// # Errors
/// Fails if the input is too large or malformed. A report that cannot be
/// read is an error, never an empty (and so "successful") one.
pub fn parse(format: Format, data: &[u8]) -> Result<Report, CoverageError> {
    if data.len() > MAX_REPORT_BYTES {
        return Err(CoverageError::TooLarge(data.len()));
    }
    let report = match format {
        Format::Lcov => lcov::parse(data)?,
        Format::Cobertura => cobertura::parse(data)?,
        Format::Jacoco => jacoco::parse(data)?,
        Format::GoCover => gocover::parse(data)?,
    };
    if report.files.is_empty() {
        return Err(CoverageError::Empty(format));
    }
    Ok(report)
}

/// Detects the format and parses.
///
/// # Errors
/// Fails if the format is not recognised or the report is malformed.
pub fn parse_auto(data: &[u8]) -> Result<Report, CoverageError> {
    let format = detect_format(data).ok_or(CoverageError::Unrecognised)?;
    parse(format, data)
}

#[cfg(test)]
mod tests;
