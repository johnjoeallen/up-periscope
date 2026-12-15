use quick_xml::events::BytesStart;

use crate::model::{CoverageError, Format};

pub(crate) fn attr(
    e: &BytesStart<'_>,
    key: &str,
    format: Format,
) -> Result<Option<String>, CoverageError> {
    for a in e.attributes() {
        let a = a.map_err(|x| CoverageError::msg(format, format!("bad attribute: {x}")))?;
        if a.key.as_ref() == key.as_bytes() {
            let v = a
                .unescape_value()
                .map_err(|x| CoverageError::msg(format, format!("bad attribute value: {x}")))?;
            return Ok(Some(v.into_owned()));
        }
    }
    Ok(None)
}

pub(crate) fn required(
    e: &BytesStart<'_>,
    key: &str,
    format: Format,
) -> Result<String, CoverageError> {
    attr(e, key, format)?.ok_or_else(|| {
        CoverageError::msg(
            format,
            format!(
                "<{}> is missing the {key:?} attribute",
                String::from_utf8_lossy(e.name().as_ref())
            ),
        )
    })
}

pub(crate) fn number<T: std::str::FromStr>(
    e: &BytesStart<'_>,
    key: &str,
    format: Format,
) -> Result<T, CoverageError> {
    let v = required(e, key, format)?;
    v.trim()
        .parse()
        .map_err(|_| CoverageError::msg(format, format!("{key}={v:?} is not a valid number")))
}
