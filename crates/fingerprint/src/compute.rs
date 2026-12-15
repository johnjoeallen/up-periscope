use std::collections::HashMap;

use core_model::{Finding, Fingerprint, FingerprintBasis, Language};
use periscope_structure::{analyse, tokenise, Token};
use sha2::{Digest, Sha256};

use crate::FINGERPRINT_VERSION;

const MAX_FLAGGED_LINES: u32 = 200;
const NEIGHBOURHOOD_TOKENS: usize = 8;

struct FileInfo {
    text: String,
    tokens: Option<Vec<Token>>,
    /// (qualified name, start line, end line) of functions and types.
    scopes: Vec<(String, usize, usize)>,
}

/// Computes fingerprints, reading each source file at most once.
///
/// `read` returns the text of a repository-relative path *at the revision
/// being analysed*, or `None` if it cannot be read.
pub struct Fingerprinter<F: Fn(&str) -> Option<String>> {
    read: F,
    cache: HashMap<String, Option<FileInfo>>,
}

impl<F: Fn(&str) -> Option<String>> Fingerprinter<F> {
    pub fn new(read: F) -> Self {
        Self {
            read,
            cache: HashMap::new(),
        }
    }

    /// Sets `fingerprint` on every finding.
    pub fn fingerprint_all(&mut self, findings: &mut [Finding]) {
        for f in findings {
            f.fingerprint = Some(self.fingerprint(f));
        }
    }

    pub fn fingerprint(&mut self, f: &Finding) -> Fingerprint {
        let Some(loc) = &f.location else {
            return build(
                f,
                hash(&[&f.title]),
                String::new(),
                None,
                None,
                None,
                FingerprintBasis::NoLocation,
            );
        };
        let info = self
            .cache
            .entry(loc.path.clone())
            .or_insert_with(|| load(&self.read, &loc.path))
            .as_ref();
        let Some(info) = info else {
            // The file cannot be read: identity from the engine's own message.
            return build(
                f,
                hash(&[&f.title]),
                String::new(),
                None,
                Some(&loc.path),
                Some(loc.start_line),
                FingerprintBasis::NoLocation,
            );
        };

        let (start, end) = (
            loc.start_line as usize,
            loc.end_line.min(loc.start_line + MAX_FLAGGED_LINES) as usize,
        );
        let symbol = info
            .scopes
            .iter()
            .filter(|(_, s, e)| *s <= start && start <= *e)
            .min_by_key(|(_, s, e)| e - s)
            .map(|(n, _, _)| n.clone());

        let (content, context, basis) = match &info.tokens {
            Some(tokens) => {
                let inside: Vec<usize> = (0..tokens.len())
                    .filter(|&i| tokens[i].end_line >= start && tokens[i].start_line <= end)
                    .collect();
                if let (Some(&first), Some(&last)) = (inside.first(), inside.last()) {
                    let text = |t: &Token| {
                        format!("{}\u{1}{}", t.kind, &info.text[t.start_byte..t.end_byte])
                    };
                    let content = hash(
                        &inside
                            .iter()
                            .map(|&i| text(&tokens[i]))
                            .collect::<Vec<_>>()
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>(),
                    );
                    let lo = first.saturating_sub(NEIGHBOURHOOD_TOKENS);
                    let hi = (last + 1 + NEIGHBOURHOOD_TOKENS).min(tokens.len());
                    let around: Vec<String> = (lo..first)
                        .chain(last + 1..hi)
                        .map(|i| text(&tokens[i]))
                        .collect();
                    (
                        content,
                        hash(&around.iter().map(String::as_str).collect::<Vec<_>>()),
                        FingerprintBasis::Tokens,
                    )
                } else {
                    text_basis(&info.text, start, end)
                }
            }
            None => text_basis(&info.text, start, end),
        };
        build(
            f,
            content,
            context,
            symbol,
            Some(&loc.path),
            Some(loc.start_line),
            basis,
        )
    }
}

fn load(read: &impl Fn(&str) -> Option<String>, path: &str) -> Option<FileInfo> {
    let text = read(path)?;
    let language = Language::of_path(path);
    let tokens = language.and_then(|l| tokenise(l, &text).ok());
    let mut scopes = Vec::new();
    if let Some(l) = language {
        if let Ok(s) = analyse(l, &text) {
            scopes.extend(
                s.functions
                    .iter()
                    .map(|f| (f.qualified_name.clone(), f.start_line, f.end_line)),
            );
            scopes.extend(
                s.types
                    .iter()
                    .map(|t| (t.qualified_name.clone(), t.start_line, t.end_line)),
            );
        }
    }
    Some(FileInfo {
        text,
        tokens,
        scopes,
    })
}

/// Fallback for languages without a parser, or flagged comments: the
/// whitespace-normalised text of the flagged lines and their neighbours.
fn text_basis(text: &str, start: usize, end: usize) -> (String, String, FingerprintBasis) {
    let lines: Vec<String> = text
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    let slice = |a: usize, b: usize| -> Vec<&str> {
        lines
            .get(a.saturating_sub(1)..b.min(lines.len()))
            .unwrap_or(&[])
            .iter()
            .map(String::as_str)
            .collect()
    };
    let content = hash(&slice(start, end));
    let mut around = slice(
        start.saturating_sub(2).max(1),
        start.saturating_sub(1).max(1),
    );
    if start > 1 {
        around.extend(slice(end + 1, end + 2));
    }
    (content, hash(&around), FingerprintBasis::Text)
}

fn build(
    f: &Finding,
    content: String,
    context: String,
    symbol: Option<String>,
    path: Option<&str>,
    line: Option<u32>,
    basis: FingerprintBasis,
) -> Fingerprint {
    Fingerprint {
        version: FINGERPRINT_VERSION,
        id: hash(&[
            &FINGERPRINT_VERSION.to_string(),
            &f.engine,
            &f.rule_id,
            &content,
        ]),
        context,
        symbol,
        path: path.map(str::to_owned),
        line,
        basis,
    }
}

/// SHA-256 over length-prefixed parts, so ["ab","c"] and ["a","bc"] differ.
fn hash(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
    }
    h.finalize()
        .iter()
        .take(16)
        .map(|b| format!("{b:02x}"))
        .collect()
}
