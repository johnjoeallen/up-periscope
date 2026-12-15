use core_model::Language;
use tree_sitter::Parser;

use crate::analyse::{depth_exceeds, StructureError, MAX_TREE_DEPTH};
use crate::lang::spec;

/// One lexical token of a source file. Comments are excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token {
    /// Grammar kind. For keywords and punctuation this is the token text.
    pub kind: &'static str,
    pub start_byte: usize,
    pub end_byte: usize,
    /// 1-based, inclusive.
    pub start_line: usize,
    pub end_line: usize,
}

impl Token {
    /// Whether this token is a name (variable, field, type…), which
    /// normalised comparison abstracts away.
    #[must_use]
    pub fn is_identifier(&self) -> bool {
        self.kind.contains("identifier")
    }

    /// Whether this is a string or numeric literal (or part of one).
    #[must_use]
    pub fn is_literal(&self) -> bool {
        let k = self.kind;
        k.contains("string")
            || k.contains("integer")
            || k.contains("float")
            || k.contains("number")
            || k.contains("literal")
            || k.contains("char")
    }
}

const MAX_SOURCE_BYTES: usize = 10 * 1024 * 1024;

/// The tokens of `source`, in order, without comments.
///
/// # Errors
/// Fails for unsupported languages, oversized input or a parser failure.
pub fn tokenise(language: Language, source: &str) -> Result<Vec<Token>, StructureError> {
    let spec = spec(language).ok_or(StructureError::Unsupported(language))?;
    if source.len() > MAX_SOURCE_BYTES {
        return Err(StructureError::TooLarge(source.len()));
    }
    let mut parser = Parser::new();
    parser
        .set_language(&spec.grammar)
        .map_err(|_| StructureError::ParseFailed)?;
    let tree = parser
        .parse(source, None)
        .ok_or(StructureError::ParseFailed)?;

    if depth_exceeds(tree.root_node(), MAX_TREE_DEPTH) {
        return Err(StructureError::TooDeep);
    }

    let mut out = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(n) = stack.pop() {
        let comment = n.kind().contains("comment");
        if comment {
            continue;
        }
        if n.child_count() == 0 {
            if n.start_byte() != n.end_byte() {
                let end = n.end_position();
                let end_row = if end.column == 0 && end.row > n.start_position().row {
                    end.row - 1
                } else {
                    end.row
                };
                out.push(Token {
                    kind: n.kind(),
                    start_byte: n.start_byte(),
                    end_byte: n.end_byte(),
                    start_line: n.start_position().row + 1,
                    end_line: end_row + 1,
                });
            }
        } else {
            let mut c = n.walk();
            let children: Vec<_> = n.children(&mut c).collect();
            // Reverse so the stack pops them in source order.
            stack.extend(children.into_iter().rev());
        }
    }
    Ok(out)
}
