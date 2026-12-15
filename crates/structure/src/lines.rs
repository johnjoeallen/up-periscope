use serde::Serialize;
use tree_sitter::Node;

/// Physical line classification. Every line is exactly one of code, comment
/// or blank, so `code + comment + blank == total`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct LineCounts {
    pub total: usize,
    /// Lines containing at least one non-comment token (including lines inside
    /// multi-line strings, and trailing comments after code).
    pub code: usize,
    /// Lines holding only comment text.
    pub comment: usize,
    pub blank: usize,
}

pub(crate) fn count(source: &str, root: Node<'_>) -> LineCounts {
    let total = source.lines().count();
    let mut has_code = vec![false; total];
    let mut has_comment = vec![false; total];

    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        // A comment node is one unit, whatever tokens the grammar splits it into.
        let is_comment = n.kind().contains("comment");
        if n.child_count() == 0 || is_comment {
            if n.start_byte() == n.end_byte() {
                continue;
            }
            let mark = if is_comment {
                &mut has_comment
            } else {
                &mut has_code
            };
            let end = n.end_position();
            // A node ending at column 0 does not occupy that last row.
            let last = if end.column == 0 && end.row > n.start_position().row {
                end.row - 1
            } else {
                end.row
            };
            let first = n.start_position().row;
            if first < total {
                mark[first..=last.min(total - 1)].fill(true);
            }
        } else {
            let mut c = n.walk();
            stack.extend(n.children(&mut c));
        }
    }

    let mut out = LineCounts {
        total,
        ..LineCounts::default()
    };
    for (i, line) in source.lines().enumerate() {
        if has_code[i] {
            out.code += 1;
        } else if has_comment[i] {
            out.comment += 1;
        } else if line.trim().is_empty() {
            out.blank += 1;
        } else {
            // Non-blank text the grammar assigned to no token (error
            // recovery): count it as code rather than losing it.
            out.code += 1;
        }
    }
    out
}
