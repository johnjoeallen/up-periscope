use core_model::Language;
use serde::Serialize;
use tree_sitter::{Node, Parser};

use crate::lang::{spec, Spec};
use crate::lines::{count, LineCounts};

const MAX_SOURCE_BYTES: usize = 10 * 1024 * 1024;
pub(crate) const MAX_TREE_DEPTH: usize = 1000;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum StructureError {
    #[error("no parser for {0:?}")]
    Unsupported(Language),
    #[error("source is {0} bytes, over the limit")]
    TooLarge(usize),
    #[error("syntax tree is too deeply nested")]
    TooDeep,
    #[error("the parser failed")]
    ParseFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FunctionKind {
    Function,
    Method,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TypeInfo {
    pub name: String,
    pub qualified_name: String,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FunctionMetrics {
    pub name: String,
    pub qualified_name: String,
    pub kind: FunctionKind,
    pub start_line: usize,
    pub end_line: usize,
    /// Physical lines the function spans.
    pub lines: usize,
    pub params: usize,
    pub cyclomatic: u32,
    pub cognitive: u32,
    /// Deepest nesting of control structures (0 = none).
    pub max_nesting: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileStructure {
    pub language: Language,
    pub lines: LineCounts,
    pub types: Vec<TypeInfo>,
    pub functions: Vec<FunctionMetrics>,
    /// The parse tree contained errors. Symbols and metrics are best-effort
    /// and must not be treated as exact.
    pub has_syntax_errors: bool,
}

/// Parses `source` and computes its structure and metrics.
///
/// # Errors
/// Fails for unsupported languages, oversized or pathologically deep input,
/// or a parser failure. Callers should record the metrics as unavailable,
/// never as zero.
pub fn analyse(language: Language, source: &str) -> Result<FileStructure, StructureError> {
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
    let root = tree.root_node();
    if depth_exceeds(root, MAX_TREE_DEPTH) {
        return Err(StructureError::TooDeep);
    }

    let mut out = FileStructure {
        language,
        lines: count(source, root),
        types: Vec::new(),
        functions: Vec::new(),
        has_syntax_errors: root.has_error(),
    };
    let cx = Cx {
        spec: &spec,
        src: source.as_bytes(),
    };
    collect(&cx, root, &mut Vec::new(), false, &mut out);
    Ok(out)
}

pub(crate) fn depth_exceeds(root: Node<'_>, max: usize) -> bool {
    let mut cursor = root.walk();
    let mut depth = 0usize;
    loop {
        if cursor.goto_first_child() {
            depth += 1;
            if depth > max {
                return true;
            }
        } else {
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return false;
                }
                depth -= 1;
            }
        }
    }
}

struct Cx<'a> {
    spec: &'a Spec,
    src: &'a [u8],
}

impl Cx<'_> {
    fn text(&self, n: Node<'_>) -> &str {
        std::str::from_utf8(&self.src[n.byte_range()]).unwrap_or("")
    }

    /// The name of a type or function, if it has one. Function expressions
    /// and arrows take the name of the variable or property they are bound to.
    fn name_of(&self, n: Node<'_>) -> Option<String> {
        if let Some(name) = n.child_by_field_name("name") {
            return Some(self.text(name).to_owned());
        }
        let parent = n.parent()?;
        let key = match parent.kind() {
            "variable_declarator" => parent.child_by_field_name("name"),
            "pair" | "public_field_definition" | "field_definition" => parent
                .child_by_field_name("key")
                .or_else(|| parent.child_by_field_name("property")),
            "assignment_expression" => parent.child_by_field_name("left"),
            _ => None,
        }?;
        Some(self.text(key).to_owned())
    }
}

fn collect(
    cx: &Cx<'_>,
    node: Node<'_>,
    path: &mut Vec<String>,
    in_type: bool,
    out: &mut FileStructure,
) {
    let kind = node.kind();
    let mut pushed = false;
    let mut now_in_type = in_type;

    if cx.spec.types.contains(&kind) {
        // Rust `impl Foo for Bar` has no `name`; its `type` field names it.
        let name = cx.name_of(node).or_else(|| {
            node.child_by_field_name("type")
                .map(|t| cx.text(t).to_owned())
        });
        if let Some(name) = name {
            path.push(name.clone());
            pushed = true;
            now_in_type = true;
            if kind != "impl_item" {
                out.types.push(TypeInfo {
                    qualified_name: path.join("."),
                    name,
                    start_line: node.start_position().row + 1,
                    end_line: node.end_position().row + 1,
                });
            }
        }
    } else if cx.spec.functions.contains(&kind) {
        if let Some(name) = cx.name_of(node) {
            path.push(name.clone());
            pushed = true;
            out.functions
                .push(function_metrics(cx, node, name, path.join("."), in_type));
            // Nested named functions are their own entries, not "methods".
            now_in_type = false;
        }
    }

    let mut c = node.walk();
    for child in node.children(&mut c) {
        collect(cx, child, path, now_in_type, out);
    }
    if pushed {
        path.pop();
    }
}

fn function_metrics(
    cx: &Cx<'_>,
    node: Node<'_>,
    name: String,
    qualified: String,
    in_type: bool,
) -> FunctionMetrics {
    let mut acc = Acc::default();
    let mut c = node.walk();
    for child in node.children(&mut c) {
        walk(cx, child, 0, &mut acc);
    }
    let start = node.start_position().row + 1;
    let end = node.end_position().row + 1;
    FunctionMetrics {
        name,
        qualified_name: qualified,
        kind: if in_type {
            FunctionKind::Method
        } else {
            FunctionKind::Function
        },
        start_line: start,
        end_line: end,
        lines: end - start + 1,
        params: param_count(node),
        cyclomatic: 1 + acc.cyclomatic,
        cognitive: acc.cognitive,
        max_nesting: acc.max_nesting,
    }
}

fn param_count(f: Node<'_>) -> usize {
    match f.child_by_field_name("parameters") {
        Some(p) => {
            let mut c = p.walk();
            p.named_children(&mut c)
                .filter(|n| !n.kind().contains("comment"))
                .count()
        }
        // JavaScript arrow function with a single bare parameter.
        None => usize::from(f.child_by_field_name("parameter").is_some()),
    }
}

#[derive(Default)]
struct Acc {
    cyclomatic: u32,
    cognitive: u32,
    max_nesting: u32,
}

fn walk(cx: &Cx<'_>, node: Node<'_>, nesting: u32, acc: &mut Acc) {
    let spec = cx.spec;
    let kind = node.kind();

    // Nested named functions and types are reported separately; they do not
    // contribute to the enclosing function.
    if spec.types.contains(&kind) {
        return;
    }
    if spec.functions.contains(&kind) {
        if cx.name_of(node).is_some() {
            return;
        }
        recurse(cx, node, nesting + 1, acc); // anonymous: counts, one level deeper
        return;
    }

    if spec.cyclo.contains(&kind)
        && !(kind == "switch_label" && cx.text(node).starts_with("default"))
    {
        acc.cyclomatic += 1;
    }

    if spec.logical_nodes.contains(&kind) {
        if let Some(op) = operator(cx, node).filter(|o| spec.logical_ops.contains(o)) {
            acc.cyclomatic += 1;
            // One cognitive point per run of the same operator.
            let continues = node
                .parent()
                .filter(|p| spec.logical_nodes.contains(&p.kind()))
                .and_then(|p| operator(cx, p))
                == Some(op);
            if !continues {
                acc.cognitive += 1;
            }
        }
        recurse(cx, node, nesting, acc);
    } else if spec.ifs.contains(&kind) {
        let else_if = is_else_if(node);
        acc.cognitive += if else_if { 1 } else { 1 + nesting };
        if !else_if {
            acc.max_nesting = acc.max_nesting.max(nesting + 1);
        }
        acc.cognitive += plain_else_count(node);
        // An else-if is already one level in (it sits inside its chain head).
        recurse(cx, node, if else_if { nesting } else { nesting + 1 }, acc);
    } else if spec.elifs.contains(&kind) {
        acc.cognitive += 1;
        recurse(cx, node, nesting, acc);
    } else if spec.nest.contains(&kind) {
        acc.cognitive += 1 + nesting;
        acc.max_nesting = acc.max_nesting.max(nesting + 1);
        recurse(cx, node, nesting + 1, acc);
    } else if spec.nest_only.contains(&kind) {
        recurse(cx, node, nesting + 1, acc);
    } else {
        recurse(cx, node, nesting, acc);
    }
}

fn recurse(cx: &Cx<'_>, node: Node<'_>, nesting: u32, acc: &mut Acc) {
    let mut c = node.walk();
    for child in node.children(&mut c) {
        walk(cx, child, nesting, acc);
    }
}

fn operator<'a>(cx: &'a Cx<'_>, n: Node<'_>) -> Option<&'a str> {
    n.child_by_field_name("operator").map(|o| cx.text(o))
}

/// Whether `n` is the `if` of an `else if`, rather than a fresh `if`.
fn is_else_if(n: Node<'_>) -> bool {
    let Some(p) = n.parent() else { return false };
    if p.kind() == "else_clause" {
        return true; // Rust, JavaScript
    }
    // Go, Java: the `if` is the parent `if`'s alternative.
    p.kind() == n.kind()
        && p.child_by_field_name("alternative")
            .is_some_and(|a| a.id() == n.id())
}

/// Number of plain `else` branches on this `if` (not `else if`): one.
fn plain_else_count(n: Node<'_>) -> u32 {
    let mut c = n.walk();
    let mut count = 0;
    for alt in n.children_by_field_name("alternative", &mut c) {
        let plain = match alt.kind() {
            // Rust, JavaScript wrap the branch in an else_clause.
            "else_clause" => {
                let mut ac = alt.walk();
                let has_if = alt.named_children(&mut ac).any(|x| x.kind() == n.kind());
                !has_if
            }
            // Python: elif is counted separately; else_clause is plain.
            "elif_clause" => false,
            // Go, Java: a block alternative is a plain else; an if is else-if.
            k => k != n.kind(),
        };
        if plain {
            count += 1;
        }
    }
    count
}
