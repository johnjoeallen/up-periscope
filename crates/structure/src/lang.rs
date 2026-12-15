use core_model::Language;

/// Per-language node tables. Kind names come from each Tree-sitter grammar.
pub(crate) struct Spec {
    pub grammar: tree_sitter::Language,
    /// Function-like nodes. Named ones get their own metrics; anonymous ones
    /// (lambdas, callbacks) count towards the enclosing function.
    pub functions: &'static [&'static str],
    pub types: &'static [&'static str],
    /// Nodes that each add one decision point to cyclomatic complexity.
    pub cyclo: &'static [&'static str],
    /// `if`-like nodes (cognitive: +1 plus nesting, or +1 when an else-if).
    pub ifs: &'static [&'static str],
    /// Separate `elif` clause nodes (Python): +1, no nesting penalty.
    pub elifs: &'static [&'static str],
    /// Other structures: +1 plus nesting, and they nest their bodies.
    pub nest: &'static [&'static str],
    /// Binary-expression nodes whose operator may be a logical operator.
    pub logical_nodes: &'static [&'static str],
    pub logical_ops: &'static [&'static str],
    /// Nodes that deepen nesting without adding to complexity (closures).
    pub nest_only: &'static [&'static str],
}

pub(crate) fn spec(lang: Language) -> Option<Spec> {
    Some(match lang {
        Language::Python => Spec {
            grammar: tree_sitter_python::LANGUAGE.into(),
            functions: &["function_definition"],
            types: &["class_definition"],
            cyclo: &[
                "if_statement",
                "elif_clause",
                "for_statement",
                "while_statement",
                "except_clause",
                "conditional_expression",
                "case_clause",
            ],
            ifs: &["if_statement"],
            elifs: &["elif_clause"],
            nest: &[
                "for_statement",
                "while_statement",
                "except_clause",
                "conditional_expression",
                "match_statement",
            ],
            logical_nodes: &["boolean_operator"],
            logical_ops: &["and", "or"],
            nest_only: &["lambda"],
        },
        Language::Rust => Spec {
            grammar: tree_sitter_rust::LANGUAGE.into(),
            functions: &["function_item"],
            types: &["struct_item", "enum_item", "trait_item", "impl_item"],
            cyclo: &[
                "if_expression",
                "while_expression",
                "for_expression",
                "loop_expression",
                "match_arm",
            ],
            ifs: &["if_expression"],
            elifs: &[],
            nest: &[
                "while_expression",
                "for_expression",
                "loop_expression",
                "match_expression",
            ],
            logical_nodes: &["binary_expression"],
            logical_ops: &["&&", "||"],
            nest_only: &["closure_expression"],
        },
        Language::JavaScript => Spec {
            grammar: tree_sitter_javascript::LANGUAGE.into(),
            functions: &[
                "function_declaration",
                "generator_function_declaration",
                "method_definition",
                "function_expression",
                "function",
                "generator_function",
                "arrow_function",
            ],
            types: &["class_declaration"],
            cyclo: &[
                "if_statement",
                "for_statement",
                "for_in_statement",
                "while_statement",
                "do_statement",
                "switch_case",
                "catch_clause",
                "ternary_expression",
            ],
            ifs: &["if_statement"],
            elifs: &[],
            nest: &[
                "for_statement",
                "for_in_statement",
                "while_statement",
                "do_statement",
                "switch_statement",
                "catch_clause",
                "ternary_expression",
            ],
            logical_nodes: &["binary_expression"],
            logical_ops: &["&&", "||", "??"],
            nest_only: &[],
        },
        Language::Go => Spec {
            grammar: tree_sitter_go::LANGUAGE.into(),
            functions: &["function_declaration", "method_declaration", "func_literal"],
            types: &["type_spec"],
            cyclo: &[
                "if_statement",
                "for_statement",
                "expression_case",
                "type_case",
                "communication_case",
            ],
            ifs: &["if_statement"],
            elifs: &[],
            nest: &[
                "for_statement",
                "expression_switch_statement",
                "type_switch_statement",
                "select_statement",
            ],
            logical_nodes: &["binary_expression"],
            logical_ops: &["&&", "||"],
            nest_only: &[],
        },
        Language::Java => Spec {
            grammar: tree_sitter_java::LANGUAGE.into(),
            functions: &[
                "method_declaration",
                "constructor_declaration",
                "lambda_expression",
            ],
            types: &[
                "class_declaration",
                "interface_declaration",
                "enum_declaration",
                "record_declaration",
            ],
            cyclo: &[
                "if_statement",
                "for_statement",
                "enhanced_for_statement",
                "while_statement",
                "do_statement",
                "catch_clause",
                "ternary_expression",
                "switch_label",
            ],
            ifs: &["if_statement"],
            elifs: &[],
            nest: &[
                "for_statement",
                "enhanced_for_statement",
                "while_statement",
                "do_statement",
                "catch_clause",
                "ternary_expression",
                "switch_expression",
                "switch_statement",
            ],
            logical_nodes: &["binary_expression"],
            logical_ops: &["&&", "||"],
            nest_only: &[],
        },
        _ => return None,
    })
}
