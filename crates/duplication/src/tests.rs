use core_model::{Language, Measurement};

use crate::{detect, Mode, Options, SourceFile};

fn py(path: &str, text: &str) -> SourceFile {
    SourceFile {
        path: path.into(),
        language: Language::Python,
        text: text.into(),
    }
}

fn small() -> Options {
    Options {
        min_tokens: 20,
        min_lines: 3,
        ..Options::default()
    }
}

const BLOCK: &str = "\
def total(items, rate):
    result = 0
    for item in items:
        if item.active and item.price > 0:
            result = result + item.price * rate
        else:
            result = result - 1
    return result
";

#[test]
fn identical_blocks_in_two_files_are_one_group() {
    let a = py("a.py", &format!("import os\n\n{BLOCK}"));
    let b = py(
        "b.py",
        &format!("x = 1\ny = 2\nz = 3\n\n{BLOCK}\nprint(x)\n"),
    );
    let r = detect(&[a, b], &small());
    assert_eq!(r.groups.len(), 1);
    let g = &r.groups[0];
    assert_eq!(g.blocks.len(), 2);
    assert_eq!(
        (
            g.blocks[0].path.as_str(),
            g.blocks[0].start_line,
            g.blocks[0].end_line
        ),
        ("a.py", 3, 10)
    );
    assert_eq!(
        (
            g.blocks[1].path.as_str(),
            g.blocks[1].start_line,
            g.blocks[1].end_line
        ),
        ("b.py", 5, 12)
    );
    assert_eq!(r.duplicated_lines, 16);
    assert!(r.is_complete());
    assert!(matches!(r.density_percent, Measurement::Value(d) if d > 50.0 && d <= 100.0));
}

#[test]
fn comments_and_formatting_do_not_hide_clones() {
    let noisy = BLOCK
        .replace("    result = 0\n", "    result = 0   # reset\n\n")
        .replace("item.active and", "item.active   and");
    let r = detect(
        &[py("a.py", BLOCK), py("b.py", &format!("# header\n{noisy}"))],
        &small(),
    );
    assert_eq!(r.groups.len(), 1);
}

#[test]
fn renamed_variables_need_normalised_mode() {
    let renamed = BLOCK
        .replace("total", "sum_up")
        .replace("items", "rows")
        .replace("item", "row")
        .replace("result", "acc")
        .replace("rate", "factor");
    let files = [py("a.py", BLOCK), py("b.py", &renamed)];

    let normalised = detect(&files, &small());
    assert_eq!(normalised.groups.len(), 1, "renamed clone found");

    let exact = detect(
        &files,
        &Options {
            mode: Mode::Exact,
            ..small()
        },
    );
    assert!(exact.groups.is_empty(), "exact mode needs identical names");
}

#[test]
fn changed_constants_are_clones_only_when_normalised() {
    let changed = BLOCK.replace("> 0", "> 5").replace("- 1", "- 9");
    let files = [py("a.py", BLOCK), py("b.py", &changed)];
    let normalised = detect(&files, &small());
    assert_eq!(normalised.groups.len(), 1);
    assert_eq!(
        normalised.duplicated_lines, 16,
        "the whole block, in both files"
    );
    // Exact mode still finds the unchanged stretches, but not the whole block.
    let exact = detect(
        &files,
        &Options {
            mode: Mode::Exact,
            ..small()
        },
    );
    assert!(exact.duplicated_lines < normalised.duplicated_lines);
}

#[test]
fn short_matches_are_ignored() {
    let a = py("a.py", "x = foo(1, 2)\ny = bar(3)\n");
    let b = py("b.py", "x = foo(1, 2)\ny = bar(3)\n");
    assert!(detect(&[a, b], &small()).groups.is_empty());
    // Long enough in tokens but too short in lines:
    let one_line =
        "values = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]\n";
    let r = detect(
        &[py("a.py", one_line), py("b.py", one_line)],
        &Options {
            min_tokens: 20,
            min_lines: 3,
            ..Options::default()
        },
    );
    assert!(r.groups.is_empty());
}

#[test]
fn duplication_within_one_file_is_found() {
    let src = format!("{BLOCK}\nx = 1\n\n{BLOCK}");
    let r = detect(&[py("a.py", &src)], &small());
    assert_eq!(r.groups.len(), 1);
    assert_eq!(r.groups[0].blocks.len(), 2);
    assert!(r.groups[0].blocks.iter().all(|b| b.path == "a.py"));
}

#[test]
fn three_copies_form_one_group() {
    let files: Vec<_> = ["a.py", "b.py", "c.py"]
        .iter()
        .map(|p| py(p, BLOCK))
        .collect();
    let r = detect(&files, &small());
    assert_eq!(r.groups.len(), 1);
    assert_eq!(r.groups[0].blocks.len(), 3);
}

#[test]
fn no_duplication_gives_zero_density_not_unavailable() {
    let a = py("a.py", BLOCK);
    let b = py("b.py", "def other(a):\n    return a * 2\n");
    let r = detect(&[a, b], &small());
    assert!(r.groups.is_empty());
    assert_eq!(r.density_percent, Measurement::Value(0.0));
}

#[test]
fn nothing_to_measure_is_unavailable_not_zero() {
    let r = detect(&[], &small());
    assert_eq!(r.density_percent, Measurement::Unavailable);
    let r = detect(
        &[SourceFile {
            path: "README".into(),
            language: Language::Sql,
            text: "select 1".into(),
        }],
        &small(),
    );
    assert_eq!(r.density_percent, Measurement::Unavailable);
    assert_eq!(r.skipped.len(), 1);
    assert!(r.is_complete(), "an unsupported file is not a failure");
}

#[test]
fn excluded_files_are_skipped_and_listed() {
    let files = [py("a.py", BLOCK), py("gen/b_pb2.py", BLOCK)];
    let r = detect(
        &files,
        &Options {
            exclude: vec!["*_pb2.py".into()],
            ..small()
        },
    );
    assert!(r.groups.is_empty());
    assert_eq!(r.skipped[0].path, "gen/b_pb2.py");
}

#[test]
fn untokenisable_files_make_the_report_incomplete() {
    let deep = format!("x = {}1{}\n", "(".repeat(5000), ")".repeat(5000));
    let r = detect(
        &[py("a.py", BLOCK), py("b.py", BLOCK), py("deep.py", &deep)],
        &small(),
    );
    assert_eq!(r.groups.len(), 1, "other files are still compared");
    assert_eq!(r.failed.len(), 1);
    assert!(!r.is_complete());
    assert_eq!(
        r.density_percent,
        Measurement::Unavailable,
        "density of an incomplete scan is not reported"
    );
}

#[test]
fn heavy_repetition_is_bounded_and_flagged() {
    let files: Vec<_> = (0..10).map(|i| py(&format!("f{i}.py"), BLOCK)).collect();
    let r = detect(
        &files,
        &Options {
            max_occurrences: 4,
            ..small()
        },
    );
    assert!(r.truncated);
    assert!(!r.is_complete());
    assert!(
        !r.groups.is_empty(),
        "sampling keeps one occurrence per file, so cross-file clones are still found"
    );
    assert_eq!(r.density_percent, core_model::Measurement::Unavailable);
}

#[test]
fn groups_across_languages_do_not_mix() {
    let rs = SourceFile {
        path: "a.rs".into(),
        language: Language::Rust,
        text: "fn f(v: &[i32]) -> i32 {\n    let mut t = 0;\n    for x in v {\n        if *x > 0 {\n            t += x;\n        }\n    }\n    t\n}\n".into(),
    };
    let r = detect(&[py("a.py", BLOCK), rs], &small());
    assert!(r.groups.is_empty());
}
