use std::collections::BTreeMap;

use core_model::Measurement;

use crate::{detect_format, parse, parse_auto, validate, CoverageError, Format, Issue, RepoFile};

const LCOV: &str = "\
TN:unit
SF:src/a.py
FN:1,f
FN:5,g
FNDA:3,f
FNDA:0,g
FNF:2
FNH:1
DA:1,3
DA:2,3
DA:3,0
DA:6,0
BRDA:2,0,0,3
BRDA:2,0,1,-
LF:4
LH:2
end_of_record
SF:src/b.py
DA:1,1
end_of_record
";

#[test]
fn lcov_lines_functions_and_branches() {
    let r = parse(Format::Lcov, LCOV.as_bytes()).unwrap();
    let a = &r.files["src/a.py"];
    assert_eq!(a.lines.len(), 4);
    assert_eq!(a.lines[&3], 0);
    assert_eq!(a.functions["f"], 3);
    assert_eq!(a.functions["g"], 0);
    assert_eq!(a.branches[&2], (1, 2), "'-' means not executed");
    let s = r.summary();
    assert_eq!((s.lines.covered, s.lines.total), (3, 5));
    assert_eq!(s.branches.unwrap().total, 2);
    assert_eq!(s.functions.unwrap().covered, 1);
    assert_eq!(s.line_percent(), Measurement::Value(60.0));
}

#[test]
fn lcov_without_branch_data_has_unavailable_branch_coverage() {
    let r = parse(Format::Lcov, b"SF:a.py\nDA:1,1\nend_of_record\n").unwrap();
    let s = r.summary();
    assert_eq!(s.branch_percent(), Measurement::Unavailable, "not 0%");
    assert_eq!(s.function_percent(), Measurement::Unavailable);
    assert_eq!(s.line_percent(), Measurement::Value(100.0));
}

#[test]
fn lcov_rejects_malformed_and_truncated_input() {
    for bad in [
        "SF:a\nDA:x,1\nend_of_record\n",
        "DA:1,1\n",
        "SF:a\nDA:1,1\n",
        "SF:a\nDA:0,1\nend_of_record\n",
        "end_of_record\n",
        "SF:a\nSF:b\n",
        "garbage\n",
    ] {
        assert!(
            matches!(
                parse(Format::Lcov, bad.as_bytes()),
                Err(CoverageError::Malformed { .. })
            ),
            "{bad:?}"
        );
    }
    assert_eq!(
        parse(Format::Lcov, b"").unwrap_err(),
        CoverageError::Empty(Format::Lcov)
    );
}

const COBERTURA: &str = r#"<?xml version="1.0" ?>
<!DOCTYPE coverage SYSTEM "http://cobertura.sourceforge.net/xml/coverage-04.dtd">
<coverage line-rate="0.5" branch-rate="0.5" version="1">
  <sources><source>/ci/work</source></sources>
  <packages><package name="pkg"><classes>
    <class name="pkg.a" filename="pkg/a.py">
      <methods>
        <method name="f" signature="()"><lines><line number="1" hits="2"/></lines></method>
        <method name="g" signature="()"><lines><line number="5" hits="0"/></lines></method>
      </methods>
      <lines>
        <line number="1" hits="2"/>
        <line number="2" hits="2" branch="true" condition-coverage="50% (1/2)"/>
        <line number="5" hits="0"/>
      </lines>
    </class>
  </classes></package></packages>
</coverage>"#;

#[test]
fn cobertura_lines_branches_and_methods() {
    let r = parse(Format::Cobertura, COBERTURA.as_bytes()).unwrap();
    let a = &r.files["pkg/a.py"];
    assert_eq!(
        a.lines.len(),
        3,
        "method line copies are not double counted"
    );
    assert_eq!(a.branches[&2], (1, 2));
    assert_eq!(a.functions["f()"], 2);
    assert_eq!(a.functions["g()"], 0);
    let s = r.summary();
    assert_eq!((s.lines.covered, s.lines.total), (2, 3));
    assert_eq!(s.branch_percent(), Measurement::Value(50.0));
}

#[test]
fn cobertura_rejects_bad_xml_and_wrong_root() {
    assert!(parse(Format::Cobertura, b"<coverage><class filename=\"a\"><lines><line number=\"x\" hits=\"1\"/></lines></class></coverage>").is_err());
    assert!(
        parse(Format::Cobertura, b"<coverage><class></class></coverage>").is_err(),
        "missing filename"
    );
    assert!(parse(Format::Cobertura, b"<other/>").is_err());
    assert!(
        parse(
            Format::Cobertura,
            b"<coverage><class filename=\"a\"><lines><line number=\"1\" hits=\"1\"/>"
        )
        .is_err(),
        "truncated"
    );
    assert!(parse(Format::Jacoco, b"<report><package name=\"p\"><sourcefile name=\"A.java\"><line nr=\"1\" mi=\"0\" ci=\"1\" mb=\"0\" cb=\"0\"/>").is_err(), "truncated");
}

const JACOCO: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd">
<report name="app">
  <package name="com/acme">
    <class name="com/acme/A" sourcefilename="A.java">
      <method name="run" desc="()V" line="3">
        <counter type="INSTRUCTION" missed="0" covered="4"/>
        <counter type="METHOD" missed="0" covered="1"/>
      </method>
      <method name="idle" desc="()V" line="9">
        <counter type="METHOD" missed="1" covered="0"/>
      </method>
    </class>
    <sourcefile name="A.java">
      <line nr="3" mi="0" ci="2" mb="0" cb="0"/>
      <line nr="4" mi="0" ci="2" mb="1" cb="1"/>
      <line nr="9" mi="3" ci="0" mb="0" cb="0"/>
      <counter type="LINE" missed="1" covered="2"/>
    </sourcefile>
  </package>
</report>"#;

#[test]
fn jacoco_lines_branches_and_methods() {
    let r = parse(Format::Jacoco, JACOCO.as_bytes()).unwrap();
    let a = &r.files["com/acme/A.java"];
    assert_eq!(a.lines.len(), 3);
    assert_eq!(a.lines[&9], 0);
    assert_eq!(a.branches[&4], (1, 2));
    assert_eq!(a.functions["com/acme/A.run()V"], 1);
    assert_eq!(a.functions["com/acme/A.idle()V"], 0);
    assert_eq!(r.summary().function_percent(), Measurement::Value(50.0));
}

const GO: &str = "\
mode: set
github.com/acme/app/a.go:3.10,5.2 1 1
github.com/acme/app/a.go:7.10,9.2 1 0
github.com/acme/app/a.go:5.2,6.3 1 0
";

#[test]
fn go_blocks_mark_every_line_with_the_largest_count() {
    let r = parse(Format::GoCover, GO.as_bytes()).unwrap();
    let a = &r.files["github.com/acme/app/a.go"];
    assert_eq!(a.lines[&3], 1);
    assert_eq!(a.lines[&5], 1, "shared line: covered by one block, not 0");
    assert_eq!(a.lines[&7], 0);
    assert!(parse(Format::GoCover, b"nope\n").is_err());
    assert!(parse(Format::GoCover, b"mode: set\na.go:x,3 1 1\n").is_err());
}

#[test]
fn formats_are_detected() {
    assert_eq!(detect_format(LCOV.as_bytes()), Some(Format::Lcov));
    assert_eq!(detect_format(COBERTURA.as_bytes()), Some(Format::Cobertura));
    assert_eq!(detect_format(JACOCO.as_bytes()), Some(Format::Jacoco));
    assert_eq!(detect_format(GO.as_bytes()), Some(Format::GoCover));
    assert_eq!(detect_format(b"hello"), None);
    assert_eq!(
        parse_auto(b"hello").unwrap_err(),
        CoverageError::Unrecognised
    );
    assert!(parse_auto(JACOCO.as_bytes()).is_ok());
}

#[test]
fn xml_entities_are_not_expanded() {
    let bomb = r#"<?xml version="1.0"?><!DOCTYPE coverage [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]>
<coverage><packages><package><classes><class filename="&b;.py"><lines><line number="1" hits="1"/></lines></class></classes></package></packages></coverage>"#;
    // Unknown entities are an error, never silently expanded.
    assert!(parse(Format::Cobertura, bomb.as_bytes()).is_err());
}

#[test]
fn merging_adds_hits_and_never_loses_files() {
    let mut a = parse(Format::Lcov, b"SF:a.py\nDA:1,1\nDA:2,0\nend_of_record\n").unwrap();
    let b = parse(
        Format::Lcov,
        b"SF:a.py\nDA:1,0\nDA:2,4\nend_of_record\nSF:b.py\nDA:1,1\nend_of_record\n",
    )
    .unwrap();
    a.merge(&b);
    assert_eq!(a.files["a.py"].lines[&1], 1);
    assert_eq!(a.files["a.py"].lines[&2], 4);
    let s = a.summary();
    assert_eq!(
        (s.lines.covered, s.lines.total),
        (3, 3),
        "union of the two runs"
    );
}

#[test]
fn percentages_come_from_totals_not_averages() {
    // 1/1 in a tiny file and 1/9 in a big one is 2/10 overall, not 55%.
    let r = parse(
        Format::Lcov,
        b"SF:s.py\nDA:1,1\nend_of_record\nSF:b.py\nDA:1,1\nDA:2,0\nDA:3,0\nDA:4,0\nDA:5,0\nDA:6,0\nDA:7,0\nDA:8,0\nDA:9,0\nend_of_record\n",
    )
    .unwrap();
    assert_eq!(r.summary().line_percent(), Measurement::Value(20.0));
}

fn repo(files: &[(&str, u32)]) -> Vec<RepoFile> {
    files
        .iter()
        .map(|(p, n)| RepoFile {
            path: (*p).to_owned(),
            line_count: *n,
        })
        .collect()
}

#[test]
fn validation_resolves_paths_by_suffix() {
    let r = parse(Format::Jacoco, JACOCO.as_bytes()).unwrap();
    let v = validate(&r, &repo(&[("src/main/java/com/acme/A.java", 20)]));
    assert!(v.is_consistent(), "{:?}", v.issues);
    assert!(v.report.files.contains_key("src/main/java/com/acme/A.java"));

    // Absolute CI paths are matched to the longest repo suffix.
    let r = parse(
        Format::Lcov,
        b"SF:/ci/work/pkg/a.py\nDA:1,1\nend_of_record\n",
    )
    .unwrap();
    let v = validate(&r, &repo(&[("a.py", 5), ("pkg/a.py", 5)]));
    assert!(v.is_consistent());
    assert!(v.report.files.contains_key("pkg/a.py"));
}

#[test]
fn validation_reports_unknown_ambiguous_and_stale_files() {
    let r = parse(
        Format::Lcov,
        b"SF:ghost.py\nDA:1,1\nend_of_record\nSF:a.py\nDA:1,1\nend_of_record\nSF:short.py\nDA:50,1\nend_of_record\n",
    )
    .unwrap();
    let v = validate(&r, &repo(&[("x/a.py", 5), ("y/a.py", 5), ("short.py", 10)]));
    assert!(!v.is_consistent());
    assert!(v.issues.contains(&Issue::UnknownFile {
        path: "ghost.py".into()
    }));
    assert!(v
        .issues
        .iter()
        .any(|i| matches!(i, Issue::AmbiguousFile { path, .. } if path == "a.py")));
    assert!(v.issues.contains(&Issue::LineOutOfRange {
        path: "short.py".into(),
        line: 50,
        file_lines: 10
    }));
    assert!(v.report.files.is_empty(), "nothing untrustworthy is kept");
}

#[test]
fn new_code_coverage_counts_only_executable_changed_lines() {
    let r = parse(
        Format::Lcov,
        b"SF:a.py\nDA:1,1\nDA:2,0\nDA:3,1\nend_of_record\n",
    )
    .unwrap();
    let mut changed = BTreeMap::new();
    changed.insert("a.py".to_owned(), vec![2, 3, 99]); // 99 is not executable
    changed.insert("other.py".to_owned(), vec![1]); // not in the report
    let c = r.lines_coverage(&changed);
    assert_eq!((c.covered, c.total), (1, 2));
    assert_eq!(c.percent(), Measurement::Value(50.0));
    assert_eq!(
        r.lines_coverage(&BTreeMap::new()).percent(),
        Measurement::Unavailable
    );
}
