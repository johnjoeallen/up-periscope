use core_model::{Category, Finding, FindingId, Location, Severity};
use serde_json::json;

use crate::{export, import, ImportOptions, SarifError};

fn doc() -> serde_json::Value {
    json!({
      "version": "2.1.0",
      "runs": [{
        "tool": { "driver": { "name": "semgrep", "version": "1.2.3", "rules": [
          { "id": "sqli", "shortDescription": { "text": "SQL injection" },
            "help": { "text": "Use parameters" },
            "defaultConfiguration": { "level": "error" },
            "properties": { "tags": ["security", "external/cwe/cwe-89"], "security-severity": "9.8" } },
          { "id": "style", "defaultConfiguration": { "level": "note" } }
        ]}},
        "results": [
          { "ruleId": "sqli", "ruleIndex": 0, "message": { "text": "tainted query" },
            "locations": [{ "physicalLocation": {
               "artifactLocation": { "uri": "src/db.py" },
               "region": { "startLine": 10, "endLine": 12, "startColumn": 3 } },
               "logicalLocations": [{ "fullyQualifiedName": "db.query" }] }] },
          { "ruleId": "style", "message": { "text": "naming" },
            "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "a.py" },
               "region": { "startLine": 1 } } }] }
        ]
      }]
    })
}

fn import_doc(v: &serde_json::Value) -> crate::ImportReport {
    import(&serde_json::to_vec(v).unwrap(), ImportOptions::default()).unwrap()
}

#[test]
fn imports_findings_with_normalised_severity_and_metadata() {
    let r = import_doc(&doc());
    assert!(r.issues.is_empty());
    assert_eq!(r.findings.len(), 2);
    let f = &r.findings[0];
    assert_eq!(f.engine, "semgrep");
    assert_eq!(f.rule_version.as_deref(), Some("1.2.3"));
    assert_eq!(f.severity, Severity::Critical, "security-severity 9.8");
    assert_eq!(f.category, Category::SecurityVulnerability);
    assert_eq!(f.cwe, [89]);
    assert_eq!(
        f.title, "tainted query",
        "instance message, not the rule template"
    );
    assert_eq!(f.symbol.as_deref(), Some("db.query"));
    assert_eq!(f.remediation.as_deref(), Some("Use parameters"));
    assert!(f.engine_severity.as_deref().unwrap().contains("9.8"));
    let loc = f.location.as_ref().unwrap();
    assert_eq!(
        (loc.start_line, loc.end_line, loc.start_column),
        (10, 12, Some(3))
    );

    let g = &r.findings[1];
    assert_eq!(g.severity, Severity::Low, "note");
    assert_eq!(g.category, Category::CodingStandard, "default category");
}

#[test]
fn bad_results_are_reported_not_dropped() {
    let mut d = doc();
    d["runs"][0]["results"] = json!([
        { "ruleId": "x", "message": { "text": "m" },
          "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "../../etc/passwd" } } }] },
        { "message": { "text": "no rule" } },
        { "ruleId": "ok", "message": { "text": "m" } }
    ]);
    let r = import_doc(&d);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.issues.len(), 2);
    assert!(r.issues[0].reason.contains("inside the repository"));
    assert!(r.issues[1].reason.contains("ruleId"));
}

#[test]
fn rejects_other_versions_and_garbage() {
    let v = json!({ "version": "2.0.0", "runs": [] });
    assert!(matches!(
        import(&serde_json::to_vec(&v).unwrap(), ImportOptions::default()),
        Err(SarifError::Version(_))
    ));
    assert!(matches!(
        import(b"not json", ImportOptions::default()),
        Err(SarifError::Json(_))
    ));
    let v = json!({ "runs": [] });
    assert!(matches!(
        import(&serde_json::to_vec(&v).unwrap(), ImportOptions::default()),
        Err(SarifError::Version(_))
    ));
}

#[test]
fn level_maps_when_no_security_score() {
    let mut d = doc();
    d["runs"][0]["results"] = json!([
        { "ruleId": "a", "level": "error", "message": { "text": "m" } },
        { "ruleId": "b", "level": "warning", "message": { "text": "m" } },
        { "ruleId": "c", "level": "none", "message": { "text": "m" } },
        { "ruleId": "d", "message": { "text": "m" } }
    ]);
    let sev: Vec<_> = import_doc(&d).findings.iter().map(|f| f.severity).collect();
    assert_eq!(
        sev,
        [
            Severity::High,
            Severity::Medium,
            Severity::Info,
            Severity::Medium
        ]
    );
}

fn finding() -> Finding {
    Finding {
        id: FindingId::new(),
        engine: "ruff".into(),
        rule_id: "E501".into(),
        rule_version: None,
        category: Category::Maintainability,
        severity: Severity::Medium,
        engine_severity: None,
        confidence: None,
        location: Some(Location::new("src/a.py", 4, 6, Some(2), Some(9)).unwrap()),
        symbol: Some("a.f".into()),
        title: "line too long".into(),
        description: Some("line is 130 chars".into()),
        remediation: None,
        related_locations: vec![Location::new("src/b.py", 1, 1, None, None).unwrap()],
        cwe: vec![79],
        cve: vec![],
        fingerprint: None,
    }
}

#[test]
fn export_is_valid_sarif_shape() {
    let v = export(&[finding()]);
    assert_eq!(v["version"], "2.1.0");
    let run = &v["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "ruff");
    assert_eq!(run["results"][0]["level"], "warning");
    assert_eq!(
        run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        4
    );
}

#[test]
fn export_then_import_preserves_key_fields() {
    let f = finding();
    let report = import_doc(&export(std::slice::from_ref(&f)));
    assert!(report.issues.is_empty());
    let g = &report.findings[0];
    assert_eq!(g.engine, f.engine);
    assert_eq!(g.rule_id, f.rule_id);
    assert_eq!(g.severity, f.severity);
    assert_eq!(g.location, f.location);
    assert_eq!(g.symbol, f.symbol);
    assert_eq!(g.related_locations, f.related_locations);
    assert_eq!(g.cwe, f.cwe);
    assert_eq!(g.title, f.title);
    assert_eq!(
        g.description, f.description,
        "description survives via fullDescription"
    );
}

#[test]
fn export_groups_runs_by_engine() {
    let mut other = finding();
    other.engine = "bandit".into();
    let v = export(&[finding(), other, finding()]);
    assert_eq!(v["runs"].as_array().unwrap().len(), 2);
}

#[test]
fn absolute_uris_under_the_checkout_become_relative() {
    let mut d = doc();
    d["runs"][0]["results"] = json!([
        { "ruleId": "a", "message": { "text": "m" }, "locations": [{ "physicalLocation": {
            "artifactLocation": { "uri": "file:///work/src/pkg/a.py" }, "region": { "startLine": 2 } } }] },
        { "ruleId": "b", "message": { "text": "m" }, "locations": [{ "physicalLocation": {
            "artifactLocation": { "uri": "file:///etc/passwd" } } }] },
        { "ruleId": "c", "message": { "text": "m" }, "locations": [{ "physicalLocation": {
            "artifactLocation": { "uri": "file:///work/srcevil/x.py" } } }] }
    ]);
    let opts = ImportOptions {
        root: Some("/work/src".into()),
        ..ImportOptions::default()
    };
    let r = import(&serde_json::to_vec(&d).unwrap(), opts).unwrap();
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].location.as_ref().unwrap().path, "pkg/a.py");
    assert_eq!(
        r.issues.len(),
        2,
        "outside the root, or merely sharing its prefix, is rejected"
    );
}

#[test]
fn export_carries_the_fingerprint_as_a_partial_fingerprint() {
    let mut f = finding();
    f.fingerprint = Some(core_model::Fingerprint {
        version: 1,
        id: "abc123".into(),
        context: String::new(),
        symbol: None,
        path: None,
        line: None,
        basis: core_model::FingerprintBasis::Tokens,
    });
    let v = export(&[f]);
    assert_eq!(
        v["runs"][0]["results"][0]["partialFingerprints"]["periscope/v1"],
        "abc123"
    );
    let none = export(&[finding()]);
    assert!(none["runs"][0]["results"][0]
        .get("partialFingerprints")
        .is_none());
}

#[test]
fn suppressed_findings_stay_in_the_export_with_the_decision() {
    use std::collections::HashMap;
    let (a, b) = (finding(), finding());
    let mut map = HashMap::new();
    map.insert(
        a.id,
        crate::SarifSuppression {
            status: "accepted",
            justification: "known, tracked".into(),
        },
    );
    let v = crate::export_with_suppressions(&[a, b], &map);
    let results = &v["runs"][0]["results"];
    assert_eq!(results.as_array().unwrap().len(), 2, "nothing is dropped");
    assert_eq!(results[0]["suppressions"][0]["status"], "accepted");
    assert_eq!(results[0]["suppressions"][0]["kind"], "external");
    assert_eq!(
        results[0]["suppressions"][0]["justification"],
        "known, tracked"
    );
    assert!(results[1].get("suppressions").is_none());
}

#[test]
fn the_checkout_directory_is_removed_from_message_text() {
    let doc = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"g","rules":[
      {"id":"r","fullDescription":{"text":"see /work/src/docs/a.md"},"help":{"text":"fix in /work/src/a.txt"}}]}},
      "results":[{"ruleId":"r","level":"error",
        "message":{"text":"secret for file /work/src/a/b.txt. Also /work/srcother/x and /work/src itself"},
        "locations":[{"physicalLocation":{"artifactLocation":{"uri":"/work/src/a/b.txt"},"region":{"startLine":1}}}]}]}]}"#;
    let opts = crate::ImportOptions {
        root: Some("/work/src".into()),
        ..Default::default()
    };
    let rep = crate::import(doc.as_bytes(), opts).unwrap();
    assert!(rep.issues.is_empty(), "{:?}", rep.issues);
    let f = &rep.findings[0];
    assert_eq!(
        f.title,
        "secret for file a/b.txt. Also /work/srcother/x and . itself"
    );
    assert_eq!(f.description.as_deref(), Some("see docs/a.md"));
    assert_eq!(f.remediation.as_deref(), Some("fix in a.txt"));
    assert_eq!(f.location.as_ref().unwrap().path, "a/b.txt");

    // Without a root an absolute location is refused rather than guessed at.
    let g = crate::import(doc.as_bytes(), crate::ImportOptions::default()).unwrap();
    assert!(g.findings.is_empty());
    assert_eq!(g.issues.len(), 1);
}
