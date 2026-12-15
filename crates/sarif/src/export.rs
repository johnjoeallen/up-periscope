use std::collections::{BTreeMap, HashMap};

use core_model::{Finding, FindingId, Location, Severity};
use serde_json::{json, Value};

/// Serialises findings as SARIF 2.1.0, one run per engine.
#[must_use]
pub fn export(findings: &[Finding]) -> Value {
    export_with_suppressions(findings, &HashMap::new())
}

/// A suppression to attach to a result (SARIF 3.35).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SarifSuppression {
    /// `accepted` or `underReview`.
    pub status: &'static str,
    pub justification: String,
}

/// Like [`export`], marking the given findings as suppressed. Suppressed
/// findings stay in the output so consumers see the decision.
#[must_use]
pub fn export_with_suppressions(
    findings: &[Finding],
    suppressed: &HashMap<FindingId, SarifSuppression>,
) -> Value {
    let mut by_engine: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        by_engine.entry(&f.engine).or_default().push(f);
    }
    let runs: Vec<Value> = by_engine
        .into_iter()
        .map(|(engine, fs)| {
            let mut rule_ids: Vec<&str> = fs.iter().map(|f| f.rule_id.as_str()).collect();
            rule_ids.sort_unstable();
            rule_ids.dedup();
            let rules: Vec<Value> = rule_ids
                .iter()
                .map(|id| {
                    let f = fs
                        .iter()
                        .find(|f| f.rule_id == *id)
                        .expect("rule from findings");
                    let mut tags: Vec<String> = f
                        .cwe
                        .iter()
                        .map(|c| format!("external/cwe/cwe-{c}"))
                        .collect();
                    tags.push(format!("periscope/category/{}", category_name(f)));
                    json!({
                        "id": id,
                        "shortDescription": { "text": f.title },
                        "fullDescription": { "text": f.description.as_deref().unwrap_or(&f.title) },
                        "properties": { "tags": tags },
                    })
                })
                .collect();
            let results: Vec<Value> = fs
                .iter()
                .map(|f| result(f, suppressed.get(&f.id)))
                .collect();
            json!({
                "tool": { "driver": { "name": engine, "rules": rules } },
                "results": results,
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
    })
}

fn category_name(f: &Finding) -> String {
    serde_json::to_value(f.category)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn region(l: &Location) -> Value {
    let mut r = json!({ "startLine": l.start_line, "endLine": l.end_line });
    if let Some(c) = l.start_column {
        r["startColumn"] = json!(c);
    }
    if let Some(c) = l.end_column {
        r["endColumn"] = json!(c);
    }
    r
}

fn location(l: &Location) -> Value {
    json!({ "physicalLocation": { "artifactLocation": { "uri": l.path }, "region": region(l) } })
}

fn result(f: &Finding, suppression: Option<&SarifSuppression>) -> Value {
    let mut r = json!({
        "ruleId": f.rule_id,
        "level": level(f.severity),
        "message": { "text": f.title },
        "properties": { "periscope/severity": f.severity },
    });
    if let Some(l) = &f.location {
        let mut loc = location(l);
        if let Some(sym) = &f.symbol {
            loc["logicalLocations"] = json!([{ "fullyQualifiedName": sym }]);
        }
        r["locations"] = json!([loc]);
    }
    if let Some(fp) = &f.fingerprint {
        r["partialFingerprints"] = json!({ format!("periscope/v{}", fp.version): fp.id });
    }
    if let Some(sp) = suppression {
        r["suppressions"] = json!([{
            "kind": "external",
            "status": sp.status,
            "justification": sp.justification,
        }]);
    }
    if !f.related_locations.is_empty() {
        r["relatedLocations"] = Value::Array(f.related_locations.iter().map(location).collect());
    }
    r
}
