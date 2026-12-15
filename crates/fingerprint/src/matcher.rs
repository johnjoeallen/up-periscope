use std::collections::{BTreeMap, HashMap, HashSet};

use core_model::Finding;
use serde::Serialize;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum MatchError {
    #[error("finding {rule} in {path} has no fingerprint")]
    MissingFingerprint { rule: String, path: String },
}

/// Evidence-based matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    /// Same flagged code, in the same file and scope.
    Exact,
    /// Same flagged code, but the file or the enclosing symbol changed
    /// (moved, renamed, relocated) and the match is unambiguous.
    Moved,
    /// Several identical findings; told apart by the code around them.
    ByContext,
}

/// Best-guess matches. Callers must not treat these as established identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Uncertainty {
    /// The flagged code was edited; matched on rule, file and scope.
    EditedCode,
    /// Several identical candidates and nothing to tell them apart; paired in order.
    Ambiguous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Confirmed(MatchKind),
    Uncertain(Uncertainty),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Matched {
    pub previous: usize,
    pub current: usize,
    pub confidence: Confidence,
}

#[derive(Debug, Default)]
pub struct MatchResult {
    pub matched: Vec<Matched>,
    /// Indices into `current` with no counterpart: newly introduced.
    pub new: Vec<usize>,
    /// Indices into `previous` with no counterpart: gone (resolved).
    pub gone: Vec<usize>,
}

#[derive(Debug, Default, Clone)]
pub struct MatchOptions {
    /// Files renamed between the two revisions (old path -> new path), so a
    /// finding in a renamed file counts as being in the same file.
    pub renames: BTreeMap<String, String>,
}

struct Item<'a> {
    idx: usize,
    f: &'a Finding,
    path: Option<String>,
    symbol: Option<&'a str>,
    line: u32,
}

fn items<'a>(
    findings: &'a [Finding],
    renames: Option<&BTreeMap<String, String>>,
) -> Result<Vec<Item<'a>>, MatchError> {
    findings
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            let fp = f
                .fingerprint
                .as_ref()
                .ok_or_else(|| MatchError::MissingFingerprint {
                    rule: f.rule_id.clone(),
                    path: f
                        .location
                        .as_ref()
                        .map_or_else(String::new, |l| l.path.clone()),
                })?;
            let path = fp
                .path
                .as_ref()
                .map(|p| renames.and_then(|r| r.get(p)).unwrap_or(p).clone());
            Ok(Item {
                idx,
                f,
                path,
                symbol: fp.symbol.as_deref(),
                line: fp.line.unwrap_or(0),
            })
        })
        .collect()
}

fn id<'a>(i: &'a Item<'_>) -> &'a str {
    &i.f.fingerprint.as_ref().expect("checked").id
}

fn ctx<'a>(i: &'a Item<'_>) -> &'a str {
    &i.f.fingerprint.as_ref().expect("checked").context
}

/// Pairs the findings of an earlier analysis with those of a later one.
///
/// Tiers, strongest first, each only using what earlier tiers left over:
/// 1. same fingerprint, file and scope  -> confirmed `Exact`
/// 2. same fingerprint, one-to-one      -> confirmed `Moved`
/// 3. same fingerprint, several         -> `ByContext` if the surroundings
///    agree, otherwise `Uncertain(Ambiguous)`
/// 4. same engine, rule, file and scope with edited code -> `Uncertain(EditedCode)`
///
/// # Errors
/// Fails if any finding lacks a fingerprint.
pub fn match_findings(
    previous: &[Finding],
    current: &[Finding],
    opts: &MatchOptions,
) -> Result<MatchResult, MatchError> {
    let prev = items(previous, Some(&opts.renames))?;
    let cur = items(current, None)?;
    let mut prev_free: Vec<&Item<'_>> = prev.iter().collect();
    let mut cur_free: Vec<&Item<'_>> = cur.iter().collect();
    let mut out = MatchResult::default();

    // Tier 1: identical code in the same file and scope.
    pair_groups(
        &mut prev_free,
        &mut cur_free,
        |i| {
            (
                id(i).to_owned(),
                i.path.clone(),
                i.symbol.map(str::to_owned),
            )
        },
        &mut out,
        |_, _| Confidence::Confirmed(MatchKind::Exact),
    );

    // Tiers 2-3: identical code elsewhere.
    pair_groups_by_id(&mut prev_free, &mut cur_free, &mut out);

    // Tier 4: edited code, same rule, file and scope.
    pair_groups(
        &mut prev_free,
        &mut cur_free,
        |i| {
            (
                format!("{}\u{0}{}", i.f.engine, i.f.rule_id),
                i.path.clone(),
                i.symbol.map(str::to_owned),
            )
        },
        &mut out,
        |_, _| Confidence::Uncertain(Uncertainty::EditedCode),
    );

    out.new = cur_free.iter().map(|i| i.idx).collect();
    out.gone = prev_free.iter().map(|i| i.idx).collect();
    out.matched.sort_by_key(|m| (m.current, m.previous));
    out.new.sort_unstable();
    out.gone.sort_unstable();
    Ok(out)
}

/// Groups both sides by `key` and pairs members of each group in line order.
fn pair_groups<K: std::hash::Hash + Eq>(
    prev: &mut Vec<&Item<'_>>,
    cur: &mut Vec<&Item<'_>>,
    key: impl Fn(&Item<'_>) -> K,
    out: &mut MatchResult,
    confidence: impl Fn(&Item<'_>, &Item<'_>) -> Confidence,
) {
    let mut by_key: HashMap<K, (Vec<&Item<'_>>, Vec<&Item<'_>>)> = HashMap::new();
    for i in prev.iter() {
        by_key.entry(key(i)).or_default().0.push(i);
    }
    for i in cur.iter() {
        by_key.entry(key(i)).or_default().1.push(i);
    }
    let (mut used_prev, mut used_cur): (HashSet<usize>, HashSet<usize>) =
        (HashSet::new(), HashSet::new());
    for (mut p, mut c) in by_key.into_values() {
        p.sort_by_key(|i| (i.line, i.idx));
        c.sort_by_key(|i| (i.line, i.idx));
        for (a, b) in p.iter().zip(c.iter()) {
            out.matched.push(Matched {
                previous: a.idx,
                current: b.idx,
                confidence: confidence(a, b),
            });
            used_prev.insert(a.idx);
            used_cur.insert(b.idx);
        }
    }
    prev.retain(|i| !used_prev.contains(&i.idx));
    cur.retain(|i| !used_cur.contains(&i.idx));
}

fn pair_groups_by_id(prev: &mut Vec<&Item<'_>>, cur: &mut Vec<&Item<'_>>, out: &mut MatchResult) {
    let mut by_id: HashMap<String, (Vec<&Item<'_>>, Vec<&Item<'_>>)> = HashMap::new();
    for i in prev.iter() {
        by_id.entry(id(i).to_owned()).or_default().0.push(i);
    }
    for i in cur.iter() {
        by_id.entry(id(i).to_owned()).or_default().1.push(i);
    }
    let (mut used_prev, mut used_cur): (HashSet<usize>, HashSet<usize>) =
        (HashSet::new(), HashSet::new());
    for (mut p, mut c) in by_id.into_values() {
        if p.is_empty() || c.is_empty() {
            continue;
        }
        if p.len() == 1 && c.len() == 1 {
            out.matched.push(Matched {
                previous: p[0].idx,
                current: c[0].idx,
                confidence: Confidence::Confirmed(MatchKind::Moved),
            });
            used_prev.insert(p[0].idx);
            used_cur.insert(c[0].idx);
            continue;
        }
        // Several identical findings: first pair those whose surroundings agree.
        let mut rest_c = Vec::new();
        for ci in c.drain(..) {
            match p
                .iter()
                .position(|pi| ctx(pi) == ctx(ci) && !ctx(ci).is_empty())
            {
                Some(k) => {
                    let pi = p.remove(k);
                    out.matched.push(Matched {
                        previous: pi.idx,
                        current: ci.idx,
                        confidence: Confidence::Confirmed(MatchKind::ByContext),
                    });
                    used_prev.insert(pi.idx);
                    used_cur.insert(ci.idx);
                }
                None => rest_c.push(ci),
            }
        }
        // What is left cannot be told apart: pair in order, but say so.
        p.sort_by_key(|i| (i.path.clone(), i.line, i.idx));
        rest_c.sort_by_key(|i| (i.path.clone(), i.line, i.idx));
        for (a, b) in p.iter().zip(rest_c.iter()) {
            out.matched.push(Matched {
                previous: a.idx,
                current: b.idx,
                confidence: Confidence::Uncertain(Uncertainty::Ambiguous),
            });
            used_prev.insert(a.idx);
            used_cur.insert(b.idx);
        }
    }
    prev.retain(|i| !used_prev.contains(&i.idx));
    cur.retain(|i| !used_cur.contains(&i.idx));
}
