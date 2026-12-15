use std::collections::HashMap;

use core_model::{Language, Measurement};
use periscope_structure::{analyse, tokenise, Token};
use serde::Serialize;

use crate::glob;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Exact,
    Normalised,
}

#[derive(Debug, Clone)]
pub struct Options {
    /// Minimum length of a duplicated block, in tokens.
    pub min_tokens: usize,
    /// Minimum span of a duplicated block, in lines.
    pub min_lines: usize,
    pub mode: Mode,
    /// Files matching any of these globs are not analysed (generated code,
    /// third-party sources).
    pub exclude: Vec<String>,
    /// Most occurrences compared against one another for any one repeated
    /// window. Bounds the cost of boilerplate repeated thousands of times.
    pub max_occurrences: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            min_tokens: 100,
            min_lines: 10,
            mode: Mode::Normalised,
            exclude: Vec::new(),
            max_occurrences: 32,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SourceFile {
    pub path: String,
    pub language: Language,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Block {
    pub path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub tokens: usize,
}

/// A set of blocks that are copies of one another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Group {
    pub blocks: Vec<Block>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unanalysed {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub groups: Vec<Group>,
    pub duplicated_lines: usize,
    pub code_lines: usize,
    /// Duplicated lines as a percentage of code lines; unavailable when there
    /// is nothing to measure or the result is not complete.
    pub density_percent: Measurement<f64>,
    /// Files that could not be tokenised. Their presence makes the report
    /// incomplete: they may hold duplication that was not found.
    pub failed: Vec<Unanalysed>,
    /// Files deliberately not analysed (excluded, or no parser). Not a failure.
    pub skipped: Vec<Unanalysed>,
    /// Some repeated windows had more occurrences than `max_occurrences`, so
    /// not every clone pair was reported.
    pub truncated: bool,
}

impl Report {
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.failed.is_empty() && !self.truncated
    }
}

struct Analysed<'a> {
    path: &'a str,
    tokens: Vec<Token>,
    code_lines: usize,
}

/// Finds duplication across `files`.
#[must_use]
pub fn detect(files: &[SourceFile], opts: &Options) -> Report {
    let mut failed = Vec::new();
    let mut skipped = Vec::new();
    let mut analysed: Vec<Analysed<'_>> = Vec::new();

    for f in files {
        if opts.exclude.iter().any(|g| glob::matches(g, &f.path)) {
            skipped.push(Unanalysed {
                path: f.path.clone(),
                reason: "excluded".into(),
            });
            continue;
        }
        let tokens = match tokenise(f.language, &f.text) {
            Ok(t) => t,
            Err(periscope_structure::StructureError::Unsupported(_)) => {
                skipped.push(Unanalysed {
                    path: f.path.clone(),
                    reason: "no parser for this language".into(),
                });
                continue;
            }
            Err(e) => {
                failed.push(Unanalysed {
                    path: f.path.clone(),
                    reason: e.to_string(),
                });
                continue;
            }
        };
        let code_lines = analyse(f.language, &f.text).map_or(0, |s| s.lines.code);
        analysed.push(Analysed {
            path: &f.path,
            tokens,
            code_lines,
        });
    }

    // Intern each token's comparison key as an integer.
    let mut interner: HashMap<(&'static str, &str), u32> = HashMap::new();
    let mut ids: Vec<u32> = Vec::new();
    let mut offsets: Vec<usize> = Vec::new();
    for (a, f) in analysed.iter().zip(files_in_order(files, &analysed)) {
        offsets.push(ids.len());
        for t in &a.tokens {
            let text = &f.text[t.start_byte..t.end_byte];
            let key = match opts.mode {
                Mode::Normalised if t.is_identifier() => ("ID", ""),
                Mode::Normalised if t.is_literal() => ("LIT", ""),
                _ => (t.kind, text),
            };
            let next = u32::try_from(interner.len()).unwrap_or(u32::MAX);
            ids.push(*interner.entry(key).or_insert(next));
        }
    }
    offsets.push(ids.len());

    let w = opts.min_tokens.max(2);
    let (pairs, truncated) = find_pairs(&ids, &offsets, w, opts.max_occurrences);
    let groups_raw = group_pairs(&pairs, &offsets, &analysed, opts.min_lines);

    // Per-file duplicated lines and the public groups.
    let mut dup_lines: Vec<Vec<bool>> = analysed
        .iter()
        .map(|a| vec![false; a.tokens.last().map_or(0, |t| t.end_line + 1)])
        .collect();
    let mut groups = Vec::new();
    for regions in groups_raw {
        let mut blocks = Vec::new();
        for (file, start, len) in regions {
            let toks = &analysed[file].tokens[start..start + len];
            for t in toks {
                dup_lines[file][t.start_line..=t.end_line].fill(true);
            }
            blocks.push(Block {
                path: analysed[file].path.to_owned(),
                start_line: toks[0].start_line,
                end_line: toks[len - 1].end_line,
                tokens: len,
            });
        }
        blocks.sort_by(|a, b| (&a.path, a.start_line).cmp(&(&b.path, b.start_line)));
        groups.push(Group { blocks });
    }
    groups.sort_by(|a, b| {
        (&a.blocks[0].path, a.blocks[0].start_line)
            .cmp(&(&b.blocks[0].path, b.blocks[0].start_line))
    });

    let duplicated_lines = dup_lines
        .iter()
        .map(|v| v.iter().filter(|b| **b).count())
        .sum();
    let code_lines = analysed.iter().map(|a| a.code_lines).sum();
    let mut report = Report {
        groups,
        duplicated_lines,
        code_lines,
        density_percent: Measurement::Unavailable,
        failed,
        skipped,
        truncated,
    };
    if report.is_complete() && code_lines > 0 {
        #[allow(clippy::cast_precision_loss)]
        let d = 100.0 * duplicated_lines as f64 / code_lines as f64;
        report.density_percent = Measurement::Value(d);
    }
    report
}

/// The source files that survived into `analysed`, in the same order.
fn files_in_order<'a>(files: &'a [SourceFile], analysed: &[Analysed<'_>]) -> Vec<&'a SourceFile> {
    let mut it = files.iter();
    analysed
        .iter()
        .map(|a| {
            it.by_ref()
                .find(|f| f.path == a.path)
                .expect("analysed file comes from files")
        })
        .collect()
}

fn file_of(offsets: &[usize], g: usize) -> usize {
    offsets.partition_point(|o| *o <= g) - 1
}

/// Maximal repeated token runs, as `(first, second, length)` global positions.
fn find_pairs(
    ids: &[u32],
    offsets: &[usize],
    w: usize,
    max_occ: usize,
) -> (Vec<(usize, usize, usize)>, bool) {
    const BASE: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut buckets: HashMap<u64, Vec<usize>> = HashMap::new();
    let mut pow = 1u64;
    for _ in 1..w {
        pow = pow.wrapping_mul(BASE);
    }
    for fi in 0..offsets.len() - 1 {
        let (lo, hi) = (offsets[fi], offsets[fi + 1]);
        if hi - lo < w {
            continue;
        }
        let mut h = 0u64;
        for &t in &ids[lo..lo + w] {
            h = h.wrapping_mul(BASE).wrapping_add(u64::from(t) + 1);
        }
        buckets.entry(h).or_default().push(lo);
        for g in lo + 1..=hi - w {
            h = h
                .wrapping_sub((u64::from(ids[g - 1]) + 1).wrapping_mul(pow))
                .wrapping_mul(BASE)
                .wrapping_add(u64::from(ids[g + w - 1]) + 1);
            buckets.entry(h).or_default().push(g);
        }
    }

    let mut truncated = false;
    let mut pairs = Vec::new();
    for all in buckets.values().filter(|p| p.len() > 1) {
        // A window repeated more than `max_occ` times (boilerplate) is
        // sampled: one occurrence per file, so clones *between* files are
        // still found. The report is flagged truncated either way.
        let sampled: Vec<usize>;
        let positions: &[usize] = if all.len() > max_occ {
            truncated = true;
            let mut last = usize::MAX;
            sampled = all
                .iter()
                .copied()
                .filter(|&g| {
                    let f = file_of(offsets, g);
                    let first = f != last;
                    last = f;
                    first
                })
                .take(max_occ)
                .collect();
            &sampled
        } else {
            all
        };
        let n = positions.len();
        for i in 0..n {
            for j in i + 1..n {
                let (g, h) = (positions[i], positions[j]);
                if ids[g..g + w] != ids[h..h + w] {
                    continue; // hash collision
                }
                let (fg, fh) = (file_of(offsets, g), file_of(offsets, h));
                // Only start at left-maximal pairs: skip if the previous
                // tokens (inside both files) also match.
                if g > offsets[fg] && h > offsets[fh] && ids[g - 1] == ids[h - 1] {
                    continue;
                }
                let limit = (offsets[fg + 1] - g).min(offsets[fh + 1] - h);
                let mut len = w;
                while len < limit && ids[g + len] == ids[h + len] {
                    len += 1;
                }
                if fg == fh {
                    len = len.min(h - g); // do not overlap with itself
                    if len < w {
                        continue;
                    }
                }
                pairs.push((g, h, len));
            }
        }
    }
    pairs.sort_unstable();
    (pairs, truncated)
}

/// Merges clone pairs into groups of regions `(file, start_token, tokens)`.
fn group_pairs(
    pairs: &[(usize, usize, usize)],
    offsets: &[usize],
    analysed: &[Analysed<'_>],
    min_lines: usize,
) -> Vec<Vec<(usize, usize, usize)>> {
    // Fragments per file, local positions.
    let local = |g: usize| {
        let f = file_of(offsets, g);
        (f, g - offsets[f])
    };
    let span = |f: usize, s: usize, len: usize| {
        let t = &analysed[f].tokens;
        t[s + len - 1].end_line - t[s].start_line + 1
    };
    let mut kept = Vec::new();
    for &(g, h, len) in pairs {
        let ((fg, sg), (fh, sh)) = (local(g), local(h));
        if span(fg, sg, len) >= min_lines && span(fh, sh, len) >= min_lines {
            kept.push(((fg, sg), (fh, sh), len));
        }
    }

    // Merge overlapping fragments within each file into regions.
    let mut per_file: Vec<Vec<(usize, usize)>> = vec![Vec::new(); analysed.len()];
    for &((fg, sg), (fh, sh), len) in &kept {
        per_file[fg].push((sg, sg + len));
        per_file[fh].push((sh, sh + len));
    }
    let mut regions: Vec<(usize, usize, usize)> = Vec::new(); // file, start, end
    let mut region_start_by_file: Vec<usize> = Vec::new();
    for (f, frags) in per_file.iter_mut().enumerate() {
        region_start_by_file.push(regions.len());
        frags.sort_unstable();
        let mut cur: Option<(usize, usize)> = None;
        for &(s, e) in frags.iter() {
            match &mut cur {
                Some((_, ce)) if s < *ce => *ce = (*ce).max(e),
                _ => {
                    if let Some((cs, ce)) = cur.take() {
                        regions.push((f, cs, ce));
                    }
                    cur = Some((s, e));
                }
            }
        }
        if let Some((cs, ce)) = cur {
            regions.push((f, cs, ce));
        }
    }
    let region_of = |f: usize, s: usize| {
        let lo = region_start_by_file[f];
        let hi = region_start_by_file
            .get(f + 1)
            .copied()
            .unwrap_or(regions.len());
        lo + regions[lo..hi].partition_point(|r| r.2 <= s)
    };

    // Union regions linked by a clone pair.
    let mut parent: Vec<usize> = (0..regions.len()).collect();
    fn find(p: &mut [usize], x: usize) -> usize {
        let mut r = x;
        while p[r] != r {
            r = p[r];
        }
        let mut c = x;
        while p[c] != r {
            let n = p[c];
            p[c] = r;
            c = n;
        }
        r
    }
    for &((fg, sg), (fh, sh), _) in &kept {
        let (a, b) = (
            find(&mut parent, region_of(fg, sg)),
            find(&mut parent, region_of(fh, sh)),
        );
        if a != b {
            parent[a] = b;
        }
    }
    let mut by_root: HashMap<usize, Vec<(usize, usize, usize)>> = HashMap::new();
    for (i, &(f, s, e)) in regions.iter().enumerate() {
        let r = find(&mut parent, i);
        by_root.entry(r).or_default().push((f, s, e - s));
    }
    by_root.into_values().filter(|v| v.len() > 1).collect()
}
