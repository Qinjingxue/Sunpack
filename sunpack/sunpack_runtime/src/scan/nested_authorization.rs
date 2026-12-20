use crate::core::config::AuthorizationConfig;
use crate::path_keys::{path_key_into, relative_to};
use crate::scan::directory::NativeDirectorySnapshot;
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Default)]
struct Scope {
    branches: HashSet<String>,
    total_bytes: u64,
    candidate_bytes: u64,
    candidate_projects: usize,
    other_projects: usize,
}

pub(crate) fn authorize_nested_candidates<'a, Members: Iterator<Item = &'a str>>(
    snapshot: &NativeDirectorySnapshot,
    root: &Path,
    candidates: impl ExactSizeIterator<Item = (&'a str, Members)>,
    policy: AuthorizationConfig,
) -> Vec<bool> {
    // One physical file can back several segments. Keep a single relative
    // path and record whether a candidate in its own branch also uses it.
    let root = root.to_string_lossy();
    let mut members = HashMap::<String, bool>::with_capacity(candidates.len());
    let mut locals = HashMap::<String, usize>::new();
    let mut scopes = vec![Scope::default()];
    let mut contexts = Vec::with_capacity(candidates.len());
    let mut key = String::new();
    let mut member_key = String::new();

    for (entry_path, raw_members) in candidates {
        let Some(entry) = relative_key(entry_path, &root, &mut key) else {
            contexts.push(None);
            continue;
        };
        scopes[0].candidate_projects += 1;
        let branch = entry.split_once('\\');
        let index = if let Some((first, tail)) = branch {
            let index = locals.get(first).copied().unwrap_or_else(|| {
                let index = scopes.len();
                scopes.push(Scope::default());
                locals.insert(first.to_owned(), index);
                index
            });
            let scope = &mut scopes[index];
            scope.candidate_projects += 1;
            if let Some((second, _)) = tail.split_once('\\') {
                scope.insert_branch(second);
            }
            index
        } else {
            0
        };
        contexts.push(Some(index));

        let mut paths = raw_members.peekable();
        let fallback = paths.peek().is_none().then_some(entry_path);
        for path in paths.chain(fallback) {
            let member = if path == entry_path {
                entry
            } else if let Some(relative) = relative_key(path, &root, &mut member_key) {
                relative
            } else {
                continue;
            };
            let local = branch.is_some_and(|(first, _)| {
                member.strip_prefix(first).is_some_and(|rest| rest.starts_with('\\'))
            });
            *members.entry(member.to_owned()).or_default() |= local;
        }
    }

    // Scan the unfiltered inventory once. The root's candidate branches
    // are already indexed by locals, including any that lack directory rows.
    for (path, is_dir, size, _) in snapshot.records() {
        let Some(relative) = relative_key(path, &root, &mut key) else { continue };
        let member = if is_dir { None } else { members.get(relative) };
        let bytes = if is_dir { None } else { Some(size.unwrap_or(0)) };
        let (branch, tail) = match relative.split_once('\\') {
            Some((first, tail)) => (Some(first), Some(tail)),
            None => (is_dir.then_some(relative), None),
        };
        let local = branch.and_then(|first| locals.get(first));
        scopes[0].record(bytes, member.is_some(), branch.filter(|_| local.is_none()));
        if let (Some(&index), Some(tail)) = (local, tail) {
            let second = tail.split_once('\\').map(|(dir, _)| dir).or_else(|| is_dir.then_some(tail));
            scopes[index].record(bytes, member == Some(&true), second);
        }
    }
    let passes = |scope: &Scope| {
        evaluate(scope, policy.byte_ratio_exponent, policy.project_ratio_exponent)
            >= policy.minimum_authorization_score
    };
    if !passes(&scopes[0]) {
        return vec![false; contexts.len()];
    }
    let mut allowed = Vec::with_capacity(scopes.len());
    allowed.push(true);
    allowed.extend(scopes[1..].iter().map(passes));
    contexts.into_iter().map(|index| index.is_some_and(|i| allowed[i])).collect()
}

fn relative_key<'a>(path: &str, root: &str, key: &'a mut String) -> Option<&'a str> {
    // Native snapshots normally retain the root's exact spelling.
    let prefix = root.trim_end_matches(['\\', '/']);
    let relative = match path.strip_prefix(prefix).and_then(|s| s.strip_prefix(['\\', '/'])) {
        Some(tail) => tail,
        None => relative_to(Path::new(path), Path::new(root))?.to_str()?,
    };
    path_key_into(relative, key);
    (!key.is_empty()).then_some(key)
}

impl Scope {
    fn insert_branch(&mut self, name: &str) -> bool {
        !self.branches.contains(name) && self.branches.insert(name.to_owned())
    }

    fn record(&mut self, bytes: Option<u64>, member: bool, branch: Option<&str>) {
        if let Some(size) = bytes {
            self.total_bytes = self.total_bytes.saturating_add(size);
            if member {
                self.candidate_bytes = self.candidate_bytes.saturating_add(size);
            } else {
                self.other_projects += 1;
            }
        }
        if branch.is_some_and(|name| self.insert_branch(name)) {
            self.other_projects += 1;
        }
    }
}

fn evaluate(scope: &Scope, byte_ratio_exponent: f64, project_ratio_exponent: f64) -> f64 {
    let byte_ratio = ratio(scope.candidate_bytes, scope.total_bytes);
    let project_ratio = ratio(
        scope.candidate_projects as u64,
        scope.candidate_projects.saturating_add(scope.other_projects) as u64,
    );
    odds_fusion_score(
        byte_ratio,
        project_ratio,
        byte_ratio_exponent,
        project_ratio_exponent,
    )
}

fn odds_fusion_score(
    byte_ratio: f64,
    project_ratio: f64,
    byte_ratio_exponent: f64,
    project_ratio_exponent: f64,
) -> f64 {
    if byte_ratio <= 0.0 || project_ratio <= 0.0 {
        return 0.0;
    }
    const EPSILON: f64 = 1e-12;
    let byte_ratio = byte_ratio.clamp(EPSILON, 1.0 - EPSILON);
    let project_ratio = project_ratio.clamp(EPSILON, 1.0 - EPSILON);
    let log_odds = byte_ratio_exponent * (byte_ratio / (1.0 - byte_ratio)).ln()
        + project_ratio_exponent * (project_ratio / (1.0 - project_ratio)).ln();
    if log_odds >= 0.0 {
        1.0 / (1.0 + (-log_odds).exp())
    } else {
        let odds = log_odds.exp();
        odds / (1.0 + odds)
    }
}

fn ratio(value: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        value as f64 / total as f64
    }
}

#[cfg(test)]
#[path = "../../tests/unit/scan/nested_authorization/tests.rs"]
mod tests;
