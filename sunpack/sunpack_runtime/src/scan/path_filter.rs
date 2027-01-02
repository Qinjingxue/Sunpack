//! One compiled rule model. Mutable search state belongs to a batch, never a rule.
use regex_automata::{
    meta::{Cache, Regex},
    Input,
};
use regex_syntax::hir::{literal::Extractor, Hir, HirKind, Look};
use std::io;
use std::{borrow::Cow, cell::OnceCell, collections::HashSet, path::Path, sync::Arc};

#[derive(PartialEq)]
pub(crate) struct RuleEntry {
    pub(crate) value: Arc<str>,
    pub(crate) regex: bool,
}

fn wildcard_pattern(value: &str) -> String {
    // Only * and ? are special. Anchoring keeps ordinary rules full matches;
    // neither wildcard crosses a path separator. Consecutive stars are equal.
    let mut pattern = String::from("\\A(?:");
    let mut start = 0;
    let mut star = false;
    for (index, c) in value.char_indices() {
        if c != '*' && c != '?' {
            star = false;
            continue;
        }
        pattern.push_str(&regex::escape(&value[start..index]));
        if c == '?' {
            pattern.push_str("[^/]");
        } else if !star {
            pattern.push_str("[^/]*");
        }
        star = c == '*';
        start = index + 1;
    }
    pattern.push_str(&regex::escape(&value[start..]));
    pattern.push_str(")\\z");
    pattern
}

fn compile_patterns(patterns: &[Cow<'_, str>]) -> io::Result<Option<Regex>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    Regex::builder()
        // Acceleration budget, not a matching/failure limit: a full lazy DFA
        // cache can be cleared or the meta engine can fall back to its NFA.
        .configure(Regex::config().hybrid_cache_capacity(256 * 1024))
        .build_many(patterns)
        .map(Some)
        .map_err(|error| {
            use std::error::Error;
            let mut message = error.to_string();
            let mut source = error.source();
            while let Some(cause) = source {
                message.push_str(": ");
                message.push_str(&cause.to_string());
                source = cause.source();
            }
            invalid_rule(message)
        })
}

type TextScratch = Option<Cache>;

struct TextMatcher {
    exact: HashSet<Arc<str>>,
    patterns: Option<Regex>,
}

impl TextMatcher {
    fn from_entries(entries: &[RuleEntry], field: &str) -> io::Result<Self> {
        let mut exact = HashSet::new();
        let mut patterns = Vec::new();
        for entry in entries {
            if entry.regex {
                patterns.push(Cow::Borrowed(entry.value.as_ref()));
            } else if entry.value.contains(['/', '\\']) {
                return Err(invalid_rule(format!("{field} must not contain a path separator")));
            } else if entry.value.contains(['*', '?']) {
                patterns.push(Cow::Owned(wildcard_pattern(&entry.value)));
            } else {
                exact.insert(Arc::clone(&entry.value));
            }
        }
        Ok(Self {
            exact,
            patterns: compile_patterns(&patterns)?,
        })
    }
    fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.patterns.is_none()
    }
    fn matches(&self, value: &str, scratch: &mut TextScratch) -> bool {
        self.exact.contains(value)
            || self.patterns.as_ref().is_some_and(|re| {
                let cache = scratch.get_or_insert_with(|| re.create_cache());
                re.search_half_with(cache, &Input::new(value).earliest(true))
                    .is_some()
            })
    }
}

struct PathMatcher {
    names: TextMatcher,
    rooted: TextMatcher,
    // None means at least one pattern can match below an arbitrary prefix.
    routes: Option<Vec<Arc<str>>>,
}

#[derive(Default)]
struct PathScratch {
    names: TextScratch,
    rooted: TextScratch,
    // Stop at the first matching ancestor. Every earlier component failed,
    // so a cached path and its final result suffice even when changing branches.
    relative: String,
    matched: Option<bool>,
}

fn start_anchored(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Look(Look::Start) => true,
        HirKind::Capture(c) => start_anchored(&c.sub),
        HirKind::Concat(items) => items.first().is_some_and(start_anchored),
        HirKind::Alternation(items) => items.iter().all(start_anchored),
        _ => false,
    }
}

fn regex_routes(pattern: &str, routes: &mut Vec<Arc<str>>) -> Option<()> {
    let hir = regex_syntax::ParserBuilder::new()
        .build()
        .parse(pattern)
        .ok()?;
    if !start_anchored(&hir) {
        return None;
    }
    // Extractor bounds expansion. Infinite/empty/invalid UTF-8 prefixes disable
    // this optimization; they never reject an otherwise valid expression.
    let seq = Extractor::new().extract(&hir);
    for literal in seq.literals()? {
        let bytes = literal.as_bytes();
        if bytes.is_empty() {
            return None;
        }
        routes.push(Arc::from(std::str::from_utf8(bytes).ok()?));
    }
    Some(())
}

impl PathMatcher {
    fn compile(entries: &[RuleEntry]) -> io::Result<Self> {
        let (mut names, mut paths) = (HashSet::new(), HashSet::new());
        let (mut name_patterns, mut patterns) = (Vec::new(), Vec::new());
        for entry in entries {
            if entry.regex {
                patterns.push(Cow::Borrowed(entry.value.as_ref()));
                continue;
            }
            let value = if entry.value.contains('\\') || entry.value.starts_with('/') || entry.value.ends_with('/') {
                Arc::from(entry.value.replace('\\', "/").trim_matches('/'))
            } else {
                Arc::clone(&entry.value)
            };
            if value.is_empty() {
                return Err(invalid_rule("Path must not be empty"));
            }
            let rooted = value.contains('/');
            if value.contains(['*', '?']) {
                let target = if rooted { &mut patterns } else { &mut name_patterns };
                target.push(Cow::Owned(wildcard_pattern(&value)));
            } else if rooted {
                paths.insert(value);
            } else {
                names.insert(value);
            }
        }
        // A component rule can match at any depth. Otherwise keep a prefix-free
        // list: shorter prefixes cover every directory admitted by longer ones.
        let mut prefixes = Vec::new();
        let routes = if names.is_empty() && name_patterns.is_empty()
            && patterns.iter().all(|p| regex_routes(p, &mut prefixes).is_some())
        {
            prefixes.extend(paths.iter().cloned());
            prefixes.sort_unstable();
            prefixes.dedup_by(|next, prev| next.starts_with(prev.as_ref()));
            crate::collections::trim_vec(&mut prefixes);
            Some(prefixes)
        } else { None };
        Ok(Self {
            names: TextMatcher { exact: names, patterns: compile_patterns(&name_patterns)? },
            rooted: TextMatcher { exact: paths, patterns: compile_patterns(&patterns)? },
            routes,
        })
    }
    fn is_empty(&self) -> bool {
        self.names.is_empty() && self.rooted.is_empty()
    }
    fn matches(&self, relative: &str, scratch: &mut PathScratch) -> bool {
        let mut start = 0;
        if let Some(matched) = scratch.matched {
            let previous = scratch.relative.as_str();
            if previous == relative { return matched; }
            let common = previous.bytes().zip(relative.bytes()).take_while(|(a, b)| a == b).count();
            if common == previous.len() && relative.as_bytes().get(common) == Some(&b'/') {
                if matched { return true; }
                start = common + 1;
            } else if common == relative.len() && previous.as_bytes().get(common) == Some(&b'/') {
                return false;
            } else if let Some(slash) = memchr::memrchr(b'/', &relative.as_bytes()[..common]) {
                start = slash + 1;
            }
        }
        let mut end = start;
        let mut matched = false;
        for component in relative[start..].split('/') {
            end += component.len();
            matched = self.names.matches(component, &mut scratch.names)
                || self.rooted.matches(&relative[..end], &mut scratch.rooted);
            if matched || end == relative.len() { break; }
            end += 1;
        }
        scratch.relative.clear();
        scratch.relative.push_str(&relative[..end]);
        scratch.matched = Some(matched);
        matched
    }
    fn allows_directory(&self, relative: &str) -> bool {
        let Some(routes) = &self.routes else { return true; };
        // A matching ancestor also starts with one of these prefixes. Only the
        // predecessor can cover us, and the first successor tests descendants.
        let (before, after) = routes.split_at(routes.partition_point(|p| p.as_ref() < relative));
        before.last().is_some_and(|p| relative.starts_with(p.as_ref()))
            || after.first().is_some_and(|p| p.starts_with(relative))
    }
}

#[derive(Clone, Copy)]
enum FilePart {
    Extension,
    Stem,
    Full,
}

pub(crate) struct PathRule {
    paths: PathMatcher,
    files: [(FilePart, TextMatcher); 3],
}
#[derive(Default)]
pub(super) struct PathRuleScratch {
    paths: PathScratch,
    files: [TextScratch; 3],
}
pub(super) struct FilterPath<'a> {
    path: &'a Path,
    root: &'a Path,
    relative_directory: OnceCell<Option<String>>,
    name: OnceCell<Cow<'a, str>>,
    extension_start: OnceCell<Option<usize>>,
}
impl<'a> FilterPath<'a> {
    pub(super) fn new(path: &'a Path, root: &'a Path) -> Self {
        Self {
            path,
            root,
            relative_directory: OnceCell::new(),
            name: OnceCell::new(),
            extension_start: OnceCell::new(),
        }
    }
    fn name(&self) -> &str {
        self.name
            .get_or_init(|| self.path.file_name().unwrap_or_default().to_string_lossy())
    }
    fn part(&self, part: FilePart) -> Option<&str> {
        let name = self.name();
        if matches!(part, FilePart::Full) {
            return Some(name);
        }
        let start = *self
            .extension_start
            .get_or_init(|| name.rfind('.').map(|index| index + 1));
        match part {
            FilePart::Extension => start.map(|start| &name[start..]),
            FilePart::Stem => Some(start.map_or(name, |start| &name[..start - 1])),
            FilePart::Full => unreachable!(),
        }
    }
    fn relative_directory(&self, is_dir: bool) -> Option<&str> {
        self.relative_directory.get_or_init(|| {
            let relative = crate::path_keys::relative_to(self.path, self.root)?;
            let directory = if is_dir {
                relative
            } else {
                relative.parent().unwrap_or(Path::new(""))
            };
            Some(directory.to_string_lossy().replace('\\', "/"))
        }).as_deref()
    }
}

impl PathRule {
    pub(super) fn has_directory_rules(&self) -> bool {
        !self.paths.is_empty()
    }

    pub(crate) fn compile(
        paths: &[RuleEntry],
        files: &[RuleEntry],
        extensions: &[RuleEntry],
        full_names: &[RuleEntry],
    ) -> io::Result<Self> {
        Ok(Self {
            paths: PathMatcher::compile(paths)?,
            files: [
                (
                    FilePart::Extension,
                    TextMatcher::from_entries(extensions, "Extension")?,
                ),
                (
                    FilePart::Stem,
                    TextMatcher::from_entries(files, "Filename")?,
                ),
                (
                    FilePart::Full,
                    TextMatcher::from_entries(full_names, "Filename + extension")?,
                ),
            ],
        })
    }
    pub(super) fn rejects(
        &self,
        candidate: &FilterPath<'_>,
        is_dir: bool,
        whitelist: bool,
        scratch: &mut PathRuleScratch,
    ) -> bool {
        if is_dir {
            if self.paths.is_empty() {
                return false;
            }
            let Some(relative) = candidate.relative_directory(true) else { return true; };
            if relative.is_empty() {
                return false;
            }
            return if whitelist {
                !self.paths.allows_directory(relative)
            } else {
                self.paths.matches(relative, &mut scratch.paths)
            };
        }
        for ((part, matcher), scratch) in self.files.iter().zip(&mut scratch.files) {
            if matcher.is_empty() {
                continue;
            }
            let matched = candidate
                .part(*part)
                .is_some_and(|value| matcher.matches(value, scratch));
            if matched != whitelist {
                return true;
            }
        }
        !self.paths.is_empty() && candidate.relative_directory(false).is_none_or(|relative| {
            self.paths.matches(relative, &mut scratch.paths) != whitelist
        })
    }
}

fn invalid_rule(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[cfg(test)]
#[path = "../../tests/unit/scan/path_filter/tests.rs"]
mod tests;
