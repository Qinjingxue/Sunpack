use super::*;
use crate::path_keys::path_key_into;
use std::hash::{Hash, Hasher};

/// Borrow physical rows until a selected file or an entire active bucket needs
/// mutable structural facts. All indices belong to this source's scan lifetime.
pub(super) enum RelationSource<'a> {
    Snapshot(&'a NativeDirectorySnapshot, Option<&'a RelationCache>),
    #[cfg(test)]
    Physical(&'a [RelationInput]),
}

impl<'a> RelationSource<'a> {
    pub fn indices(&self) -> impl Iterator<Item = usize> + '_ + use<'_, 'a> {
        let snapshot = match self {
            Self::Snapshot(snapshot, _) => Some(snapshot.rows().filter(|&row| !snapshot.table.is_dir(row))),
            #[cfg(test)]
            Self::Physical(_) => None,
        };
        let rows = snapshot.into_iter().flatten();
        #[cfg(test)]
        let rows = rows.chain(0..match self {
            Self::Snapshot(..) => 0,
            Self::Physical(rows) => rows.len(),
        });
        rows
    }

    pub fn path(&self, row: usize) -> &'a str {
        match self {
            Self::Snapshot(snapshot, _) => &snapshot.table.paths[row],
            #[cfg(test)]
            Self::Physical(rows) => &rows[row].path,
        }
    }

    fn anchor(&self, row: usize, key: Option<&str>) -> Option<&'a Arc<VolumeAnchor>> {
        match self {
            Self::Snapshot(snapshot, cached) => cached
                .and_then(|cache| cache.anchors.get(key?))
                .or(snapshot.table.relation_anchors[row]
                    .as_ref()
                    .and_then(CheapAnchor::shared_anchor)),
            #[cfg(test)]
            Self::Physical(rows) => rows[row].anchor.as_ref(),
        }
    }

    pub fn materialize(&self, row: usize) -> RelationInput {
        let path = self.path(row);
        let path_key = path_key(path);
        let (size, relation_member_eligible) = match self {
            Self::Snapshot(snapshot, _) => (
                snapshot.table.size(row),
                snapshot.table.relation_member_eligible(row),
            ),
            #[cfg(test)]
            Self::Physical(rows) => (rows[row].size, rows[row].relation_member_eligible),
        };
        RelationInput {
            path: path.to_owned(),
            size,
            relation_member_eligible,
            anchor: self.anchor(row, Some(&path_key)).cloned().or_else(|| match self {
                Self::Snapshot(snapshot, _) => snapshot.table.relation_anchors[row]
                    .as_ref()
                    .map(|fact| Arc::new(fact.materialize(path, size.unwrap_or(0)))),
                #[cfg(test)]
                Self::Physical(_) => None,
            }),
            anchor_cell: match self {
                Self::Snapshot(snapshot, _) => snapshot
                    .table
                    .relation_anchor_cells
                    .get(row)
                    .cloned()
                    .flatten(),
                #[cfg(test)]
                Self::Physical(rows) => rows[row].anchor_cell.clone(),
            },
            path_key,
        }
    }
}

/// Keep ASCII scans allocation-free; non-ASCII names use the shared Windows map.
#[derive(Clone, Debug)]
pub(super) struct CaseKey<'a>(Cow<'a, str>);

impl<'a> CaseKey<'a> {
    pub(super) fn new(value: &'a str) -> Self {
        Self(if value.contains('/') {
            Cow::Owned(path_key(value))
        } else if value.is_ascii() {
            Cow::Borrowed(value)
        } else {
            Cow::Owned(case_key(value))
        })
    }
}

impl PartialEq for CaseKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}
impl Eq for CaseKey<'_> {}
impl Hash for CaseKey<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.len().hash(state);
        // Feed folded bytes in blocks rather than making one hash call per byte.
        let mut folded = [0u8; 64];
        for chunk in self.0.as_bytes().chunks(folded.len()) {
            for (output, input) in folded.iter_mut().zip(chunk) {
                *output = input.to_ascii_lowercase();
            }
            state.write(&folded[..chunk.len()]);
        }
    }
}

pub(super) fn related_rows<'a>(
    source: &'a RelationSource<'_>,
    selected: impl Fn(&str) -> bool,
    excluded: Option<&'a HashSet<String>>,
) -> impl Iterator<Item = RelationInput> + 'a {
    let excluded = excluded.filter(|keys| !keys.is_empty());
    let admitted = move |key: &str| excluded.is_none_or(|keys| !keys.contains(key));
    let mut path = String::new();
    let mut rows = Vec::new();
    let mut all_selected = true;
    let stem = move |row| CaseKey::new(first_dot_stem(physical_filename(source.path(row))));
    let mut streams = HashMap::new();
    for row in source.indices() {
        path_key_into(source.path(row), &mut path);
        if selected(&path) && admitted(&path) {
            rows.push(row);
            if excluded.is_some() {
                if let Some(head) = source.anchor(row, Some(&path)).filter(|a| a.declared_split_end().is_some()) {
                    streams.insert(stem(row), head.format);
                }
            }
        } else {
            all_selected = false;
        }
    }
    // Closed slices have their own delivery route. Only a declared stream
    // in this bucket may borrow their underlying bytes as a continuation.
    let materialize = |rows: Vec<usize>, borrowed: Vec<(usize, &'static str)>| {
        let mut borrowed = borrowed.into_iter().peekable();
        rows.into_iter().map(move |i| {
            let row = source.materialize(i);
            match borrowed.next_if(|&(index, _)| index == i) {
                Some((_, format)) => row.into_continuation(format),
                None => row,
            }
        })
    };
    if all_selected || rows.is_empty() {
        return materialize(rows, Vec::new());
    }
    let stems: HashSet<_> = rows.iter().copied().map(stem).collect();
    let mut active = HashSet::new();
    // Snapshot facts without overrides can cheaply rule out seeds before
    // parsing filenames. With overrides, first narrow the scope by name
    // to avoid a path-key lookup for unrelated rows.
    let direct_anchors = !matches!(source, RelationSource::Snapshot(_, Some(cache)) if !cache.anchors.is_empty());
    let has_seed = |row, key: Option<&str>| {
        source.anchor(row, key).is_some_and(|anchor| BucketIndex::has_seed(anchor))
    };
    for row in source.indices() {
        if direct_anchors && !has_seed(row, None) {
            continue;
        }
        let key = stem(row);
        if !stems.contains(&key) || active.contains(&key) {
            continue;
        }
        if !direct_anchors || excluded.is_some() {
            path_key_into(source.path(row), &mut path);
            if !admitted(&path) || !direct_anchors && !has_seed(row, Some(&path)) {
                continue;
            }
        }
        active.insert(key);
        if active.len() == stems.len() {
            break;
        }
    }
    if active.is_empty() {
        return materialize(rows, Vec::new());
    }
    // Both iterations follow source order.
    let mut selected_rows = rows.into_iter().peekable();
    let mut borrowed = Vec::new();
    let indexes = source.indices().filter(|&row| {
        if selected_rows.next_if_eq(&row).is_some() { return true; }
        let key = stem(row);
        if !active.contains(&key) { return false; }
        if excluded.is_some() {
            path_key_into(source.path(row), &mut path);
            if !admitted(&path) {
                let Some(&format) = streams.get(&key) else { return false };
                borrowed.push((row, format));
            }
        }
        true
    }).collect();
    materialize(indexes, borrowed)
}

#[cfg(test)]
#[path = "../../tests/unit/relations/scope/tests.rs"]
mod tests;
