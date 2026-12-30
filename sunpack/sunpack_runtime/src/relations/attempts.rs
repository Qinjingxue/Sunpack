//! Sparse, ordered hypotheses. Only slot domains cross the execution boundary;
//! their Cartesian product is never allocated or probed during discovery.
use super::assignment::{materialize, proposal_facts, BucketView, VolumeAssignment};
use super::filename::NameProfile;
use super::*;
use crate::collections::SmallOrderedSet;
use crate::io::archive_state::{
    PhysicalRanges, TailTotal, VolumeAttemptPlan, VolumeDomain, VolumeLayout, VolumeSlot,
};
use std::collections::{BTreeMap, VecDeque};
use std::hash::{BuildHasher, Hash, Hasher};

#[cfg(test)]
#[path = "../../tests/unit/relations/attempt_views.rs"]
mod view_tests;

#[derive(Debug)]
pub(super) struct VolumeAttempts {
    pub sources: Vec<AttemptSource>,
    // Initial sources are in group path order, one per physical file. Carrier
    // variants append ranges for those same paths without adding group members.
    base_source_count: usize,
    pub layouts: Vec<AttemptLayout>,
    // Equivalent heads eliminated by slot geometry. Discovery uses this
    // proof to retire old missing plans.
    pub excluded_heads: Box<[Arc<VolumeAnchor>]>,
    pub directory_id: Option<Arc<str>>,
    pub head_size_from_total: Option<u64>,
    pub minimum_size: Option<u64>,
    // Sparse entries in source index order.
    tail_totals: Vec<(usize, u64)>,
}

#[derive(Debug)]
pub(super) struct AttemptLayout {
    pub slots: Vec<(u32, Arc<Vec<usize>>)>,
    // One maximum prefix and terminal domain represent every admitted length.
    // Zero denotes an ordinary fixed layout.
    pub minimum_slots: usize,
}

#[derive(Default)]
struct Layouts {
    rows: Vec<AttemptLayout>,
    by_hash: HashMap<u64, SmallOrderedSet<usize>>,
}

impl Layouts {
    // Sorting each slot separately still sends DFS through every remote suffix
    // before it tries the second local choice in an early slot. Offer the
    // local product first. The full layout remains the cross-directory fallback
    // and the existing cursor skips selections covered by the earlier layout.
    fn prefer_local(&mut self, slots: &[(u32, Arc<Vec<usize>>)], minimum: usize,
        domains: &mut Domains, local: impl Fn(usize) -> bool) {
        if slots.iter().any(|(_, choices)| !local(choices[0])) { return; }
        let mut prefixes = HashMap::new();
        let mut nearby = Vec::with_capacity(slots.len());
        for (number, choices) in slots {
            let prefix = if local(*choices.last().unwrap()) { choices } else {
                prefixes.entry(Arc::as_ptr(choices)).or_insert_with(|| {
                    let end = choices.partition_point(|&i| local(i));
                    domains.intern(choices[..end].to_vec())
                })
            };
            nearby.push((*number, Arc::clone(prefix)));
        }
        self.push(nearby, minimum);
    }

    fn push(&mut self, slots: Vec<(u32, Arc<Vec<usize>>)>, minimum_slots: usize) {
        // Interned domain identities avoid rehashing large shared slot domains.
        // Keep one index per layout and check equality if hashes coincide.
        let mut hash = self.by_hash.hasher().build_hasher();
        minimum_slots.hash(&mut hash);
        for (number, domain) in &slots {
            number.hash(&mut hash);
            Arc::as_ptr(domain).hash(&mut hash);
        }
        let index = self.rows.len();
        match self.by_hash.entry(hash.finish()) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(SmallOrderedSet::One(index));
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                if entry.get().iter().any(|&index| {
                    let row = &self.rows[index];
                    row.minimum_slots == minimum_slots && row.slots == slots
                }) {
                    return;
                }
                entry.get_mut().insert(index);
            }
        }
        self.rows.push(AttemptLayout { slots, minimum_slots });
    }
}

impl VolumeAttempts {
    // A directory match fixes the disk-relative offset. All viable first
    // disks must expose the same physical local header at that position.
    fn covers_zip_local(&self, local: &VolumeAnchor) -> bool {
        let Some(matches) = zip_local_matcher(local) else { return false };
        let mut previous = None;
        !self.layouts.is_empty() && self.layouts.iter().all(|layout| {
            let Some((1, choices)) = layout.slots.first() else { return false };
            let domain = Arc::as_ptr(choices);
            if previous.replace(domain) == Some(domain) { return true; }
            !choices.is_empty() && choices.iter().all(|&i| {
                let head = &self.sources[i];
                head.zip_membership_proven && head.path == self.sources[0].path
                    && head.start == self.sources[0].start && matches(head.view.as_deref(), head.start, head.end)
            })
        })
    }

    pub(super) fn base_sources(&self) -> &[AttemptSource] {
        &self.sources[..self.base_source_count]
    }

    fn sources_with_totals(&self) -> impl ExactSizeIterator<Item = (&AttemptSource, Option<u64>)> + '_ {
        let mut totals = self.tail_totals.iter().peekable();
        self.sources.iter().enumerate().map(move |(index, source)| {
            let total = totals.next_if(|&&(i, _)| i == index).map(|&(_, total)| total);
            (source, total)
        })
    }

    // Several terminal directories can validate the same logical head. Retain
    // each directory's layouts as alternatives of one input, so a damaged
    // earlier tail cannot retire a later one. Domains stay local to a layout.
    pub(super) fn join_zip_directories(plans: Vec<Self>) -> Self {
        let mut sources = Vec::new();
        let mut indexes = HashMap::new();
        let mut tail_totals = Vec::new();
        let mut intern = |source, total| {
            *indexes.entry((AttemptSource::key_with_end(source, source.end), total)).or_insert_with(|| {
                let index = sources.len();
                sources.push(source.clone());
                if let Some(total) = total { tail_totals.push((index, total)); }
                index
            })
        };
        let mut base = HashSet::new();
        for plan in &plans {
            for (source, total) in plan.sources_with_totals().take(plan.base_source_count) {
                if base.insert(&source.path) { intern(source, total); }
            }
        }
        let mut domains = Domains::default();
        let mut layouts = Layouts::default();
        for plan in &plans {
            let remap: Vec<_> = plan.sources_with_totals().map(|(source, total)| intern(source, total)).collect();
            let mut mapped = HashMap::new();
            for layout in &plan.layouts {
                let slots = layout.slots.iter().map(|(n, choices)| {
                    let domain = mapped.entry(Arc::as_ptr(choices)).or_insert_with(|| {
                        let mut indexes: Vec<_> = choices.iter().map(|&i| remap[i]).collect();
                        if indexes.len() > 1 {
                            let mut seen = HashSet::new();
                            indexes.retain(|&i| seen.insert(i));
                        }
                        domains.intern(indexes)
                    });
                    (*n, Arc::clone(domain))
                }).collect();
                layouts.push(slots, layout.minimum_slots);
            }
        }
        Self { directory_id: plans[0].directory_id.clone(), sources, base_source_count: base.len(), layouts: layouts.rows, tail_totals,
            minimum_size: plans.iter().map(|p| p.minimum_size).min().flatten(),
            head_size_from_total: plans[0].head_size_from_total,
            excluded_heads: plans.into_iter().flat_map(|p| p.excluded_heads.into_vec()).collect() }
    }

    // PKZIP disk offsets are relative to each disk, not to the concatenated
    // archive. Reuse the unique mapping's geometry and represent each possible
    // common disk size with ordinary range/domain layouts (no second protocol).
    fn with_spanned_carrier(mut self, head: &VolumeAnchor) -> Self {
        let fixed_head_size = (!head.has_unresolved_carrier_extent()).then(|| head.payload_size());
        let distinct_base_paths = self.base_source_count == self.sources.len();
        if fixed_head_size.is_some() && (distinct_base_paths || !self.layouts.iter().any(|layout| {
            let slots = &layout.slots;
            slots.len() > 2 && slots[1..slots.len() - 1].iter().any(|(_, choices)| choices.len() > 1)
        })) {
            return self;
        }
        let original = std::mem::take(&mut self.layouts);
        let mut domains = Domains::default();
        // Original layouts already share interned domains. Seed the interner
        // so trimmed layouts can reuse an original domain of equal contents.
        let mut original_domains = HashSet::new();
        for (_, domain) in original.iter().flat_map(|layout| &layout.slots) {
            if original_domains.insert(Arc::as_ptr(domain)) {
                domains.0.insert(Arc::clone(domain));
            }
        }
        drop(original_domains);
        let mut layouts = Layouts::default();
        let mut sources_by_extent = None;
        let mut variants = Vec::new();
        let mut disk_domains = HashMap::new();
        for AttemptLayout { slots: layout, minimum_slots } in original {
            let mut interiors = HashMap::new();
            let mut sizes = None::<HashSet<u64>>;
            for (_, choices) in layout.iter().skip(1) {
                let domain = Arc::as_ptr(choices);
                let std::collections::hash_map::Entry::Vacant(entry) = interiors.entry(domain)
                else {
                    continue;
                };
                let interior = !choices.iter().any(|i| self.sources[*i].terminal);
                entry.insert(interior);
                if !interior || fixed_head_size.is_some() {
                    continue;
                }
                let available: HashSet<_> = choices
                    .iter()
                    .map(|i| self.sources[*i].end - self.sources[*i].start)
                    .collect();
                if let Some(sizes) = &mut sizes {
                    sizes.retain(|size| available.contains(size));
                    if sizes.is_empty() {
                        break;
                    }
                } else {
                    sizes = Some(available);
                }
            }
            let from_tail = sizes.is_none() && fixed_head_size.is_none();
            let mut sizes: Vec<_> = match (fixed_head_size, sizes) {
                (Some(size), _) => vec![size],
                (_, Some(common)) => common.into_iter().collect(),
                _ => layout.last().into_iter().flat_map(|(_, choices)| choices.iter())
                    .filter_map(|i| self.sources[*i].head_size).collect(),
            };
            sizes.sort_unstable();
            sizes.dedup();
            for size in sizes {
                if size == 0 { continue; }
                let mut trimmed = Vec::with_capacity(layout.len());
                for (number, choices) in &layout {
                    let domain = if *number == 1 {
                        let mut replacements = Vec::new();
                        for &i in choices.iter() {
                            let source = &self.sources[i];
                            // A known head can rank equal-sized disks without changing its range.
                            if fixed_head_size.is_some() {
                                if source.end - source.start == size { replacements.push(i); }
                                continue;
                            }
                            let Some(end) = source.start.checked_add(size).filter(|&end| end <= source.end) else {
                                continue;
                            };
                            if distinct_base_paths && end == source.end {
                                replacements.push(i);
                                continue;
                            }
                            // Index all source attributes so equal variants keep
                            // the first index, including an existing base extent.
                            let source_indexes = sources_by_extent.get_or_insert_with(|| {
                                let mut indexes = HashMap::new();
                                if !distinct_base_paths {
                                    for (index, original) in self.sources.iter().enumerate() {
                                        indexes.entry(original.key_with_end(original.end)).or_insert(index);
                                    }
                                }
                                indexes
                            });
                            let index = *source_indexes.entry(source.key_with_end(end)).or_insert_with(|| {
                                let index = self.sources.len() + variants.len();
                                variants.push(AttemptSource { end, ..source.clone() });
                                index
                            });
                            replacements.push(index);
                        }
                        if replacements.is_empty() {
                            break;
                        }
                        domains.intern(replacements)
                    } else if interiors[&Arc::as_ptr(choices)] || from_tail {
                        let interior = interiors[&Arc::as_ptr(choices)];
                        let by_size = disk_domains
                            .entry(Arc::as_ptr(choices))
                            .or_insert_with(|| {
                                let mut by_size = HashMap::<_, Vec<_>>::new();
                                for &i in choices.iter() {
                                    let source = &self.sources[i];
                                    let size = if interior {
                                        Some(source.end - source.start)
                                    } else {
                                        source.head_size
                                    };
                                    if let Some(size) = size.filter(|n| fixed_head_size.is_none_or(|head| head == *n)) {
                                        by_size.entry(size).or_default().push(i);
                                    }
                                }
                                by_size.into_iter().map(|(size, group)| {
                                    (size, domains.intern(group))
                                }).collect::<HashMap<_, _>>()
                            });
                        let Some(domain) = by_size.get(&size) else { break; };
                        Arc::clone(domain)
                    } else {
                        Arc::clone(choices)
                    };
                    trimmed.push((*number, domain));
                }
                if trimmed.len() == layout.len() {
                    layouts.push(trimmed, minimum_slots);
                }
            }
            // Equal disk size is a geometry hypothesis, not format identity.
            // Retain the original for nonuniform disks and unpadded carriers.
            layouts.push(layout, minimum_slots);
        }
        drop(sources_by_extent);
        self.layouts = layouts.rows;
        self.sources.extend(variants);
        self
    }
}

pub(super) fn resolve_carrier_geometry(validation: &mut ProposalValidation) {
    if validation.proposal.style != "zip_spanned" {
        return;
    }
    if let Some(plan) = validation.attempts.take() {
        let head = validation.anchor(&path_key(&validation.proposal.volumes[0].0)).unwrap();
        let mut plan = plan.with_spanned_carrier(head);
        if !plan.excluded_heads.is_empty() {
            // Check the final layouts, including any clipped carrier extents.
            let mut locals = std::mem::take(&mut plan.excluded_heads).into_vec();
            locals.retain(|a| plan.covers_zip_local(a));
            plan.excluded_heads = locals.into_boxed_slice();
        }
        validation.attempts = Some(plan);
    }
}

// Request/proposal-local interning; order is part of domain identity.
#[derive(Default)]
struct Domains(HashSet<Arc<Vec<usize>>>);
impl Domains {
    fn intern(&mut self, choices: Vec<usize>) -> Arc<Vec<usize>> {
        if let Some(existing) = self.0.get(&choices) {
            return Arc::clone(existing);
        }
        let choices = Arc::new(choices);
        self.0.insert(Arc::clone(&choices));
        choices
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AttemptSource {
    pub view: Option<Arc<crate::io::view::ReadView>>,
    pub path: String,
    pub start: u64,
    pub end: u64,
    pub proven_end: Option<u64>,
    pub terminal: bool,
    pub zip_eocd_offset: Option<u64>,
    pub head_size: Option<u64>,
    pub zip_membership_proven: bool,
}
impl AttemptSource {
    fn key_with_end(&self, end: u64) -> (Option<&crate::io::view::ReadView>, &str, u64, u64, Option<u64>, bool, Option<u64>) {
        (self.view.as_deref(), &self.path, self.start, end, self.proven_end, self.terminal, self.head_size)
    }

    fn new(path: &str, anchor: &VolumeAnchor) -> Self {
        Self {
            view: anchor.view.clone(),
            path: path.into(),
            start: anchor.structure_offset.unwrap_or(0),
            end: attempt_end(anchor),
            proven_end: anchor.proven_extent_end(),
            terminal: anchor.has_any(TERMINAL),
            zip_eocd_offset: anchor.zip_eocd_offset,
            head_size: anchor.zip_head_size,
            zip_membership_proven: anchor.has_any(ZIP_DIRECTORY_MEMBER | ZIP_SPLIT_START | ZIP_SPLIT_END),
        }
    }
}

fn attempt_end(anchor: &VolumeAnchor) -> u64 {
    anchor.extent_end().min(anchor.carrier_limit.unwrap_or(anchor.size))
}

pub(super) fn zip_total(anchor: &VolumeAnchor) -> Option<u64> {
    let directory = anchor.zip_directory.as_ref()?;
    directory
        .offset
        .checked_add(directory.size)?
        .checked_add(anchor.extent_end().checked_sub(directory.end)?)
}

fn head_geometry(head: &VolumeAnchor, format: &str) -> (Option<u64>, Option<u64>, bool) {
    let trim = head.has_unresolved_carrier_extent();
    let minimum = (format == "7z")
        .then(|| {
            head.expected_logical_size
                .and_then(|end| end.checked_sub(head.structure_offset.unwrap_or(0)))
        })
        .flatten();
    (minimum.filter(|_| trim), minimum, trim)
}

fn group_head_views(view: &BucketView<'_>, heads: &mut Vec<(usize, usize)>, raw_zip: bool,
    locals_cache: Option<&super::structural::ZipLocalKeys<'_>>) -> HashMap<usize, VecDeque<usize>> {
    let mut equivalent = HashMap::new();
    let mut aliases = group_physical_head_views(view, heads);
    if heads.len() > 1 {
        let mut repeated = HashSet::new();
        let mut paths = HashSet::new();
        let mut rar_ends = HashMap::new();
        let mut zip_markers = HashSet::new();
        for &(i, _) in heads.iter() {
            let a = view.rows[i].anchor.as_ref().unwrap();
            if a.format == "rar" {
                if let Some(end) = a.proven_extent_end() {
                    rar_ends.entry((&view.rows[i].path_key, a.structure_offset)).and_modify(|value| {
                        if *value != Some(end) { *value = None; }
                    }).or_insert(Some(end));
                }
            }
            if a.has_any(ZIP_SPLIT_START) {
                zip_markers.insert((&view.rows[i].path_key, a.structure_offset));
            }
            if !paths.insert(&view.rows[i].path_key) { repeated.insert(&view.rows[i].path_key); }
        }
        heads.retain(|&(i, _)| {
            let a = view.rows[i].anchor.as_ref().unwrap();
            if !repeated.contains(&view.rows[i].path_key) || (a.has_unresolved_carrier_extent() && a.format == "rar") {
                return true;
            }
            let mut rar_prefix = None;
            let mut zip_local = None;
            if a.format == "rar" {
                // In a header-preserving mask, RAR can accept both the exact
                // disk and one with trailing disguise bytes. Compare only the
                // prefix; the rest must map to identical physical positions.
                let start = a.structure_offset.unwrap_or(0);
                let end = a.proven_extent_end().or_else(|| rar_ends
                    .get(&(&view.rows[i].path_key, a.structure_offset)).copied().flatten()).unwrap_or(a.size);
                if end <= start || end > a.size { return true; }
                let prefix_end = start.saturating_add(512).min(end);
                let Ok(bytes) = a.open().and_then(|r| r.read_direct_at(start, (prefix_end - start) as usize)) else { return true };
                let suffix = crate::io::archive_state::PhysicalRanges::new(a.view.as_deref(), prefix_end, Some(end));
                rar_prefix = Some((bytes, suffix));
            } else if zip_markers.contains(&(&view.rows[i].path_key, a.structure_offset)) {
                // The split signature proves the role, the first local record
                // separates different ZIP families at this disk coordinate.
                let Some(at) = a.structure_offset.unwrap_or(0).checked_add(4) else { return true };
                let Ok(Some(key)) = super::structural::zip_local_key(a, at, locals_cache) else { return true };
                zip_local = Some(key);
            } else if a.proven_extent_end().is_some() || !(raw_zip
                || a.has_any(ZIP_DIRECTORY_MEMBER) || a.seven_zip_next_header.is_some()) {
                return true;
            }
            let descriptor = a.seven_zip_next_header.as_ref().map(|h| (h.offset, h.size, h.crc));
            let key = (&view.rows[i].path_key, a.structure_offset, a.has_unresolved_carrier_extent(), descriptor, rar_prefix, zip_local);
            match equivalent.entry(key) {
                std::collections::hash_map::Entry::Vacant(entry) => { entry.insert(i); true }
                std::collections::hash_map::Entry::Occupied(entry) => {
                    let others = aliases.remove(&i);
                    let merged = aliases.entry(*entry.get()).or_default();
                    merged.push_back(i);
                    merged.extend(others.into_iter().flatten());
                    false
                }
            }
        });
    }
    aliases
}

// An intact head can be exposed verbatim at different offsets. The header
// and every available byte of the shorter slice come from the same forward
// run. Keep the longer carrier's trim geometry and try all admitted bounds
// in one slot domain. RAR already has a disk boundary and requires equality.
fn group_physical_head_views(
    view: &BucketView<'_>, heads: &mut Vec<(usize, usize)>,
) -> HashMap<usize, VecDeque<usize>> {
    let mut aliases = HashMap::<usize, VecDeque<usize>>::new();
    if heads.len() < 2 || !heads.iter().any(|&(i, _)| view.rows[i].anchor.as_ref().unwrap().view.is_some()) {
        return aliases;
    }
    let mut identities = HashMap::new();
    let mut superseded = HashSet::new();
    for &(i, _) in heads.iter() {
        let a = view.rows[i].anchor.as_ref().unwrap();
        let end = a.extent_end().min(a.carrier_limit.unwrap_or(a.size));
        let PhysicalRanges::Forward(start, Some(end)) =
            PhysicalRanges::new(a.view.as_deref(), a.structure_offset.unwrap_or(0), Some(end))
        else { continue; };
        let rar_end = if a.format == "rar" {
            if a.proven_extent_end().is_none() { continue; }
            Some(end)
        } else {
            None
        };
        let unresolved = a.has_unresolved_carrier_extent();
        // Preserve independent, explicitly bounded head extents. Only a
        // carrier with an unknown end can cover a shorter observed extent.
        let key = (&view.rows[i].path_key, start, rar_end);
        let (representative, bound, trim, plain) = identities
            .entry(key).or_insert((i, end, unresolved, a.view.is_none()));
        if *representative == i || (*bound != end && !(*trim || unresolved)) {
            continue;
        }
        if (unresolved, end, a.view.is_none()) > (*trim, *bound, *plain) {
            // Preserve attempt order by moving the existing queue to the new
            // head. Each promotion only adds the previous head at the front.
            let mut group = aliases.remove(representative).unwrap_or_default();
            group.push_front(*representative);
            aliases.insert(i, group);
            superseded.insert(*representative);
            (*representative, *bound, *trim, *plain) = (i, end, unresolved, a.view.is_none());
        } else {
            aliases.entry(*representative).or_default().push_back(i);
            superseded.insert(i);
        }
    }
    heads.retain(|(i, _)| !superseded.contains(i));
    aliases
}

// A verified 7z suffix or raw ZIP directory fixes the bytes before the
// terminal disk. The head may occupy only a prefix of its carrier.
fn raw_prefix(tail: &VolumeAnchor, seven_total: Option<u64>) -> Option<u64> {
    seven_total.or_else(|| zip_total(tail))?.checked_sub(tail.payload_size())
}

// Raw ZIP continuation disks use the full slice even if a local header
// occurs inside it. A 7z view already carries its physical bounds.
fn raw_span(a: &VolumeAnchor, head: bool, seven: bool) -> (u64, u64) {
    let start = if head || seven { a.structure_offset.unwrap_or(0) } else { 0 };
    (start, if seven { attempt_end(a) } else { a.size })
}

fn raw_disk_bounds<'a>(view: &BucketView<'_>, indexes: &[usize], heads: impl Iterator<Item = &'a usize>,
    seven_total: Option<u64>) -> Option<(u32, u32)> {
    let (mut least, mut most) = (u64::MAX, 0);
    let mut lengths = Vec::new();
    let mut unique = HashSet::new();
    for &i in indexes {
        let a = view.rows[i].anchor.as_deref()?;
        if a.has_any(TERMINAL) {
            let n = raw_prefix(a, seven_total)?;
            least = least.min(n);
            most = most.max(n);
        } else if view.facts[&i].exact_slot != Some(1) {
            // Count a physical range once even if several views expose it.
            let (start, end) = raw_span(a, false, seven_total.is_some());
            if unique.insert((&view.rows[i].path, PhysicalRanges::new(a.view.as_deref(), start, Some(end)))) {
                lengths.push(end.checked_sub(start)?);
            }
        }
    }
    if least > most { return None; }
    let (head_min, head_max) = heads.map(|i| {
        let a = view.rows[*i].anchor.as_ref().unwrap();
        let (start, end) = raw_span(a, true, seven_total.is_some());
        let bytes = end.saturating_sub(start);
        (if a.has_unresolved_carrier_extent() { 1 } else { bytes }, bytes)
    }).reduce(|(lo, hi), (a, b)| (lo.min(a), hi.max(b)))?;
    let mut available = most.saturating_sub(head_min);
    let mut needed = least.saturating_sub(head_max);
    lengths.sort_unstable();
    // A single oversized bystander cannot satisfy the lower disk count.
    lengths.truncate(lengths.partition_point(|&size| size <= available));
    let mut min = 2;
    let mut max = 2;
    for (&small, &large) in lengths.iter().zip(lengths.iter().rev()) {
        if small > available { break; }
        available -= small;
        max += 1;
        if needed > 0 {
            needed = needed.saturating_sub(large);
            min += 1;
        }
    }
    Some((min, max))
}

// Propagate the prefix sum into each slot before password analysis can
// expand its possible logical offsets.
fn prune_raw_lengths(
    view: &BucketView<'_>, slots: &mut BTreeMap<u32, Arc<Vec<usize>>>, domains: &mut Domains,
    seven_total: Option<u64>,
) -> bool {
    struct DomainBounds {
        min: i128,
        max: i128,
        filtered: Option<Arc<Vec<usize>>>,
    }
    let last = *slots.last_key_value().unwrap().0;
    let lengths = |number, index: usize| -> Option<(i128, i128)> {
        let a = view.rows[index].anchor.as_ref()?;
        if number == last {
            // A 7z tail without a verified suffix can carry bytes
            // after the logical end. Its physical size is only an upper bound.
            if let Some(total) = seven_total.filter(|_| !a.has_any(TERMINAL)) {
                let (start, end) = raw_span(a, false, true);
                let available = end.checked_sub(start)?;
                return Some((1 - i128::from(total), i128::from(available) - i128::from(total)));
            }
            let preceding = i128::from(raw_prefix(a, seven_total)?);
            return Some((-preceding, -preceding));
        }
        let (start, end) = raw_span(a, number == 1, seven_total.is_some());
        let bytes = end.checked_sub(start)?;
        Some((if number == 1 && a.has_unresolved_carrier_extent() { 1 } else { bytes.into() }, bytes.into()))
    };
    let mut bounds = HashMap::new();
    let mut total = (0i128, 0i128);
    for (&number, choices) in slots.iter() {
        let key = (Arc::as_ptr(choices), number == 1, number == last);
        let domain = bounds.entry(key).or_insert_with(|| {
            let (min, max) = choices.iter().filter_map(|&i| lengths(number, i)).fold(
                (i128::MAX, i128::MIN), |(lo, hi), (a, b)| (lo.min(a), hi.max(b)));
            DomainBounds { min, max, filtered: None }
        });
        if domain.min > domain.max { return false; }
        total.0 += domain.min;
        total.1 += domain.max;
    }
    if total.0 > 0 || total.1 < 0 { return false; }
    for (&number, choices) in slots.iter_mut() {
        let key = (Arc::as_ptr(choices), number == 1, number == last);
        let domain = bounds.get_mut(&key).unwrap();
        let (lo, hi) = (domain.min, domain.max);
        let filtered = domain.filtered.get_or_insert_with(|| {
            let allowed = |&i| lengths(number, i).is_some_and(|(a, b)| {
                total.0 - lo + a <= 0 && total.1 - hi + b >= 0
            });
            let mut rest = choices.iter();
            let Some(rejected) = rest.position(|i| !allowed(i)) else { return Arc::clone(choices); };
            domains.intern(choices[..rejected].iter().chain(rest.filter(|i| allowed(i))).copied().collect())
        });
        if filtered.is_empty() { return false; }
        if !Arc::ptr_eq(choices, filtered) { *choices = Arc::clone(filtered); }
    }
    true
}

pub(super) fn build(
    view: &BucketView<'_>,
    logical: Option<&str>,
    raw_zip_minimum: Option<u64>,
    locals_cache: Option<&super::structural::ZipLocalKeys<'_>>,
) -> Vec<ProposalValidation> {
    build_with_tails(view, logical, raw_zip_minimum, locals_cache, None)
}

pub(super) fn build_with_tails(
    view: &BucketView<'_>,
    logical: Option<&str>,
    raw_zip_minimum: Option<u64>,
    locals_cache: Option<&super::structural::ZipLocalKeys<'_>>,
    include: Option<&dyn Fn(usize, usize) -> bool>,
) -> Vec<ProposalValidation> {
    let Some(first) = view.indexes.iter().position(|index| view.facts[index].exact_slot == Some(1)) else {
        return Vec::new();
    };
    let mut heads = vec![(view.indexes[first], first)];
    let mut indexes = view.indexes[..first].to_vec();
    for &index in &view.indexes[first + 1..] {
        if view.facts[&index].exact_slot == Some(1) {
            heads.push((index, indexes.len()));
        } else {
            indexes.push(index);
        }
    }
    if indexes.is_empty() {
        return Vec::new();
    }
    heads.sort_by(|(a, _), (b, _)| view.rows[*a].path_key.cmp(&view.rows[*b].path_key));
    // Keep one slot for the current head. Moving it preserves the source
    // order used by the layout builder without scanning the other heads.
    let mut head_position = indexes.len();
    indexes.push(heads[0].0);
    let spanned = view.spanned();
    let aliases = group_head_views(view, &mut heads, raw_zip_minimum.is_some(), locals_cache);
    let mut output = Vec::new();
    let mut shared_facts = None;
    let mut scoped = Vec::new();
    let split_seven = view.format == "7z" && heads.len() > 1;
    for (head, position) in heads {
        if position < head_position {
            indexes[position..=head_position].rotate_right(1);
        } else if position > head_position {
            indexes[head_position..=position].rotate_left(1);
        }
        head_position = position;
        indexes[position] = head;
        // Exclude incompatible terminals before computing bounds or ranking
        // filename channels. Opaque middle disks remain shared alternatives.
        let indexes = if split_seven || include.is_some() {
            let next = view.rows[head].anchor.as_ref().and_then(|a| a.seven_zip_next_header.as_ref());
            scoped.clear();
            scoped.extend(indexes.iter().copied().filter(|&i| {
                if i == head { return true; }
                if let Some(include) = include { return include(head, i); }
                let tail = view.rows[i].anchor.as_ref().and_then(|a| a.seven_zip_next_header.as_ref());
                next.zip(tail).is_none_or(|(head, tail)| head.suffix_key() == tail.suffix_key())
            }));
            scoped.as_slice()
        } else { indexes.as_slice() };
        let raw_zip_minimum = if include.is_some() && raw_zip_minimum.is_some() {
            indexes.iter().filter_map(|&i| zip_total(view.rows[i].anchor.as_ref()?)).min().or(raw_zip_minimum)
        } else { raw_zip_minimum };
        let head_anchor = view.rows[head].anchor.as_ref().unwrap();
        let (head_size_from_total, minimum_size, trim_head) = head_geometry(head_anchor, view.format);
        let profile = NameProfile::new(indexes.iter().filter_map(|i| view.features.get(i)));
        let mut fixed = BTreeMap::<u32, Vec<usize>>::new();
        let mut nonterminal = 0usize;
        for &i in indexes {
            let facts = &view.facts[&i];
            nonterminal += usize::from(facts.has_next != Some(false));
            if let Some(n) = facts.exact_slot {
                if view.legal(i, n, None) {
                    fixed.entry(n).or_default().push(i);
                }
            }
        }
        let Some(first_choices) = fixed.get_mut(&1) else { continue };
        let head_aliases = aliases.get(&head);
        if let Some(views) = head_aliases { first_choices.extend(views.iter().copied()); }
        let structural = VolumeAssignment {
            slots: fixed.iter().map(|(&n, choices)| (n, choices[0])).collect(),
            unresolved: indexes
                .iter()
                .copied()
                .filter(|i| view.facts[i].exact_slot.is_none())
                .collect(),
            ..Default::default()
        };
        let local = BucketView::new(view.rows, indexes, view.facts, view.features, view.format, true);
        let (canonical, tokens) = local.channels(&structural, &profile);
        let upper = u32::try_from(nonterminal).ok().and_then(|n| n.checked_add(1));
        let mut layouts = Layouts::default();
        let mut domains = Domains::default();
        let mut values = Vec::with_capacity(indexes.len());
        let mut offsets = Vec::with_capacity(indexes.len() + 1);
        // Keep numeric layouts first. In the final raw layout even a numbered
        // tail may move, and all equivalent middle slots share one domain.
        let raw_tail = !spanned && matches!(view.format, "7z" | "zip")
            && indexes.iter().any(|i| view.facts[i].terminal && view.facts[i].exact_slot.is_none());
        let numbered = raw_tail && structural.unresolved.iter().any(|i|
            view.features.get(i).is_some_and(|f| !f.numbers.is_empty()));
        let seven_total = minimum_size.filter(|_| raw_tail && head_anchor.seven_zip_next_header.is_some());
        let bounded = raw_zip_minimum.is_some() || seven_total.is_some();
        let mut preferred = 0;
        for (channel, loose) in canonical.iter().chain(&tokens).map(|c| (Some(c), false))
            .chain(numbered.then_some((None, false)))
            .chain(std::iter::once((None, raw_tail)))
        {
            if loose { preferred = layouts.rows.len(); }
            let offset = channel.map_or(0, |c| view.channel_offset(Some(head), c, &profile));
            // Bounds and slot construction consume the same row order. Keep
            // all alternatives in one buffer, including empty row ranges.
            values.clear();
            offsets.clear();
            offsets.push(0);
            let mut unnamed_tail = false;
            let mut highest = None;
            let mut terminals = Vec::new();
            for i in indexes {
                let facts = &view.facts[i];
                let start = values.len();
                if let Some(n) = facts.exact_slot {
                    values.push(n);
                } else if let Some(f) = view.features.get(i).filter(|_| !loose) {
                    if let Some(channel) = channel {
                        values.extend(profile.shifted_number(channel, f, offset));
                    } else {
                        values.extend(f.numbers.iter()
                            .filter(|n| n.value > 0 && n.value as usize <= indexes.len() && profile.active(n))
                            .map(|n| n.value));
                    }
                }
                offsets.push(values.len());
                let row = &values[start..];
                if facts.has_next == Some(false) {
                    unnamed_tail |= row.is_empty();
                    terminals.extend(row.iter().copied().filter(|n| *n > 1).map(Some));
                } else {
                    highest = highest.max(row.iter().copied().max());
                }
            }
            let numbers = || indexes.iter().zip(offsets.windows(2))
                .map(|(&i, range)| (i, &values[range[0]..range[1]]));
            let mut lower = highest.unwrap_or(1).checked_add(1);
            let mut upper = upper;
            if loose && bounded && upper.is_some_and(|n| n > 2) {
                let heads = std::iter::once(&head).chain(head_aliases.into_iter().flatten());
                if let Some((lo, hi)) = raw_disk_bounds(view, indexes, heads, seven_total) {
                    lower = lower.map(|n| n.max(lo));
                    upper = upper.map(|n| n.min(hi));
                }
            }
            // Unnumbered same-stem members may be unrelated. Their count bounds
            // the end; it never proves that all of them must be consumed.
            let variable = loose && unnamed_tail
                && lower.zip(upper).is_some_and(|(lo, hi)| lo < hi);
            let inferred_end = unnamed_tail
                .then_some(if variable {
                    upper
                } else {
                    lower.map(|lo| if lo == 2 { upper.unwrap_or(lo) } else { lo })
                })
                .flatten();
            if inferred_end.is_some_and(|end| end > 1) {
                terminals.push(inferred_end);
            }
            terminals.sort_unstable();
            terminals.dedup();
            if terminals.is_empty() {
                terminals.push(None);
            }
            let width_numbers: HashSet<_> = if channel.is_none() && !loose {
                indexes
                    .iter()
                    .filter_map(|i| view.features.get(i))
                    .flat_map(|f| f.numbers.iter())
                    .filter(|n| profile.active(n))
                    .map(|n| n.value)
                    .collect()
            } else {
                HashSet::new()
            };
            let head_parent = Path::new(&view.rows[head].path).parent();
            for candidate_terminal in terminals {
                let mut slots: BTreeMap<_, _> = fixed
                    .iter()
                    .filter_map(|(&n, choices)| {
                        let choices: Vec<_> = choices
                            .iter()
                            .copied()
                            .filter(|i| view.legal(*i, n, candidate_terminal))
                            .collect();
                        (!choices.is_empty()).then(|| (n, Arc::new(choices)))
                    })
                    .collect();
                let fixed_numbers: HashSet<_> = slots.keys().copied().collect();
                // In the structural layout, only internal disk numbers fix slots.
                let rank_only = loose || spanned && channel.is_none()
                    && candidate_terminal.is_some_and(|end| {
                        end as usize <= indexes.len()
                            && slots.get(&end).is_some_and(|choices| {
                                choices.iter().any(|i| view.facts[i].terminal)
                            })
                    });
                if !rank_only {
                    for (i, row) in numbers() {
                        if view.facts[&i].exact_slot.is_some() {
                            continue;
                        }
                        let unnamed_terminal = (view.facts[&i].has_next == Some(false)
                            && row.is_empty())
                        .then_some(candidate_terminal)
                        .flatten();
                        for n in row.iter().copied().chain(unnamed_terminal) {
                            if view.legal(i, n, candidate_terminal) && !fixed_numbers.contains(&n) {
                                slots.entry(n)
                                    .and_modify(|choices| Arc::make_mut(choices).push(i))
                                    .or_insert_with(|| Arc::new(vec![i]));
                            }
                        }
                    }
                }
                // Fill a finite, evidence-bounded gap from otherwise unnumbered
                // members. Never allocate up to a huge filename/terminal number.
                let bound = candidate_terminal.or_else(|| slots.last_key_value().map(|(&n, _)| n));
                if let Some(end) = bound.filter(|end| *end as usize <= indexes.len()) {
                    let assigned: HashSet<_> = if rank_only {
                        HashSet::new()
                    } else {
                        slots.values().flat_map(|c| c.iter()).copied().collect()
                    };
                    let mut gaps = HashMap::new();
                    for n in 1..=end {
                        if !slots.contains_key(&n) {
                            // legal() only distinguishes first/interior/terminal
                            // positions. Share otherwise unnumbered gap members.
                            let choices = gaps.entry((n == 1, n == end)).or_insert_with(|| {
                                Arc::new(
                                    indexes
                                        .iter()
                                        .copied()
                                        .filter(|i| {
                                            view.facts[i].exact_slot.is_none()
                                                && view.legal(*i, n, Some(end))
                                                && (!loose || n != end || view.facts[i].terminal)
                                                && !assigned.contains(i)
                                        })
                                        .collect::<Vec<_>>(),
                                )
                            });
                            if !choices.is_empty() {
                                slots.insert(n, Arc::clone(choices));
                            }
                        }
                    }
                }
                if slots.len() < 2 {
                    continue;
                }
                let mut ordered_domains = HashMap::new();
                let mut unnamed_interior = None;
                let mut has_remote = false;
                for (&number, choices) in &mut slots {
                    let fixed = fixed_numbers.contains(&number);
                    let first = number == 1;
                    let terminal = candidate_terminal == Some(number);
                    let width_number = width_numbers.contains(&number).then_some(number);
                    // Move unique lists straight into the interner. Only
                    // shared gap members need a reusable ordered projection.
                    let (mut ordered, cache_key) = if let Some(list) = Arc::get_mut(choices) {
                        (std::mem::take(list), None)
                    } else {
                        let key = (Arc::as_ptr(choices), first, terminal, fixed, width_number);
                        if let Some((_, ordered)) = ordered_domains.get(&key) {
                            *choices = Arc::clone(ordered);
                            continue;
                        }
                        ((**choices).clone(), Some(key))
                    };
                    if channel.is_none() && !rank_only && !fixed {
                        // Structurally owned unnamed members remain candidates.
                        let unnamed = || indexes.iter().copied().filter(|i| {
                            view.facts[i].owned
                                && view.facts[i].exact_slot.is_none()
                                && view.legal(*i, number, candidate_terminal)
                        });
                        if first || terminal {
                            ordered.extend(unnamed());
                        } else {
                            // Slots were already bounded by the candidate end.
                            // All interior slots share the same unnamed domain.
                            let candidates = unnamed_interior.get_or_insert_with(|| unnamed().collect::<Vec<_>>());
                            ordered.extend_from_slice(candidates);
                        }
                    }
                    ordered.sort_by_cached_key(|&i| {
                        let remote = Path::new(&view.rows[i].path).parent() != head_parent;
                        has_remote |= remote;
                        let width = width_number.and_then(|number| {
                            view.features.get(&i).and_then(|features| {
                                features.numbers.iter()
                                    .filter(|n| n.value == number && profile.active(n))
                                    .map(|n| n.width)
                                    .min()
                            })
                        }).unwrap_or(usize::MAX);
                        let family = view.rows[i].name().split_once('.')
                            .and_then(|(_, suffix)| archive_family_hint(suffix));
                        let rank = family.map_or(1, |f| if f == view.format { 0 } else { 2 });
                        (remote, rank, width, view.rows[i].path_key.as_str(), i)
                    });
                    ordered.dedup();
                    let ordered = domains.intern(ordered);
                    if let Some(key) = cache_key {
                        ordered_domains.insert(key, (Arc::clone(choices), Arc::clone(&ordered)));
                    }
                    *choices = ordered;
                }
                let contiguous = slots.keys().copied().zip(1u32..).all(|(n, rank)| n == rank);
                // The variable bound uses filename-label coordinates. Geometry
                // can rank a sparse layout, but only proves that fixed layout;
                // it does not translate the old bound into a new slot count.
                let minimum = if variable && candidate_terminal == upper && contiguous {
                    lower.unwrap() as usize
                } else {
                    0
                };
                if bounded && minimum == 0 && contiguous
                    && candidate_terminal == slots.last_key_value().map(|(&n, _)| n)
                    && !prune_raw_lengths(view, &mut slots, &mut domains, seven_total)
                {
                    continue;
                }
                if channel.is_some()
                    && (view.format == "7z" || (view.format == "zip" && !spanned))
                    && !contiguous
                {
                    let mut represented = HashSet::new();
                    let mut summaries = HashMap::new();
                    let mut slack = 0u64;
                    let mut representatives = BTreeMap::new();
                    for (&number, choices) in &slots {
                        let (representative, difference) =
                            *summaries.entry(Arc::as_ptr(choices)).or_insert_with(|| {
                                let mut smallest = u64::MAX;
                                let mut largest = 0;
                                let mut representative = choices[0];
                                for &i in choices.iter() {
                                    represented.insert(i);
                                    let size = view.rows[i].anchor.as_deref().map_or(0, |a| {
                                        if raw_zip_minimum.is_some() && i != head && !a.has_any(TERMINAL) {
                                            a.size
                                        } else {
                                            a.payload_size()
                                        }
                                    });
                                    smallest = smallest.min(size);
                                    if size >= largest {
                                        largest = size;
                                        representative = i;
                                    }
                                }
                                (representative, largest - smallest)
                            });
                        representatives.insert(number, representative);
                        slack = slack.saturating_add(difference);
                    }
                    let mapping = VolumeAssignment {
                        slots: representatives,
                        unresolved: indexes
                            .iter()
                            .copied()
                            .filter(|i| !represented.contains(i))
                            .collect(),
                        ..Default::default()
                    };
                    // ZIP geometry belongs to a particular tail. A larger bad
                    // tail must not veto the feasible domain of another tail.
                    // Check tails only; never enumerate the slot product.
                    let (&last, tails) = slots.last_key_value().unwrap();
                    let can_normalize = tails
                        .iter()
                        .take(if view.format == "zip" { tails.len() } else { 1 })
                        .any(|tail| {
                            let mut representative = mapping.clone();
                            if view.format == "zip" {
                                representative.slots.insert(last, *tail);
                            }
                            local
                                .finish_mapping(representative, slack, raw_zip_minimum.is_some())
                                .is_some_and(|normalized| {
                                    normalized
                                        .slots
                                        .keys()
                                        .copied()
                                        .zip(1u32..)
                                        .all(|(n, rank)| n == rank)
                                })
                        });
                    if can_normalize
                        && slots.values().zip(1u32..).all(|(choices, rank)| {
                            choices.iter().all(|i| {
                                view.facts[i].exact_slot.is_none_or(|n| n == rank)
                                    && view.legal(*i, rank, Some(slots.len() as u32))
                            })
                        })
                    {
                        slots = slots
                            .into_values()
                            .zip(1u32..)
                            .map(|(choices, rank)| (rank, choices))
                            .collect();
                    }
                }
                let layout: Vec<_> = slots.into_iter().collect();
                if has_remote {
                    layouts.prefer_local(&layout, minimum, &mut domains,
                        |i| Path::new(&view.rows[i].path).parent() == head_parent);
                }
                layouts.push(layout, minimum);
            }
        }
        let Layouts { rows: mut layouts, by_hash } = layouts;
        // Drop rejected domains and the interner's references before
        // remapping surviving source indices in place.
        drop((by_hash, domains, values, offsets, fixed, structural, profile));
        if layouts.is_empty() {
            continue;
        }
        // Contiguous layouts get first chance; stable sort retains evidence
        // tier priority. Incomplete layouts remain useful for partial recovery.
        let named = if raw_tail { preferred } else { layouts.len() };
        let contiguous = |layout: &AttemptLayout| layout.slots.iter()
            .zip(1u32..).all(|((n, _), expected)| *n == expected);
        layouts[..named].sort_by_cached_key(|layout|
            (!contiguous(layout), std::cmp::Reverse(layout.slots.len())));
        if named < layouts.len() {
            // A complete structural fallback precedes sparse partial recovery.
            let first_gap = layouts[..named].partition_point(contiguous);
            let fallback = layouts.len() - named;
            layouts[first_gap..].rotate_right(fallback);
        }
        // Intermediate domains can lose all their layouts during geometry
        // filtering. Publish only sources reachable from a surviving slot.
        let mut live_domains = HashSet::new();
        let mut sources: Vec<usize> = layouts.iter().flat_map(|layout| &layout.slots)
            .filter_map(|(_, domain)| (Arc::strong_count(domain) == 1
                || live_domains.insert(Arc::as_ptr(domain))).then_some(domain))
            .flat_map(|c| c.iter().copied())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        drop(live_domains);
        sources.sort_unstable_by_key(|i| (*i != head, *i));
        let mut physical = HashSet::new();
        let mut variants = Vec::new();
        sources.retain(|i| {
            if physical.insert(view.rows[*i].path_key.as_str()) { true }
            else { variants.push(*i); false }
        });
        let base_source_count = sources.len();
        sources.extend(variants);
        drop(physical);
        let positions: HashMap<_, _> = sources.iter().enumerate().map(|(n, i)| (*i, n)).collect();
        // A view can preserve the header but add bytes that cannot fit the
        // complete layout. Its alias is already accounted for by this plan.
        let excluded_heads = head_aliases.filter(|_| bounded).map_or_else(Box::default, |peers| {
            std::iter::once(&head).chain(peers).filter(|i| !positions.contains_key(*i))
                .filter_map(|&i| view.rows[i].anchor.clone()).collect()
        });
        let mut remapped = HashMap::new();
        for (_, choices) in layouts.iter_mut().flat_map(|layout| &mut layout.slots) {
            let original = Arc::as_ptr(choices);
            if let Some(mapped) = remapped.get(&original) {
                *choices = Arc::clone(mapped);
                continue;
            }
            let shared = Arc::strong_count(choices) > 1;
            for index in Arc::make_mut(choices) {
                *index = positions[index];
            }
            if shared {
                remapped.insert(original, Arc::clone(choices));
            }
        }
        drop((remapped, positions));
        let assignment = VolumeAssignment {
            slots: BTreeMap::from([(1, head)]),
            ..Default::default()
        };
        let facts = shared_facts.get_or_insert_with(|| proposal_facts(view, &[]));
        let head_logical;
        let logical = if let Some(logical) = logical { logical } else {
            head_logical = super::filename::logical_name(view.rows[head].name(),
                &view.features[&head], view.format);
            &head_logical
        };
        let mut proposal = materialize(view, assignment, logical, None, Some(facts)).unwrap();
        // The head identity is confirmed; its volume composition remains a plan.
        // No speculative bytes are parsed again here.
        proposal.status = ProposalStatus::Valid;
        let tail_totals = if trim_head && view.format == "zip" && !spanned {
            sources
                .iter()
                .enumerate()
                .filter_map(|(index, i)| {
                    zip_total(view.rows[*i].anchor.as_ref()?).map(|total| (index, total))
                })
                .collect()
        } else {
            Vec::new()
        };
        proposal.attempts = Some(VolumeAttempts {
            directory_id: None,
            head_size_from_total,
            excluded_heads,
            tail_totals,
            minimum_size: raw_zip_minimum.or(minimum_size),
            base_source_count,
            sources: sources
                .iter()
                .map(|i| {
                    let anchor = view.rows[*i].anchor.as_ref().unwrap();
                    let mut source = AttemptSource::new(&view.rows[*i].path, anchor);
                    if raw_zip_minimum.is_some() {
                        if view.facts[i].exact_slot == Some(1) && trim_head {
                            // A nested ZIP may begin inside the first chunk.
                            // The selected tail and continuations give the
                            // outer head's end, up to the physical file limit.
                            source.end = anchor.size;
                        } else if view.facts[i].exact_slot != Some(1) && !source.terminal {
                            // A member header inside a raw continuation does
                            // not change the start of that volume.
                            source.start = 0;
                            source.end = anchor.size;
                            source.proven_end = None;
                            source.head_size = None;
                        }
                    }
                    source
                })
                .collect(),
            layouts,
        });
        output.push(proposal);
    }
    output
}

impl VolumeAttempts {
    pub(super) fn project(&self, proposal: &RelationProposal, style: &str) -> VolumeAttemptPlan {
        let zip_spanned = proposal.style == "zip_spanned";
        // Root and embedded facts may normalize to the same disk extent.
        // Intern after carrier geometry so the verifier and the worker see one
        // source per byte sequence and cannot consume its duplicate as a disk.
        let mut sources: Vec<InputExtent> = Vec::with_capacity(self.sources.len());
        let mut remap = Vec::new();
        let mut tail_totals = Vec::new();
        let mut indexed = HashMap::new();
        let variants = self.sources.len() != self.base_source_count;
        for (source, total) in self.sources_with_totals() {
            let next = sources.len();
            let unconfirmed_volume = zip_spanned && !source.zip_membership_proven;
            if variants {
                // A file-level transform may move the same ordered runs to a
                // different logical offset. They still represent one disk.
                let runs = PhysicalRanges::new(
                    source.view.as_deref(), source.start, Some(source.end),
                );
                let key = (&source.path, runs, total);
                let index = *indexed.entry(key).or_insert(next);
                remap.push(index);
                if index != next {
                    sources[index].unconfirmed_volume &= unconfirmed_volume;
                    continue;
                }
            }
            if let Some(total) = total { tail_totals.push(TailTotal { source: next, total }); }
            sources.push(InputExtent { unconfirmed_volume, path: source.path.clone(), view: source.view.clone(),
                start: source.start, end: Some(source.end) });
        }
        let collapsed = sources.len() < self.sources.len();
        let mut domains = Vec::new();
        let mut domain_indexes = HashMap::new();
        let layouts = self
            .layouts
            .iter()
            .map(|AttemptLayout { slots: layout, minimum_slots }| {
                let last = layout.last().map(|(number, _)| *number);
                let slots = layout
                    .iter()
                    .map(|&(number, ref choices)| {
                        let (domain, terminal) = *domain_indexes
                            .entry(Arc::as_ptr(choices))
                            .or_insert_with(|| {
                                let index = domains.len();
                                let mapped = if collapsed {
                                    let mut seen = HashSet::new();
                                    Arc::new(choices.iter().map(|&i| remap[i]).filter(|i| seen.insert(*i)).collect())
                                } else { Arc::clone(choices) };
                                domains.push(VolumeDomain { choices: mapped });
                                (index, zip_spanned && choices.iter().any(|&i| self.sources[i].terminal))
                            });
                        if proposal.format == "7z" && last == Some(number) {
                            for &i in choices.iter().filter(|&&i| !self.sources[i].terminal) {
                                sources[if collapsed { remap[i] } else { i }].unconfirmed_volume = true;
                            }
                        }
                        VolumeSlot {
                            number,
                            canonical_name: canonical_volume_name(
                                &proposal.logical_name,
                                number,
                                style,
                                proposal.width,
                                terminal && last == Some(number),
                            ),
                            domain,
                        }
                    })
                    .collect::<Vec<_>>()
                    .into_boxed_slice();
                VolumeLayout {
                    slots,
                    minimum_slots: *minimum_slots,
                }
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        VolumeAttemptPlan {
            sources: sources.into_boxed_slice(),
            domains: domains.into_boxed_slice(),
            layouts,
            head_size_from_total: self.head_size_from_total,
            minimum_size: self.minimum_size,
            tail_totals: tail_totals.into_boxed_slice(),
        }
    }
}
