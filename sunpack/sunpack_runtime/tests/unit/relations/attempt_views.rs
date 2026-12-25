use super::*;
use crate::io::view::{ReadView, Span, ViewMethod};

#[test]
fn zip_member_must_map_to_the_same_header_in_every_viable_head() {
    let local = VolumeAnchor { size: 128, structure_offset: Some(32), ..Default::default() };
    let head = AttemptSource::new("head", &VolumeAnchor {
        size: 128, flags: ZIP_DIRECTORY_MEMBER, ..Default::default()
    });
    let mut plan = VolumeAttempts {
        sources: vec![head.clone(), head], base_source_count: 1,
        layouts: vec![AttemptLayout { slots: vec![(1, Arc::new(vec![0, 1]))], minimum_slots: 0 }],
        excluded_heads: Box::default(), directory_id: None, head_size_from_total: None,
        minimum_size: None, tail_totals: Vec::new(),
    };
    // Both alternatives have the same signature. One reverses the bytes
    // following it, so that view may still contain an independent archive.
    for reverse in [false, true] {
        plan.sources[1].view = Some(Arc::new(ReadView {
            generation: None, method: ViewMethod::Apate, depth: 1, physical_size: 128,
            spans: vec![Span { start: 0, end: 36, reverse: false },
                        Span { start: 36, end: 128, reverse }],
        }));
        assert_eq!(plan.covers_zip_local(&local), !reverse);
    }
    plan.sources[1].view = None;
    plan.sources[1].end = 61;
    assert!(!plan.covers_zip_local(&local));
}

#[test]
fn zip_disk_matching_counts_equivalent_views_only_once() {
    let proposal = RelationProposal {
        format: "zip", logical_name: "set".into(), style: "zip_spanned", width: 2,
        volumes: Vec::new(), companions: Vec::new(),
    };
    let source = |path: &str| AttemptSource {
        path: path.into(), view: None, start: 2, end: 8, terminal: path == "tail",
        proven_end: None, head_size: None, zip_eocd_offset: None, zip_membership_proven: false,
    };
    let middle = Arc::new(vec![1, 3]);
    let mut attempts = VolumeAttempts {
        base_source_count: 3,
        sources: vec![source("head"), source("middle"), source("tail"), source("middle")],
        layouts: vec![AttemptLayout {
            slots: vec![(1, Arc::new(vec![0])), (2, middle.clone()), (3, middle), (4, Arc::new(vec![2]))],
            minimum_slots: 0,
        }],
        excluded_heads: Box::new([]), directory_id: None, head_size_from_total: None,
        minimum_size: None, tail_totals: Vec::new(),
    };
    for (offset, reverse) in [(2, false), (3, false), (3, true)] {
        attempts.sources[3].start = offset;
        attempts.sources[3].end = offset + 6;
        attempts.sources[3].view = Some(Arc::new(ReadView {
            generation: None,
            method: ViewMethod::Apate, depth: 1, physical_size: 16,
            spans: vec![Span { start: 10, end: 10 + offset, reverse: true },
                        Span { start: 2, end: 8, reverse }],
        }));
        let mut plan = attempts.project(&proposal, proposal.style);
        assert_eq!(plan.prune_missing_zip_layouts(), !reverse);
    }
    // Only the unequal-length composition can supply both interior disks.
    attempts.sources[3].end -= 1;
    let ranked = attempts.with_spanned_carrier(&VolumeAnchor {
        size: 8, structure_offset: Some(2), payload_end: Some(8), ..Default::default()
    });
    assert_eq!(ranked.layouts.len(), 2);
    assert_eq!(ranked.layouts[0].slots[1].1.as_slice(), &[1]);
    let mut plan = ranked.project(&proposal, proposal.style);
    assert!(!plan.prune_missing_zip_layouts());
    assert_eq!(plan.layouts.len(), 1);
    assert_eq!(plan.domains[plan.layouts[0].slots[1].domain].choices.len(), 2);
}

#[test]
fn raw_zip_disk_bound_counts_distinct_physical_extents() {
    let row = |anchor: VolumeAnchor| RelationInput {
        path: anchor.path.clone(),
        path_key: anchor.path.clone(),
        size: Some(anchor.size),
        relation_member_eligible: true,
        anchor_cell: None,
        anchor: Some(Arc::new(anchor)),
    };
    let middle = VolumeAnchor { path: "middle".into(), size: 4, ..Default::default() };
    let rows = [
        row(VolumeAnchor { path: "head".into(), format: "zip", size: 1,
            internal_volume_number: Some(1), flags: ZIP_SPLIT_START, ..Default::default() }),
        row(VolumeAnchor { path: "tail".into(), format: "zip", size: 4,
            flags: TERMINAL, zip_directory: Some(Arc::new(crate::formats::zip::RelationDirectory {
                disk: 0, cd_disk: 0, offset: 13, size: 2, entries: 1, disk_entries: 1, end: 4,
            })), ..Default::default() }),
        row(middle.clone()),
        row(VolumeAnchor { size: 5, ..middle.clone() }),
        row(VolumeAnchor { view: Some(Arc::new(ReadView {
            generation: None,
            method: ViewMethod::Apate, depth: 1, physical_size: 8,
            spans: vec![Span { start: 0, end: 4, reverse: false }],
        })), ..middle }),
    ];
    let facts = rows.iter().enumerate().map(|(i, row)| {
        (i, super::super::structural::StructuralFacts::from_row(row, "zip"))
    }).collect();
    let features = HashMap::new();
    let view = BucketView::new(&rows, &[], &facts, &features, "zip", false);
    assert_eq!(raw_disk_bounds(&view, &[0, 1, 2, 3], [&0].into_iter(), None), Some((4, 4)));
    assert_eq!(raw_disk_bounds(&view, &[0, 1, 2, 4], [&0].into_iter(), None), Some((3, 3)));
}

#[test]
fn changing_the_physical_head_preserves_attempt_order() {
    let rows = [3, 5, 4, 6].map(|size| RelationInput {
        path: "head".into(),
        path_key: "head".into(),
        size: Some(size),
        relation_member_eligible: true,
        anchor_cell: None,
        anchor: Some(Arc::new(VolumeAnchor {
            path: "head".into(),
            format: "zip",
            structure_offset: Some(1),
            size,
            view: Some(Arc::new(ReadView {
                generation: None,
                method: ViewMethod::Apate,
                depth: 1,
                physical_size: 6,
                spans: vec![Span { start: 0, end: size, reverse: false }],
            })),
            ..Default::default()
        })),
    });
    let facts = HashMap::new();
    let features = HashMap::new();
    let view = BucketView::new(&rows, &[], &facts, &features, "zip", true);
    let mut heads = vec![(0, 0), (1, 0), (2, 0), (3, 0)];
    let aliases = group_physical_head_views(&view, &mut heads);
    assert_eq!(heads, [(3, 0)]);
    assert_eq!(aliases[&3], [1, 0, 2]);
}
