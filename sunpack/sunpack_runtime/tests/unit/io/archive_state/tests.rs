#[test]
fn recovery_descriptor_survives_persistence_without_exposing_worker_offset() {
    let mut input = ArchiveInput::file("archive.zip".into(), "zip".into(), "archive".into());
    input.analysis.origin = AnalysisOrigin::Embedded;
    input.analysis.volume_completeness = Some(VolumeCompleteness::Complete);
    input.analysis.password_required = true;
    // Embedded keeps its execution-only ZIP offset out of the report.
    input.analysis.zip_eocd_offset = Some(8);
    assert_eq!(
        serde_json::to_value(input.report()).unwrap()["analysis"],
        serde_json::json!({"volume_completeness":"complete", "password_required":true})
    );
    let persisted = serde_json::to_vec(&input).unwrap();
    let restored: ArchiveInput = serde_json::from_slice(&persisted).unwrap();
    assert_eq!(restored.analysis.zip_eocd_offset, Some(8));
    assert_eq!(
        serde_json::to_value(input.report()).unwrap(),
        serde_json::to_value(restored.report()).unwrap()
    );
}

#[test]
fn recovery_descriptor_exports_only_supported_missing_volume_evidence() {
    let mut input = ArchiveInput::file("truncated.7z".into(), "7z".into(), "truncated".into());
    input.analysis.missing_volume_evidence = Some("seven_zip_start_header_length".into());
    assert!(serde_json::to_value(input.report())
        .unwrap()
        .get("analysis")
        .is_none());
    assert!(serde_json::to_value(input.worker_input())
        .unwrap()
        .get("analysis")
        .is_none());
    input.mode = OpenMode::NativeVolumes;
    input.parts = Box::new([InputPart::range(InputExtent { unconfirmed_volume: false,
        view: None,
        path: input.entry_path.clone(),
        start: 0,
        end: None,
    })]);
    assert!(serde_json::to_value(input.report())
        .unwrap()
        .get("analysis")
        .is_none());
    assert!(serde_json::to_value(input.worker_input())
        .unwrap()
        .get("analysis")
        .is_none());
    input.parts = vec![
        input.parts[0].clone(),
        InputPart::range(InputExtent { unconfirmed_volume: false,
            view: None,
            path: "truncated.7z.002".into(),
            start: 0,
            end: None,
        }),
    ]
    .into_boxed_slice();
    assert_eq!(
        serde_json::to_value(input.report()).unwrap()["analysis"]["execution"]
            ["missing_volume_evidence"],
        "seven_zip_start_header_length"
    );
    assert_eq!(
        serde_json::to_value(input.worker_input()).unwrap()["analysis"]["execution"]
            ["missing_volume_evidence"],
        "seven_zip_start_header_length"
    );
    // Relations exports its conclusion even when only the first known
    // volume exists.
    input.parts = Box::new([input.parts[0].clone()]);
    input.analysis.origin = AnalysisOrigin::Relations;
    input.analysis.missing_volume_evidence = Some("relation_missing_volume".into());
    assert_eq!(
        serde_json::to_value(input.report()).unwrap()["analysis"]["execution"]
            ["missing_volume_evidence"],
        "relation_missing_volume"
    );
    assert_eq!(
        serde_json::to_value(input.worker_input()).unwrap()["analysis"]["execution"]
            ["missing_volume_evidence"],
        "relation_missing_volume"
    );
}

#[test]
fn recovery_volume_descriptor_preserves_style_roles_and_plan_order() {
    let mut input = ArchiveInput::file("first.zip".into(), "zip".into(), "archive".into());
    input.mode = OpenMode::NativeVolumes;
    input.volume_style = "zip_spanned".into();
    input.analysis.zip_spanned = true;
    input.parts = Box::new([InputPart {
        role: InputRole::Terminal,
        extent: InputExtent { unconfirmed_volume: false,
            view: None,
            path: "first.zip".into(),
            start: 0,
            end: Some(12),
        },
        volume_number: Some(1),
        canonical_name: "archive.zip".into(),
    }]);
    input.analysis.origin = AnalysisOrigin::Relations;
    input.analysis.volume_completeness = Some(VolumeCompleteness::Unknown);
    input.volume_attempts = Some(Arc::new(VolumeAttemptPlan {
        sources: Box::new([input.parts[0].extent.clone()]),
        domains: Box::new([VolumeDomain {
            choices: Arc::new(vec![0]),
        }]),
        layouts: Box::new([VolumeLayout {
            slots: Box::new([VolumeSlot {
                number: 1,
                canonical_name: "archive.zip".into(),
                domain: 0,
            }]),
            minimum_slots: 0,
        }]),
        head_size_from_total: None,
        minimum_size: None,
        tail_totals: Box::new([]),
    }));
    let mut decoded: ArchiveInput =
        serde_json::from_slice(&serde_json::to_vec(&input).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(decoded.worker_input()).unwrap()["open_mode"], "named_volumes");
    assert_eq!(serde_json::to_value(input.report()).unwrap(), serde_json::to_value(decoded.report()).unwrap());
    decoded
        .select_volumes(&VolumeSelection {
            layout: 0,
            sources: vec![0],
        })
        .unwrap();
    assert_eq!(decoded.parts[0].role, InputRole::First);
    assert!(decoded.volume_attempts.is_none());
    assert_eq!(decoded.volume_style, "zip_spanned");
}
use super::*;

#[test]
fn scan_removes_only_discarded_combinations_in_original_order() {
    let domains = [vec![0, 1, 5], vec![2, 3, 4]].map(|choices| VolumeDomain { choices: Arc::new(choices) });
    let layout = VolumeLayout { minimum_slots: 0, slots: [0,1].map(|domain| VolumeSlot {
        number: domain as u32 + 1, canonical_name: domain.to_string(), domain,
    }).into() };
    let plan = VolumeAttemptPlan {
        sources: (0..6).map(|i| InputExtent { unconfirmed_volume: false, view: None, path: i.to_string(), start: 0, end: Some(1) }).collect(),
        layouts: vec![layout.clone(), layout].into(), domains: domains.into(),
        tail_totals: Box::default(), minimum_size: None, head_size_from_total: None,
    };
    let first = VolumeSelection { layout: 0, sources: vec![0, 3] };
    let remaining = crate::password::evidence::remove_scan_paths(
        &plan,
        vec![VolumeSelection { layout: 0, sources: vec![1, 3] }, VolumeSelection { layout: 0, sources: vec![5, 3] }],
        vec![VolumeSelection { layout: 0, sources: vec![5] }],
        vec![1],
        Some(&first),
    ).unwrap();
    let mut paths = Vec::new();
    for layout in &remaining.layouts {
        for &a in remaining.domains[layout.slots[0].domain].choices.iter() {
            for &b in remaining.domains[layout.slots[1].domain].choices.iter() {
                paths.push((remaining.sources[a].path.as_str(), remaining.sources[b].path.as_str()));
            }
        }
    }
    assert_eq!(paths, [("0","3"), ("0","4"), ("1","2"), ("1","4")]);
}

#[test]
fn trimmed_head_admission_keeps_first_sufficient_duplicate_extent() {
    // A shorter duplicate must not hide a later sufficient carrier. Keep
    // first-match order too: a later match cannot bypass source uniqueness.
    let mut plan = VolumeAttemptPlan {
        sources: [None, Some(4), Some(12), Some(8), Some(20), Some(10)]
            .into_iter()
            .enumerate()
            .map(|(i, end)| InputExtent { unconfirmed_volume: false,
                view: None,
                path: if i == 5 { "tail" } else { "carrier" }.into(),
                start: 0,
                end,
            })
            .collect(),
        layouts: Box::new([VolumeLayout {
            slots: Box::new([
                VolumeSlot {
                    number: 1,
                    canonical_name: String::new(),
                    domain: 0,
                },
                VolumeSlot {
                    number: 2,
                    canonical_name: String::new(),
                    domain: 1,
                },
            ]),
            minimum_slots: 0,
        }]),
        domains: Box::new([
            VolumeDomain {
                choices: Arc::new(vec![0, 1, 2, 3, 4]),
            },
            VolumeDomain {
                choices: Arc::new(vec![5]),
            },
        ]),
        head_size_from_total: Some(20),
        minimum_size: None,
        tail_totals: Box::new([]),
    };
    let mut parts = plan
        .selected_parts(&VolumeSelection {
            layout: 0,
            sources: vec![4, 5],
        })
        .unwrap();
    for end in [1, 4, 5, 8, 12, 13, 20, 21] {
        plan.head_size_from_total = Some(end + 10);
        parts[0].extent.end = Some(end);
        assert_eq!(plan.admits_parts(&parts, |_| None), end <= 20, "head end {end}");
    }
    parts[0].extent.end = None;
    assert!(!plan.admits_parts(&parts, |_| None));

    // Source 2 is the first sufficient head, but is already the tail.
    // Source 4 also fits; choosing it instead would change old behavior.
    plan.domains[1].choices = Arc::new(vec![2]);
    plan.head_size_from_total = Some(22);
    parts[0].extent.end = Some(10);
    parts[1].extent = plan.sources[2].clone();
    assert!(!plan.admits_parts(&parts, |_| None));
}

#[test]
fn shared_volume_domains_are_indexed_once_and_validate_checkpoint_geometry() {
    // Same shared-pool shape used by attempts.rs for unnumbered interior
    // gaps. Both worker selection and checkpoint admission must stay valid
    // without re-scanning the pool for every slot.
    let count = 256;
    let choices = Arc::new((0..count).collect::<Vec<_>>());
    let mut plan = VolumeAttemptPlan {
        sources: (0..count)
            .map(|i| InputExtent { unconfirmed_volume: false,
                view: None,
                path: format!("part-{i}"),
                start: 0,
                end: Some(10),
            })
            .collect(),
        layouts: Box::new([VolumeLayout {
            slots: (0..count)
                .map(|i| VolumeSlot {
                    number: i as u32 + 1,
                    canonical_name: String::new(),
                    domain: i,
                })
                .collect(),
            minimum_slots: 0,
        }]),
        // Distinct domain records can still share the same choices Arc.
        domains: (0..count)
            .map(|_| VolumeDomain {
                choices: Arc::clone(&choices),
            })
            .collect(),
        head_size_from_total: None,
        minimum_size: None,
        tail_totals: Box::new([]),
    };
    let mut indexes = DomainMembers::default();
    let mut selection = VolumeSelection {
        layout: 0,
        sources: (0..count).rev().collect(),
    };
    let parts = plan
        .selected_parts_indexed(&selection, &mut indexes)
        .unwrap();
    assert_eq!(indexes.0.len(), 1);
    assert_eq!(indexes.0.values().map(HashSet::len).sum::<usize>(), count);
    assert!(plan.requires_all_sources());
    assert!(plan.admits_parts(&parts, |_| None));
    selection.sources[1] = selection.sources[0];
    assert!(plan.selected_parts(&selection).is_err());
    selection.sources[1] = count;
    assert!(plan.selected_parts(&selection).is_err());
    let mut wrong = parts.clone();
    wrong[1].extent.end = None;
    assert!(plan.admits_parts(&wrong, |_| Some(10)));
    assert!(!plan.admits_parts(&wrong, |_| Some(11)));
    wrong[1].extent = parts[0].extent.clone();
    assert!(!plan.admits_parts(&wrong, |_| None));
    wrong[1].extent = parts[1].extent.clone();
    wrong[1].extent.start = 1;
    assert!(!plan.admits_parts(&wrong, |_| None));
    wrong = parts.clone();
    wrong[1].canonical_name = "unplanned".into();
    assert!(!plan.admits_parts(&wrong, |_| None));

    // Variable counts use the final slot's domain, and a trimmed head is
    // matched by physical start before the exact total-size formula runs.
    plan.layouts[0].minimum_slots = 2;
    assert!(!plan.requires_all_sources());
    plan.head_size_from_total = Some(15);
    let trimmed = plan
        .selected_parts(&VolumeSelection {
            layout: 0,
            sources: vec![0, count - 1],
        })
        .unwrap();
    assert_eq!(trimmed[0].extent.end, Some(5));
    assert!(plan.admits_parts(&trimmed, |_| None));
    let mut wrong = trimmed;
    wrong[0].extent.end = Some(6);
    assert!(!plan.admits_parts(&wrong, |_| None));
}

/// Construct sliced inputs for execution fixtures.
pub(crate) fn archive_input_slices(
    source: &ArchiveInput,
    slices: &[(&str, u64, Option<u64>)],
) -> io::Result<(Vec<Option<ArchiveInput>>, Option<ArchiveInput>)> {
    let Some(&(first_format, first_start, first_end)) = slices.first() else {
        return Ok((Vec::new(), None));
    };
    let segments = build_segments(source)?;
    let total = segments
        .iter()
        .try_fold(0u64, |sum, part| sum.checked_add(part.len))
        .ok_or_else(|| invalid("input size overflow"))?;
    let projected: Vec<_> = slices
        .iter()
        .map(|&(format, start, end)| {
            project_input_slice(source, &segments, total, format, start, end, false)
        })
        .collect();
    let probe = projected[0]
        .is_none()
        .then(|| {
            project_input_slice(
                source,
                &segments,
                total,
                first_format,
                first_start,
                first_end,
                true,
            )
        })
        .flatten();
    Ok((projected, probe))
}

struct Segment {
    path: String,
    start: u64,
    len: u64,
}

fn build_segments(source: &ArchiveInput) -> io::Result<Vec<Segment>> {
    let segment = |path: &str, start, end: Option<u64>| {
        let size = std::fs::metadata(path)?.len();
        let len = end
            .unwrap_or(size)
            .min(size)
            .checked_sub(start)
            .ok_or_else(|| invalid("range start is beyond input end"))?;
        Ok(Segment {
            path: path.to_owned(),
            start,
            len,
        })
    };
    let mut segments = source
        .physical_extents()
        .map(|extent| segment(&extent.path, extent.start, extent.end))
        .collect::<io::Result<Vec<_>>>()?;
    if segments.is_empty() {
        segments.push(segment(&source.entry_path, 0, None)?);
    }
    segments.retain(|segment| segment.len != 0);
    Ok(segments)
}

fn project_input_slice(
    source: &ArchiveInput,
    segments: &[Segment],
    total: u64,
    format: &str,
    start: u64,
    end: Option<u64>,
    probe: bool,
) -> Option<ArchiveInput> {
    let mut end = end.or(probe.then_some(total))?;
    if start >= end || end > total {
        return None;
    }
    if format == "rar" && segments.len() > 1 {
        // RAR callbacks use independent volume containers. Preserve their
        // sequence for extraction. A password probe may use a bounded head.
        if !probe || start == 0 {
            return probe.then(|| source.clone());
        }
        end = end.min(segments[0].len);
        if start >= end {
            return None;
        }
    } else if start == 0 && end == total {
        return probe.then(|| source.clone());
    }
    let mut cursor = 0;
    let mut mapped = Vec::new();
    for Segment {
        path,
        start: base,
        len,
    } in segments
    {
        let stop = cursor + len;
        let begin = start.max(cursor);
        let finish = end.min(stop);
        if begin < finish {
            mapped.push(InputExtent { unconfirmed_volume: false,
                view: None,
                path: path.clone(),
                start: base + (begin - cursor),
                end: Some(base + (finish - cursor)),
            });
        }
        cursor = stop;
        if cursor >= end {
            break;
        }
    }
    if mapped.is_empty() {
        return None;
    }
    let mut input = ArchiveInput::file(
        source.entry_path.clone(),
        format.to_owned(),
        source.logical_name.clone(),
    );
    input.mode = OpenMode::FileRange;
    input.parts = mapped.into_iter().map(InputPart::range).collect();
    Some(input)
}
