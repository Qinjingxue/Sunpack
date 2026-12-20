use super::*;
use crate::test_support::{fuzz_random, fuzz_replay};
use std::ops::RangeInclusive;

#[test]
fn view_policy_keeps_independent_rejections_boundaries_and_saved_depths() {
    let policy =
        ConfiguredViews::parse([Some("apate:+02"), Some("plain"), Some("apate:1")].into_iter())
            .unwrap();
    let previous = rmp_serde::to_vec(&(true, [1u32, 2])).unwrap();
    assert!(rmp_serde::from_slice::<ConfiguredViews>(&previous).is_err());
    assert!(
        rmp_serde::from_slice::<ConfiguredViews>(&rmp_serde::to_vec(&policy).unwrap()).unwrap()
            == policy
    );

    // Evidence for a different method or a physical format must not suppress this one.
    let apate = ViewMethod::Apate.rejection();
    let unrelated = !apate;
    assert!(policy.probes().could_derive(Some(6), unrelated));
    assert!(!policy.probes().could_derive(Some(6), apate));
    assert!(!policy.probes().could_derive(Some(5), 0));

    let view = ReadView {
        method: ViewMethod::Apate,
        depth: 1,
        physical_size: 24,
        spans: Vec::new(),
        generation: None,
    };
    let mut bounds = MaskBoundaries::default();
    for end in [8, 5, 8] {
        bounds.record(Some(&view), end + 1);
        bounds.record(None, end);
    }
    assert_eq!(bounds.ends(None), &[5, 8]);
    assert_eq!(bounds.ends(Some(&view)), &[6, 9]);
}

fn check_view_reads(seed: u32, cases: RangeInclusive<usize>) {
    let physical: Vec<u8> = (0..128).collect();
    let backing = ManagedReader::from_bytes(physical.clone());

    for case in cases {
        let mut state = (seed ^ (case as u32).wrapping_mul(0x9e37_79b9)).max(1);
        let mut spans: Vec<Span> = (0..4)
            .map(|slot| {
                let start = slot * 32 + u64::from(fuzz_random(&mut state) % 16);
                Span {
                    start,
                    end: start + 2 + u64::from(fuzz_random(&mut state) % 15),
                    reverse: slot % 2 == 1,
                }
            })
            .collect();
        for i in (1..spans.len()).rev() {
            spans.swap(i, fuzz_random(&mut state) as usize % (i + 1));
        }

        // Materialize the logical stream without the production clipping or read loops.
        let mut expected = Vec::new();
        let mut windows = vec![(u64::MAX, 3), (0, physical.len())];
        for span in &spans {
            let bytes = &physical[span.start as usize..span.end as usize];
            if span.reverse {
                expected.extend(bytes.iter().rev().copied());
            } else {
                expected.extend_from_slice(bytes);
            }
            let boundary = expected.len() as u64;
            windows.extend([(boundary - 1, 3), (boundary + 1, 5), (boundary, 0)]);
        }
        for _ in 0..8 {
            let offset = u64::from(fuzz_random(&mut state)) % (expected.len() as u64 + 2);
            let length = fuzz_random(&mut state) as usize % 20;
            windows.push((offset, length));
        }
        let view = Arc::new(ReadView {
            method: ViewMethod::Apate,
            depth: 1,
            physical_size: physical.len() as u64,
            spans,
            generation: None,
        });
        // Physical bytes have unique values. Rotate the runs to move intact
        // ranges while breaking the adjacency of some cross-run windows.
        let mut rotated = (*view).clone();
        let cut = (rotated.spans[0].end - rotated.spans[0].start) as usize;
        rotated.spans.rotate_left(1);
        let mut reordered = expected.clone();
        reordered.rotate_left(cut);
        let reader = backing.clone().with_view(Some(&view)).unwrap();
        let chunk = 1 + fuzz_random(&mut state) as usize % 5;
        for (offset, length) in windows {
            let start = offset.min(expected.len() as u64) as usize;
            let oracle = &expected[start..(start + length).min(expected.len())];
            let context = || format!("seed={seed} case={case} offset={offset} length={length}");
            if !oracle.is_empty() {
                let extent = crate::io::archive_state::InputExtent {
                    path: String::new(), view: Some(view.clone()), start: offset,
                    end: Some(offset + oracle.len() as u64), unconfirmed_volume: false,
                };
                for (target, bytes) in [(Some(&rotated), &reordered), (None, &physical)] {
                    let position = bytes.windows(oracle.len()).position(|data| data == oracle)
                        .map(|at| (at as u64, (at + oracle.len()) as u64));
                    assert_eq!(extent.project_into(target), position, "{}", context());
                }
            }
            assert_eq!(
                reader.read_at(offset, length).unwrap(),
                oracle,
                "{}",
                context()
            );
            assert_eq!(
                reader.read_direct_at(offset, length).unwrap(),
                oracle,
                "{}",
                context()
            );

            let mut buffer = vec![0xff; length];
            let written = view
                .read_with(offset, &mut buffer, |at, dest| {
                    let n = dest.len().min(chunk);
                    dest[..n].copy_from_slice(&physical[at as usize..at as usize + n]);
                    Ok(n)
                })
                .unwrap();
            assert_eq!(written, oracle.len(), "{}", context());
            assert_eq!(&buffer[..written], oracle, "{}", context());
            assert!(
                buffer[written..].iter().all(|&byte| byte == 0xff),
                "{}",
                context()
            );
        }

        let mut reads = 0;
        let error = view
            .read_with(0, &mut [0; 2], |at, dest| {
                reads += 1;
                if reads == 1 {
                    dest[0] = physical[at as usize];
                    return Ok(1);
                }
                Ok(0)
            })
            .unwrap_err();
        assert_eq!(
            error.kind(),
            io::ErrorKind::UnexpectedEof,
            "seed={seed} case={case}"
        );
    }
}

#[test]
fn mapped_reads_match_materialized_bytes() {
    check_view_reads(0x47ab_96de, 0..=63);
}

#[test]
#[ignore = "extended seeded run and single-case replay"]
fn fuzz_mapped_reads() {
    let (seed, cases) = fuzz_replay(0x389e_2c41, 4_096);
    check_view_reads(seed, cases);
}
