use super::*;

/// The physical scope only. No filename hypotheses are created here.
#[derive(Debug, Default)]
pub(super) struct BucketIndex {
    pub rows_by_stem: HashMap<String, Vec<usize>>,
}

impl BucketIndex {
    pub(super) fn has_seed(anchor: &VolumeAnchor) -> bool {
        anchor.is_volume_entry()
            // Old RAR volumes may not carry FIRSTVOLUME. The existing
            // structural pass checks the first and last split-file flags.
            || (anchor.has_any(RAR_OLD_NUMBERING) && !anchor.needs_password
                && !anchor.has_any(RAR_END_CHECKED))
            || (!anchor.standalone && anchor.needs_password
                && !anchor.continuation_from_previous
                && !anchor.has_any(MEMBER))
            || (anchor.pe_state != PeState::None && !anchor.standalone)
    }

    pub fn build(rows: &[RelationInput]) -> Self {
        let mut out = Self::default();
        for row in rows.iter().filter(|r| r.anchor.as_deref().is_some_and(Self::has_seed)) {
            let stem = case_key(first_dot_stem(row.name()));
            out.rows_by_stem.entry(stem).or_default();
        }
        if out.rows_by_stem.is_empty() {
            return out;
        }
        let mut stem = String::new();
        for (i, row) in rows.iter().enumerate() {
            crate::path_keys::case_key_into(first_dot_stem(row.name()), &mut stem);
            if let Some(bucket) = out.rows_by_stem.get_mut(stem.as_str()) {
                bucket.push(i);
            }
        }
        out
    }

    pub(super) fn retain_selected(&mut self, rows: &[RelationInput], selected: impl Fn(&str) -> bool) {
        self.rows_by_stem.retain(|_, bucket| {
            let Some(&i) = bucket.iter().find(|&&row| selected(&rows[row].path_key)) else {
                return false;
            };
            // An interior local and its own stream's root are not two
            // disks. Other files and views can still pair.
            let Some(local) = rows[i].anchor.as_deref().filter(|a| a.unpaired_zip_interior()) else {
                return true;
            };
            bucket.iter().any(|&j| j != i && (rows[j].path_key != rows[i].path_key
                || rows[j].anchor.as_ref().is_some_and(|a| a.view != local.view || !a.format.is_empty())))
        });
    }
}
