//! The key already identifies the record type in both snapshots and WAL operations.
//! Decode directly into that type, including when replaying a deletion.
use super::{CONTINUATION_OUTPUT_PREFIX, CONTINUATION_PREFIX, SOURCE_DELETE_PREFIX};
use crate::event_log::TaskEvent;
use crate::filesystem::ObjectId;
use crate::pipeline::cleanup::CleanupSource;
use serde::{de, Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone, Serialize)]
#[serde(untagged)]
pub(crate) enum RuntimeRecord {
    Baseline(Arc<HashSet<String>>),
    Flatten(Arc<FlattenRecord>),
    Cleanup(Arc<SourceCleanupPublication>),
    Continuation(Arc<Continuation>),
    Directory(Arc<Directory>),
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct FlattenRecord {
    pub owner: String,
    pub root: String,
    pub leaf: String,
    pub destination: String,
    pub old_identity: ObjectId,
    pub new_identity: ObjectId,
    pub work_paths: Vec<String>,
    pub continuation: Option<String>,
    pub cleanup_batch: Option<String>,
    pub outputs_rebased: bool,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct SourceCleanupPublication {
    pub owner: String,
    pub output: (String, ObjectId),
    pub alternate: Option<(String, ObjectId)>,
    pub sources: Vec<CleanupSource>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub(crate) struct Continuation {
    pub remaining: usize,
    pub abandoned: bool,
    pub root: String,
    pub event: Option<Arc<TaskEvent>>,
    #[serde(skip)]
    pub new_blockers: Vec<String>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Directory {
    pub path: PathBuf,
    pub identity: ObjectId,
}

pub(super) struct RuntimeKey<'a>(pub &'a str);

impl<'de> de::DeserializeSeed<'de> for RuntimeKey<'_> {
    type Value = Option<RuntimeRecord>;

    fn deserialize<D: de::Deserializer<'de>>(self, input: D) -> Result<Self::Value, D::Error> {
        let key = self.0;
        if key == "watch_baseline" {
            Option::deserialize(input).map(|value| value.map(RuntimeRecord::Baseline))
        } else if key.starts_with("flatten|") {
            Option::deserialize(input).map(|value| value.map(RuntimeRecord::Flatten))
        } else if key.starts_with(SOURCE_DELETE_PREFIX) {
            Option::deserialize(input).map(|value| value.map(RuntimeRecord::Cleanup))
        } else if key.starts_with(CONTINUATION_PREFIX) {
            Option::deserialize(input).map(|value| value.map(RuntimeRecord::Continuation))
        } else if key.starts_with(CONTINUATION_OUTPUT_PREFIX) {
            Option::deserialize(input).map(|value| value.map(RuntimeRecord::Directory))
        } else {
            Err(de::Error::custom("unknown runtime record"))
        }
    }
}

pub(super) fn read_runtime<'de, D: de::Deserializer<'de>>(
    input: D,
) -> Result<BTreeMap<String, RuntimeRecord>, D::Error> {
    struct Records;
    impl<'de> de::Visitor<'de> for Records {
        type Value = BTreeMap<String, RuntimeRecord>;

        fn expecting(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
            out.write_str("Watch runtime records")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut records = BTreeMap::new();
            while let Some(key) = map.next_key::<String>()? {
                let value = map.next_value_seed(RuntimeKey(&key))?
                    .ok_or_else(|| de::Error::custom("missing runtime record"))?;
                records.insert(key, value);
            }
            Ok(records)
        }
    }
    input.deserialize_map(Records)
}
