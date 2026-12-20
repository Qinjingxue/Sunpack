use super::{
    first_dot_stem, logical_name_from_parsed, parse_volume_candidates_with_regexes, regex_cache,
    ParsedVolume,
};
use crate::path_keys::case_key;
use std::collections::HashMap;
use std::sync::Arc;

type Token<'a> = (usize, &'a str, &'a str);

#[derive(Debug)]
pub(super) struct NumberOccurrence {
    pub value: u32,
    pub width: usize,
    pub left: Box<str>,
    right: Box<str>,
    pub ordinal: usize,
}

impl NumberOccurrence {
    fn token(&self) -> Token<'_> {
        (self.ordinal, &self.left, &self.right)
    }
}

// Slices of a carrier, proposals and retries share the same immutable parse.
#[derive(Debug, Clone, Default)]
pub(super) struct NameFeatures {
    pub numbers: Arc<[NumberOccurrence]>,
    pub canonical: Arc<[ParsedVolume]>,
}

impl NameFeatures {
    pub fn parse(name: &str) -> Self {
        let fields = name.split_once('.');
        let suffix = fields.map_or(name, |(_, suffix)| suffix);
        let Some(mut cursor) = suffix.bytes().position(|byte| byte.is_ascii_digit()) else {
            return Self::default();
        };
        let suffix = suffix.to_ascii_lowercase();
        let bytes = suffix.as_bytes();
        let mut numbers = Vec::with_capacity(2);
        let mut ordinals = HashMap::new();
        while cursor < bytes.len() {
            if !bytes[cursor].is_ascii_digit() {
                cursor += 1;
                continue;
            }
            let start = cursor;
            while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
                cursor += 1;
            }
            let Some(value) = suffix[start..cursor].parse().ok() else {
                continue;
            };
            // Context is the adjacent token text, not its absolute byte position.
            // Other numeric channels may vary independently (including their width).
            let left_start = bytes[..start]
                .iter()
                .rposition(|b| !b.is_ascii_alphabetic())
                .map_or(0, |i| i + 1);
            let right_end = bytes[cursor..]
                .iter()
                .position(|b| !b.is_ascii_alphabetic())
                .map_or(bytes.len(), |i| cursor + i);
            let left = &suffix[left_start..start];
            let right = &suffix[cursor..right_end];
            let ordinal = if ordinals.is_empty() && right_end == bytes.len() {
                0
            } else {
                *ordinals.entry((left, right)).and_modify(|n| *n += 1).or_insert(0)
            };
            numbers.push(NumberOccurrence {
                value,
                width: cursor - start,
                left: left.into(),
                right: right.into(),
                ordinal,
            });
        }
        let canonical = if fields.is_some() {
            parse_volume_candidates_with_regexes(name, &regex_cache().acquire())
        } else {
            Vec::new()
        };
        Self {
            numbers: if numbers.is_empty() { Arc::default() } else { numbers.into() },
            canonical: if canonical.is_empty() { Arc::default() } else { canonical.into() },
        }
    }

    pub fn family(&self, format: &str) -> Option<String> {
        self.canonical
            .iter()
            .find(|p| p.family == format)
            .map(logical_name_from_parsed)
            .map(|s| case_key(&s))
    }
}

/// Family-local fixed fields. Borrows the cached, unmodified filename facts;
/// watch membership changes and password retries must rebuild this small view.
/// One pass over numeric occurrences; no substring comparisons or name copies.
pub(super) struct NameProfile<'a> {
    fields: HashMap<Token<'a>, (u32, bool, bool)>,
}

impl<'a> NameProfile<'a> {
    pub(super) fn shifted_number(
        &self,
        channel: &NumberChannel<'_>,
        features: &NameFeatures,
        offset: i64,
    ) -> Option<u32> {
        self.number(channel, features)
            .and_then(|n| u32::try_from(i64::from(n) + offset).ok())
            .filter(|n| *n > 0)
    }

    pub fn new(names: impl Iterator<Item = &'a NameFeatures>) -> Self {
        let mut fields = HashMap::new();
        for name in names {
            for n in name.numbers.iter() {
                fields
                    .entry(n.token())
                    .and_modify(|(value, repeated, varied): &mut (u32, bool, bool)| {
                        *repeated = true;
                        *varied |= *value != n.value;
                    })
                    .or_insert((n.value, false, false));
            }
        }
        Self { fields }
    }

    pub fn active(&self, n: &NumberOccurrence) -> bool {
        self.fields
            .get(&n.token())
            .is_none_or(|(_, repeated, varied)| !repeated || *varied)
    }

    pub fn number(&self, channel: &NumberChannel<'_>, name: &NameFeatures) -> Option<u32> {
        let value = match channel {
            // Only active occurrences from this profile seed token channels.
            NumberChannel::Token(token) => return name.numbers.iter()
                .find(|n| n.token() == *token).map(|n| n.value),
            NumberChannel::RarPart => {
                let mut found = name.numbers.iter()
                    .filter(|n| n.left.as_ref() == "part" && n.value > 0);
                let value = found.next()?.value;
                found.all(|n| n.value == value).then_some(value)?
            }
            NumberChannel::Canonical { format, style } => {
                let mut found = name.canonical.iter().filter(|p| {
                    p.family == *format
                        && (p.style == *style
                            || (*format == "rar"
                                && *style == "rar_part"
                                && p.style == "rar_sfx_part"))
                });
                let value = found.next()?.number;
                found.all(|p| p.number == value).then_some(value)?
            }
        };
        // Old RAR names encode r00 as logical volume 2, r01 as volume 3.
        // A canonical name already establishes this translation; comparing its
        // logical slot to the raw digit would discard every old-style member.
        if matches!(channel, NumberChannel::Canonical { style: "rar_oldstyle", .. }) {
            return Some(value);
        }
        // Canonical and token channels share the same constant-field mask.
        name.numbers
            .iter()
            .any(|n| n.value == value && self.active(n))
            .then_some(value)
    }

    pub fn tokens<'n>(&self, seed: Option<&'n NameFeatures>) -> Vec<NumberChannel<'n>> {
        // Ordinals already distinguish repeated contexts within the seed.
        let mut channels: Vec<_> = seed.into_iter().flat_map(|f| f.numbers.iter())
            .filter(|n| self.active(n)).map(|n| NumberChannel::Token(n.token())).collect();
        channels.sort_unstable();
        channels
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum NumberChannel<'a> {
    RarPart,
    Canonical {
        format: &'static str,
        style: &'static str,
    },
    Token(Token<'a>),
}

pub(super) fn logical_name(name: &str, features: &NameFeatures, format: &str) -> String {
    features
        .family(format)
        .unwrap_or_else(|| case_key(first_dot_stem(name)))
}
