use crate::io::resource_lifecycle::TrackedFile;
use std::collections::HashSet;
use std::io::{self, BufRead, BufReader};
use std::path::PathBuf;
use std::sync::Arc;

/// Retain the first occurrence and return the index for additional candidates.
pub(crate) fn dedupe(values: &mut Vec<Arc<str>>) -> HashSet<Arc<str>> {
    let mut seen = HashSet::with_capacity(values.len());
    values.retain(|value| seen.insert(Arc::clone(value)));
    seen
}

/// Keep literal password lines, including whitespace and a UTF-8 BOM, just as
/// the text-file/str.splitlines path did. Only the current line is buffered.
pub(crate) fn read_password_file(
    path: PathBuf,
    mut passwords: Vec<Arc<str>>,
) -> io::Result<Vec<Arc<str>>> {
    let file = TrackedFile::open_reader(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut line = String::new();
    let mut seen = dedupe(&mut passwords);
    while reader.read_line(&mut line)? != 0 {
        for value in line
            .split([
                '\n', '\r', '\u{000b}', '\u{000c}', '\u{001c}', '\u{001d}', '\u{001e}', '\u{0085}',
                '\u{2028}', '\u{2029}',
            ])
            .filter(|part| !part.is_empty())
        {
            if seen.contains(value) {
                continue;
            }
            let value: Arc<str> = Arc::from(value);
            seen.insert(Arc::clone(&value));
            passwords.push(value);
        }
        line.clear();
    }
    Ok(passwords)
}
