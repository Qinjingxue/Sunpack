//! Windows filesystem case mapping: one UTF-16 unit stays one unit. Unicode
//! text lowercasing can merge distinct names (for example İ and i + U+0307).

#[link(name = "ntdll")]
extern "system" {
    fn RtlDowncaseUnicodeChar(source: u16) -> u16;
}

/// Use the same non-expanding filesystem map for strings and handle buffers.
pub(crate) fn case_key_unit(unit: u16) -> u16 {
    if unit <= 0x7f {
        (unit as u8).to_ascii_lowercase() as u16
    } else {
        unsafe { RtlDowncaseUnicodeChar(unit) }
    }
}

pub(crate) fn case_key(value: &str) -> String {
    let mut key = String::with_capacity(value.len());
    case_key_into(value, &mut key);
    key
}

pub(crate) fn case_key_into(value: &str, key: &mut String) {
    key.clear();
    if value.is_ascii() {
        key.push_str(value);
        key.make_ascii_lowercase();
        return;
    }
    key.reserve(value.len());
    key.extend(value.chars().map(|ch| {
        if ch as u32 <= u16::MAX as u32 {
            // NT's filesystem mapping is independent of the process locale
            // and does not expand characters or fold surrogate pairs.
            return char::from_u32(case_key_unit(ch as u16) as u32).unwrap_or(ch);
        }
        ch
    }));
}

pub(crate) fn path_key(value: &str) -> String {
    let mut key = String::with_capacity(value.len());
    path_key_into(value, &mut key);
    key
}

pub(crate) fn absolute_path_key<P: AsRef<std::path::Path> + ?Sized>(path: &P) -> String {
    let path = path.as_ref();
    let absolute = if path.as_os_str().is_empty() {
        std::env::current_dir()
    } else {
        std::path::absolute(path)
    };
    path_key(&absolute.as_deref().unwrap_or(path).to_string_lossy())
}

pub(crate) fn path_key_into(value: &str, key: &mut String) {
    case_key_into(value, key);
    if let Some(first) = memchr::memchr(b'/', key.as_bytes()) {
        // Replacing one ASCII separator with another preserves UTF-8.
        for byte in unsafe { key.as_bytes_mut() }[first..].iter_mut() {
            if *byte == b'/' {
                *byte = b'\\';
            }
        }
    }
}

/// Borrow the suffix in its original spelling. Component boundaries keep
/// sibling prefixes distinct, including UNC shares and verbatim paths.
pub(crate) fn relative_to<'a>(path: &'a std::path::Path, root: &std::path::Path) -> Option<&'a std::path::Path> {
    use std::os::windows::ffi::OsStrExt;
    let relative = if let Ok(relative) = path.strip_prefix(root) {
        relative
    } else {
        let fold = |unit| if unit == b'/' as u16 { b'\\' as u16 } else { case_key_unit(unit) };
        let mut components = path.components();
        for expected in root.components() {
            let actual = components.next()?;
            if actual != expected && !actual.as_os_str().encode_wide().map(fold)
                .eq(expected.as_os_str().encode_wide().map(fold))
            {
                return None;
            }
        }
        components.as_path()
    };
    // A bare verbatim UNC share has an implicit root but no RootDir
    // component. Strip the child's separator before joining to a new root.
    if matches!(relative.as_os_str().as_encoded_bytes().first(), Some(b'\\' | b'/')) {
        return if root.has_root() { relative.strip_prefix(r"\").ok() } else { None };
    }
    Some(relative)
}

/// Join groups that refer to the same physical path, including transitive overlaps.
pub(crate) fn path_components<'a>(
    groups: impl ExactSizeIterator<Item = impl Iterator<Item = &'a str>>,
) -> (Vec<usize>, std::collections::HashMap<String, usize>) {
    let mut parents: Vec<_> = (0..groups.len()).collect();
    let mut owners = std::collections::HashMap::new();
    for (index, paths) in groups.enumerate() {
        for path in paths {
            if let Some(other) = owners.insert(path_key(path), index) {
                let left = component_root(&mut parents, index);
                let right = component_root(&mut parents, other);
                parents[left] = right;
            }
        }
    }
    (parents, owners)
}

pub(crate) fn component_root(parents: &mut [usize], mut index: usize) -> usize {
    while parents[index] != index {
        parents[index] = parents[parents[index]];
        index = parents[index];
    }
    index
}

pub(crate) fn path_ancestors(key: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(key.trim_end_matches('\\')), |key| {
        key.rsplit_once('\\').map(|(parent, _)| parent)
    })
}

pub(crate) fn descendant_key_range(key: &str) -> std::ops::Range<String> {
    let base = key.trim_end_matches('\\');
    let bound = |suffix| {
        let mut path = String::with_capacity(base.len() + 1);
        path.push_str(base);
        path.push(suffix);
        path
    };
    // ']' immediately follows '\\' in byte order.
    bound('\\')..bound(']')
}

pub(crate) fn normalize_windows_extended_prefix(mut path: String) -> String {
    if path.as_bytes().get(..8).is_some_and(|prefix| prefix.eq_ignore_ascii_case(br"\\?\UNC\")) {
        path.replace_range(..8, r"\\");
    } else if path.starts_with(r"\\?\") {
        path.replace_range(..4, "");
    }
    path
}

/// Resolve the existing prefix too: outputs below a junction need their real
/// namespace before mkdir, even when more than one suffix component is absent.
pub(crate) fn resolved_path_key(path: &std::path::Path) -> String {
    for ancestor in path.ancestors() {
        if let Ok(canonical) = std::fs::canonicalize(ancestor) {
            if let Ok(relative) = path.strip_prefix(ancestor) {
                let resolved = if relative.as_os_str().is_empty() {
                    canonical
                } else {
                    canonical.join(relative)
                };
                return path_key(&normalize_windows_extended_prefix(
                    resolved.to_string_lossy().into_owned(),
                ));
            }
        }
    }
    path_key(&normalize_windows_extended_prefix(path.to_string_lossy().into_owned()))
}

/// Persist both names once at output publication. Event lookup stays lexical
/// and must never resolve a retargeted junction to guess an old alias pair.
pub(crate) fn output_path_aliases(path: &std::path::Path) -> std::io::Result<Vec<String>> {
    output_path_aliases_from(path, None)
}

pub(crate) fn output_path_aliases_from(path: &std::path::Path, file: Option<&std::fs::File>) -> std::io::Result<Vec<String>> {
    let absolute = normalize_windows_extended_prefix(
        std::path::absolute(path)?.to_string_lossy().into_owned(),
    );
    let resolved = file.and_then(|file| crate::io::resource_lifecycle::with_handle_path(file, 0, String::from_utf16_lossy).ok())
        .map(|name| path_key(&normalize_windows_extended_prefix(name)))
        .unwrap_or_else(|| resolved_path_key(std::path::Path::new(&absolute)));
    if path_key(&absolute) == resolved {
        Ok(vec![absolute])
    } else {
        Ok(vec![absolute, resolved])
    }
}
