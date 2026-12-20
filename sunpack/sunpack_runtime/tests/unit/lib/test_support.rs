use std::fs;
use std::io::Write;
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) fn fuzz_random(state: &mut u32) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    *state
}

pub(crate) fn fuzz_replay(default_seed: u32, default_cases: usize) -> (u32, RangeInclusive<usize>) {
    fn setting<T: std::str::FromStr>(name: &str) -> Option<T> {
        match std::env::var(name) {
            Ok(value) => Some(
                value
                    .parse()
                    .unwrap_or_else(|_| panic!("invalid {name}: {value}")),
            ),
            Err(std::env::VarError::NotPresent) => None,
            Err(error) => panic!("invalid {name}: {error}"),
        }
    }

    let seed = setting("SUNPACK_FUZZ_SEED").unwrap_or(default_seed);
    assert_ne!(seed, 0, "SUNPACK_FUZZ_SEED must be a nonzero decimal u32");
    if let Some(case) = setting("SUNPACK_FUZZ_CASE") {
        return (seed, case..=case);
    }
    let cases = setting("SUNPACK_FUZZ_CASES").unwrap_or(default_cases);
    assert_ne!(cases, 0, "SUNPACK_FUZZ_CASES must be positive");
    (seed, 0..=cases - 1)
}

pub(crate) fn temp_file(name: &str, contents: &[u8]) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let directory = std::env::temp_dir();
    let path = loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = directory.join(format!("sunpack_runtime_{name}_{}_{id}.bin", std::process::id()));
        match fs::File::create_new(&path) {
            Ok(mut file) => {
                file.write_all(contents).expect("write test file");
                break path;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => panic!("create test file: {error}"),
        }
    };
    // CI's TEMP can use an 8.3 user directory. Production observations resolve
    // existing files, so fixtures must use the same namespace before deriving
    // sibling directories and constructing Watch state directly.
    PathBuf::from(crate::path_keys::normalize_windows_extended_prefix(
        fs::canonicalize(&path)
            .expect("resolve test file")
            .to_string_lossy()
            .into_owned(),
    ))
}

pub(crate) struct Directory(pub(crate) PathBuf);

impl Directory {
    pub(crate) fn new(test: &str) -> Self {
        let marker = temp_file(test, b"");
        let root = marker.with_extension("store");
        fs::remove_file(marker).unwrap();
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}

impl Drop for Directory {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

pub(crate) fn built_worker() -> std::io::Result<PathBuf> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let profile = std::env::var("SUNPACK_TEST_BUILD_PROFILE").unwrap_or_else(|_| "ci".into());
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    let path = root.join(format!(
        ".cache/native/{arch}/{profile}/sevenzip_bridge/Release/sunpack_sevenzip_worker.exe"
    ));
    fs::metadata(&path)?;
    Ok(path)
}
