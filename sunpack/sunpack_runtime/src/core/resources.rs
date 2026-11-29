use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub fn program_data_dir() -> io::Result<PathBuf> {
    env::var_os("PROGRAMDATA")
        .filter(|path| !path.is_empty())
        .map(|path| PathBuf::from(path).join("SunPack"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "PROGRAMDATA is not defined"))
}

pub(crate) fn package_root() -> Option<&'static Path> {
    static ROOT: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let exe = env::current_exe().ok()?;
        let dir = exe.parent()?;
        ((dir.join("sunpack.exe").is_file() || dir.join("bin/sunpack.exe").is_file())
            && dir.join("sunpack-runtime.exe").is_file())
        .then(|| dir.to_path_buf())
    })
    .as_deref()
}

fn development_root(cwd: &Path) -> Option<PathBuf> {
    static ROOT: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| env::current_exe().ok().as_deref().and_then(checkout_root))
        .clone()
        .or_else(|| checkout_root(cwd))
}

fn checkout_root(path: &Path) -> Option<PathBuf> {
    // Match main's module-root-first policy: the invoking directory may itself
    // be a different checkout, but must not replace the running application's root.
    path.ancestors()
        .find(|root| root.join("sunpack/Cargo.toml").is_file())
        .map(Path::to_path_buf)
}

/// Resolve the native CLI entry point without mistaking a source build for a package.
pub(crate) fn launcher_path(cwd: &Path) -> io::Result<PathBuf> {
    let exe = env::current_exe()?;
    let path = if let Some(root) = package_root() {
        let installed = root.join("bin/sunpack.exe");
        if installed.is_file() { installed } else { root.join("sunpack.exe") }
    } else {
        let root = development_root(cwd)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "SunPack application root was not found"))?;
        development_launcher(&root, &exe)?
    };
    if !path.is_file() {
        return Err(io::Error::new(io::ErrorKind::NotFound,
            format!("SunPack native launcher was not built: {}", path.display())));
    }
    Ok(path)
}

fn development_launcher(root: &Path, exe: &Path) -> io::Result<PathBuf> {
    development_artifact(root, exe, "sevenzip_bridge", "sunpack_launcher.exe")
}

fn development_artifact(root: &Path, exe: &Path, component: &str, name: &str) -> io::Result<PathBuf> {
    let profile = exe.parent().and_then(Path::file_name).and_then(|name| name.to_str());
    let profile = match profile {
        Some(profile @ ("ci" | "release")) => profile,
        _ => return Err(io::Error::new(io::ErrorKind::NotFound,
            "Build the native tools and runtime with setup_windows_dev.ps1 (ci or release)")),
    };
    let arch = if cfg!(target_arch = "aarch64") { "arm64" } else { "x64" };
    Ok(root.join(format!(".cache/native/{arch}/{profile}/{component}/Release/{name}")))
}

pub(crate) fn resource_roots(cwd: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::with_capacity(2);
    if let Some(root) = package_root().map(Path::to_path_buf).or_else(|| development_root(cwd)) {
        roots.push(root);
    }
    if roots.first().is_none_or(|root| root != cwd) {
        roots.push(cwd.to_path_buf());
    }
    roots
}

pub fn writable_data_dir(cwd: &Path) -> io::Result<PathBuf> {
    match package_root() {
        Some(_) => program_data_dir(),
        None => Ok(development_root(cwd).unwrap_or_else(|| cwd.to_path_buf())),
    }
}

pub(crate) const EDITABLE_FILE_RETRY: std::time::Duration = std::time::Duration::from_millis(100);

pub(crate) fn ensure_editable_file(path: &Path, defaults: &str) -> io::Result<()> {
    let absent = || {
        fs::symlink_metadata(path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    };
    if absent() {
        let _lock = FileMutex::lock(path, "SunPack.EditableFile")?;
        if absent() {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let created = publish_editable_file(path, crate::io::atomic_file::rename_no_replace, |file| {
                file.write_all(defaults.as_bytes())
            });
            // An external editor may create the file without taking the mutex.
            if let Err(error) = created {
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn publish_editable_file(
    path: &Path,
    commit: impl FnOnce(&Path, &Path) -> io::Result<()>,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
    static TEMP_ID: AtomicU64 = AtomicU64::new(0);
    let name = path.file_name().ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let (temp, mut file) = loop {
        let serial = TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let temp = path.with_file_name(format!(".{}.{}.{serial}.tmp", name.to_string_lossy(), std::process::id()));
        match OpenOptions::new().create_new(true).write(true).open(&temp) {
            Ok(file) => break (temp, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    let result = write(&mut file);
    drop(file);
    let result = result.and_then(|()| commit(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn tool_path(cwd: &Path, component: &str, name: &str) -> io::Result<PathBuf> {
    let path = if let Some(root) = package_root() {
        root.join("tools").join(name)
    } else {
        let root = development_root(cwd)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "SunPack application root was not found"))?;
        development_artifact(&root, &env::current_exe()?, component, name)?
    };
    if path.is_file() {
        return Ok(path);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("Required SunPack tool was not found: {}", path.display()),
    ))
}

pub fn worker_path(cwd: &Path) -> io::Result<PathBuf> {
    tool_path(cwd, "sevenzip_bridge", "sunpack_sevenzip_worker.exe")
}

pub fn toast_library_path(cwd: &Path) -> io::Result<PathBuf> {
    tool_path(cwd, "toast_host", "sunpack_toast.dll")
}

pub(crate) struct FileMutex(*mut std::ffi::c_void);

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateMutexW(
        attributes: *const std::ffi::c_void,
        owner: i32,
        name: *const u16,
    ) -> *mut std::ffi::c_void;
    fn WaitForSingleObject(handle: *mut std::ffi::c_void, milliseconds: u32) -> u32;
    fn ReleaseMutex(handle: *mut std::ffi::c_void) -> i32;
    fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
}

impl FileMutex {
    pub(crate) fn lock(path: &Path, prefix: &str) -> io::Result<Self> {
        let path = std::path::absolute(path)?;
        let key = crate::path_keys::path_key(&path.to_string_lossy());
        let hash = crate::fast_hash_core::xxh64(key.as_bytes(), 0);
        let name: Vec<u16> = format!("Local\\{prefix}-{hash:016x}")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        // The guard is thread-bound and releases exactly one successful wait.
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        match unsafe { WaitForSingleObject(handle, u32::MAX) } {
            0 | 0x80 => Ok(Self(handle)),
            _ => {
                let error = io::Error::last_os_error();
                unsafe {
                    CloseHandle(handle);
                }
                Err(error)
            }
        }
    }
}

impl Drop for FileMutex {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/core/resources/entrypoint_tests.rs"]
mod entrypoint_tests;
