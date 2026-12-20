use super::{FileId, WatchFileObservation};
use crate::io::resource_lifecycle::TrackedFile;
use sunpack_usn_core::ChangeReasons;
use std::ffi::{c_void, OsStr};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::Storage::FileSystem::{FILE_NAME_OPENED, VOLUME_NAME_GUID};

type Handle = *mut c_void;

/// Unlink the checked object on close, even while delete-sharing readers hold it.
pub(crate) fn unlink_open(file: &File, extra_flags: u32) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{FileDispositionInfoEx, SetFileInformationByHandle,
        FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX};
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS | extra_flags,
    };
    if unsafe { SetFileInformationByHandle(file.as_raw_handle(), FileDispositionInfoEx,
        (&raw const info).cast(), std::mem::size_of_val(&info) as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

const GENERIC_READ: u32 = 0x8000_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
// Readiness excludes writers, but a producer must be able to publish a
// completed file by rename while we inspect its original handle.
const SHARE_NO_WRITER: u32 = FILE_SHARE_READ | FILE_SHARE_DELETE;
const SHARE_ALL: u32 = SHARE_NO_WRITER | FILE_SHARE_WRITE;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FSCTL_READ_FILE_USN_DATA: u32 = 0x0009_00eb;
const ERROR_SHARING_VIOLATION: i32 = 32;
const ERROR_LOCK_VIOLATION: i32 = 33;

#[repr(C)]
struct ReadFileUsnData {
    min_major_version: u16,
    max_major_version: u16,
}

#[link(name = "Kernel32")]
extern "system" {
    fn DeviceIoControl(
        device: Handle,
        control_code: u32,
        input_buffer: *const c_void,
        input_buffer_size: u32,
        output_buffer: *mut c_void,
        output_buffer_size: u32,
        bytes_returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn GetVolumePathNameW(file_name: *const u16, volume_path: *mut u16, buffer_length: u32) -> i32;
    fn GetVolumeNameForVolumeMountPointW(
        volume_mount_point: *const u16,
        volume_name: *mut u16,
        buffer_length: u32,
    ) -> i32;
    fn GetVolumeInformationW(
        root_path_name: *const u16,
        volume_name: *mut u16,
        volume_name_size: u32,
        volume_serial_number: *mut u32,
        maximum_component_length: *mut u32,
        file_system_flags: *mut u32,
        file_system_name: *mut u16,
        file_system_name_size: u32,
    ) -> i32;
}

pub(crate) enum WatchMount {
    Supported(Vec<u16>),
    Unsupported(String),
}

impl WatchMount {
    pub(crate) fn query(path: &Path) -> io::Result<Self> {
        use windows_sys::Win32::System::SystemServices::FILE_SUPPORTS_EXTENDED_ATTRIBUTES;
        let mount = volume_mount_path(path)?;
        let mut name = [0u16; 64];
        let mut flags = 0;
        if unsafe {
            GetVolumeInformationW(
                mount.as_ptr(), null_mut(), 0, null_mut(), null_mut(), &mut flags,
                name.as_mut_ptr(), name.len() as u32,
            )
        } == 0 {
            return Err(io::Error::last_os_error());
        }
        let name = String::from_utf16_lossy(nul_terminated(&name));
        if !name.eq_ignore_ascii_case("NTFS") && !name.eq_ignore_ascii_case("ReFS") {
            return Ok(Self::Unsupported(name));
        }
        // Keep the configured root on a volume which lacks EA support. It may
        // be mounted on another drive later, but cannot publish Watch outputs now.
        if flags & FILE_SUPPORTS_EXTENDED_ATTRIBUTES == 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!(
                "watch mode requires directory extended attributes on '{}': {name}", path.display()
            )));
        }
        Ok(Self::Supported(mount))
    }

    pub(crate) fn require(self, path: &Path) -> io::Result<Vec<u16>> {
        match self {
            Self::Supported(mount) => Ok(mount),
            Self::Unsupported(name) => Err(io::Error::new(io::ErrorKind::Unsupported, format!(
                "watch mode requires NTFS or ReFS: '{}' is on {name}", path.display()
            ))),
        }
    }

    pub(crate) fn validate_input(self, path: &Path, ready: &mut std::collections::HashSet<String>) -> io::Result<()> {
        let mount = self.require(path)?;
        // The broker may need to create the journal before the first identity read.
        let volume = volume_for_mount(&mount)?;
        if !ready.contains(&volume) {
            super::watch_volume_cursor(&volume).map_err(|error| io::Error::other(format!(
                "watch mode requires volume-level USN journal access for '{}': {}", path.display(), error
            )))?;
            ready.insert(volume);
        }
        path_usn(path, true).map(|_| ()).map_err(|error| io::Error::other(format!(
            "watch mode requires readable file identity for '{}': {}", path.display(), error
        )))
    }
}

fn path_usn(path: &Path, directory: bool) -> io::Result<WatchFileObservation> {
    let file = TrackedFile::open_with(path, |options| {
        options.access_mode(FILE_READ_ATTRIBUTES).share_mode(SHARE_ALL);
        if directory { options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS); }
    })?;
    read_file_usn(file.as_raw_handle())
}

pub(crate) fn watch_file_observation(path: &Path) -> io::Result<WatchFileObservation> {
    path_usn(path, false)
}

pub(crate) struct WatchFileSnapshot<T> {
    pub(crate) metadata: std::fs::Metadata,
    pub(crate) observation: WatchFileObservation,
    pub(crate) captured: T,
}

pub(crate) enum WatchSnapshotResult<T> {
    Ready(WatchFileSnapshot<T>),
    Busy,
    Empty,
    Unavailable,
}

impl<T> WatchSnapshotResult<T> {
    fn into_option(self) -> Option<WatchFileSnapshot<T>> {
        match self {
            Self::Ready(snapshot) => Some(snapshot),
            Self::Busy | Self::Empty | Self::Unavailable => None,
        }
    }
}

enum WatchSnapshotMode {
    Observe { report_absent: bool },
    Ready,
}

/// Observe a file before admission, while its writer may still be open.
pub(crate) fn watch_observed_file_snapshot<T>(
    path: &Path,
    since_usn: Option<i64>,
    report_absent: bool,
    capture: impl FnOnce(&File, &std::fs::Metadata) -> io::Result<T>,
) -> io::Result<Option<WatchFileSnapshot<T>>> {
    watch_file_snapshot(
        path,
        since_usn,
        WatchSnapshotMode::Observe { report_absent },
        capture,
    ).map(WatchSnapshotResult::into_option)
}

/// Sample one file object while its sharing mode excludes writers and permits renames.
pub(crate) fn watch_ready_file_snapshot<T>(
    path: &Path,
    since_usn: Option<i64>,
    capture: impl FnOnce(&File, &std::fs::Metadata) -> io::Result<T>,
) -> io::Result<Option<WatchFileSnapshot<T>>> {
    watch_ready_file_snapshot_status(path, since_usn, capture)
        .map(WatchSnapshotResult::into_option)
}

/// Distinguish sharing conflicts at the strict open from empty or invalid inputs.
pub(crate) fn watch_ready_file_snapshot_status<T>(
    path: &Path,
    since_usn: Option<i64>,
    capture: impl FnOnce(&File, &std::fs::Metadata) -> io::Result<T>,
) -> io::Result<WatchSnapshotResult<T>> {
    watch_file_snapshot(path, since_usn, WatchSnapshotMode::Ready, capture)
}

fn watch_file_snapshot<T>(
    path: &Path,
    since_usn: Option<i64>,
    mode: WatchSnapshotMode,
    capture: impl FnOnce(&File, &std::fs::Metadata) -> io::Result<T>,
) -> io::Result<WatchSnapshotResult<T>> {
    let (metadata, captured, mut observation, volume) = {
        let _resource = crate::io::resource_lifecycle::NativeResourceGuard::register(
            [path.to_path_buf()],
        )?;
        let (access, share, allow_directory) = match mode {
            WatchSnapshotMode::Observe { .. } => (FILE_READ_ATTRIBUTES, SHARE_ALL, true),
            WatchSnapshotMode::Ready => (GENERIC_READ, SHARE_NO_WRITER, false),
        };
        let handle = match open_watch_path(path, access, share, allow_directory) {
            Ok(handle) => handle,
            Err(error) => return match mode {
                WatchSnapshotMode::Observe { report_absent } => {
                    let missing = matches!(
                        error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    );
                    // Keep diagnostics for visible files whose identity cannot
                    // be read. This fallback classifies the error only.
                    if (missing && report_absent) || (!missing && std::fs::metadata(path)
                        .is_ok_and(|metadata| metadata.is_file() && metadata.len() > 0))
                    {
                        Err(error)
                    } else {
                        Ok(WatchSnapshotResult::Unavailable)
                    }
                }
                WatchSnapshotMode::Ready if matches!(
                    error.raw_os_error(),
                    Some(ERROR_SHARING_VIOLATION) | Some(ERROR_LOCK_VIOLATION)
                ) => Ok(WatchSnapshotResult::Busy),
                _ => Err(error),
            },
        };
        let metadata = handle.metadata()?;
        if !metadata.is_file() {
            return Ok(WatchSnapshotResult::Unavailable);
        }
        // The scheduler tracks truncation of a known file through the same
        // admission gate as any other write. Only a writer-excluding open can
        // establish that the file was actually left empty.
        if metadata.len() == 0 && !(since_usn.is_some()
            && matches!(mode, WatchSnapshotMode::Observe { report_absent: true }))
        {
            return Ok(WatchSnapshotResult::Empty);
        }
        let captured = capture(&handle, &metadata)?;
        let observation = read_file_usn(handle.as_raw_handle())?;
        let volume = since_usn
            .filter(|previous| *previous > 0 && *previous < observation.change_usn)
            .and_then(|_| volume_for_handle(&handle, path).ok());
        (metadata, captured, observation, volume)
    };
    // Release the handle and promotion guard before a broker request.
    observation.change_reasons = match since_usn.filter(|previous| *previous > 0) {
        Some(previous) if previous == observation.change_usn => Some(ChangeReasons::default()),
        Some(previous) => volume.and_then(|volume| sunpack_usn_core::broker_read_change_reasons(
            &volume, observation.file_id.bytes, observation.file_id.len, previous, observation.change_usn,
        ).ok()),
        None => None,
    };
    Ok(WatchSnapshotResult::Ready(WatchFileSnapshot { metadata, observation, captured }))
}

// Attribute-only handles follow links and share deletion, including during promotion.
pub(crate) fn open_identity(path: &Path) -> io::Result<File> {
    open_watch_path(path, FILE_READ_ATTRIBUTES, SHARE_ALL, true)
}

pub(crate) fn directory_identity(path: impl AsRef<Path>) -> io::Result<String> {
    directory_identity_from(&open_identity(path.as_ref())?)
}

fn directory_identity_from(file: &File) -> io::Result<String> {
    if !file.metadata()?.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotADirectory, "checkpoint output is not a directory"));
    }
    crate::io::reader::windows_file_id(file).map(super::format_object_id)
}

pub(super) fn directory_file_id(path: &Path, volume: &str) -> io::Result<[u8; 16]> {
    let file = open_identity(path)?;
    let observation = read_file_usn(file.as_raw_handle())?;
    if !volume_for_handle(&file, path)?.eq_ignore_ascii_case(volume) {
        return Err(io::Error::other("directory changed volume"));
    }
    Ok(observation.file_id.bytes)
}

pub(crate) fn watch_volume_device(path: &Path) -> io::Result<String> {
    match open_watch_path(path, 0, SHARE_ALL, true) {
        Ok(file) => volume_for_handle(&file, path),
        Err(_) => volume_device(path),
    }
}

pub(crate) fn watch_root_checkpoint(path: &Path) -> (Option<String>, io::Result<String>) {
    match open_identity(path) {
        Ok(file) => (directory_identity_from(&file).ok(), volume_for_handle(&file, path)),
        // A volume lookup can still succeed when the directory denies read attributes.
        Err(_) => (None, watch_volume_device(path)),
    }
}

fn volume_for_handle(file: &File, path: &Path) -> io::Result<String> {
    // VOLUME_NAME_GUID returns \\?\Volume{GUID}\, including through a mount
    // point. The opened name can skip normalization because only the prefix matters.
    crate::io::resource_lifecycle::with_handle_path(
        file,
        VOLUME_NAME_GUID | FILE_NAME_OPENED,
        |wide| {
            let suffix = wide.get(4..)?;
            let separator = suffix.iter().position(|unit| *unit == u16::from(b'\\'))?;
            Some(volume_key_from(&wide[..4 + separator]))
        },
    )
    .ok()
    .flatten()
    .map_or_else(|| volume_device(path), Ok)
}

pub(crate) fn with_readable_watch_file<T>(
    path: &Path, allow_writer: bool, capture: impl FnOnce(&File) -> io::Result<T>,
) -> io::Result<Option<T>> {
    let share = if allow_writer { SHARE_ALL } else { SHARE_NO_WRITER };
    match TrackedFile::open_with(path, |options| { options.access_mode(GENERIC_READ).share_mode(share); }) {
        Ok(handle) => capture(&handle).map(Some),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(ERROR_SHARING_VIOLATION) | Some(ERROR_LOCK_VIOLATION)
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn open_watch_path(path: &Path, access: u32, share: u32, is_directory: bool) -> io::Result<File> {
    File::options()
        .access_mode(access)
        .share_mode(share)
        .custom_flags(if is_directory { FILE_FLAG_BACKUP_SEMANTICS } else { 0 })
        .open(path)
}

fn read_file_usn(handle: Handle) -> io::Result<WatchFileObservation> {
    let request = ReadFileUsnData {
        min_major_version: 2,
        max_major_version: 3,
    };
    let mut output = [0u8; 4096];
    let mut bytes_returned = 0u32;
    if unsafe {
        DeviceIoControl(
            handle,
            FSCTL_READ_FILE_USN_DATA,
            &request as *const _ as *const c_void,
            std::mem::size_of::<ReadFileUsnData>() as u32,
            output.as_mut_ptr() as *mut c_void,
            output.len() as u32,
            &mut bytes_returned,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    parse_file_usn_record(&output[..bytes_returned as usize])
}

fn parse_file_usn_record(mut bytes: &[u8]) -> io::Result<WatchFileObservation> {
    let record = sunpack_usn_core::UsnRecord::read(&mut bytes)?;
    // Zero is valid for a file with no journaled changes. The broker checks
    // availability of the volume journal separately.
    Ok(WatchFileObservation {
        file_id: FileId::from_bytes(record.file_id),
        change_usn: record.usn,
        change_reasons: None,
    })
}

fn volume_device(path: &Path) -> io::Result<String> {
    volume_for_mount(&volume_mount_path(path)?)
}

fn volume_for_mount(mount_point: &[u16]) -> io::Result<String> {
    let mut volume_name = [0u16; 64];
    if unsafe {
        GetVolumeNameForVolumeMountPointW(
            mount_point.as_ptr(),
            volume_name.as_mut_ptr(),
            volume_name.len() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(volume_key_from(&volume_name))
}

fn volume_mount_path(path: &Path) -> io::Result<Vec<u16>> {
    let path = canonical_wide(path)?;
    // On a volume-resolved path the mount point is a prefix. Allow room for
    // its final separator when the input names the mount directory itself.
    let mut mount_point = vec![0u16; path.len() + 1];
    if unsafe {
        GetVolumePathNameW(
            path.as_ptr(),
            mount_point.as_mut_ptr(),
            mount_point.len() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(mount_point)
}

/// Volume identity for an output path that may not exist yet: the nearest existing
/// ancestor is canonicalized, which also resolves a junction or a volume mount point
/// down to its real device.
pub(super) fn resolve_output_volume(path: &Path) -> io::Result<String> {
    // The extraction directory already exists. Resolve its actual device in
    // one handle lookup, including when it is reached through a mount point.
    if let Ok(file) = open_watch_path(path, 0, SHARE_ALL, true) {
        return volume_for_handle(&file, path);
    }
    let anchor = nearest_existing_ancestor(path)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no existing ancestor"))?;
    volume_device(&anchor)
}

/// Walks up to the nearest ancestor that provably exists.
///
/// A metadata error must not be read as absence (`Path::exists()` would do exactly
/// that), and the walk must stop at the share or drive root: continuing past it
/// resolves against the process working directory, i.e. an unrelated volume.
fn nearest_existing_ancestor(path: &Path) -> io::Result<Option<PathBuf>> {
    let mut current: PathBuf = if path.as_os_str().is_empty() {
        std::env::current_dir()?
    } else {
        path.to_path_buf()
    };
    loop {
        match current.try_exists() {
            Ok(true) => return Ok(Some(current)),
            Ok(false) => {}
            // A query that cannot be answered is not evidence of absence.
            Err(error) => return Err(error),
        }
        let Some(parent) = current.parent() else {
            return Ok(None);
        };
        if parent == current || parent.as_os_str().is_empty() {
            return Ok(None);
        }
        if !is_fully_rooted(parent) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no existing ancestor inside the target root",
            ));
        }
        current = parent.to_path_buf();
    }
}

/// True when the path still names a concrete rooted location: `C:` alone is
/// drive-relative and has no `RootDir`, while a UNC share root does have one.
fn is_fully_rooted(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, std::path::Component::RootDir))
}

fn volume_key_from(volume_name: &[u16]) -> String {
    let mut volume = nul_terminated(volume_name);
    if volume.last() == Some(&('\\' as u16)) {
        volume = &volume[..volume.len() - 1];
    }
    let mut result = String::from_utf16_lossy(volume);
    result.make_ascii_lowercase();
    result
}

fn canonical_wide(path: &Path) -> io::Result<Vec<u16>> {
    let canonical = std::fs::canonicalize(path)?;
    Ok(OsStr::new(&canonical)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect())
}

fn nul_terminated(values: &[u16]) -> &[u16] {
    let length = values
        .iter()
        .position(|value| *value == 0)
        .unwrap_or(values.len());
    &values[..length]
}

#[cfg(test)]
#[path = "../../tests/unit/filesystem/windows/tests.rs"]
mod tests;
