//! An EA supplied to FILE_CREATE exists from the first instant the leaf is visible.
//! Its lifetime ends at durable Watch publication, before extraction starts.
use std::{
    fs::{File, OpenOptions},
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::{
    Wdk::{Foundation::OBJECT_ATTRIBUTES, Storage::FileSystem::*},
    Win32::{
        Foundation::*,
        Storage::FileSystem::*,
        System::{WindowsProgramming::RtlFreeUnicodeString, IO::IO_STATUS_BLOCK},
    },
};

const NAME: [u8; 16] = *b"SUNPACK.PENDING\0";
type Tag = [u8; 32];

#[repr(C)]
struct Attribute {
    next: u32,
    flags: u8,
    name_len: u8,
    value_len: u16,
    name: [u8; 16],
    value: Tag,
}

impl Attribute {
    fn new(value: Tag) -> Self {
        Self {
            next: 0,
            flags: 0,
            name_len: (NAME.len() - 1) as u8,
            value_len: value.len() as u16,
            name: NAME,
            value,
        }
    }
}

/// Recovery can rebase a nested task to another pending owner. Its input and
/// selected output names remain stable across that change.
fn tag(task: &Path, output: &Path) -> Tag {
    let mut hash = crate::fast_hash_core::Hash128::new();
    let mut key = String::new();
    for path in [task, output] {
        crate::path_keys::path_key_into(&path.to_string_lossy(), &mut key);
        hash.update(key.as_bytes());
        hash.update(&[0]);
    }
    hash.hex_digest()
}

fn check(status: NTSTATUS) -> io::Result<()> {
    if status >= 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32))
    }
}

pub(crate) fn open_root(task: &Path, path: &Path, exclusive: bool) -> io::Result<Option<File>> {
    let tag = tag(task, path);
    match crate::scan::scope::create_output_leaf(path, |p| create(p, tag)) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            // A preplanned carrier slot can reach publication without another naming probe.
            if reclaim_empty(task, path) {
                create(path, tag).map(Some)
            } else if !exclusive && path.is_dir() {
                Ok(None)
            } else {
                Err(e)
            }
        }
        Err(e) => Err(e),
    }
}

fn create(path: &Path, tag: Tag) -> io::Result<File> {
    let mut wide: Vec<_> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    wide.push(0);
    let mut name = UNICODE_STRING::default();
    let mut ios = IO_STATUS_BLOCK::default();
    let mut handle = null_mut();
    let attribute = Attribute::new(tag);
    // The native API accepts an EA in the same exclusive directory creation request.
    // Denying delete sharing pins the directory through the WAL barrier.
    let status = unsafe {
        check(RtlDosPathNameToNtPathName_U_WithStatus(wide.as_ptr(), &mut name, null_mut(), null()))?;
        let object = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            ObjectName: &mut name,
            Attributes: OBJ_CASE_INSENSITIVE,
            ..Default::default()
        };
        let status = NtCreateFile(
            &mut handle,
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_WRITE_EA | SYNCHRONIZE,
            &object,
            &mut ios,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_CREATE,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            (&raw const attribute).cast(),
            size_of::<Attribute>() as u32,
        );
        RtlFreeUnicodeString(&mut name);
        status
    };
    check(status)?;
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub(crate) fn clear(file: &File) -> io::Result<()> {
    let mut attr = Attribute::new([0; 32]);
    attr.value_len = 0;
    check(unsafe {
        NtSetEaFile(
            file.as_raw_handle(),
            &mut IO_STATUS_BLOCK::default(),
            (&raw const attr).cast(),
            std::mem::offset_of!(Attribute, value) as u32,
        )
    })
}

/// Delete only an empty, unregistered directory, through the same non-reparse
/// handle used to check the EA. Any ordinary collision keeps its original name.
pub(crate) fn reclaim_empty(task: &Path, path: &Path) -> bool {
    let Ok(file) = OpenOptions::new()
        .access_mode(DELETE | FILE_READ_EA | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
    else {
        return false;
    };
    #[repr(C)]
    struct Query {
        next: u32,
        len: u8,
        name: [u8; 16],
    }
    let mut attr = Attribute::new([0; 32]);
    let query = Query { next: 0, len: attr.name_len, name: attr.name };
    let mut ios = IO_STATUS_BLOCK::default();
    let status = unsafe {
        NtQueryEaFile(
            file.as_raw_handle(),
            &mut ios,
            (&raw mut attr).cast(),
            size_of::<Attribute>() as u32,
            true,
            (&raw const query).cast(),
            5 + 16,
            null(),
            true,
        )
    };
    if status != 0
        || ios.Information < size_of::<Attribute>()
        || attr.name != query.name
        || attr.value_len != 32
        || attr.value != tag(task, path)
    {
        return false;
    }
    if !file.metadata().is_ok_and(|m| {
        m.is_dir()
            && std::os::windows::fs::MetadataExt::file_attributes(&m) & FILE_ATTRIBUTE_REPARSE_POINT == 0
    }) {
        return false;
    }
    crate::filesystem::unlink_open(&file, 0).is_ok()
}
