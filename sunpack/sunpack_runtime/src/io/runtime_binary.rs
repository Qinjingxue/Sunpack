use crate::fast_hash_core::Xxh64;
use crate::io::resource_lifecycle::TrackedFile;
use std::io::{self, Read};
use std::path::Path;

pub(crate) fn runtime_binary_build_id(path: &Path) -> io::Result<String> {
    let mut file = TrackedFile::open_reader(path)?;
    let mut hash = Xxh64::new(0);
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return Ok(format!("{:016x}", hash.digest())),
            Ok(count) => hash.update(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}
