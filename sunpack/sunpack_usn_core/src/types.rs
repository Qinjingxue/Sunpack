use std::io;

/// Common prefix of the V2/V3 records requested by both file and volume reads.
pub struct UsnRecord<'a> {
    pub file_id: &'a [u8],
    pub usn: i64,
    #[cfg(feature = "journal")]
    pub(crate) bytes: &'a [u8],
}

impl<'a> UsnRecord<'a> {
    #[inline]
    pub fn read(records: &mut &'a [u8]) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid USN record length");
        if records.len() < 8 {
            return Err(invalid());
        }
        let length = u32::from_le_bytes(records[..4].try_into().unwrap()) as usize;
        let width = match u16::from_le_bytes(records[4..6].try_into().unwrap()) {
            2 => 8,
            3 => 16,
            _ => return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unknown USN record; fallback scan required",
            )),
        };
        // The common header is followed by the file ID, parent ID and USN.
        let offset = 8 + 2 * width;
        if length < offset + 8 || length > records.len() {
            return Err(invalid());
        }
        let (bytes, rest) = records.split_at(length);
        let usn = i64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        if usn < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "negative file USN"));
        }
        *records = rest;
        Ok(Self {
            file_id: &bytes[8..8 + width],
            usn,
            #[cfg(feature = "journal")]
            bytes,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ChangeReasons {
    pub all: u32,
    pub without_close: u32,
}

#[cfg(feature = "journal")]
impl ChangeReasons {
    pub(crate) fn observe(&mut self, reason: u32) {
        self.all |= reason;
        if reason & 0x8000_0000 == 0 {
            self.without_close |= reason;
        }
    }
}
