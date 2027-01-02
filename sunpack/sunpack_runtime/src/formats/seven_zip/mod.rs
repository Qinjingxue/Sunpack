use crate::io::read_fault::{read_exact_field, seek_field, FieldLocation};
use aes::{
    cipher::{block_padding::NoPadding, BlockModeDecrypt, KeyIvInit},
    Aes256,
};
use crc32fast::hash as crc32;
use lzma_rust2::{
    filter::{bcj::BcjReader, bcj2::Bcj2Reader, delta::DeltaReader},
    Lzma2Reader, LzmaReader,
};
use sevenz_rust2::{EncoderMethod, Password};
use std::borrow::Cow;
use std::io::{Cursor, Read, Seek};

type Aes256CbcDec = cbc::Decryptor<Aes256>;

fn u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

include!("constants.rs");
include!("types.rs");
include!("header/parse.rs");
include!("header/encoded.rs");
include!("header/prefix.rs");
include!("header/payload.rs");
/// The same checked descriptor is used to bound relation CRC reads and by
/// the password header reader. CRC protects format metadata, never output.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct RelationNextHeader {
    pub offset: u64,
    pub size: u64,
    pub crc: u32,
}

impl RelationNextHeader {
    pub(crate) fn split_start(prefix: &[u8], available: u64) -> bool {
        prefix.len() < SEVEN_Z_HEADER_SIZE && prefix.len() as u64 == available
            && prefix.starts_with(SEVEN_Z_MAGIC) && prefix.get(6).is_none_or(|&major| major == 0)
    }

    pub(crate) fn parse(header: &[u8]) -> Option<Self> {
        let header = header.first_chunk::<SEVEN_Z_HEADER_SIZE>()?;
        if !header.starts_with(SEVEN_Z_MAGIC) || header[6] != 0 || !Self::start_crc_matches(header) {
            return None;
        }
        Self::checked_fields(header)
    }

    pub(crate) fn start_crc_matches(header: &[u8; SEVEN_Z_HEADER_SIZE]) -> bool {
        crc32(&header[12..]) == u32_le(header, 8)
    }

    pub(crate) fn checked_fields(header: &[u8; SEVEN_Z_HEADER_SIZE]) -> Option<Self> {
        let offset = 32u64.checked_add(u64::from_le_bytes(header[12..20].try_into().ok()?))?;
        let size = u64::from_le_bytes(header[20..28].try_into().ok()?);
        offset.checked_add(size)?;
        Some(Self {
            offset,
            size,
            crc: u32::from_le_bytes(header[28..32].try_into().ok()?),
        })
    }
    pub(crate) fn end(self) -> u64 {
        self.offset + self.size
    }

    // A suffix proves the Next Header bytes, not their logical offset.
    pub(crate) fn suffix_key(self) -> (u64, u32) {
        (self.size, self.crc)
    }
}

// A split Next Header can cross physical inputs, even within its initial NID.
#[derive(Default)]
pub(crate) struct NextHeaderCheck {
    crc: crc32fast::Hasher,
    size: u64,
    partial_nid: [u8; 9],
}

impl NextHeaderCheck {
    fn accepts_nid(&mut self, bytes: &[u8]) -> bool {
        if self.size == 0 && bytes[0] < 0x80 {
            return matches!(bytes[0], SZ_HEADER | SZ_ENCODED_HEADER);
        }
        let start = self.size as usize;
        let end = (start + bytes.len()).min(self.partial_nid.len());
        self.partial_nid[start..end].copy_from_slice(&bytes[..end - start]);
        let Some(nid) = read_sz_vint(&self.partial_nid[..end], &mut 0) else {
            return true; // first byte stays nonzero until the NID is complete
        };
        self.partial_nid[0] = 0;
        matches!(u8::try_from(nid), Ok(SZ_HEADER | SZ_ENCODED_HEADER))
    }

    pub(crate) fn append(
        &mut self,
        reader: &crate::io::reader::ManagedReader,
        mut offset: u64,
        mut remaining: u64,
    ) -> std::io::Result<bool> {
        while remaining != 0 {
            let bytes = reader.read_cached_at(offset, remaining.min(64 * 1024) as usize)?;
            if bytes.is_empty()
                || (self.size == 0 || self.partial_nid[0] != 0) && !self.accepts_nid(&bytes)
            {
                return Ok(false);
            }
            self.crc.update(&bytes);
            self.size += bytes.len() as u64;
            remaining -= bytes.len() as u64;
            offset += bytes.len() as u64;
        }
        Ok(true)
    }

    fn finish(self) -> Option<u32> {
        (self.partial_nid[0] == 0).then(|| self.crc.finalize())
    }

    pub(crate) fn matches(self, next: &RelationNextHeader) -> bool {
        self.size == next.size && self.finish() == Some(next.crc)
    }
}

pub(crate) fn relation_header_crc(
    reader: &crate::io::reader::ManagedReader,
    offset: u64,
    size: u64,
) -> std::io::Result<Option<u32>> {
    if size == 0 || offset.checked_add(size).is_none_or(|end| end > reader.len()) {
        return Ok(None);
    }
    let reader = reader.probe_reader();
    let mut check = NextHeaderCheck::default();
    // Most suffixes are data. Reject them before reading a bulk window.
    let first = size.min(512);
    if !check.append(&reader, offset, first)?
        || !check.append(&reader, offset + first, size - first)?
    {
        return Ok(None);
    }
    Ok(check.finish())
}
