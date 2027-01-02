//! Archive signatures shared by the root probe, embedded scanner and PE overlay search.
//! Keep lookup on the scan hot path static: a magic comparison has a constant length.
pub(crate) const ZIP_LOCAL: &[u8] = b"PK\x03\x04";
pub(crate) const ZIP_EOCD: &[u8] = b"PK\x05\x06";
pub(crate) const SEVEN_ZIP: &[u8] = super::seven_zip::SEVEN_Z_MAGIC;
pub(crate) const RAR4: &[u8] = b"Rar!\x1a\x07\x00";
pub(crate) const RAR5: &[u8] = b"Rar!\x1a\x07\x01\x00";
pub(crate) const GZIP: &[u8] = b"\x1f\x8b\x08";
pub(crate) const BZIP2: &[u8] = b"BZh";
pub(crate) const XZ: &[u8] = b"\xfd7zXZ\x00";
pub(crate) const ZSTD: &[u8] = &super::zstd::MAGIC.to_le_bytes();
pub(crate) const TAR_USTAR: &[u8] = b"ustar";
pub(crate) const LZ4_SKIP_SUFFIX: &[u8] = b"\x2a\x4d\x18";

use crate::analysis_native::structure as root;
use crate::io::reader::ManagedReader;
use crate::scan::compression_stream::{self as stream, StreamReadiness, ValidationResult};
use crate::scan::embedded;
use std::io;

pub(crate) enum StreamValidation {
    Xz, Tar, Enc,
    // The range is the already verified prefix, empty for a fresh walk.
    Frames(fn(&ManagedReader, std::ops::Range<u64>, u64, &mut dyn FnMut(u64) -> ValidationResult<()>) -> ValidationResult<u64>),
}
use StreamValidation::Frames;

pub(crate) type PatternSpec = (&'static [u8], &'static str, &'static str);

macro_rules! signatures {
    ($($id:ident => ($magic:expr, $hit:literal, $kind:literal, $overlay:expr)
        $(stream($stream:ident, $root:path, $validation:expr $(,$alias:literal)*))?
        $(archive($archive:path))?;)+) => {
        #[derive(Clone, Copy)]
        pub(crate) enum Signature { $($id,)+ }
        pub(crate) const SIGNATURE_IDS: &[Signature] = &[$(Signature::$id),+];
        pub(crate) const PATTERNS: [PatternSpec; [$(Signature::$id),+].len()] =
            [$(($magic, $hit, $kind)),+];
        const OVERLAYS: [Option<&str>; PATTERNS.len()] = [$($overlay),+];

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum StreamFormat { $($( $stream, )?)+ }
        impl StreamFormat {
            pub(crate) const COUNT: usize = [$( $(Self::$stream,)? )+].len();
            pub(crate) fn from_name(name: &str) -> Option<Self> {
                match name { $($( $kind => Some(Self::$stream), )?)+ _ => None }
            }
            pub(crate) const fn name(self) -> &'static str {
                match self { $($( Self::$stream => $kind, )?)+ }
            }
            fn readiness(self, prefix: &[u8], size: u64,
                read: impl FnMut(u64, usize) -> io::Result<Vec<u8>>,
            ) -> Option<StreamReadiness> {
                match self { $($( Self::$stream => $root(prefix, size, read), )?)+ }
            }
            pub(crate) fn validation(self) -> StreamValidation {
                match self { $($( Self::$stream => $validation, )?)+ }
            }
            pub(crate) fn known_suffix(suffix: &str) -> bool {
                false $($( || suffix.eq_ignore_ascii_case($kind) $(|| suffix.eq_ignore_ascii_case($alias))* )?)+
            }
            fn from_header(head: &[u8], size: u64) -> Option<Self> {
                // Gzip readiness also recognises a short or damaged fixed header.
                if head.starts_with(&GZIP[..2]) { return Some(Self::Gzip); }
                $($( if Self::$stream != Self::Tar && head.starts_with($magic) {
                    return Some(Self::$stream);
                } )?)+
                super::tar::possible_header(head, size).then_some(Self::Tar)
            }
        }

        pub(crate) fn validate_archive_candidate(
            reader: &ManagedReader, end: u64, kind: &str, offset: u64,
        ) -> io::Result<Option<embedded::EmbeddedCandidate>> {
            match kind {
                $($( $kind => $archive(reader, end, offset), )?)+
                _ => Ok(None),
            }
        }

        #[cfg(target_arch = "x86_64")]
        #[inline(always)]
        pub(crate) fn visit_prefix(first: u8, mut visit: impl FnMut(usize, &'static [u8])) {
            $(if first == $magic[0] { visit(Signature::$id as usize, $magic); })+
        }
    };
}

// Append ordinary formats below. Each primary stream entry supplies its root
// readiness proof, bounded validator and filename aliases. Special records
// (directories, skippable frames, TAR markers) keep their own hit identity.
signatures! {
    ZipLocal    => (ZIP_LOCAL, "zip_local", "zip", Some("zip"));
    ZipEocd     => (ZIP_EOCD, "zip_eocd", "zip_eocd", None);
    SevenZip    => (SEVEN_ZIP, "7z", "7z", Some("7z")) archive(embedded::validate_seven_zip);
    Rar4        => (RAR4, "rar4", "rar4", Some("rar")) archive(embedded::validate_rar);
    Rar5        => (RAR5, "rar5", "rar5", Some("rar")) archive(embedded::validate_rar);
    Gzip        => (GZIP, "gzip", "gzip", Some("gzip"))
        stream(Gzip, root::gzip_readiness, Frames(|r, prefix, end, v| stream::validate_gzip_structure(r, prefix, end, v)), "gz", "tgz");
    Bzip2       => (BZIP2, "bzip2", "bzip2", Some("bzip2")) stream(Bzip2, root::bzip2_readiness, Frames(|r, prefix, end, v| stream::validate_bzip2_structure(r, prefix, end, v)), "bz2", "tbz", "tbz2");
    Xz          => (XZ, "xz", "xz", Some("xz")) stream(Xz, root::xz_readiness, StreamValidation::Xz, "txz");
    Zstd        => (ZSTD, "zstd", "zstd", Some("zstd"))
        stream(Zstd, stream::zstd_head_extent, Frames(|r, prefix, end, v| stream::validate_zstd_structure(r, prefix, end, v)), "zst");
    Tar         => (TAR_USTAR, "tar_ustar", "tar", None) stream(Tar, root::tar_readiness, StreamValidation::Tar);
    Lz4         => (super::lz4::MAGIC, "lz4", "lz4", Some("lz4")) stream(Lz4, root::lz4_readiness, Frames(embedded::walk_lz4));
    Lz4Skip     => (LZ4_SKIP_SUFFIX, "lz4_skippable", "lz4_skippable", None);
    Zip64Eocd   => (b"PK\x06\x06", "zip64_eocd", "zip64_eocd", None);
    Enc         => (sunpack_enc::MAGIC, "enc", "enc", None) stream(Enc, root::enc_readiness, StreamValidation::Enc);
}

impl StreamFormat {
    // LZ4 and Zstandard share all sixteen skippable magics. Only a data frame
    // identifies the codec. Reuse the prefix/window at the end of the chain.
    pub(crate) fn after_skippable<B: AsRef<[u8]>, T, R: FnMut(u64, usize) -> io::Result<B>>(
        prefix: &[u8], size: u64, mut read: R, mut visit: impl FnMut(u64) -> ValidationResult<()>,
        inspect: impl FnOnce(Self, u64, &[u8], R) -> ValidationResult<T>,
    ) -> ValidationResult<T> {
        let mut window;
        let mut head = prefix;
        let mut offset = 0;
        loop {
            let remaining = size - offset;
            if head.len() < remaining.min(8) as usize {
                window = read(offset, remaining.min(4096) as usize)?;
                head = window.as_ref();
            }
            if super::lz4::starts_with_skippable(head) {
                visit(offset)?;
                let len = head.get(4..8).ok_or(stream::ValidationError::Invalid("skippable_header_truncated"))?;
                let span = 8 + u64::from(u32::from_le_bytes(len.try_into().unwrap()));
                if span > remaining { return Err(stream::ValidationError::Invalid("skippable_frame_truncated")); }
                offset += span;
                head = head.get(span as usize..).unwrap_or_default();
                continue;
            }
            let kind = if head.starts_with(ZSTD) { Self::Zstd }
                else if head.starts_with(super::lz4::MAGIC) { Self::Lz4 }
                else { return Err(stream::ValidationError::Invalid("data_frame_missing")); };
            return inspect(kind, offset, head, read);
        }
    }

    pub(crate) fn root_readiness(
        prefix: &[u8], size: u64,
        read: impl FnMut(u64, usize) -> io::Result<Vec<u8>>,
    ) -> Option<(Self, StreamReadiness)> {
        if !super::lz4::starts_with_skippable(prefix) {
            let kind = Self::from_header(prefix, size)?;
            return kind.readiness(prefix, size, read).map(|state| (kind, state));
        }
        Self::after_skippable(prefix, size, read, |_| Ok(()), |kind, start, head, mut read| {
            Ok(kind.readiness(head, size - start, |at, n| read(start + at, n)).map(|state| (kind, state)))
        }).ok()?
    }

    pub(crate) fn uses_external_end(self) -> bool { self == Self::Enc }
    pub(crate) fn can_require_password(self) -> bool { self == Self::Enc }
}

const fn overlay_count() -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < OVERLAYS.len() {
        n += OVERLAYS[i].is_some() as usize;
        i += 1;
    }
    n
}
pub(crate) const OVERLAY_MAGICS: [(&[u8], &str); overlay_count()] = {
    let mut result = [(&[] as &[u8], ""); overlay_count()];
    let mut i = 0;
    let mut j = 0;
    while i < OVERLAYS.len() {
        if let Some(name) = OVERLAYS[i] {
            result[j] = (PATTERNS[i].0, name);
            j += 1;
        }
        i += 1;
    }
    result
};
