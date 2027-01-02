struct SevenZipPackInfoAst {
    pack_pos: u64,
    num_streams: usize,
    sizes: Vec<u64>,
    crcs: Vec<Option<u32>>,
}

// The low nibble of the coder flags encodes the entire identifier length.
// Keep even unknown method IDs intact without an allocation per coder.
#[derive(Clone, Copy)]
struct SevenZipMethod {
    bytes: [u8; 15],
    len: u8,
}

impl SevenZipMethod {
    fn new(id: &[u8]) -> Self {
        // 7-Zip reads up to eight bytes as a big-endian integer. Zero
        // (including a zero-length ID) is Copy. Keep longer unknown IDs opaque.
        let mut id = id;
        if id.len() <= 8 {
            while let [0, rest @ ..] = id {
                id = rest;
            }
        }
        let mut bytes = [0; 15];
        bytes[..id.len()].copy_from_slice(id);
        Self { bytes, len: id.len().max(1) as u8 }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

#[derive(Clone)]
struct SevenZipCoderAst {
    method_id: SevenZipMethod,
    properties: Vec<u8>,
    num_in_streams: u64,
    num_out_streams: u64,
}

struct SevenZipFolderAst {
    coders: Vec<SevenZipCoderAst>,
    // Bound inputs point directly to an output. No table for a single coder.
    upstream: Box<[Option<u8>]>,
    packed_streams: Cow<'static, [u64]>,
    main_output_stream: u64,
    unpack_sizes: SevenZipUnpackSizes,
    expected_crc: Option<u32>,
}

enum SevenZipUnpackSizes {
    Main(u64),
    All(Vec<u64>),
}

impl SevenZipFolderAst {
    fn encrypted(&self) -> bool {
        self.coders.iter().any(|coder| coder.method_id.as_slice() == EncoderMethod::ID_AES256_SHA256)
    }

    fn unpack_size(&self, output: u64) -> u64 {
        match &self.unpack_sizes {
            SevenZipUnpackSizes::Main(size) => *size,
            SevenZipUnpackSizes::All(sizes) => sizes[output as usize],
        }
    }
}

#[derive(Default)]
struct SevenZipStreams {
    pack: Option<SevenZipPackInfoAst>,
    folders: Vec<SevenZipFolderAst>,
    has_encrypted_member_crc: bool,
}
