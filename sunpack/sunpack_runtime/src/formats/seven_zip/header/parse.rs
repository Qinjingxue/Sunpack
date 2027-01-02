fn read_sz_vint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *data.get(*pos)?;
    *pos += 1;
    let mut mask = 0x80u8;
    let mut value = 0u64;
    for extra in 0..8 {
        if first & mask == 0 {
            let low_mask = mask.saturating_sub(1);
            value |= ((first & low_mask) as u64) << (8 * extra);
            return Some(value);
        }
        let byte = *data.get(*pos)? as u64;
        *pos += 1;
        value |= byte << (8 * extra);
        mask >>= 1;
    }
    Some(value)
}

type SevenZipMetadataError = std::borrow::Cow<'static, str>;
type SevenZipExternalFolders<'a> =
    dyn FnMut(usize, usize) -> Result<Blob, SevenZipMetadataError> + 'a;
type SevenZipAdditionalFolders<'a> =
    dyn FnMut(&mut SevenZipStreams, usize, usize) -> Result<Blob, SevenZipMetadataError> + 'a;

fn parse_seven_zip_header_sections(
    raw: &[u8], streams: &mut SevenZipStreams, additional: &mut SevenZipStreams,
    retain_decode_data: bool,
    mut resolve: Option<&mut SevenZipAdditionalFolders<'_>>,
) -> Result<Option<(usize, u64)>, SevenZipMetadataError> {
    let mut pos = 0;
    let mut external_names = None;
    loop {
        let nid = read_sz_vint(raw, &mut pos).ok_or("header_tree_truncated_before_end")?;
        let nid = u8::try_from(nid).map_err(|_| "unsupported_header_nid")?;
        match nid {
            SZ_END => return Ok(external_names),
            SZ_ARCHIVE_PROPERTIES => skip_seven_zip_properties(raw, &mut pos)?,
            SZ_ADDITIONAL_STREAMS_INFO => {
                let crc = parse_seven_zip_streams_info(raw, &mut pos, additional, resolve.is_some(), &mut None)?;
                if let [folder] = additional.folders.as_mut_slice() {
                    folder.expected_crc = folder.expected_crc.or(crc);
                }
            }
            SZ_MAIN_STREAMS_INFO => {
                let mut fetch = |index, count| {
                    resolve.as_mut().ok_or("unpack_info_external_folders_unsupported")?(additional, index, count)
                };
                parse_seven_zip_streams_info(raw, &mut pos, streams, retain_decode_data, &mut Some(&mut fetch))?;
            }
            SZ_FILES_INFO => external_names = parse_seven_zip_files_info(raw, &mut pos)?,
            _ => return Err("unsupported_header_nid".into()),
        }
    }
}

fn parse_seven_zip_streams_info(
    data: &[u8],
    pos: &mut usize,
    streams: &mut SevenZipStreams,
    retain_decode_data: bool,
    external: &mut Option<&mut SevenZipExternalFolders<'_>>,
) -> Result<Option<u32>, SevenZipMetadataError> {
    // A new StreamsInfo section supersedes the previous section, including
    // when the new section ends early with only partial facts.
    *streams = SevenZipStreams::default();
    let mut header_crc = None;
    loop {
        let nid = read_sz_vint(data, pos).ok_or("streams_info_truncated_before_end")?;
        let nid = u8::try_from(nid).map_err(|_| "unsupported_streams_info_nid")?;
        match nid {
            SZ_END => return Ok(header_crc),
            SZ_PACK_INFO => {
                let pack = parse_seven_zip_pack_info(data, pos, retain_decode_data)?;
                if retain_decode_data {
                    streams.pack = Some(pack);
                }
            }
            SZ_UNPACK_INFO => {
                let folders = parse_seven_zip_unpack_info(data, pos, retain_decode_data, external)?;
                streams.folders = folders;
                streams.has_encrypted_member_crc = false;
                header_crc = None;
            }
            SZ_SUB_STREAMS_INFO => {
                (header_crc, streams.has_encrypted_member_crc) =
                    parse_seven_zip_substreams_info(data, pos, &streams.folders)?;
            }
            _ => return Err("unsupported_streams_info_nid".into()),
        }
    }
}

fn seven_zip_vec<T>(count: usize) -> Result<Vec<T>, &'static str> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| "7z_analysis_resource_limit")?;
    Ok(values)
}

// 7zIn.cpp's WaitId and property loops skip length-prefixed extensions.
// Only these property lists permit skipping. Header/StreamsInfo sections
// themselves have no length and must be recognized.
#[inline]
fn read_seven_zip_stream_property(
    data: &[u8], pos: &mut usize, ids: &[u8],
) -> Result<u8, &'static str> {
    loop {
        let nid = read_sz_vint(data, pos).ok_or("7z stream property ID is truncated")?;
        if let Ok(id) = u8::try_from(nid) {
            if id == SZ_END || ids.contains(&id) {
                return Ok(id);
            }
        }
        read_seven_zip_property_data(data, pos)?;
    }
}

fn parse_seven_zip_pack_info(
    data: &[u8],
    pos: &mut usize,
    retain_sizes: bool,
) -> Result<SevenZipPackInfoAst, &'static str> {
    let pack_pos = read_sz_vint(data, pos).ok_or("7z PackInfo PackPos is truncated")?;
    let num_streams_raw =
        read_sz_vint(data, pos).ok_or("7z PackInfo NumPackStreams is truncated")?;
    let num_streams =
        usize::try_from(num_streams_raw).map_err(|_| "7z PackInfo stream count is too large")?;
    if read_seven_zip_stream_property(data, pos, &[SZ_SIZE])? != SZ_SIZE
        || num_streams > data.len().saturating_sub(*pos)
    {
        return Err("7z PackInfo PackSizes is truncated");
    }
    let mut sizes = if retain_sizes { seven_zip_vec(num_streams)? } else { Vec::new() };
    for _ in 0..num_streams {
        let span = read_sz_vint(data, pos).ok_or("7z PackInfo PackSizes is truncated")?;
        if retain_sizes {
            sizes.push(span);
        }
    }
    let mut crcs = Vec::new();
    while read_seven_zip_stream_property(data, pos, &[SZ_CRC])? == SZ_CRC {
        if retain_sizes {
            let flags = parse_seven_zip_crc_flags(data, pos, num_streams)?;
            crcs = seven_zip_vec(num_streams)?;
            for index in 0..num_streams {
                crcs.push(if flags.contains(index) {
                    let bytes = data.get(*pos..pos.checked_add(4).ok_or("7z PackInfo CRC overflow")?)
                        .ok_or("7z PackInfo CRC values are truncated")?;
                    *pos += 4;
                    Some(u32::from_le_bytes(bytes.try_into().unwrap()))
                } else { None });
            }
        } else {
            skip_seven_zip_crcs(data, pos, num_streams, "7z PackInfo CRC values are truncated")?;
        }
    }
    Ok(SevenZipPackInfoAst {
        pack_pos,
        num_streams,
        sizes,
        crcs,
    })
}

fn parse_seven_zip_unpack_info(
    data: &[u8],
    pos: &mut usize,
    retain_decode_data: bool,
    external: &mut Option<&mut SevenZipExternalFolders<'_>>,
) -> Result<Vec<SevenZipFolderAst>, SevenZipMetadataError> {
    if read_seven_zip_stream_property(data, pos, &[SZ_FOLDER])? != SZ_FOLDER {
        return Err("unpack_info_folder_nid_missing".into());
    }
    let num_folders =
        usize::try_from(read_sz_vint(data, pos).ok_or("unpack_info_folder_count_truncated")?)
            .map_err(|_| "unpack_info_folder_count_too_large")?;
    let external_flag = *data.get(*pos).ok_or("unpack_info_external_flag_missing")?;
    *pos += 1;
    let mut folders = if external_flag == 0 {
        parse_seven_zip_folders(data, pos, num_folders, retain_decode_data)?
    } else {
        let index = usize::try_from(read_sz_vint(data, pos).ok_or("unpack_info_external_index_truncated")?)
            .map_err(|_| "unpack_info_external_index_too_large")?;
        let fetch = external.as_mut().ok_or("unpack_info_external_folders_unsupported")?;
        let decoded = fetch(index, num_folders)?;
        parse_seven_zip_folders(&decoded, &mut 0, num_folders, retain_decode_data)?
    };
    if read_seven_zip_stream_property(data, pos, &[SZ_CODERS_UNPACK_SIZE])? != SZ_CODERS_UNPACK_SIZE {
        return Err("unpack_info_coders_unpack_size_nid_missing".into());
    }
    for folder in &mut folders {
        let output_count = folder
            .coders
            .iter()
            .map(|coder| coder.num_out_streams)
            .sum::<u64>();
        let mut sizes = if retain_decode_data && output_count > 1 {
            Some(seven_zip_vec(output_count as usize)?)
        } else {
            None
        };
        for output in 0..output_count {
            let size = read_sz_vint(data, pos).ok_or("unpack_info_coder_unpack_size_truncated")?;
            if let Some(sizes) = &mut sizes {
                sizes.push(size);
            } else if output == folder.main_output_stream {
                folder.unpack_sizes = SevenZipUnpackSizes::Main(size);
            }
        }
        if let Some(sizes) = sizes {
            folder.unpack_sizes = SevenZipUnpackSizes::All(sizes);
        }
    }
    if read_seven_zip_stream_property(data, pos, &[SZ_CRC])? == SZ_CRC {
        let defined = parse_seven_zip_crc_flags(data, pos, folders.len())?;
        for (index, folder) in folders.iter_mut().enumerate() {
            if defined.contains(index) {
                if pos.checked_add(4).is_none_or(|end| end > data.len()) {
                    return Err("unpack_info_folder_crc_truncated".into());
                }
                folder.expected_crc = Some(u32_le(data, *pos));
                *pos += 4;
            }
        }
        if read_seven_zip_stream_property(data, pos, &[SZ_CRC])? != SZ_END {
            return Err("unpack_info_duplicate_crc".into());
        }
    }
    Ok(folders)
}

fn parse_seven_zip_folders(
    data: &[u8], pos: &mut usize, count: usize, retain_decode_data: bool,
) -> Result<Vec<SevenZipFolderAst>, &'static str> {
    // Each Folder needs at least a coder count and flags (Copy can omit the ID).
    if count > data.len().saturating_sub(*pos) / 2 {
        return Err("unpack_info_folders_truncated");
    }
    let mut folders = seven_zip_vec(count)?;
    for _ in 0..count {
        folders.push(parse_seven_zip_folder(data, pos, retain_decode_data)?);
    }
    Ok(folders)
}

fn parse_seven_zip_folder(
    data: &[u8],
    pos: &mut usize,
    retain_decode_data: bool,
) -> Result<SevenZipFolderAst, &'static str> {
    let num_coders =
        usize::try_from(read_sz_vint(data, pos).ok_or("folder_coder_count_truncated")?)
            .map_err(|_| "folder_coder_count_too_large")?;
    if num_coders == 0 || num_coders > SEVEN_Z_MAX_FOLDER_CODERS {
        return Err("folder_coder_count_invalid");
    }
    let mut coders = Vec::with_capacity(num_coders);
    let mut total_in = 0u64;
    let mut total_out = 0u64;
    for _ in 0..num_coders {
        let flags = *data.get(*pos).ok_or("folder_coder_flags_missing")?;
        *pos += 1;
        let id_size = usize::from(flags & 0x0f);
        let id_end = pos.checked_add(id_size).ok_or("folder_coder_id_overflow")?;
        if id_end > data.len() {
            return Err("folder_coder_id_truncated");
        }
        let method_id = SevenZipMethod::new(&data[*pos..id_end]);
        *pos = id_end;
        let (num_in_streams, num_out_streams) = if flags & 0x10 != 0 {
            (
                read_sz_vint(data, pos).ok_or("folder_coder_input_count_truncated")?,
                read_sz_vint(data, pos).ok_or("folder_coder_output_count_truncated")?,
            )
        } else {
            (1, 1)
        };
        if num_in_streams == 0 || num_out_streams == 0 {
            return Err("folder_coder_stream_count_invalid");
        }
        total_in = total_in
            .checked_add(num_in_streams)
            .ok_or("folder_input_stream_count_overflow")?;
        total_out = total_out
            .checked_add(num_out_streams)
            .ok_or("folder_output_stream_count_overflow")?;
        if total_in > SEVEN_Z_MAX_FOLDER_STREAMS || total_out > SEVEN_Z_MAX_FOLDER_STREAMS {
            return Err("folder_stream_count_exceeds_limit");
        }
        let properties = if flags & 0x20 != 0 {
            let size = usize::try_from(
                read_sz_vint(data, pos).ok_or("folder_coder_properties_size_truncated")?,
            )
            .map_err(|_| "folder_coder_properties_too_large")?;
            let start = *pos;
            let end = start
                .checked_add(size)
                .ok_or("folder_coder_properties_range_overflow")?;
            if end > data.len() {
                return Err("folder_coder_properties_truncated");
            }
            *pos = end;
            if retain_decode_data {
                let mut properties = seven_zip_vec(size)?;
                properties.extend_from_slice(&data[start..end]);
                properties
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        if flags & 0xc0 != 0 {
            return Err("folder_coder_reserved_flags_set");
        }
        coders.push(SevenZipCoderAst {
            method_id,
            properties,
            num_in_streams,
            num_out_streams,
        });
    }
    if total_out == 0 || total_in < total_out.saturating_sub(1) {
        return Err("folder_stream_graph_counts_invalid");
    }
    // Each Folder has at most 64 input and 64 output streams. Keep validation
    // local even when the caller needs no decoder graph after the parse.
    let num_bind_pairs = total_out - 1;
    let mut upstream = [None; SEVEN_Z_MAX_FOLDER_STREAMS as usize];
    let mut inputs = 0u64;
    let mut outputs = 0u64;
    for _ in 0..num_bind_pairs {
        let input = read_sz_vint(data, pos).ok_or("folder_bind_pair_input_truncated")?;
        let output = read_sz_vint(data, pos).ok_or("folder_bind_pair_output_truncated")?;
        if input >= total_in || output >= total_out
            || inputs & (1 << input) != 0 || outputs & (1 << output) != 0
        {
            return Err("folder_bind_pair_invalid");
        }
        inputs |= 1 << input;
        outputs |= 1 << output;
        upstream[input as usize] = Some(output as u8);
    }
    let num_packed_streams = total_in - num_bind_pairs;
    if num_packed_streams == 0 {
        return Err("folder_packed_stream_missing");
    }
    // Unique in-range pairs leave exactly one output and, for a single
    // packed stream, exactly one input. The first clear bit is its index.
    let main_output_stream = u64::from(outputs.trailing_ones());
    let packed_streams: Cow<'static, [u64]> = if num_packed_streams == 1 {
        match (retain_decode_data, inputs.trailing_ones()) {
            (false, _) => Cow::Borrowed(&[]),
            (_, 0) => Cow::Borrowed(&[0]),
            (_, input) => Cow::Owned(vec![u64::from(input)]),
        }
    } else {
        let mut packed = Vec::with_capacity(if retain_decode_data { num_packed_streams as usize } else { 0 });
        for _ in 0..num_packed_streams {
            let input = read_sz_vint(data, pos).ok_or("folder_packed_stream_index_truncated")?;
            if input >= total_in || inputs & (1 << input) != 0 {
                return Err("folder_packed_stream_index_invalid");
            }
            inputs |= 1 << input;
            if retain_decode_data { packed.push(input); }
        }
        Cow::Owned(packed)
    };
    if num_bind_pairs != 0 {
        validate_seven_zip_folder_graph(&coders, &upstream, main_output_stream)?;
    }
    Ok(SevenZipFolderAst {
        coders,
        upstream: if retain_decode_data && num_bind_pairs != 0 {
            Box::from(&upstream[..total_in as usize])
        } else {
            Box::default()
        },
        packed_streams,
        main_output_stream,
        unpack_sizes: SevenZipUnpackSizes::Main(0),
        expected_crc: None,
    })
}

fn validate_seven_zip_folder_graph(
    coders: &[SevenZipCoderAst],
    upstream: &[Option<u8>],
    main_output_stream: u64,
) -> Result<(), &'static str> {
    fn visit(
        coder: usize, owners: &[u8], input_bases: &[u8], upstream: &[Option<u8>], states: &mut [u8],
    ) -> Result<(), &'static str> {
        match states[coder] {
            1 => return Err("folder_bind_pair_cycle"),
            2 => return Ok(()),
            _ => states[coder] = 1,
        }
        let inputs = &upstream[input_bases[coder] as usize..input_bases[coder + 1] as usize];
        for &output in inputs.iter().flatten() {
            visit(owners[output as usize] as usize, owners, input_bases, upstream, states)?;
        }
        states[coder] = 2;
        Ok(())
    }

    // Every non-main output is bound to exactly one input. Following all
    // inputs once per reachable coder therefore covers every reachable output.
    let mut owners = [0; SEVEN_Z_MAX_FOLDER_STREAMS as usize];
    let mut input_bases = [0; SEVEN_Z_MAX_FOLDER_CODERS + 1];
    let mut output = 0;
    for (index, coder) in coders.iter().enumerate() {
        input_bases[index + 1] = input_bases[index] + coder.num_in_streams as u8;
        let end = output + coder.num_out_streams as usize;
        owners[output..end].fill(index as u8);
        output = end;
    }
    let mut states = [0; SEVEN_Z_MAX_FOLDER_CODERS];
    let states = &mut states[..coders.len()];
    visit(owners[main_output_stream as usize] as usize, &owners, &input_bases, upstream, states)?;
    if states.contains(&0) {
        return Err("folder_graph_disconnected");
    }
    Ok(())
}

fn parse_seven_zip_substreams_info(
    data: &[u8],
    pos: &mut usize,
    folders: &[SevenZipFolderAst],
) -> Result<(Option<u32>, bool), &'static str> {
    let mut counts = Vec::new();
    let read_nid = |pos: &mut usize| {
        read_seven_zip_stream_property(data, pos, &[SZ_NUM_UNPACK_STREAM, SZ_SIZE, SZ_CRC])
    };
    let mut nid = read_nid(pos)?;
    if nid == SZ_NUM_UNPACK_STREAM {
        counts = seven_zip_vec(folders.len())?;
        for _ in folders {
            let count = read_sz_vint(data, pos).ok_or("substreams_info_count_truncated")?;
            counts.push(usize::try_from(count).map_err(|_| "substreams_info_count_too_large")?);
        }
        nid = read_nid(pos)?;
    }
    // The digest bitmap comes after the sizes. Keep only the cursor, so
    // sparse masks can be matched to nonempty encrypted members without
    // retaining a size or checksum per member.
    let sizes_present = nid == SZ_SIZE;
    let mut sizes_start = *pos;
    let walk_sizes = |pos: &mut usize, defined: SevenZipCrcFlags<'_>| {
        let mut digest = 0usize;
        let mut has_crc = false;
        for (index, folder) in folders.iter().enumerate() {
            let count = counts.get(index).copied().unwrap_or(1);
            if count == 0 || (count == 1 && folder.expected_crc.is_some()) { continue; }
            if count > 1 {
                if !sizes_present { return Err("substreams_info_sizes_missing_for_multiple_streams"); }
                if count - 1 > data.len().saturating_sub(*pos) { return Err("substreams_info_size_truncated"); }
            }
            let mut remaining = folder.unpack_size(folder.main_output_stream);
            let encrypted = !has_crc && remaining != 0 && folder.encrypted();
            // All-defined only needs the folder's total. For a sparse mask
            // the sizes are already validated, so stop at the first match.
            let sparse = encrypted && matches!(defined, SevenZipCrcFlags::Mask(_));
            for i in 0..count - 1 {
                let size = read_sz_vint(data, pos).ok_or("substreams_info_size_truncated")?;
                remaining = remaining.checked_sub(size).ok_or("substreams_info_sizes_exceed_folder_unpack_size")?;
                if sparse && size != 0 && defined.contains(digest + i) { return Ok((digest, true)); }
            }
            // Each counted digest consumes a size byte or belongs to a
            // distinct folder, both bounded by the same header.
            digest += count;
            if sparse && remaining != 0 && defined.contains(digest - 1) { return Ok((digest, true)); }
            has_crc |= encrypted && !sparse;
        }
        Ok::<_, &'static str>((digest, has_crc))
    };
    let (crc_count, encrypted_data) = walk_sizes(pos, SevenZipCrcFlags::All)?;
    if sizes_present {
        nid = read_nid(pos)?;
    }
    let mut header_crc = None;
    let mut has_member_crc = false;
    if nid == SZ_CRC {
        let defined = parse_seven_zip_crc_flags(data, pos, crc_count)?;
        let defined_count = defined.defined_count(crc_count);
        if defined_count > data.len().saturating_sub(*pos) / 4 {
            return Err("substreams_info_crc_truncated");
        }
        has_member_crc = encrypted_data && defined_count != 0
            && (defined_count == crc_count || walk_sizes(&mut sizes_start, defined)?.1);
        if folders.len() == 1 && crc_count == 1 && defined_count == 1 {
            header_crc = Some(u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap()));
        }
        *pos += defined_count * 4;
        nid = read_nid(pos)?;
    }
    if nid != SZ_END { return Err("unsupported_substreams_info_nid"); }
    Ok((header_crc, has_member_crc))
}

enum SevenZipCrcFlags<'a> {
    All,
    Mask(&'a [u8]),
}

impl SevenZipCrcFlags<'_> {
    fn contains(&self, index: usize) -> bool {
        match self {
            Self::All => true,
            Self::Mask(bits) => bits[index / 8] & (0x80 >> (index % 8)) != 0,
        }
    }

    fn defined_count(&self, count: usize) -> usize {
        match self {
            Self::All => count,
            Self::Mask(bits) => {
                let mut defined = bits[..count / 8]
                    .iter()
                    .map(|byte| byte.count_ones() as usize)
                    .sum::<usize>();
                if count % 8 != 0 {
                    defined += (bits[count / 8] >> (8 - count % 8)).count_ones() as usize;
                }
                defined
            }
        }
    }
}

fn parse_seven_zip_crc_flags<'a>(
    data: &'a [u8],
    pos: &mut usize,
    count: usize,
) -> Result<SevenZipCrcFlags<'a>, &'static str> {
    // ReadBoolVector2 consumes AllAreDefined even with no explicit digests.
    let all_defined = *data.get(*pos).ok_or("7z boolean vector is truncated")?;
    *pos += 1;
    if all_defined != 0 {
        if count > data.len().saturating_sub(*pos) / 4 {
            return Err("7z CRC values are truncated");
        }
        return Ok(SevenZipCrcFlags::All);
    }
    let byte_count = count.div_ceil(8);
    if byte_count > data.len().saturating_sub(*pos) {
        return Err("7z boolean bitset is truncated");
    }
    let mask = &data[*pos..*pos + byte_count];
    *pos += byte_count;
    Ok(SevenZipCrcFlags::Mask(mask))
}

fn skip_seven_zip_crcs(
    data: &[u8],
    pos: &mut usize,
    count: usize,
    truncated: &'static str,
) -> Result<(), &'static str> {
    let defined = parse_seven_zip_crc_flags(data, pos, count)?.defined_count(count);
    if defined > data.len().saturating_sub(*pos) / 4 {
        return Err(truncated);
    }
    *pos += defined * 4;
    Ok(())
}

fn parse_seven_zip_files_info(data: &[u8], pos: &mut usize) -> Result<Option<(usize, u64)>, &'static str> {
    let num_files = read_sz_vint(data, pos).ok_or("7z FilesInfo file count is truncated")?;
    let mut external_names = None;
    while let Some((nid, property)) = read_seven_zip_property(data, pos)? {
        if nid == u64::from(SZ_NAME) {
            external_names = match property {
                [flag, index @ ..] if *flag != 0 && num_files != 0 => {
                    read_sz_vint(index, &mut 0)
                        .and_then(|index| usize::try_from(index).ok())
                        .map(|index| (index, num_files))
                }
                _ => None,
            };
        }
    }
    Ok(external_names)
}

fn skip_seven_zip_properties(data: &[u8], pos: &mut usize) -> Result<(), &'static str> {
    while read_seven_zip_property(data, pos)?.is_some() {}
    Ok(())
}

fn read_seven_zip_property<'a>(
    data: &'a [u8], pos: &mut usize,
) -> Result<Option<(u64, &'a [u8])>, &'static str> {
    let nid = read_sz_vint(data, pos).ok_or("7z property ID is truncated")?;
    if nid == u64::from(SZ_END) {
        return Ok(None);
    }
    Ok(Some((nid, read_seven_zip_property_data(data, pos)?)))
}

fn read_seven_zip_property_data<'a>(
    data: &'a [u8], pos: &mut usize,
) -> Result<&'a [u8], &'static str> {
    let size = read_sz_vint(data, pos).ok_or("7z property size is truncated")?;
    let size = usize::try_from(size).map_err(|_| "7z property size is too large")?;
    let end = pos.checked_add(size).ok_or("7z property range overflowed")?;
    let property = data.get(*pos..end).ok_or("7z property is truncated")?;
    *pos = end;
    Ok(property)
}

#[cfg(test)]
#[path = "../../../../tests/unit/formats/seven_zip/header/parse/seven_zip_streams_info_tests.rs"]
mod seven_zip_streams_info_tests;
