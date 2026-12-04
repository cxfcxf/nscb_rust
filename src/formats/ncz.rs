//! NCZ/NSZ/XCZ compression format support.
//!
//! NCZ is a compressed NCA. An NSZ is a PFS0 of NCZ files.
//! An XCZ is an XCI with NCZ files in the secure partition.
//!
//! NCZ format:
//! - First 0x4000 bytes: original NCA header + section headers (unmodified)
//! - NCZSECTN magic + section table at 0x4000
//! - Then EITHER:
//!   - Block table (version, block_size, etc.) + compressed blocks  (block-based)
//!   - Raw zstd stream (starts with zstd magic 0xFD2FB528)          (stream-based)

use std::io::{Read, Seek, SeekFrom, Write};

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use byteorder::{ByteOrder, LittleEndian, ReadBytesExt, WriteBytesExt};
use indicatif::ProgressBar;

use crate::error::{NscbError, Result};

/// Magic bytes at the start of the NCZ section table.
pub const NCZ_MAGIC: &[u8; 8] = b"NCZSECTN";

/// Magic bytes at the start of a block-based NCZ block table.
pub const NCZBLOCK_MAGIC: &[u8; 8] = b"NCZBLOCK";

pub(crate) const NCZ_HEADER_LEN: usize = 0x4000;
const SECTION_HEADER_LEN: usize = 16;
const SECTION_RECORD_LEN: u64 = 64;
const SECTION_SIZE_OFFSET: u64 = 8;
const BLOCK_HEADER_LEN: usize = 24;
pub(crate) const BLOCK_SIZE_RECORD_LEN: u64 = 4;

/// Zstd frame magic (little-endian).
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

pub(crate) struct NczLayout {
    pub first_section_size: u64,
    pub payload: NczPayload,
}

pub(crate) enum NczPayload {
    Stream {
        data_start: u64,
        compressed_size: u64,
    },
    Blocks(NczBlockLayout),
}

pub(crate) struct NczBlockLayout {
    pub table_start: u64,
    pub data_start: u64,
    pub entry_end: u64,
    pub block_size: u64,
}

impl NczBlockLayout {
    pub(crate) fn compressed_size_at<R: Read + Seek>(
        &self,
        reader: &mut R,
        table_pos: u64,
    ) -> Option<u64> {
        Some(u64::from(u32::from_le_bytes(read_at(
            reader,
            table_pos,
            self.data_start,
        )?)))
    }
}

impl NczLayout {
    /// Read the layout within one entry without allocating from on-disk counts.
    pub(crate) fn read<R: Read + Seek>(
        reader: &mut R,
        entry_start: u64,
        entry_size: u64,
    ) -> Option<Self> {
        let entry_end = entry_start.checked_add(entry_size)?;
        let sections = entry_start.checked_add(NCZ_HEADER_LEN as u64)?;
        let section_table = sections.checked_add(SECTION_HEADER_LEN as u64)?;
        let header = read_at::<SECTION_HEADER_LEN, _>(reader, sections, entry_end)?;
        if &header[..8] != NCZ_MAGIC {
            return None;
        }
        let section_count = u64::from_le_bytes(header[8..].try_into().ok()?);
        let after_sections =
            section_table.checked_add(section_count.checked_mul(SECTION_RECORD_LEN)?)?;
        let magic = read_at::<{ ZSTD_MAGIC.len() }, _>(reader, after_sections, entry_end)?;
        let first_section_size = if section_count == 0 {
            0
        } else {
            u64::from_le_bytes(read_at(
                reader,
                section_table.checked_add(SECTION_SIZE_OFFSET)?,
                entry_end,
            )?)
        };

        let payload = if magic == ZSTD_MAGIC {
            NczPayload::Stream {
                data_start: after_sections,
                compressed_size: entry_end.checked_sub(after_sections)?,
            }
        } else {
            let header = read_at::<BLOCK_HEADER_LEN, _>(reader, after_sections, entry_end)?;
            if &header[..8] != NCZBLOCK_MAGIC {
                return None;
            }
            let header = NczBlockTable::from_header(header);
            let block_size = 1u64.checked_shl(u32::from(header.block_size_exponent))?;
            let block_count = u64::from(header.block_count);
            let table_start = after_sections.checked_add(BLOCK_HEADER_LEN as u64)?;
            let data_start =
                table_start.checked_add(block_count.checked_mul(BLOCK_SIZE_RECORD_LEN)?)?;
            let mut remaining = entry_end.checked_sub(data_start)?;
            reader.seek(SeekFrom::Start(table_start)).ok()?;
            for _ in 0..block_count {
                remaining =
                    remaining.checked_sub(u64::from(reader.read_u32::<LittleEndian>().ok()?))?;
            }
            if remaining != 0 {
                return None;
            }
            // Confirm that even unread blocks fit within the physical input.
            read_at::<1, _>(reader, entry_end.checked_sub(1)?, entry_end)?;
            NczPayload::Blocks(NczBlockLayout {
                table_start,
                data_start,
                entry_end,
                block_size,
            })
        };
        Some(Self {
            first_section_size,
            payload,
        })
    }
}

fn read_at<const N: usize, R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    end: u64,
) -> Option<[u8; N]> {
    if offset.checked_add(N as u64)? > end {
        return None;
    }
    reader.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

/// NCZ section entry — describes one encrypted section of the NCA.
#[derive(Debug, Clone)]
pub struct NczSection {
    pub offset: u64,
    pub size: u64,
    pub crypto_type: u64,
    pub _padding: u64,
    pub crypto_key: [u8; 16],
    pub crypto_counter: [u8; 16],
}

impl NczSection {
    pub fn has_valid_range(&self) -> bool {
        self.size > 0 && self.offset >= NCZ_HEADER_LEN as u64
    }
}

/// NCZ block table — maps compressed blocks to decompressed data.
#[derive(Debug, Clone)]
pub struct NczBlockTable {
    pub version: u8,
    pub block_type: u8,
    pub _unused: u8,
    pub block_size_exponent: u8,
    pub block_count: u32,
    pub decompressed_size: u64,
    /// Compressed sizes for each block.
    pub block_sizes: Vec<u32>,
}

impl NczBlockTable {
    fn from_header(header: [u8; BLOCK_HEADER_LEN]) -> Self {
        Self {
            version: header[8],
            block_type: header[9],
            _unused: header[10],
            block_size_exponent: header[11],
            block_count: LittleEndian::read_u32(&header[12..16]),
            decompressed_size: LittleEndian::read_u64(&header[16..24]),
            block_sizes: Vec::new(),
        }
    }
}

/// Parse NCZ metadata from a reader.
pub struct NczReader {
    /// Sections describing the encrypted layout.
    pub sections: Vec<NczSection>,
    /// Block table for block-based decompression (None for stream-based).
    pub block_table: Option<NczBlockTable>,
    /// Whether this is a stream-based NCZ (raw zstd after sections).
    pub is_stream: bool,
    /// Offset where the compressed data starts (after header + sections + optional block table).
    pub data_start: u64,
    /// The original NCA header bytes (first 0x4000 bytes).
    pub nca_header: Vec<u8>,
}

impl NczReader {
    /// Parse NCZ from a reader at current position.
    pub fn parse<R: Read + Seek>(reader: &mut R) -> Result<Self> {
        let pos = reader.stream_position()?;
        Self::parse_at(reader, pos)
    }

    /// Parse NCZ from a reader at a specific offset.
    pub fn parse_at<R: Read + Seek>(reader: &mut R, offset: u64) -> Result<Self> {
        reader.seek(SeekFrom::Start(offset))?;

        // Read original NCA header (0x4000 bytes)
        let mut nca_header = vec![0u8; NCZ_HEADER_LEN];
        reader.read_exact(&mut nca_header)?;

        // Check for section magic
        let mut magic = [0u8; 8];
        reader.read_exact(&mut magic)?;

        if &magic != NCZ_MAGIC {
            return Err(NscbError::InvalidMagic {
                expected: "NCZSECTN".into(),
                got: String::from_utf8_lossy(&magic).into(),
            });
        }

        let section_count = reader.read_u64::<LittleEndian>()? as usize;

        // Parse sections (64 bytes each)
        let mut sections = Vec::with_capacity(section_count);
        for _ in 0..section_count {
            let sec_offset = reader.read_u64::<LittleEndian>()?;
            let size = reader.read_u64::<LittleEndian>()?;
            let crypto_type = reader.read_u64::<LittleEndian>()?;
            let padding = reader.read_u64::<LittleEndian>()?;

            let mut crypto_key = [0u8; 16];
            reader.read_exact(&mut crypto_key)?;

            let mut crypto_counter = [0u8; 16];
            reader.read_exact(&mut crypto_counter)?;

            sections.push(NczSection {
                offset: sec_offset,
                size,
                crypto_type,
                _padding: padding,
                crypto_key,
                crypto_counter,
            });
        }

        // Check what follows: block table or raw zstd stream?
        let after_sections = reader.stream_position()?;
        let mut peek = [0u8; ZSTD_MAGIC.len()];
        reader.read_exact(&mut peek)?;

        if peek == ZSTD_MAGIC {
            // Stream-based NCZ: raw zstd data follows sections
            Ok(Self {
                sections,
                block_table: None,
                is_stream: true,
                data_start: after_sections,
                nca_header,
            })
        } else {
            // Block-based NCZ: parse block table
            // Seek back and read block table header
            reader.seek(SeekFrom::Start(after_sections))?;
            let block_table = Self::parse_block_table(reader)?;
            let data_start = reader.stream_position()?;

            Ok(Self {
                sections,
                block_table: Some(block_table),
                is_stream: false,
                data_start,
                nca_header,
            })
        }
    }

    fn parse_block_table<R: Read + Seek>(reader: &mut R) -> Result<NczBlockTable> {
        let mut header = [0; BLOCK_HEADER_LEN];
        reader.read_exact(&mut header)?;
        if &header[..8] != NCZBLOCK_MAGIC {
            return Err(NscbError::InvalidMagic {
                expected: "NCZBLOCK".into(),
                got: String::from_utf8_lossy(&header[..8]).into_owned(),
            });
        }

        let mut table = NczBlockTable::from_header(header);
        table.block_sizes.reserve(table.block_count as usize);
        for _ in 0..table.block_count {
            let bs = reader.read_u32::<LittleEndian>()?;
            table.block_sizes.push(bs);
        }

        Ok(table)
    }

    /// Block size in bytes.
    pub fn block_size(&self) -> usize {
        match &self.block_table {
            Some(bt) => 1 << bt.block_size_exponent,
            None => 1 << 15, // 32KB default
        }
    }
}

/// Decompress an NCZ file to NCA.
/// `offset` is where the NCZ data starts in the reader.
pub fn decompress_ncz<R: Read + Seek, W: Read + Write + Seek>(
    reader: &mut R,
    writer: &mut W,
    total_nca_size: u64,
    offset: u64,
    compressed_size: u64,
) -> Result<()> {
    let ncz = NczReader::parse_at(reader, offset)?;

    // Write the original NCA header
    writer.write_all(&ncz.nca_header)?;

    // Seek to compressed data
    reader.seek(SeekFrom::Start(ncz.data_start))?;
    let stream_size = compressed_size.saturating_sub(ncz.data_start.saturating_sub(offset));
    let mut limited = reader.take(stream_size);

    let mut written = ncz.nca_header.len() as u64;
    let target = total_nca_size;

    if ncz.is_stream {
        // Stream-based: decompress a single zstd stream
        decompress_stream(&mut limited, writer, &mut written, target)?;
    } else if let Some(block_table) = &ncz.block_table {
        // Block-based: decompress individual blocks
        let block_size = 1usize << block_table.block_size_exponent;
        decompress_blocks(
            &mut limited,
            writer,
            block_table,
            block_size,
            &mut written,
            target,
        )?;
    } else {
        return Err(NscbError::InvalidData(
            "NCZ has neither block table nor zstd stream".into(),
        ));
    }

    // Pad to target size if needed
    if written < target {
        crate::util::io::write_padding(writer, target - written)?;
    }

    // Match NSC_BUILDER: NCZ payload is then transformed in-place per section.
    // cryptoType 1: plaintext (no-op), cryptoType 3: AES-CTR transform.
    reencrypt_sections_in_place(writer, &ncz.sections)?;

    Ok(())
}

fn reencrypt_sections_in_place<W: Read + Write + Seek>(
    writer: &mut W,
    sections: &[NczSection],
) -> Result<()> {
    let mut buf = vec![0u8; 0x10000];
    for s in sections {
        // Match python behavior:
        // - 0 and 1 mean no post-transform for this section
        // - 3/4 mean AES-CTR transform
        if s.crypto_type == 0 || s.crypto_type == 1 {
            continue;
        }
        if s.crypto_type != 3 && s.crypto_type != 4 {
            return Err(NscbError::InvalidData(format!(
                "Unsupported NCZ section crypto type {}",
                s.crypto_type
            )));
        }

        let cipher = Aes128::new_from_slice(&s.crypto_key)
            .map_err(|e| NscbError::Crypto(format!("AES key init: {e}")))?;
        let mut pos = s.offset;
        let end = s.offset.saturating_add(s.size);
        while pos < end {
            let chunk_sz = (end - pos).min(buf.len() as u64) as usize;
            writer.seek(SeekFrom::Start(pos))?;
            writer.read_exact(&mut buf[..chunk_sz])?;
            aes_ctr_transform_in_place(&cipher, &s.crypto_counter[..8], pos, &mut buf[..chunk_sz]);
            writer.seek(SeekFrom::Start(pos))?;
            writer.write_all(&buf[..chunk_sz])?;
            pos += chunk_sz as u64;
        }
    }
    Ok(())
}

fn aes_ctr_transform_in_place(cipher: &Aes128, nonce8: &[u8], file_offset: u64, data: &mut [u8]) {
    let mut cached_block_index = u64::MAX;
    let mut cached_keystream = [0u8; 16];
    for (i, byte) in data.iter_mut().enumerate() {
        let abs = file_offset + i as u64;
        let block_index = abs / 16;
        let byte_in_block = (abs % 16) as usize;
        if block_index != cached_block_index {
            let mut ctr = [0u8; 16];
            ctr[..8].copy_from_slice(nonce8);
            ctr[8..].copy_from_slice(&block_index.to_be_bytes());
            let mut blk = aes::Block::from(ctr);
            cipher.encrypt_block(&mut blk);
            cached_keystream.copy_from_slice(&blk);
            cached_block_index = block_index;
        }
        *byte ^= cached_keystream[byte_in_block];
    }
}

/// Decompress a stream-based NCZ (single zstd stream).
fn decompress_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    written: &mut u64,
    target: u64,
) -> Result<()> {
    let mut decoder = zstd::Decoder::new(reader)
        .map_err(|e| NscbError::Crypto(format!("zstd decoder init error: {e}")))?;

    let mut buf = vec![0u8; 1024 * 1024]; // 1MB read buffer
    loop {
        if *written >= target {
            break;
        }

        let to_read = buf.len().min((target - *written) as usize);
        let n = decoder
            .read(&mut buf[..to_read])
            .map_err(|e| NscbError::Crypto(format!("zstd decompress error: {e}")))?;

        if n == 0 {
            break;
        }

        writer.write_all(&buf[..n])?;
        *written += n as u64;
    }

    Ok(())
}

/// Decompress block-based NCZ.
fn decompress_blocks<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    block_table: &NczBlockTable,
    block_size: usize,
    written: &mut u64,
    target: u64,
) -> Result<()> {
    for &compressed_size in &block_table.block_sizes {
        if *written >= target {
            break;
        }

        let mut compressed = vec![0u8; compressed_size as usize];
        reader.read_exact(&mut compressed)?;

        // Check if block is stored uncompressed (compressed_size == block_size)
        let decompressed = if compressed_size as usize == block_size {
            compressed
        } else {
            zstd::decode_all(&compressed[..])
                .map_err(|e| NscbError::Crypto(format!("zstd decompress error: {e}")))?
        };

        let to_write = decompressed.len().min((target - *written) as usize);
        writer.write_all(&decompressed[..to_write])?;
        *written += to_write as u64;
    }

    Ok(())
}

/// Compress an NCA to NCZ format (block-based).
pub fn compress_nca<R: Read + Seek, W: Write + Seek>(
    reader: &mut R,
    writer: &mut W,
    nca_size: u64,
    sections: &[NczSection],
    compression_level: i32,
    pb: Option<&ProgressBar>,
) -> Result<()> {
    let nca_base = reader.stream_position()?;

    // Copy original NCA header (0x4000 bytes)
    let mut nca_header = vec![0u8; 0x4000];
    reader.read_exact(&mut nca_header)?;
    writer.write_all(&nca_header)?;

    // Write section magic + section table, then a solid zstd stream.
    writer.write_all(NCZ_MAGIC)?;
    let mut out_sections: Vec<NczSection> = sections
        .iter()
        .filter(|s| s.has_valid_range())
        .cloned()
        .collect();
    if out_sections.is_empty() {
        let data_to_compress = nca_size.saturating_sub(0x4000);
        if data_to_compress > 0 {
            out_sections.push(NczSection {
                offset: 0x4000,
                size: data_to_compress,
                crypto_type: 1,
                _padding: 0,
                crypto_key: [0u8; 16],
                crypto_counter: [0u8; 16],
            });
        }
    } else {
        out_sections.sort_by_key(|s| s.offset);
    }

    writer.write_u64::<LittleEndian>(out_sections.len() as u64)?;
    for s in &out_sections {
        writer.write_u64::<LittleEndian>(s.offset)?;
        writer.write_u64::<LittleEndian>(s.size)?;
        writer.write_u64::<LittleEndian>(s.crypto_type)?;
        writer.write_u64::<LittleEndian>(0)?;
        writer.write_all(&s.crypto_key)?;
        writer.write_all(&s.crypto_counter)?;
    }

    if nca_size > 0x4000 {
        let mut enc = zstd::stream::write::Encoder::new(writer, compression_level)
            .map_err(|e| NscbError::Crypto(format!("zstd encoder init error: {e}")))?;
        let mut pos = 0x4000u64;
        for s in &out_sections {
            if s.offset > pos {
                stream_range(reader, &mut enc, nca_base, pos, s.offset - pos, None, pb)?;
            }
            stream_range(reader, &mut enc, nca_base, s.offset, s.size, Some(s), pb)?;
            pos = s.offset.saturating_add(s.size);
        }
        if pos < nca_size {
            stream_range(reader, &mut enc, nca_base, pos, nca_size - pos, None, pb)?;
        }
        enc.finish()
            .map_err(|e| NscbError::Crypto(format!("zstd stream finalize error: {e}")))?;
    }

    Ok(())
}

fn stream_range<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    nca_base: u64,
    rel_offset: u64,
    size: u64,
    section: Option<&NczSection>,
    pb: Option<&ProgressBar>,
) -> Result<()> {
    if size == 0 {
        return Ok(());
    }
    reader.seek(SeekFrom::Start(nca_base + rel_offset))?;
    let mut remaining = size;
    let mut abs = rel_offset;
    let mut buf = vec![0u8; 1024 * 1024];
    while remaining > 0 {
        let take = remaining.min(buf.len() as u64) as usize;
        reader.read_exact(&mut buf[..take])?;
        if let Some(s) = section {
            if s.crypto_type == 3 || s.crypto_type == 4 {
                let cipher = Aes128::new_from_slice(&s.crypto_key)
                    .map_err(|e| NscbError::Crypto(format!("AES key init: {e}")))?;
                aes_ctr_transform_in_place(&cipher, &s.crypto_counter[..8], abs, &mut buf[..take]);
            }
        }
        writer.write_all(&buf[..take])?;
        if let Some(pb) = pb {
            pb.inc(take as u64);
        }
        remaining -= take as u64;
        abs += take as u64;
    }
    Ok(())
}
