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
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use indicatif::ProgressBar;

use crate::error::{NscbError, Result};

/// Magic bytes at the start of the NCZ section table.
pub const NCZ_MAGIC: &[u8; 8] = b"NCZSECTN";

/// Magic bytes at the start of a block-based NCZ block table.
pub const NCZBLOCK_MAGIC: &[u8; 8] = b"NCZBLOCK";

/// Zstd frame magic (little-endian).
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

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
        self.size > 0 && self.offset >= 0x4000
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
        let mut nca_header = vec![0u8; 0x4000];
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
        let mut peek = [0u8; 4];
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
        let mut magic = [0u8; 8];
        reader.read_exact(&mut magic)?;
        if &magic != NCZBLOCK_MAGIC {
            return Err(NscbError::InvalidMagic {
                expected: "NCZBLOCK".into(),
                got: String::from_utf8_lossy(&magic).into_owned(),
            });
        }

        let version = reader.read_u8()?;
        let block_type = reader.read_u8()?;
        let unused = reader.read_u8()?;
        let block_size_exponent = reader.read_u8()?;
        let block_count = reader.read_u32::<LittleEndian>()?;
        let decompressed_size = reader.read_u64::<LittleEndian>()?;

        let mut block_sizes = Vec::with_capacity(block_count as usize);
        for _ in 0..block_count {
            let bs = reader.read_u32::<LittleEndian>()?;
            block_sizes.push(bs);
        }

        Ok(NczBlockTable {
            version,
            block_type,
            _unused: unused,
            block_size_exponent,
            block_count,
            decompressed_size,
            block_sizes,
        })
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

/// Whether a block is stored uncompressed: its stored size equals the size it
/// decompresses to. That is the block size, or the remainder for a short
/// final block (nsz stores any block raw when zstd does not make it smaller).
pub(crate) fn block_is_stored_raw(
    compressed_size: u64,
    index: u64,
    block_size: u64,
    decompressed_size: u64,
) -> bool {
    let expected = decompressed_size
        .saturating_sub(index.saturating_mul(block_size))
        .min(block_size);
    compressed_size == block_size || compressed_size == expected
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
    for (index, &compressed_size) in block_table.block_sizes.iter().enumerate() {
        if *written >= target {
            break;
        }

        let mut compressed = vec![0u8; compressed_size as usize];
        reader.read_exact(&mut compressed)?;

        let raw = block_is_stored_raw(
            compressed_size as u64,
            index as u64,
            block_size as u64,
            block_table.decompressed_size,
        );
        let decompressed = if raw {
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
    block_size_exponent: Option<u8>,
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

    if nca_size <= 0x4000 {
        return Ok(());
    }

    // Feed the payload (decrypted sections, raw gaps) to `out` in order.
    let feed = |reader: &mut R, out: &mut dyn Write| -> Result<()> {
        let mut pos = 0x4000u64;
        for s in &out_sections {
            if s.offset > pos {
                stream_range(reader, out, nca_base, pos, s.offset - pos, None, pb)?;
            }
            stream_range(reader, out, nca_base, s.offset, s.size, Some(s), pb)?;
            pos = s.offset.saturating_add(s.size);
        }
        if pos < nca_size {
            stream_range(reader, out, nca_base, pos, nca_size - pos, None, pb)?;
        }
        Ok(())
    };

    if let Some(exponent) = block_size_exponent {
        let payload_size = nca_size - 0x4000;
        let mut blocks = BlockWriter::begin(writer, payload_size, exponent, compression_level)?;
        feed(reader, &mut blocks)?;
        blocks.finish()?;
    } else {
        let mut enc = zstd::stream::write::Encoder::new(writer, compression_level)
            .map_err(|e| NscbError::Crypto(format!("zstd encoder init error: {e}")))?;
        feed(reader, &mut enc)?;
        enc.finish()
            .map_err(|e| NscbError::Crypto(format!("zstd stream finalize error: {e}")))?;
    }

    Ok(())
}

/// Writes the block-compressed NCZ payload: an NCZBLOCK header, a table of
/// compressed block sizes, then the blocks. Each block is compressed on its
/// own, a batch at a time in parallel, and stored raw when zstd does not make
/// it smaller (the format used by nsz `--block`).
struct BlockWriter<'a, W: Write + Seek> {
    out: &'a mut W,
    level: i32,
    block_size: usize,
    batch: usize,
    table_pos: u64,
    current: Vec<u8>,
    pending: Vec<Vec<u8>>,
    sizes: Vec<u32>,
}

impl<'a, W: Write + Seek> BlockWriter<'a, W> {
    fn begin(out: &'a mut W, payload_size: u64, exponent: u8, level: i32) -> Result<Self> {
        if !(14..=32).contains(&exponent) {
            return Err(NscbError::InvalidData(format!(
                "block size exponent {exponent} out of range (14-32)"
            )));
        }
        let block_size = 1u64 << exponent;
        let block_count = u32::try_from(payload_size.div_ceil(block_size))
            .map_err(|_| NscbError::InvalidData("too many NCZ blocks".into()))?;

        out.write_all(NCZBLOCK_MAGIC)?;
        out.write_all(&[2, 1, 0, exponent])?; // version, type, unused, exponent
        out.write_u32::<LittleEndian>(block_count)?;
        out.write_u64::<LittleEndian>(payload_size)?;
        let table_pos = out.stream_position()?;
        out.write_all(&vec![0u8; block_count as usize * 4])?;

        let batch = std::thread::available_parallelism().map_or(4, |n| n.get());
        Ok(Self {
            out,
            level,
            block_size: block_size as usize,
            batch,
            table_pos,
            current: Vec::with_capacity(block_size as usize),
            pending: Vec::new(),
            sizes: Vec::with_capacity(block_count as usize),
        })
    }

    fn flush_pending(&mut self) -> std::io::Result<()> {
        let level = self.level;
        let compressed: Vec<std::io::Result<Vec<u8>>> = std::thread::scope(|scope| {
            let handles: Vec<_> = self
                .pending
                .iter()
                .map(|block| scope.spawn(move || zstd::bulk::compress(block, level)))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("zstd block worker panicked"))
                .collect()
        });
        for (raw, packed) in self.pending.drain(..).zip(compressed) {
            let packed = packed?;
            let stored = if packed.len() < raw.len() { &packed } else { &raw };
            self.out.write_all(stored)?;
            self.sizes.push(stored.len() as u32);
        }
        Ok(())
    }

    fn finish(mut self) -> Result<()> {
        if !self.current.is_empty() {
            let last = std::mem::take(&mut self.current);
            self.pending.push(last);
        }
        self.flush_pending()?;
        let end = self.out.stream_position()?;
        self.out.seek(SeekFrom::Start(self.table_pos))?;
        for size in &self.sizes {
            self.out.write_u32::<LittleEndian>(*size)?;
        }
        self.out.seek(SeekFrom::Start(end))?;
        Ok(())
    }
}

impl<W: Write + Seek> Write for BlockWriter<'_, W> {
    fn write(&mut self, mut data: &[u8]) -> std::io::Result<usize> {
        let total = data.len();
        while !data.is_empty() {
            let take = (self.block_size - self.current.len()).min(data.len());
            self.current.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.current.len() == self.block_size {
                let next = Vec::with_capacity(self.block_size);
                let full = std::mem::replace(&mut self.current, next);
                self.pending.push(full);
                if self.pending.len() >= self.batch {
                    self.flush_pending()?;
                }
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn stream_range<R: Read + Seek, W: Write + ?Sized>(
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

#[cfg(test)]
mod block_writer_tests {
    use super::*;
    use std::io::Cursor;

    fn noise(len: usize, mut seed: u32) -> Vec<u8> {
        (0..len)
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (seed >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn block_ncz_round_trips_including_short_raw_final_block() {
        let mut nca = noise(0x4000, 1); // header, copied as-is
        nca.extend(vec![0u8; 1 << 14]); // compressible block
        nca.extend(noise(1 << 14, 2)); // incompressible: stored raw
        nca.extend(noise(5000, 3)); // short final block: stored raw
        let nca_size = nca.len() as u64;

        let mut ncz = Cursor::new(Vec::new());
        compress_nca(&mut Cursor::new(&nca), &mut ncz, nca_size, &[], 3, Some(14), None).unwrap();
        let ncz = ncz.into_inner();

        let parsed = NczReader::parse_at(&mut Cursor::new(&ncz), 0).unwrap();
        let table = parsed.block_table.as_ref().expect("block table");
        assert_eq!(table.block_size_exponent, 14);
        assert_eq!(table.decompressed_size, nca_size - 0x4000);
        assert!(table.block_sizes[0] < 1 << 14);
        assert_eq!(&table.block_sizes[1..], &[1 << 14, 5000]);

        let mut out = Cursor::new(Vec::new());
        decompress_ncz(&mut Cursor::new(&ncz), &mut out, nca_size, 0, ncz.len() as u64).unwrap();
        assert_eq!(out.into_inner(), nca);
    }
}
