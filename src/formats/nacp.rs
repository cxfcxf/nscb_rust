use crate::error::{NscbError, Result};

const ENTRY_SIZE: usize = 0x300;
/// Size of the classic uncompressed title area (16 entries).
const TITLE_AREA_SIZE: usize = 0x3000;
/// Largest expanded table accepted (32 language entries).
const MAX_EXPANDED_TABLE: usize = 32 * ENTRY_SIZE;

/// Expand a compressed NACP title table.
///
/// Newer SDKs can store the title area as a little-endian `u16` length followed
/// by raw-deflate data that expands to a table of 0x300-byte entries (title +
/// publisher), with room for up to 32 languages instead of the classic 16.
/// `area` starts where the title table would start. Returns `None` when the
/// area is not a compressed table.
pub fn decompress_title_table(area: &[u8]) -> Option<Vec<u8>> {
    let len = u16::from_le_bytes(area.get(..2)?.try_into().ok()?) as usize;
    if len == 0 || len > TITLE_AREA_SIZE - 2 {
        return None;
    }
    let packed = area.get(2..2 + len)?;
    let table =
        miniz_oxide::inflate::decompress_to_vec_with_limit(packed, MAX_EXPANDED_TABLE).ok()?;
    if table.is_empty() || table.len() % ENTRY_SIZE != 0 {
        return None;
    }
    Some(table)
}

/// Parse a display title from NACP bytes.
///
/// NACP stores 16 language entries, each 0x300 bytes:
/// - title: 0x200 bytes
/// - publisher: 0x100 bytes
///
/// Prefer the first entry with both title and publisher, matching Python's
/// CONTROL title selection more closely. Fall back to the first plausible
/// title when publisher metadata is sparse.
pub fn parse_title(data: &[u8]) -> Result<String> {
    if let Some(table) = decompress_title_table(data) {
        if let Some(title) = pick_title(&table, table.len() / ENTRY_SIZE) {
            return Ok(title);
        }
    }

    if data.len() < ENTRY_SIZE {
        return Err(NscbError::InvalidData("NACP too short".to_string()));
    }

    pick_title(data, 16)
        .ok_or_else(|| NscbError::InvalidData("No non-empty title in NACP".to_string()))
}

fn pick_title(data: &[u8], entries: usize) -> Option<String> {
    const TITLE_SIZE: usize = 0x200;
    const PUBLISHER_SIZE: usize = 0x100;

    let mut first_title_only: Option<String> = None;
    for i in 0..entries {
        let start = i * ENTRY_SIZE;
        if start + TITLE_SIZE + PUBLISHER_SIZE > data.len() {
            break;
        }
        let title = parse_field(&data[start..start + TITLE_SIZE]);
        let publisher = parse_field(&data[start + TITLE_SIZE..start + TITLE_SIZE + PUBLISHER_SIZE]);
        if is_plausible_title(&title) {
            if first_title_only.is_none() {
                first_title_only = Some(title.clone());
            }
            if is_plausible_publisher(&publisher) {
                return Some(title);
            }
        }
    }

    first_title_only
}

fn parse_field(raw: &[u8]) -> String {
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).trim().to_string()
}

/// Parse title from a NACP-style language block at a known base offset.
pub fn parse_title_block_at(data: &[u8], base_offset: usize) -> Option<String> {
    if let Some(table) = data.get(base_offset..).and_then(decompress_title_table) {
        // A table that inflates cleanly is already strong evidence, so one
        // valid entry is enough (single-language titles exist).
        if let Some(title) = title_from_block(&table, 0, table.len() / ENTRY_SIZE, 1) {
            return Some(title);
        }
    }
    title_from_block(data, base_offset, 15, 2)
}

fn title_from_block(
    data: &[u8],
    base_offset: usize,
    entries: usize,
    min_valid: usize,
) -> Option<String> {
    const TITLE_SIZE: usize = 0x200;
    const PUBLISHER_SIZE: usize = 0x100;

    let mut first_valid: Option<String> = None;
    let mut valid_count = 0usize;
    for i in 0..entries {
        let start = base_offset + i * ENTRY_SIZE;
        if start + TITLE_SIZE + PUBLISHER_SIZE > data.len() {
            break;
        }
        let title_raw = &data[start..start + TITLE_SIZE];
        let pub_raw = &data[start + TITLE_SIZE..start + TITLE_SIZE + PUBLISHER_SIZE];

        let t_end = title_raw
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(title_raw.len());
        let p_end = pub_raw
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(pub_raw.len());
        let title = String::from_utf8_lossy(&title_raw[..t_end])
            .trim()
            .to_string();
        let publisher = String::from_utf8_lossy(&pub_raw[..p_end])
            .trim()
            .to_string();
        if is_plausible_title(&title) && is_plausible_publisher(&publisher) {
            valid_count += 1;
            if first_valid.is_none() {
                first_valid = Some(title);
            }
        }
    }
    if valid_count >= min_valid {
        first_valid
    } else {
        None
    }
}

fn is_plausible_title(s: &str) -> bool {
    if s.len() < 3 || s.len() > 200 {
        return false;
    }
    if s.contains('\u{FFFD}') {
        return false;
    }
    if !s.chars().any(|c| c.is_alphabetic()) {
        return false;
    }
    if s.chars().any(|c| c.is_control()) {
        return false;
    }
    true
}

fn is_plausible_publisher(s: &str) -> bool {
    if s.len() < 2 || s.len() > 200 {
        return false;
    }
    if s.contains('\u{FFFD}') {
        return false;
    }
    if !s.chars().any(|c| c.is_alphabetic()) {
        return false;
    }
    if s.chars().any(|c| c.is_control()) {
        return false;
    }
    true
}

/// Heuristic scanner similar to squirrel's CONTROL title probing.
pub fn parse_title_heuristic_scan(data: &[u8]) -> Option<String> {
    for &off in &[0x14200usize, 0x14400usize] {
        if let Some(t) = parse_title_block_at(data, off) {
            return Some(t);
        }
    }

    let mut off = 0x14000usize;
    while off <= 0x18600usize {
        if let Some(t) = parse_title_block_at(data, off) {
            return Some(t);
        }
        off += 0x100;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{decompress_title_table, parse_title, parse_title_block_at};

    /// Build a NACP-sized buffer whose title area holds a compressed table
    /// (`u16` length + raw deflate) with the given entries set.
    fn compressed_nacp(entries: &[(usize, &str, &str)]) -> Vec<u8> {
        let mut table = vec![0u8; 32 * 0x300];
        for &(idx, title, publisher) in entries {
            let base = idx * 0x300;
            table[base..base + title.len()].copy_from_slice(title.as_bytes());
            table[base + 0x200..base + 0x200 + publisher.len()]
                .copy_from_slice(publisher.as_bytes());
        }
        let packed = miniz_oxide::deflate::compress_to_vec(&table, 6);
        let mut nacp = vec![0u8; 0x4000];
        nacp[..2].copy_from_slice(&(packed.len() as u16).to_le_bytes());
        nacp[2..2 + packed.len()].copy_from_slice(&packed);
        nacp
    }

    #[test]
    fn parse_title_reads_compressed_table() {
        let nacp = compressed_nacp(&[
            (0, "Mouthwashing", "Critical Reflex"),
            (16, "Mouthwashing", "Critical Reflex"),
        ]);
        assert_eq!(parse_title(&nacp).unwrap(), "Mouthwashing");
    }

    #[test]
    fn title_block_scan_reads_single_language_compressed_table() {
        let mut section = vec![0u8; 0x14200];
        section.extend_from_slice(&compressed_nacp(&[(2, "Solo Title", "Some Studio")]));
        assert_eq!(
            parse_title_block_at(&section, 0x14200).as_deref(),
            Some("Solo Title")
        );
    }

    #[test]
    fn plain_title_area_is_not_treated_as_compressed() {
        let mut nacp = vec![0u8; 0x4000];
        nacp[..17].copy_from_slice(b"Octopath Traveler");
        assert!(decompress_title_table(&nacp).is_none());
        assert_eq!(parse_title(&nacp).unwrap(), "Octopath Traveler");
    }

    #[test]
    fn parse_title_prefers_entry_with_publisher() {
        let mut data = vec![0u8; 0x300 * 16];
        data[0..17].copy_from_slice(b"Octopath Traveler");

        let second = 0x300;
        data[second..second + 17].copy_from_slice(b"OCTOPATH TRAVELER");
        data[second + 0x200..second + 0x200 + 15].copy_from_slice(b"SQUARE ENIX LTD");

        let title = parse_title(&data).expect("title parses");
        assert_eq!(title, "OCTOPATH TRAVELER");
    }

    #[test]
    fn parse_title_falls_back_to_first_plausible_title() {
        let mut data = vec![0u8; 0x300 * 16];
        data[0..17].copy_from_slice(b"Octopath Traveler");

        let title = parse_title(&data).expect("title parses");
        assert_eq!(title, "Octopath Traveler");
    }
}
