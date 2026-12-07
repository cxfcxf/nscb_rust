pub mod cnmt;
pub mod hfs0;
pub mod nacp;
pub mod nca;
pub mod ncz;
pub mod nsp;
pub mod pfs0;
pub mod ticket;
pub mod types;
pub mod xci;

use std::io::{Seek, SeekFrom};

/// Reject a PFS0/HFS0 header whose entry and string tables would run past the
/// end of the stream, before anything is allocated from those counts.
/// `offset` is where the header (magic) starts. Restores the stream position.
pub(crate) fn check_header_fits<R: Seek>(
    reader: &mut R,
    offset: u64,
    file_count: usize,
    entry_size: u64,
    string_table_size: usize,
) -> crate::error::Result<()> {
    let pos = reader.stream_position()?;
    let end = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(pos))?;
    let needed = 0x10 + file_count as u64 * entry_size + string_table_size as u64;
    if needed > end.saturating_sub(offset) {
        return Err(crate::error::NscbError::InvalidData(format!(
            "partition header at {offset:#x} claims {file_count} entries and a \
             {string_table_size}-byte string table, past the end of the data"
        )));
    }
    Ok(())
}
