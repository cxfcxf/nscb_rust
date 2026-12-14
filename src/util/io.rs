use std::io::{Read, Seek, SeekFrom, Write};

use indicatif::ProgressBar;

const CHUNK_SIZE: usize = 1024 * 1024; // 1MB

/// Copy `size` bytes from src to dst with progress reporting.
pub fn copy_with_progress<R: Read, W: Write>(
    src: &mut R,
    dst: &mut W,
    size: u64,
    pb: Option<&ProgressBar>,
) -> std::io::Result<u64> {
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut remaining = size;
    let mut total = 0u64;

    while remaining > 0 {
        let to_read = buf.len().min(remaining as usize);
        let n = src.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!(
                    "source ended early: {} bytes remaining out of {}",
                    remaining, size
                ),
            ));
        }
        dst.write_all(&buf[..n])?;
        remaining -= n as u64;
        total += n as u64;
        if let Some(pb) = pb {
            pb.inc(n as u64);
        }
    }
    Ok(total)
}

/// Copy `size` bytes from a specific offset in src.
pub fn copy_section<R: Read + Seek, W: Write>(
    src: &mut R,
    dst: &mut W,
    offset: u64,
    size: u64,
    pb: Option<&ProgressBar>,
) -> std::io::Result<u64> {
    src.seek(SeekFrom::Start(offset))?;
    copy_with_progress(src, dst, size, pb)
}

/// Copy up to `size` bytes from a specific offset in src, stopping cleanly at EOF.
pub fn copy_section_tolerant<R: Read + Seek, W: Write>(
    src: &mut R,
    dst: &mut W,
    offset: u64,
    size: u64,
    pb: Option<&ProgressBar>,
) -> std::io::Result<u64> {
    src.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut remaining = size;
    let mut total = 0u64;

    while remaining > 0 {
        let to_read = buf.len().min(remaining as usize);
        let n = src.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n])?;
        remaining -= n as u64;
        total += n as u64;
        if let Some(pb) = pb {
            pb.inc(n as u64);
        }
    }

    Ok(total)
}

/// Write padding zeros to align the writer position.
pub fn write_padding<W: Write>(dst: &mut W, count: u64) -> std::io::Result<()> {
    write_fill(dst, 0, count)
}

/// Write padding with a specific byte value.
pub fn write_fill<W: Write>(dst: &mut W, byte: u8, count: u64) -> std::io::Result<()> {
    let fill = [byte; 4096];
    let mut remaining = count;
    while remaining > 0 {
        let n = fill.len().min(remaining as usize);
        dst.write_all(&fill[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

/// Read exactly `size` bytes from a specific offset.
pub fn read_at<R: Read + Seek>(src: &mut R, offset: u64, size: usize) -> std::io::Result<Vec<u8>> {
    src.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; size];
    src.read_exact(&mut buf)?;
    Ok(buf)
}

/// Refuse to write `output` if it is one of `inputs`.
///
/// Output files are opened with `File::create`, which truncates them at once.
/// When a generated output name equals an input's name (e.g. a merge whose
/// content counts did not change, written to the input's folder), that would
/// empty the input before it is read and destroy it.
pub fn ensure_output_is_not_input(
    output: &std::path::Path,
    inputs: &[&str],
) -> crate::error::Result<()> {
    let Ok(out) = std::fs::canonicalize(output) else {
        return Ok(()); // output does not exist yet
    };
    for input in inputs {
        if std::fs::canonicalize(input).is_ok_and(|inp| inp == out) {
            return Err(crate::error::NscbError::InvalidData(format!(
                "Output file would overwrite an input file: {}. Choose a different output folder.",
                out.display()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod output_guard_tests {
    use super::ensure_output_is_not_input;

    #[test]
    fn refuses_output_that_is_an_input() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("game [v0].nsp");
        std::fs::write(&input, b"data").unwrap();
        let input_str = input.to_str().unwrap();

        // Same file reached through a different spelling of the path.
        let aliased = dir.path().join(".").join("game [v0].nsp");
        assert!(ensure_output_is_not_input(&aliased, &[input_str]).is_err());
        assert_eq!(std::fs::read(&input).unwrap(), b"data");

        let other = dir.path().join("game [v0].xci");
        assert!(ensure_output_is_not_input(&other, &[input_str]).is_ok());
        std::fs::write(&other, b"old output").unwrap();
        assert!(ensure_output_is_not_input(&other, &[input_str]).is_ok());
    }
}
