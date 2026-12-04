use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::error::{NscbError, Result};

/// Prepare a user-selected directory for the potentially large temporary
/// files produced by compression, decompression, merge, and rename metadata.
pub fn prepare_dir(path: Option<&str>) -> Result<Option<PathBuf>> {
    check_dir(path, true)
}

/// Validate an existing temporary directory without creating it.
pub fn require_dir(path: Option<&str>) -> Result<Option<PathBuf>> {
    check_dir(path, false)
}

fn check_dir(path: Option<&str>, create: bool) -> Result<Option<PathBuf>> {
    let Some(path) = path else {
        return Ok(None);
    };

    if path.trim().is_empty() {
        return Err(NscbError::InvalidData(
            "--temp-dir must not be empty".to_string(),
        ));
    }

    let path = PathBuf::from(path);
    if create {
        fs::create_dir_all(&path)?;
    }
    if !path.is_dir() {
        return Err(NscbError::InvalidData(format!(
            "--temp-dir does not exist or is not a directory: {}",
            path.display()
        )));
    }

    // Fail before starting an operation if the selected directory is not
    // writable, rather than after processing a large amount of input.
    drop(unnamed_file(Some(&path))?);
    Ok(Some(path))
}

pub fn unnamed_file(dir: Option<&Path>) -> io::Result<fs::File> {
    match dir {
        Some(dir) => tempfile::tempfile_in(dir).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "Cannot create temporary file in --temp-dir {}: {err}",
                    dir.display()
                ),
            )
        }),
        None => tempfile::tempfile(),
    }
}

pub fn named_file(dir: Option<&Path>) -> io::Result<tempfile::NamedTempFile> {
    match dir {
        Some(dir) => tempfile::Builder::new().prefix("nscb-").tempfile_in(dir),
        None => tempfile::NamedTempFile::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepares_nested_custom_directory_and_creates_files_there() {
        let root = tempfile::tempdir().expect("temp root");
        let custom = root.path().join("large").join("temporary-files");
        let prepared = prepare_dir(Some(custom.to_str().expect("UTF-8 path")))
            .expect("prepare custom temp dir")
            .expect("custom path");

        let file = named_file(Some(&prepared)).expect("custom temp file");
        assert_eq!(file.path().parent(), Some(custom.as_path()));
    }

    #[test]
    fn verify_requires_existing_directory() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(require_dir(None).unwrap(), None);
        let missing = root.path().join("missing");
        let err = require_dir(missing.to_str()).unwrap_err();
        assert!(err.to_string().contains(&missing.display().to_string()));
        assert!(!missing.exists());
        assert_eq!(
            require_dir(root.path().to_str()).unwrap().as_deref(),
            Some(root.path())
        );
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unnamed_verify_file_is_created_in_requested_directory() {
        use std::os::fd::AsRawFd;

        let root = tempfile::tempdir().unwrap();
        let file = unnamed_file(Some(root.path())).unwrap();
        let target = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap();
        assert_eq!(
            target.parent(),
            Some(root.path().canonicalize().unwrap().as_path())
        );
        drop(file);
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }
}
