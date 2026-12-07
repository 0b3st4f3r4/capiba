//! Shared ZIP archive helpers for `zip 9.9.0`, handling fallible entry names
//! while automatically skipping directory entries and `__MACOSX/` metadata.

use std::fs::File;
use std::io::{Read, Seek};
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use zip::ZipArchive;

pub const MAX_ZIP_ENTRIES: usize = 4_096;
pub const MAX_ZIP_ENTRY_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_ZIP_COMPRESSION_RATIO: u64 = 100;

/// Returns `true` when a ZIP entry path belongs to macOS resource-fork metadata.
#[inline]
pub fn is_macosx_metadata_entry(name: &str) -> bool {
    name.starts_with("__MACOSX/")
        || name == "__MACOSX"
        || name.contains("/__MACOSX/")
        || name.ends_with("/__MACOSX")
}

/// Opens a [`ZipArchive`] from a seekable reader with contextual error reporting
/// and entry-count bomb protection (`MAX_ZIP_ENTRIES`).
pub fn open_zip_archive<R: Read + Seek>(
    reader: R,
    context: &str,
) -> StoreResult<ZipArchive<R>> {
    let archive = ZipArchive::new(reader)
        .map_err(|e| StoreError::BadRequest(format!("Invalid ZIP archive ({context}): {e}")))?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(StoreError::BadRequest(format!(
            "ZIP archive '{context}' exceeds maximum entries ({} > {MAX_ZIP_ENTRIES}).",
            archive.len()
        )));
    }
    Ok(archive)
}

/// Opens a [`ZipArchive`] from a filesystem path with contextual error reporting.
pub fn open_zip_file(path: &Path, context: &str) -> StoreResult<ZipArchive<File>> {
    let file = File::open(path).map_err(|e| {
        StoreError::BadRequest(format!("Failed to open ZIP '{context}' ({}): {e}", path.display()))
    })?;
    open_zip_archive(file, context)
}

/// Lists non-directory entry names in a [`ZipArchive`], skipping `__MACOSX/` metadata
/// and entries with invalid UTF-8 names.
pub fn list_zip_file_entries<R: Read + Seek>(archive: &mut ZipArchive<R>) -> Vec<String> {
    let mut names = Vec::new();
    for idx in 0..archive.len() {
        let Ok(entry) = archive.by_index(idx) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let Ok(name) = entry.name().map(|n| n.into_owned()) else {
            continue;
        };
        if name.ends_with('/') || is_macosx_metadata_entry(&name) {
            continue;
        }
        names.push(name);
    }
    names
}

/// Finds the first non-directory, non-`__MACOSX/` entry matching `predicate`.
pub fn find_zip_entry<R: Read + Seek, F>(
    archive: &mut ZipArchive<R>,
    mut predicate: F,
) -> Option<String>
where
    F: FnMut(&str) -> bool,
{
    for idx in 0..archive.len() {
        let Ok(entry) = archive.by_index(idx) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let Ok(name) = entry.name().map(|n| n.into_owned()) else {
            continue;
        };
        if name.ends_with('/') || is_macosx_metadata_entry(&name) {
            continue;
        }
        if predicate(&name) {
            return Some(name);
        }
    }
    None
}

/// Reads an archive entry into a UTF-8 `String` up to `max_bytes`, checking declared
/// size, compression ratio, and actual decompressed byte count.
pub fn read_zip_entry_to_string_bounded<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    entry_name: &str,
    max_bytes: u64,
) -> StoreResult<String> {
    let raw = read_zip_entry_bytes_bounded(archive, entry_name, max_bytes)?;
    String::from_utf8(raw).map_err(|e| {
        StoreError::BadRequest(format!("ZIP entry '{entry_name}' is not valid UTF-8: {e}"))
    })
}

/// Reads an archive entry into a UTF-8 `String` bounded by [`MAX_ZIP_ENTRY_BYTES`].
pub fn read_zip_entry_to_string<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    entry_name: &str,
) -> StoreResult<String> {
    read_zip_entry_to_string_bounded(archive, entry_name, MAX_ZIP_ENTRY_BYTES)
}

/// Reads an archive entry into raw bytes up to `max_bytes`, defending against zip bombs
/// and spoofed central-directory sizes via bounded `Read::take`.
pub fn read_zip_entry_bytes_bounded<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    entry_name: &str,
    max_bytes: u64,
) -> StoreResult<Vec<u8>> {
    let file = archive.by_name(entry_name).map_err(|e| {
        StoreError::BadRequest(format!("Failed to open ZIP entry '{entry_name}': {e}"))
    })?;
    let declared_size = file.size();
    let compressed_size = file.compressed_size();
    if declared_size > max_bytes {
        return Err(StoreError::BadRequest(format!(
            "ZIP entry '{entry_name}' exceeds maximum size ({declared_size} > {max_bytes} bytes)."
        )));
    }
    if declared_size > 10 * 1024 * 1024
        && compressed_size > 0
        && (declared_size / compressed_size) > MAX_ZIP_COMPRESSION_RATIO
    {
        return Err(StoreError::BadRequest(format!(
            "ZIP entry '{entry_name}' rejected by anti-zip-bomb ratio guard ({declared_size}/{compressed_size} > {MAX_ZIP_COMPRESSION_RATIO}x)."
        )));
    }

    let mut out = Vec::new();
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut out).map_err(|e| {
        StoreError::BadRequest(format!("Failed to extract ZIP entry '{entry_name}': {e}"))
    })?;
    if (out.len() as u64) > max_bytes {
        return Err(StoreError::BadRequest(format!(
            "ZIP entry '{entry_name}' decompressed payload exceeded maximum size ({max_bytes} bytes)."
        )));
    }
    Ok(out)
}

/// Reads an archive entry into raw bytes bounded by [`MAX_ZIP_ENTRY_BYTES`].
pub fn read_zip_entry_bytes<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    entry_name: &str,
) -> StoreResult<Vec<u8>> {
    read_zip_entry_bytes_bounded(archive, entry_name, MAX_ZIP_ENTRY_BYTES)
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;

    use super::*;

    #[test]
    fn skips_directories_and_macosx_entries() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();
            zw.add_directory("nested/", opts).unwrap();
            zw.start_file("__MACOSX/._data.csv", opts).unwrap();
            zw.write_all(b"junk").unwrap();
            zw.start_file("nested/__MACOSX/._extra.csv", opts).unwrap();
            zw.write_all(b"junk").unwrap();
            zw.start_file("nested/data.csv", opts).unwrap();
            zw.write_all(b"ok").unwrap();
            zw.finish().unwrap();
        }

        let mut archive = open_zip_archive(Cursor::new(buf.into_inner()), "test").unwrap();
        let entries = list_zip_file_entries(&mut archive);
        assert_eq!(entries, vec!["nested/data.csv"]);

        let found = find_zip_entry(&mut archive, |n| n.ends_with("data.csv"));
        assert_eq!(found.as_deref(), Some("nested/data.csv"));
        assert_eq!(
            read_zip_entry_to_string(&mut archive, "nested/data.csv").unwrap(),
            "ok"
        );
    }

    #[test]
    fn bounded_zip_readers_reject_oversized_entries() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();
            zw.start_file("big.txt", opts).unwrap();
            zw.write_all(&[b'a'; 64]).unwrap();
            zw.finish().unwrap();
        }
        let mut archive = open_zip_archive(Cursor::new(buf.into_inner()), "bomb-test").unwrap();
        assert!(read_zip_entry_bytes_bounded(&mut archive, "big.txt", 32).is_err());
        assert!(read_zip_entry_to_string_bounded(&mut archive, "big.txt", 32).is_err());
        assert_eq!(
            read_zip_entry_bytes_bounded(&mut archive, "big.txt", 64)
                .unwrap()
                .len(),
            64
        );
    }
}
