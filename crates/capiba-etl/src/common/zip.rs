//! Shared ZIP archive helpers for `zip 9.9.0`, handling fallible entry names
//! while automatically skipping directory entries and `__MACOSX/` metadata.

use std::fs::File;
use std::io::{Read, Seek};
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use zip::ZipArchive;

/// Returns `true` when a ZIP entry path belongs to macOS resource-fork metadata.
#[inline]
pub fn is_macosx_metadata_entry(name: &str) -> bool {
    name.starts_with("__MACOSX/")
        || name == "__MACOSX"
        || name.contains("/__MACOSX/")
        || name.ends_with("/__MACOSX")
}

/// Opens a [`ZipArchive`] from a seekable reader with contextual error reporting.
pub fn open_zip_archive<R: Read + Seek>(
    reader: R,
    context: &str,
) -> StoreResult<ZipArchive<R>> {
    ZipArchive::new(reader)
        .map_err(|e| StoreError::BadRequest(format!("Invalid ZIP archive ({context}): {e}")))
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

/// Reads an archive entry into a UTF-8 `String`.
pub fn read_zip_entry_to_string<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    entry_name: &str,
) -> StoreResult<String> {
    let mut file = archive.by_name(entry_name).map_err(|e| {
        StoreError::BadRequest(format!("Failed to open ZIP entry '{entry_name}': {e}"))
    })?;
    let mut out = String::new();
    file.read_to_string(&mut out).map_err(|e| {
        StoreError::BadRequest(format!("Failed to read ZIP entry '{entry_name}': {e}"))
    })?;
    Ok(out)
}

/// Reads an archive entry into raw bytes.
pub fn read_zip_entry_bytes<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    entry_name: &str,
) -> StoreResult<Vec<u8>> {
    let mut file = archive.by_name(entry_name).map_err(|e| {
        StoreError::BadRequest(format!("Failed to open ZIP entry '{entry_name}': {e}"))
    })?;
    let mut out = Vec::new();
    file.read_to_end(&mut out).map_err(|e| {
        StoreError::BadRequest(format!("Failed to extract ZIP entry '{entry_name}': {e}"))
    })?;
    Ok(out)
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
}
