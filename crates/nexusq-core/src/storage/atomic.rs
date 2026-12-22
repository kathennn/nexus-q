//! Platform-specific atomic file replacement helpers.

#[cfg(any(not(windows), test))]
use std::fs;
use std::io;
use std::path::Path;

/// Atomically replaces destination with source on supported filesystems.
// SAFETY: This is the narrowly scoped Windows file-replacement FFI exception to
// the core crate's deny-by-default unsafe policy. Its pointer and ABI invariants
// are documented at the declaration and call site below.
#[cfg_attr(windows, allow(unsafe_code))]
pub(crate) fn replace_file(source: &Path, destination: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::{iter::once, os::windows::ffi::OsStrExt};

        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

        #[link(name = "Kernel32")]
        // SAFETY: The declaration mirrors the Windows Kernel32 ABI; callers below
        // pass NUL-terminated UTF-16 buffers and valid flag values.
        unsafe extern "system" {
            fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
        }

        let source: Vec<u16> = source.as_os_str().encode_wide().chain(once(0)).collect();
        let destination: Vec<u16> = destination
            .as_os_str()
            .encode_wide()
            .chain(once(0))
            .collect();
        // SAFETY: Both vectors are live, NUL-terminated UTF-16 buffers for the
        // duration of the call, and the flags are valid MoveFileExW options.
        let result = unsafe {
            MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(source, destination)
    }
}

/// Durability actually achieved for a rename, by platform.
///
/// Unix can fsync the parent directory. Windows has no general
/// equivalent; `replace_file` there uses `MOVEFILE_WRITE_THROUGH`, so
/// the guarantee is atomic replacement plus write-through completion,
/// without a claim of power-loss parity with Unix directory fsync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RenameDurability {
    /// Parent directory was synced after the rename (Unix).
    DirectorySynced,
    /// Replacement was write-through; no directory sync exists (Windows/other).
    #[cfg_attr(unix, allow(dead_code))]
    WriteThroughOnly,
}

/// Flushes the containing directory after a rename.
///
/// On Unix an `Unsupported` directory sync is an error in critical
/// persistence paths: callers promise durability only when this
/// succeeds. On Windows this reports [`RenameDurability::WriteThroughOnly`]
/// instead of pretending to be equivalent.
pub(crate) fn sync_parent_dir(path: &Path) -> io::Result<RenameDurability> {
    #[cfg(unix)]
    {
        // A bare filename (`vault.nqv`) has parent `""`, meaning the
        // current directory; it must still be synced.
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        fs::File::open(parent)?.sync_all()?;
        Ok(RenameDurability::DirectorySynced)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(RenameDurability::WriteThroughOnly)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn replace_file_overwrites_an_existing_destination() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("source.tmp");
        let destination = dir.path().join("destination.bin");
        fs::write(&source, b"new contents").unwrap();
        fs::write(&destination, b"old contents").unwrap();

        replace_file(&source, &destination).unwrap();

        assert_eq!(fs::read(&destination).unwrap(), b"new contents");
        assert!(!source.exists());
    }

    #[test]
    fn sync_parent_dir_handles_bare_filename() {
        // Parent of a bare filename is "", meaning "."; it must be
        // synced, not skipped while claiming DirectorySynced.
        #[cfg(unix)]
        assert_eq!(
            sync_parent_dir(std::path::Path::new("vault.nqv")).unwrap(),
            RenameDurability::DirectorySynced
        );
    }
}
