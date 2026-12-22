//! Advisory inter-process file locks on stable sidecar files.
//!
//! The locked object is never the vault/audit segment itself: atomic
//! replacement changes that file's identity. A sidecar (`.lock`) is
//! created once, never deleted or renamed by cooperative code, and the
//! operating-system lock is held through the open handle. Process death
//! therefore releases the lock; the empty sidecar left behind is not a
//! stale lock. Locks are advisory: processes that ignore the sidecar are
//! outside the guarantee, as are filesystems that do not honour them.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Default deadline for acquiring an inter-process lock.
pub(crate) const LOCK_DEADLINE: Duration = Duration::from_secs(10);

/// RAII guard for an advisory file lock. Dropping closes the handle,
/// which releases the lock on Unix and Windows, including on unwind.
pub(crate) struct FileLockGuard {
    // Held only for RAII: dropping the handle releases the OS lock.
    #[allow(dead_code)]
    file: fs::File,
    #[allow(dead_code)]
    path: PathBuf,
}

impl std::fmt::Debug for FileLockGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileLockGuard")
            .field("path", &self.path)
            .finish()
    }
}

/// Sidecar path for a vault file: `<vault-name>.lock` beside it.
pub(crate) fn vault_lock_path(vault_path: &Path) -> PathBuf {
    let mut name = vault_path.file_name().unwrap_or_default().to_os_string();
    name.push(".lock");
    vault_path.with_file_name(name)
}

/// Sidecar path for an audit directory: `<audit_dir>/.audit.lock`.
pub(crate) fn audit_lock_path(audit_dir: &Path) -> PathBuf {
    audit_dir.join(".audit.lock")
}

fn open_sidecar(path: &Path) -> io::Result<fs::File> {
    // Reject symlinks/reparse points: the sidecar identity is the
    // coordination point and must not be redirectable.
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "lock sidecar is not a regular file",
        ));
    }
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "lock sidecar is not a regular file",
        ));
    }
    // Re-check after open to narrow the symlink race on the path.
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "lock sidecar is a symlink",
        ));
    }
    Ok(file)
}

#[cfg(any(unix, windows))]
fn try_lock(file: &fs::File, exclusive: bool) -> io::Result<bool> {
    let result = if exclusive {
        fs4::FileExt::try_lock(file)
    } else {
        fs4::FileExt::try_lock_shared(file)
    };
    match result {
        Ok(()) => Ok(true),
        Err(fs4::TryLockError::WouldBlock) => Ok(false),
        Err(fs4::TryLockError::Error(error)) => Err(error),
    }
}

#[cfg(not(any(unix, windows)))]
fn try_lock(_file: &fs::File, _exclusive: bool) -> io::Result<bool> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "advisory file locks are unsupported on this platform",
    ))
}

/// Acquires an exclusive lock, waiting up to `deadline`.
///
/// Returns `Ok(None)` on timeout (nothing was written by this call) and
/// `Err` on I/O failure or unsupported platform: callers must fail
/// closed and never persist without the lock.
pub(crate) fn lock_exclusive(path: &Path, deadline: Duration) -> io::Result<Option<FileLockGuard>> {
    lock_inner(path, true, deadline)
}

/// Acquires a shared lock, waiting up to `deadline`.
pub(crate) fn lock_shared(path: &Path, deadline: Duration) -> io::Result<Option<FileLockGuard>> {
    lock_inner(path, false, deadline)
}

fn lock_inner(
    path: &Path,
    exclusive: bool,
    deadline: Duration,
) -> io::Result<Option<FileLockGuard>> {
    let file = open_sidecar(path)?;
    let start = Instant::now();
    let mut poll = Duration::from_millis(10);
    loop {
        match try_lock(&file, exclusive) {
            Ok(true) => {
                return Ok(Some(FileLockGuard {
                    file,
                    path: path.to_path_buf(),
                }));
            }
            Ok(false) => {
                if start.elapsed() >= deadline {
                    return Ok(None);
                }
                std::thread::sleep(poll);
                if poll < Duration::from_millis(50) {
                    poll = (poll * 2).min(Duration::from_millis(50));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                if start.elapsed() >= deadline {
                    return Ok(None);
                }
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn exclusive_lock_times_out_and_releases_on_drop() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.lock");
        let guard = lock_exclusive(&path, Duration::from_secs(1))
            .unwrap()
            .expect("first lock");
        assert!(
            lock_exclusive(&path, Duration::from_millis(50))
                .unwrap()
                .is_none(),
            "second exclusive lock must time out"
        );
        drop(guard);
        assert!(
            lock_exclusive(&path, Duration::from_secs(1))
                .unwrap()
                .is_some()
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_sidecar_is_rejected() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"x").unwrap();
        let link = dir.path().join("vault.lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(lock_exclusive(&link, Duration::from_millis(10)).is_err());
    }
}
