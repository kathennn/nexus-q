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

/// `O_NOFOLLOW` for the Unix variants whose value is known. Unknown
/// Unix variants fail closed in [`open_sidecar`] rather than opening
/// the sidecar in a way that could follow a substituted symlink.
#[cfg(unix)]
fn o_nofollow() -> io::Result<i32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        return Ok(0o400_000);
    }
    // Apple platforms and the BSDs share the historical BSD value,
    // but each family is listed separately so a value is never
    // borrowed across operating systems without verification
    // against that system's <sys/fcntl.h>.
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos"
    ))]
    {
        return Ok(0x0100);
    }
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    {
        return Ok(0x0100);
    }
    // OpenBSD <sys/fcntl.h>: `#define O_NOFOLLOW 0x0100`. This is
    // NOT the illumos/Solaris value below; sharing 0x0002_0000 with
    // OpenBSD would pass an unrelated flag and follow symlinks.
    #[cfg(target_os = "openbsd")]
    {
        return Ok(0x0100);
    }
    // NetBSD <sys/fcntl.h>: `#define O_NOFOLLOW 0x00000100`.
    #[cfg(target_os = "netbsd")]
    {
        return Ok(0x0100);
    }
    // illumos/Solaris <sys/fcntl.h>: `#define O_NOFOLLOW 0x20000`.
    #[cfg(any(target_os = "illumos", target_os = "solaris"))]
    {
        return Ok(0x0002_0000);
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos",
        target_os = "solaris"
    )))]
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no-follow sidecar open is unsupported on this platform",
        ));
    }
}

/// Windows descriptor/path identity check, fail-closed: both the
/// volume serial number and the file index must be present on both
/// sides and equal. `None == None` is never treated as a match —
/// an unavailable identifier means identity cannot be proven, so
/// the open is rejected rather than locking a possibly substituted
/// file.
#[cfg(any(windows, test))]
fn windows_identity_matches(
    descriptor_volume: Option<u32>,
    path_volume: Option<u32>,
    descriptor_index: Option<u64>,
    path_index: Option<u64>,
) -> bool {
    match (
        descriptor_volume,
        path_volume,
        descriptor_index,
        path_index,
    ) {
        (Some(dv), Some(pv), Some(di), Some(pi)) => dv == pv && di == pi,
        _ => false,
    }
}

fn invalid_sidecar() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "lock sidecar is not a regular file",
    )
}

/// Opens (creating if needed) the sidecar without ever following a
/// symlink/reparse point, and verifies the opened descriptor is the
/// regular file currently named by `path`.
///
/// The no-follow guarantee is in the open operation itself, not a
/// check-then-open sequence: Unix passes `O_NOFOLLOW` (a symlink at
/// the path, including a dangling one or one substituted just before
/// the open, fails with `ELOOP`), and Windows passes
/// `FILE_FLAG_OPEN_REPARSE_POINT` so a reparse point is opened as
/// itself and then rejected by its file attributes instead of being
/// traversed. After opening, the descriptor must be a regular file
/// whose identity (device/inode on Unix, volume/file index on
/// Windows) matches the path entry, so a path substituted between
/// open and check is rejected rather than silently locking a
/// different file than the one the path names. Platforms where this
/// cannot be guaranteed fail closed with `Unsupported`.
fn open_sidecar(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(o_nofollow()?);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: open the reparse point itself
        // instead of following it to its target.
        options.custom_flags(0x0020_0000);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, &options);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no-follow sidecar open is unsupported on this platform",
        ));
    }
    #[cfg(any(unix, windows))]
    {
        let file = options.open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(invalid_sidecar());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            // FILE_ATTRIBUTE_REPARSE_POINT.
            if meta.file_attributes() & 0x0000_0400 != 0 {
                return Err(invalid_sidecar());
            }
        }
        // The descriptor must be the file the path currently names:
        // reject if the path was substituted (symlink, reparse point,
        // or a different regular file) after the open.
        let path_meta = fs::symlink_metadata(path)?;
        if path_meta.file_type().is_symlink() || !path_meta.is_file() {
            return Err(invalid_sidecar());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.dev() != path_meta.dev() || meta.ino() != path_meta.ino() {
                return Err(invalid_sidecar());
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if path_meta.file_attributes() & 0x0000_0400 != 0
                || !windows_identity_matches(
                    meta.volume_serial_number(),
                    path_meta.volume_serial_number(),
                    meta.file_index(),
                    path_meta.file_index(),
                )
            {
                return Err(invalid_sidecar());
            }
        }
        Ok(file)
    }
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

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_sidecar_is_rejected_not_created_through() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("missing-target");
        let link = dir.path().join("vault.lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(lock_exclusive(&link, Duration::from_millis(10)).is_err());
        assert!(!target.exists(), "open must not create through the link");
    }

    #[cfg(unix)]
    #[test]
    fn substituted_symlink_never_locks_the_target() {
        // Hold the target's lock: if opening the sidecar path followed
        // a substituted symlink, it would contend on the target and
        // time out (Ok(None)); no-follow open must error instead.
        let dir = tempdir().unwrap();
        let target = dir.path().join("target.lock");
        let _target_guard = lock_exclusive(&target, Duration::from_secs(1))
            .unwrap()
            .expect("target lock");
        let sidecar = dir.path().join("vault.lock");
        // Start from a regular sidecar, then substitute a symlink to
        // the locked target, as a concurrent swap would.
        drop(
            lock_exclusive(&sidecar, Duration::from_secs(1))
                .unwrap()
                .expect("regular sidecar lock"),
        );
        fs::remove_file(&sidecar).unwrap();
        std::os::unix::fs::symlink(&target, &sidecar).unwrap();
        assert!(
            lock_exclusive(&sidecar, Duration::from_millis(50)).is_err(),
            "substituted symlink must be rejected, not followed to the target"
        );
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_path_substitution_never_locks_target() {
        // Race a swapper alternating the sidecar path between a
        // regular file and a symlink to a separately locked target.
        // Every attempt must either lock the regular sidecar or fail;
        // it must never contend on (or acquire) the target's lock.
        let dir = tempdir().unwrap();
        let target = dir.path().join("target.lock");
        let _target_guard = lock_exclusive(&target, Duration::from_secs(1))
            .unwrap()
            .expect("target lock");
        let sidecar = dir.path().join("vault.lock");
        let staging = dir.path().join("staging");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let swapper = {
            let stop = stop.clone();
            let sidecar = sidecar.clone();
            let target = target.clone();
            let staging = staging.clone();
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = fs::remove_file(&staging);
                    if std::os::unix::fs::symlink(&target, &staging).is_ok() {
                        let _ = fs::rename(&staging, &sidecar);
                    }
                    let _ = fs::remove_file(&staging);
                    if fs::write(&staging, b"").is_ok() {
                        let _ = fs::rename(&staging, &sidecar);
                    }
                }
            })
        };
        for _ in 0..200 {
            match lock_exclusive(&sidecar, Duration::from_millis(20)) {
                Ok(Some(guard)) => drop(guard),
                Ok(None) => panic!("must never contend on the target lock"),
                Err(_) => {}
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        swapper.join().unwrap();
    }

    #[test]
    fn directory_sidecar_is_rejected() {
        let dir = tempdir().unwrap();
        let sidecar = dir.path().join("vault.lock");
        fs::create_dir(&sidecar).unwrap();
        assert!(lock_exclusive(&sidecar, Duration::from_millis(10)).is_err());
    }

    #[cfg(target_os = "openbsd")]
    #[test]
    fn openbsd_o_nofollow_value_and_symlink_rejection() {
        // OpenBSD <sys/fcntl.h> defines O_NOFOLLOW as 0x0100, not
        // the illumos/Solaris 0x0002_0000. With the wrong value the
        // open would follow the symlink and lock the target.
        assert_eq!(o_nofollow().unwrap(), 0x0100);
        let dir = tempdir().unwrap();
        let target = dir.path().join("target.lock");
        let _target_guard = lock_exclusive(&target, Duration::from_secs(1))
            .unwrap()
            .expect("target lock");
        let link = dir.path().join("vault.lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(
            lock_exclusive(&link, Duration::from_millis(50)).is_err(),
            "OpenBSD sidecar open must not follow a symlink to the target"
        );
        let dangling_target = dir.path().join("missing-target");
        let dangling = dir.path().join("dangling.lock");
        std::os::unix::fs::symlink(&dangling_target, &dangling).unwrap();
        assert!(lock_exclusive(&dangling, Duration::from_millis(10)).is_err());
        assert!(
            !dangling_target.exists(),
            "open must not create through the link"
        );
    }

    #[test]
    fn windows_identity_requires_present_matching_identifiers() {
        // Matching identifiers on both sides: identity proven.
        assert!(windows_identity_matches(
            Some(7),
            Some(7),
            Some(42),
            Some(42)
        ));
        // Distinct identifiers: substituted file, reject.
        assert!(!windows_identity_matches(
            Some(7),
            Some(8),
            Some(42),
            Some(42)
        ));
        assert!(!windows_identity_matches(
            Some(7),
            Some(7),
            Some(42),
            Some(43)
        ));
        // Absent identifiers fail closed, including None on both
        // sides, which must never count as equality.
        assert!(!windows_identity_matches(None, None, None, None));
        assert!(!windows_identity_matches(None, Some(7), Some(42), Some(42)));
        assert!(!windows_identity_matches(Some(7), None, Some(42), Some(42)));
        assert!(!windows_identity_matches(Some(7), Some(7), None, Some(42)));
        assert!(!windows_identity_matches(Some(7), Some(7), Some(42), None));
        assert!(!windows_identity_matches(None, None, Some(42), Some(42)));
        assert!(!windows_identity_matches(Some(7), Some(7), None, None));
    }

    #[cfg(windows)]
    #[test]
    fn reparse_point_sidecar_is_rejected() {
        // Symlink creation may need privileges on Windows; only assert
        // when the link could be created.
        let dir = tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"x").unwrap();
        let link = dir.path().join("vault.lock");
        if std::os::windows::fs::symlink_file(&target, &link).is_ok() {
            assert!(lock_exclusive(&link, Duration::from_millis(10)).is_err());
        }
        let dangling = dir.path().join("dangling.lock");
        if std::os::windows::fs::symlink_file(dir.path().join("missing"), &dangling).is_ok() {
            assert!(lock_exclusive(&dangling, Duration::from_millis(10)).is_err());
        }
    }
}
