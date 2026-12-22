//! Password input for the CLI.
//!
//! Two input paths:
//!
//! - **Interactive**: read from a TTY with a prompt and echo disabled.
//!   This is the default and the safest option for humans.
//! - **File**: read the whole contents of a file whose path the user
//!   passed with `--password-file`. Used by scripts and CI, where no
//!   TTY is available.
//!
//! Passing the password on the command line is not supported: it
//! lands in shell history and process listings.

#[cfg(test)]
use std::fs;
use std::path::Path;

use crate::error::CliError;
use zeroize::Zeroizing;

/// Reads a password from a file.
///
/// The file's contents are read as-is after stripping one trailing
/// newline (or CRLF), so a plain `echo "hunter2" > pw` works as
/// expected without a trailing byte creeping into the derivation.
///
/// # Errors
///
/// Returns [`CliError::Io`] if the file cannot be read.
pub fn from_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, CliError> {
    // Controlled read into pre-sized zeroizing memory, capped at 64 KiB.
    // Permissions are the operator's responsibility (use 0600 on Unix);
    // rejecting group/world-readable files would break existing scripts,
    // so this is documented rather than enforced.
    let mut bytes = nexusq_core::vault::serde_helpers::read_sensitive_file(path, Some(64 * 1024))
        .map_err(|e| {
            CliError::Io(format!(
                "failed to read password file {}: {e}",
                path.display()
            ))
        })?;
    strip_trailing_newline(&mut bytes);
    Ok(bytes)
}

/// Reads a password interactively with a prompt.
///
/// If `confirm` is `true`, the user is asked twice and the two inputs
/// must match. Used when creating a new password (vault, backup) so a
/// typo does not lock the user out.
///
/// # Errors
///
/// Returns [`CliError::Usage`] if the inputs do not match, or
/// [`CliError::Io`] if reading from the terminal fails.
pub fn from_prompt(prompt: &str, confirm: bool) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let first = Zeroizing::new(
        rpassword::prompt_password(prompt)
            .map_err(|e| CliError::Io(format!("failed to read password: {e}")))?,
    );

    if !confirm {
        return Ok(Zeroizing::new(first.as_bytes().to_vec()));
    }

    let second = Zeroizing::new(
        rpassword::prompt_password("Confirm password: ")
            .map_err(|e| CliError::Io(format!("failed to read confirmation: {e}")))?,
    );

    if first.as_str() != second.as_str() {
        return Err(CliError::Usage("passwords do not match".into()));
    }

    Ok(Zeroizing::new(first.as_bytes().to_vec()))
}

/// Reads a password for an existing resource.
///
/// Uses the file when `password_file` is `Some`, otherwise prompts.
///
/// # Errors
///
/// Propagates errors from [`from_file`] and [`from_prompt`].
pub fn read(password_file: Option<&Path>, prompt: &str) -> Result<Zeroizing<Vec<u8>>, CliError> {
    match password_file {
        Some(path) => from_file(path),
        None => from_prompt(prompt, false),
    }
}

/// Reads a password for a resource that is being created.
///
/// Like [`read`], but the interactive prompt asks twice.
///
/// # Errors
///
/// Propagates errors from [`from_file`] and [`from_prompt`].
pub fn read_new(
    password_file: Option<&Path>,
    prompt: &str,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    match password_file {
        Some(path) => from_file(path),
        None => from_prompt(prompt, true),
    }
}

/// Strips a single trailing `\n` or `\r\n` from the input.
fn strip_trailing_newline(bytes: &mut Vec<u8>) {
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use tempfile::TempDir;

    #[test]
    fn strips_lf() {
        let mut bytes = Zeroizing::new(b"pw\n".to_vec());
        strip_trailing_newline(&mut bytes);
        assert_eq!(bytes.as_slice(), b"pw");
    }

    #[test]
    fn strips_crlf() {
        let mut bytes = Zeroizing::new(b"pw\r\n".to_vec());
        strip_trailing_newline(&mut bytes);
        assert_eq!(bytes.as_slice(), b"pw");
    }

    #[test]
    fn keeps_internal_newlines() {
        let mut bytes = Zeroizing::new(b"line1\nline2\n".to_vec());
        strip_trailing_newline(&mut bytes);
        assert_eq!(bytes.as_slice(), b"line1\nline2");
    }

    #[test]
    fn leaves_no_newline_untouched() {
        let mut bytes = Zeroizing::new(b"pw".to_vec());
        strip_trailing_newline(&mut bytes);
        assert_eq!(bytes.as_slice(), b"pw");
    }

    #[test]
    fn from_file_reads_and_strips() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("pw.txt");
        {
            let mut f = fs::File::create(&path).unwrap();
            writeln!(f, "hunter2").unwrap();
        }
        assert_eq!(from_file(&path).unwrap().as_slice(), b"hunter2");
    }

    #[test]
    fn from_file_fails_on_missing_file() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("nope.txt");
        let err = from_file(&missing).unwrap_err();
        assert!(matches!(err, CliError::Io(_)));
    }

    #[test]
    fn from_file_rejects_oversized_password_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("pw.txt");
        fs::write(&path, vec![b'x'; 64 * 1024 + 1]).unwrap();
        assert!(from_file(&path).is_err());
    }
}
