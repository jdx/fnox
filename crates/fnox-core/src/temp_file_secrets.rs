use crate::error::{FnoxError, Result};
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use tempfile::NamedTempFile;

/// Create an ephemeral temporary file with the secret value and restricted permissions.
///
/// The returned [`NamedTempFile`] deletes itself when dropped.
pub fn create_ephemeral_secret_file(key: &str, value: &str) -> Result<NamedTempFile> {
    // Create a named temporary file
    let mut temp_file = NamedTempFile::new().map_err(|e| {
        FnoxError::Config(format!(
            "Failed to create temporary file for secret '{}': {}",
            key, e
        ))
    })?;

    // Set restrictive permissions (0600 - read/write for owner only) on Unix.
    #[cfg(unix)]
    {
        let metadata = temp_file.as_file().metadata().map_err(|e| {
            FnoxError::Config(format!(
                "Failed to get metadata for temporary file of secret '{}': {}",
                key, e
            ))
        })?;
        let mut permissions = metadata.permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(temp_file.path(), permissions).map_err(|e| {
            FnoxError::Config(format!(
                "Failed to set permissions for temporary file of secret '{}': {}",
                key, e
            ))
        })?;
    }

    // Write the secret value to the file
    temp_file.write_all(value.as_bytes()).map_err(|e| {
        FnoxError::Config(format!(
            "Failed to write secret '{}' to temporary file: {}",
            key, e
        ))
    })?;

    // Flush to ensure the data is written
    temp_file.flush().map_err(|e| {
        FnoxError::Config(format!(
            "Failed to flush temporary file for secret '{}': {}",
            key, e
        ))
    })?;

    Ok(temp_file)
}

/// Create a persistent temporary file with the secret value and restricted permissions.
///
/// The `prefix` is used to distinguish caller contexts (e.g., `\"fnox-\"`, `\"fnox-export-\"`,
/// `\"fnox-hook-\"`). Returns the file path as a `String`. The value is written as bytes,
/// so a secret decoded from base64 keeps binary content intact.
///
/// The file gets a random name in the system temp directory and is created new,
/// readable and writable by the current user only, before anything is written to it.
pub fn create_persistent_secret_file(
    prefix: &str,
    key: &str,
    value: impl AsRef<[u8]>,
) -> Result<String> {
    let name_prefix = format!("{}{}-", prefix, file_name_safe(key));
    let mut builder = tempfile::Builder::new();
    builder.prefix(&name_prefix);
    #[cfg(unix)]
    builder.permissions(fs::Permissions::from_mode(0o600));
    let mut file = builder.tempfile().map_err(|e| {
        FnoxError::Config(format!(
            "Failed to create persistent file for secret '{}': {}",
            key, e
        ))
    })?;

    // The umask can strip bits from the mode the file was created with, so set
    // 0600 again through the open handle, before anything is written.
    #[cfg(unix)]
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| {
            FnoxError::Config(format!(
                "Failed to set permissions for persistent file of secret '{}': {}",
                key, e
            ))
        })?;

    file.write_all(value.as_ref()).map_err(|e| {
        FnoxError::Config(format!(
            "Failed to write secret '{}' to persistent file: {}",
            key, e
        ))
    })?;

    file.flush().map_err(|e| {
        FnoxError::Config(format!(
            "Failed to flush persistent file for secret '{}': {}",
            key, e
        ))
    })?;

    // Keep the file after the handle is dropped; the caller owns its cleanup.
    let (_, file_path) = file.keep().map_err(|e| {
        FnoxError::Config(format!(
            "Failed to keep persistent file for secret '{}': {}",
            key, e.error
        ))
    })?;

    Ok(file_path.to_string_lossy().to_string())
}

/// Replaces anything but ASCII letters, digits, `_`, `-` and `.` so a key can
/// only ever name a file directly inside the temp directory.
fn file_name_safe(key: &str) -> String {
    key.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::path::Path;

    #[test]
    fn persistent_file_holds_the_value() {
        let path =
            create_persistent_secret_file("fnox-test-", "VALUE_KEY", b"s3cret\0bin").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"s3cret\0bin");
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn persistent_files_get_distinct_names() {
        let a = create_persistent_secret_file("fnox-test-", "SAME_KEY", "a").unwrap();
        let b = create_persistent_secret_file("fnox-test-", "SAME_KEY", "b").unwrap();
        assert_ne!(a, b);
        let name = Path::new(&a).file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("fnox-test-SAME_KEY-"), "{name}");
        fs::remove_file(&a).unwrap();
        fs::remove_file(&b).unwrap();
    }

    #[test]
    fn persistent_file_stays_in_the_temp_dir() {
        let path = create_persistent_secret_file("fnox-test-", "../nested/KEY", "v").unwrap();
        let path = Path::new(&path);
        assert_eq!(
            path.parent().unwrap().canonicalize().unwrap(),
            env::temp_dir().canonicalize().unwrap()
        );
        assert!(
            path.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("fnox-test-.._nested_KEY-")
        );
        fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_are_private_to_the_owner() {
        let path = create_persistent_secret_file("fnox-test-", "MODE_KEY", "v").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::remove_file(&path).unwrap();

        let file = create_ephemeral_secret_file("MODE_KEY", "v").unwrap();
        let mode = file.as_file().metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
