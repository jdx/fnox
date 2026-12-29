//! Global registry of config file sources for error reporting with jdx-err.
//!
//! This module maintains a cache of config file contents so that when errors
//! occur, we can display the relevant source code with span highlighting.

use jdx_err::Source;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, RwLock};

/// Global registry mapping canonical paths to their source content.
static SOURCES: LazyLock<RwLock<HashMap<PathBuf, Arc<str>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Register a config file's source content for later error reporting.
///
/// The path is canonicalized to ensure consistent lookups regardless of
/// how the path was originally specified.
pub fn register(path: &Path, content: String) {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if let Ok(mut sources) = SOURCES.write() {
        sources.insert(canonical, Arc::from(content));
    }
}

/// Get a Source for the given path, suitable for use with jdx-err diagnostics.
///
/// Returns None if the path was never registered or if the lock cannot be acquired.
pub fn get_named_source(path: &Path) -> Option<Source> {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let sources = SOURCES.read().ok()?;
    sources
        .get(&canonical)
        .map(|content| Source::new(path.display().to_string(), Arc::clone(content)))
}

/// Get the raw source content for a path.
///
/// Useful when you need the content without wrapping it in Source.
#[cfg(test)]
pub fn get_content(path: &Path) -> Option<Arc<str>> {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let sources = SOURCES.read().ok()?;
    sources.get(&canonical).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_register_and_get() {
        let mut temp = NamedTempFile::new().unwrap();
        writeln!(temp, "test content").unwrap();
        let path = temp.path();

        register(path, "test content\n".to_string());

        let source = get_named_source(path);
        assert!(source.is_some());

        let content = get_content(path);
        assert_eq!(content.as_deref(), Some("test content\n"));
    }

    #[test]
    fn test_missing_path() {
        let path = Path::new("/nonexistent/path/to/file.toml");
        assert!(get_named_source(path).is_none());
        assert!(get_content(path).is_none());
    }
}
