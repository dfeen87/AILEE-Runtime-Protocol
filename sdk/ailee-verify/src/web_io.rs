//! Shared, non-executing input and output boundaries for web evidence.
use ailee_verify::error::{Result, VerifyError};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use std::{fs::OpenOptions, io::Write, path::Path};

/// Always deserialize to the closed, named type first. Parsing to Value first
/// would silently discard duplicate keys. A second structural comparison also
/// rules out Serde's positional array form at *any* nested record, while
/// allowing whitespace and arbitrary object field order in these JSON files.
pub fn named<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Option<T> {
    let typed: T = serde_json::from_slice(bytes).ok()?;
    let shape: Value = serde_json::from_slice(bytes).ok()?;
    (shape == serde_json::to_value(&typed).ok()?).then_some(typed)
}

pub fn create_new(path: &Path, bytes: &[u8], code: &'static str) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|_| {
        VerifyError::new(
            code,
            "cannot create new export (existing files are never overwritten)",
        )
    })?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| {
            VerifyError::new(
                code,
                "export incomplete; check the explicitly chosen output path",
            )
        })?;
    Ok(())
}
