//! Explicit, per-user terminal preferences. No keys, jobs or credentials.
//! No preference is consulted by wallet or non-interactive service commands.
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selection {
    pub path: PathBuf,
    // The native identity public key guards against a different journal at the same path.
    pub public_key: Option<String>,
}

fn owned(path: &Path, directory: bool) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        (if directory { m.is_dir() } else { m.is_file() })
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o077 == 0
    })
}

fn folder() -> Option<PathBuf> {
    let home = PathBuf::from(env::var_os("HOME")?);
    home.is_absolute().then(|| home.join(".ailee-terminal"))
}

pub(crate) fn load(name: &str) -> Result<Option<Selection>, &'static str> {
    let Some(dir) = folder() else { return Ok(None) };
    let file = dir.join(name);
    let msg = "Cannot read private terminal settings. Check ~/.ailee-terminal and its permissions.";
    if !dir.try_exists().map_err(|_| msg)? {
        return Ok(None);
    }
    if !owned(&dir, true) {
        return Err(msg);
    }
    if !file.try_exists().map_err(|_| msg)? {
        return Ok(None);
    }
    if !owned(&file, false) {
        return Err(msg);
    }
    let raw = ailee_verify::files::read_bounded(&file, 16384, false).map_err(|_| msg)?;
    let s: Selection = serde_json::from_slice(&raw).map_err(|_| msg)?;
    if !s.path.is_absolute() {
        return Err(msg);
    }
    Ok(Some(s))
}

pub(crate) fn save(name: &str, selected: Selection) -> std::io::Result<()> {
    let dir = folder().ok_or_else(|| std::io::Error::other("HOME unavailable"))?;
    if !dir.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
    }
    let file = dir.join(name);
    if !owned(&dir, true) || (file.try_exists()? && !owned(&file, false)) {
        return Err(std::io::Error::other("unsafe preferences"));
    }
    let mut temp = tempfile::NamedTempFile::new_in(&dir)?;
    temp.write_all(&serde_json::to_vec(&selected)?)?;
    temp.as_file().sync_all()?;
    temp.persist(file)?;
    Ok(())
}
