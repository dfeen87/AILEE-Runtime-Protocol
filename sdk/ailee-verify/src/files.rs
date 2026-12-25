use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Bound the bytes consumed from an opened regular file. On Unix the final
/// component is opened without following links. Bundle members also walk
/// each directory component of their absolute path with no-follow opens.
pub fn read_bounded(path: &Path, max_bytes: u64, no_follow_parents: bool) -> io::Result<Vec<u8>> {
    let file = open_regular(path, no_follow_parents)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected regular file"));
    }
    let too_large = || io::Error::new(io::ErrorKind::InvalidData, format!("file exceeds {max_bytes}B limit"));
    if meta.len() > max_bytes {
        return Err(too_large());
    }
    let mut data = Vec::new();
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut data)?;
    if data.len() as u64 > max_bytes {
        return Err(too_large());
    }
    Ok(data)
}

#[cfg(unix)]
fn open_regular(path: &Path, no_follow_parents: bool) -> io::Result<File> {
    use rustix::fs::{open, openat, Mode, OFlags};
    use std::path::Component;

    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let invalid_path = || io::Error::new(io::ErrorKind::InvalidInput, "unexpected bundle path component");
    let map_open_error = |err: rustix::io::Errno| {
        if err == rustix::io::Errno::LOOP || err == rustix::io::Errno::NOTDIR {
            invalid_path()
        } else {
            io::Error::from(err)
        }
    };

    if !no_follow_parents {
        return Ok(open(path, flags, Mode::empty()).map_err(map_open_error)?.into());
    }
    let mut components = path.components().peekable();
    if components.next() != Some(Component::RootDir) {
        return Err(invalid_path());
    }
    let mut parent = open("/", flags | OFlags::DIRECTORY, Mode::empty())?;
    while let Some(Component::Normal(segment)) = components.next() {
        if components.peek().is_none() {
            return Ok(openat(&parent, segment, flags, Mode::empty()).map_err(map_open_error)?.into());
        }
        parent = openat(&parent, segment, flags | OFlags::DIRECTORY, Mode::empty()).map_err(map_open_error)?;
    }
    Err(invalid_path())
}

#[cfg(not(unix))]
fn open_regular(path: &Path, no_follow_parents: bool) -> io::Result<File> {
    let invalid_path = || io::Error::new(io::ErrorKind::InvalidInput, "expected regular, non-symlink file");
    if no_follow_parents {
        for ancestor in path.ancestors().skip(1) {
            if !ancestor.as_os_str().is_empty() && std::fs::symlink_metadata(ancestor)?.is_symlink() {
                return Err(invalid_path());
            }
        }
    }
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Err(invalid_path());
    }
    File::open(path)
}
