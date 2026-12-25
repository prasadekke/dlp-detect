//! Reads the files that a tool call would upload, so the hook can check them.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

const MAX_FILES: usize = 16;
const MAX_SIZE: u64 = 1024 * 1024;
/// For all files of a call, so that the check stays well below the hook's timeout.
const MAX_TOTAL: usize = 2 * 1024 * 1024;
/// Opening a pipe must not wait for its other end.
#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0x800;
#[cfg(not(target_os = "linux"))]
const O_NONBLOCK: i32 = 0x4;

#[derive(Debug, PartialEq)]
pub enum File {
    Content(String),
    /// Missing, not a regular file, or not readable. It may not exist yet, if the
    /// same command creates it.
    Unread,
    TooLarge,
    /// A path in the project that leads out of it through a link.
    LinkOut,
}

/// The files that a command uploads. More than a few count as too large.
pub fn read(command: &str, cwd: &str) -> Vec<File> {
    let names = fragment_dlp::uploaded_files(command);
    let mut files = Vec::new();
    let mut total = 0;
    for name in names.iter().take(MAX_FILES) {
        let file = read_one(name, cwd);
        if let File::Content(text) = &file {
            total += text.len();
        }
        files.push(file);
        if total > MAX_TOTAL {
            break;
        }
    }
    if names.len() > files.len() {
        files.push(File::TooLarge);
    }
    files
}

fn read_one(name: &str, cwd: &str) -> File {
    let path = match name.strip_prefix("~/") {
        Some(rest) => std::env::var_os("HOME").map(|home| Path::new(&home).join(rest)),
        None => Some(Path::new(cwd).join(name)),
    };
    let Some(path) = path.filter(|p| p.is_absolute()) else { return File::Unread };
    let Ok(real) = fs::canonicalize(&path) else { return File::Unread };
    if let Ok(project) = fs::canonicalize(cwd) {
        if plain(&path).starts_with(plain(Path::new(cwd))) && !real.starts_with(project) {
            return File::LinkOut;
        }
    }
    let regular = |m: std::io::Result<fs::Metadata>| m.is_ok_and(|m| m.is_file());
    if !regular(fs::metadata(&real)) {
        return File::Unread;
    }
    let Ok(file) = OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open(&real) else {
        return File::Unread;
    };
    if !regular(file.metadata()) {
        return File::Unread; // exchanged since the check above
    }
    let mut content = Vec::new();
    match file.take(MAX_SIZE + 1).read_to_end(&mut content) {
        Err(_) => File::Unread,
        Ok(n) if n as u64 > MAX_SIZE => File::TooLarge,
        Ok(_) => File::Content(String::from_utf8_lossy(&content).replace('\0', "")),
    }
}

/// The path without "." and "..", as it is written, so without following links.
fn plain(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => drop(out.pop()),
            Component::CurDir => {}
            part => out.push(part),
        }
    }
    out
}
