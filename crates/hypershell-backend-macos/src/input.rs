//! Anonymous, finite stdin with no child-visible write capability.
use std::{
    fs::File,
    io::{self, Write},
    os::fd::OwnedFd,
};

pub(super) fn stdin_file(bytes: &[u8]) -> io::Result<OwnedFd> {
    use std::{
        ffi::{CString, OsString},
        fs::{self, OpenOptions},
        os::unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::OpenOptionsExt,
        },
        path::PathBuf,
    };
    struct TempInput {
        path: PathBuf,
        removed: bool,
    }
    impl Drop for TempInput {
        fn drop(&mut self) {
            if !self.removed {
                let _ = fs::remove_file(self.path.join("stdin"));
                let _ = fs::remove_dir(&self.path);
            }
        }
    }
    let path = std::env::temp_dir().join("hypershell-stdin-XXXXXX");
    let mut name = CString::new(path.as_os_str().as_bytes())?.into_bytes_with_nul();
    // SAFETY: mkdtemp receives a writable NUL-terminated template and creates a 0700 directory.
    if unsafe { libc::mkdtemp(name.as_mut_ptr().cast()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    name.pop();
    let mut directory = TempInput {
        path: PathBuf::from(OsString::from_vec(name)),
        removed: false,
    };
    let path = directory.path.join("stdin");
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    let reader = File::open(&path)?;
    // Remove names before storing any caller data; a failed write leaves no file behind.
    fs::remove_file(&path)?;
    fs::remove_dir(&directory.path)?;
    directory.removed = true;
    writer.write_all(bytes)?;
    Ok(reader.into())
}

#[cfg(test)]
#[path = "../../../tests/unix_stdin.rs"]
mod tests;
