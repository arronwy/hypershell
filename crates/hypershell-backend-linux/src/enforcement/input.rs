//! Anonymous, finite stdin with no child-visible write capability.
use std::os::fd::{AsRawFd, FromRawFd};
use std::{
    fs::File,
    io::{self, Write},
    os::fd::OwnedFd,
};

pub(super) fn stdin_file(bytes: &[u8]) -> io::Result<OwnedFd> {
    sealed_bytes(bytes)
}

pub(crate) fn sealed_bytes(bytes: &[u8]) -> io::Result<OwnedFd> {
    use std::io::{Seek, SeekFrom};
    // SAFETY: a static NUL-terminated name and supported Linux memfd flags.
    let raw = unsafe {
        libc::memfd_create(
            c"hypershell-sealed".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful memfd_create returned a fresh owned descriptor.
    let owned = super::internal_fd(unsafe { OwnedFd::from_raw_fd(raw) })?;
    let mut file = File::from(owned);
    // SAFETY: file owns a live descriptor; restrict its initially executable mode.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } < 0 {
        return Err(io::Error::last_os_error());
    }
    file.write_all(bytes)?;
    file.seek(SeekFrom::Start(0))?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    // SAFETY: file owns a live sealable memfd, with no writable mappings.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file.into())
}

#[cfg(test)]
#[path = "../../../../tests/unix_stdin.rs"]
mod tests;
