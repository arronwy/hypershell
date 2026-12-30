//! Darwin PTY for one prepared task. Only the launcher reads the master.
use hypershell_core::backend::{JobTerminal, TaskControl};
use std::{
    ffi::{CStr, OsStr},
    fs::{File, OpenOptions},
    io::{self, Write},
    os::{
        fd::{AsRawFd, RawFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
};

#[derive(Debug)]
pub(super) struct Pty {
    slave: Option<File>,
    path: PathBuf,
    handle: Arc<Handle>,
}

// The CLI may retain a handle after the task exits. Revoke the descriptor
// independently of the output mirror, so the final bytes remain available.
struct Handle {
    master: Mutex<Option<File>>,
    output: Mutex<Vec<u8>>,
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MacosJobTerminal")
    }
}

impl Pty {
    pub fn new() -> io::Result<Self> {
        // Open both ends CLOEXEC from birth. Ask the kernel for this master's
        // peer, avoiding the process-global buffer returned by ptsname().
        let master = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
            .open("/dev/ptmx")?;
        let fd = master.as_raw_fd();
        let mut name = [0u8; 128]; // sys/ttycom.h: TIOCPTYGNAME
        if unsafe {
            libc::grantpt(fd) < 0
                || libc::unlockpt(fd) < 0
                || libc::ioctl(fd, libc::TIOCPTYGNAME.into(), name.as_mut_ptr()) < 0
        } {
            return Err(io::Error::last_os_error());
        }
        let name = CStr::from_bytes_until_nul(&name).map_err(io::Error::other)?;
        let path = PathBuf::from(OsStr::from_bytes(name.to_bytes()));
        let slave = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(&path)?;
        let handle = Arc::new(Handle {
            master: Mutex::new(Some(master)),
            output: Mutex::default(),
        });
        let mut size: libc::winsize = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) } == 0
            && size.ws_row > 0
            && size.ws_col > 0
        {
            handle.resize(size.ws_row, size.ws_col)?;
        } else {
            handle.resize(24, 80)?;
        }
        Ok(Self {
            slave: Some(slave),
            path,
            handle,
        })
    }

    pub fn slave_path(&self) -> &Path {
        &self.path
    }

    pub fn redirect(&mut self, cmd: &mut Command) -> io::Result<()> {
        let slave = self
            .slave
            .take()
            .ok_or_else(|| io::Error::other("PTY already in use"))?;
        cmd.stdin(slave.try_clone()?)
            .stdout(slave.try_clone()?)
            .stderr(slave);
        Ok(())
    }

    pub fn attach(&self, control: &TaskControl) {
        control.attach_terminal(self.handle.clone());
    }

    pub fn master_fd(&self) -> RawFd {
        // Only Pty::drop can remove the File, and it requires exclusive access.
        self.handle
            .master
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .expect("live PTY")
            .as_raw_fd()
    }

    pub fn mirror(&self, retained: &[u8]) {
        self.handle
            .output
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend_from_slice(retained);
    }

    pub fn signal_foreground(&self, signal: libc::c_int) -> io::Result<()> {
        // Darwin takes a reference to the terminal's foreground group in the
        // kernel. Never look up a numeric PGID and signal it in a second call.
        if unsafe { libc::ioctl(self.master_fd(), libc::TIOCSIG.into(), signal) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        self.handle
            .master
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }
}

impl JobTerminal for Handle {
    fn write_input(&self, bytes: &[u8]) -> io::Result<usize> {
        let mut guard = self.master.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .as_mut()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .write(bytes)
    }

    fn take_output(&self) -> Vec<u8> {
        std::mem::take(&mut *self.output.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn resize(&self, rows: u16, cols: u16) -> io::Result<()> {
        if rows == 0 || cols == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let guard = self.master.lock().unwrap_or_else(|e| e.into_inner());
        let fd = guard.as_ref().ok_or(io::ErrorKind::BrokenPipe)?.as_raw_fd();
        if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &size) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outstanding_handles_cannot_keep_the_terminal_open() {
        let control = TaskControl::new(None, 1024, true);
        let terminal = Pty::new().unwrap();
        let fd = terminal.master_fd();
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_NONBLOCK,
            0
        );
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        terminal.attach(&control);
        let handle = control.terminal().unwrap();
        handle.resize(28, 95).unwrap();
        terminal.mirror(b"tail");
        drop(terminal);
        assert_eq!(
            handle.write_input(b"x").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            handle.resize(24, 80).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(handle.take_output(), b"tail");
        assert!(handle.take_output().is_empty());
    }
}
