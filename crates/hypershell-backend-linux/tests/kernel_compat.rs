#![cfg(target_os = "linux")]

// Exercise the actual fork-safe helpers without adding a public testing API.
#[allow(dead_code)]
#[path = "../src/kernel_compat.rs"]
mod kernel_compat;

use std::{fs, os::fd::AsRawFd, os::unix::fs::PermissionsExt};

#[test]
fn missing_chmod_interface_restores_only_the_pinned_directory() {
    let root = std::env::temp_dir().join(format!("hs-compat-mode-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let pinned = fs::File::open(&root).unwrap();
    let renamed = root.with_extension("renamed");
    fs::rename(&root, &renamed).unwrap();
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&renamed, fs::Permissions::from_mode(0o0)).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    let result = kernel_compat::restore_directory_mode(pinned.as_raw_fd());
    let restored = fs::metadata(&renamed).unwrap().permissions().mode() & 0o777;
    let replacement = fs::metadata(&root).unwrap().permissions().mode() & 0o777;
    fs::set_permissions(&renamed, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir(&renamed).unwrap();
    fs::remove_dir(&root).unwrap();
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(restored, 0o700);
    assert_eq!(replacement, 0o755);
}

#[test]
fn descriptor_fallback_covers_high_fds_after_lowering_rlimit() {
    // The process-wide limits and FD flags change only in this isolated child.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe {
            let mut original = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut original) != 0 {
                libc::_exit(8);
            }
            original.rlim_cur = 40001;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &original) != 0 {
                libc::_exit(9);
            }
            let fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
            if fd < 0 || libc::dup2(fd, 40000) != 40000 {
                libc::_exit(10);
            }
            let limit = libc::rlimit {
                rlim_cur: 64,
                rlim_max: 64,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                libc::_exit(11);
            }
            let Ok(directory) = kernel_compat::open_fd_directory() else {
                libc::_exit(12);
            };
            if kernel_compat::cloexec(directory.as_raw_fd()).is_err() {
                libc::_exit(12);
            }
            if libc::fcntl(40000, libc::F_GETFD) & libc::FD_CLOEXEC == 0 {
                libc::_exit(13);
            }
            libc::_exit(0);
        }
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert_eq!(status, 0, "fork helper wait status={status}");
}
