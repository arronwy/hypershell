use std::{
    fs::{self, File},
    os::fd::{AsRawFd, RawFd},
    path::{Path, PathBuf},
    process::Command,
};

pub fn in_isolated_process(test: &str, run: impl FnOnce(&Path, RawFd)) {
    const CHILD: &str = "HYPERSHELL_FD_CLEANUP_TEST_CHILD";
    const ENTERED: &str = "isolated FD cleanup fixture entered";
    if std::env::var_os(CHILD).is_none() {
        // The inheritable fixture FD must not reach other concurrent tests.
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains(ENTERED),
            "{test}: {}\n{stdout}\n{stderr}",
            output.status
        );
        eprint!("{stderr}");
        return;
    }
    println!("{ENTERED}");

    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let path = std::env::temp_dir().join(format!("hypershell-fd-cleanup-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let directory = Directory(path);
    let file = File::create(directory.0.join("fixture")).unwrap();
    let fd = file.as_raw_fd();
    assert!(fd >= 3);
    assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
    run(&directory.0, fd);
    assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, 0);
}

pub fn verify_descriptors(fd: RawFd, proc_granted: bool) -> String {
    let expected_proc = if proc_granted { "True" } else { "False" };
    format!(
        r#"import errno, os, resource
assert os.path.isdir('/proc/self/fd') == {expected_proc}
for fd in (0, 1, 2):
    os.fstat(fd)
for fd in set(range(3, resource.getrlimit(resource.RLIMIT_NOFILE)[0])) | {{{fd}}}:
    try:
        os.fstat(fd)
    except OSError as error:
        assert error.errno == errno.EBADF, error
    else:
        raise AssertionError('unexpected open descriptor: %d' % fd)
print('FD_CLEANUP_OK')
"#
    )
}
