use super::stdin_file;
use std::{
    fs::File,
    io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
};

#[test]
fn stdin_is_private_anonymous_and_immutable() {
    let bytes = b"\0hello\xff\n";
    let mut file = File::from(stdin_file(bytes).unwrap());
    let metadata = file.metadata().unwrap();
    assert_eq!(metadata.nlink(), 0);
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert!(file.write(b"x").is_err());
    assert!(file.set_len(0).is_err());
    assert!(file.set_len(8192).is_err());
    let mut actual = Vec::new();
    file.read_to_end(&mut actual).unwrap();
    assert_eq!(actual, bytes);
    #[cfg(target_os = "macos")]
    assert_eq!(
        unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) } & libc::O_ACCMODE,
        libc::O_RDONLY
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) },
        libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE
    );
}

#[test]
fn empty_stdin_is_eof() {
    let mut file = File::from(stdin_file(&[]).unwrap());
    assert_eq!(file.read(&mut [0; 1]).unwrap(), 0);
}

#[test]
fn stdin_write_failure_leaves_no_file() {
    const CHILD: &str = "HYPERSHELL_STDIN_FAILURE_CHILD";
    const TEST: &str = concat!(module_path!(), "::stdin_write_failure_leaves_no_file");
    const MARKER: &str = "stdin write failure verified";
    if std::env::var_os(CHILD).is_some() {
        let limit = libc::rlimit {
            rlim_cur: 4,
            rlim_max: 4,
        };
        // SAFETY: only this disposable test subprocess receives the limit and signal disposition.
        unsafe {
            assert_ne!(libc::signal(libc::SIGXFSZ, libc::SIG_IGN), libc::SIG_ERR);
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
        }
        for _ in 0..3 {
            assert_eq!(
                stdin_file(&[0; 8192]).unwrap_err().raw_os_error(),
                Some(libc::EFBIG)
            );
        }
        assert_eq!(std::fs::read_dir(std::env::temp_dir()).unwrap().count(), 0);
        println!("{MARKER}");
        return;
    }
    let directory =
        std::env::temp_dir().join(format!("hypershell-stdin-failure-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    // libtest lists module paths without the crate name.
    let (_, test_name) = TEST.split_once("::").unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD, "1")
        .env("TMPDIR", &directory)
        .output()
        .unwrap();
    let count = std::fs::read_dir(&directory).unwrap().count();
    std::fs::remove_dir(&directory).unwrap();
    assert_eq!(count, 0);
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains(MARKER),
        "{output:?}"
    );
}
