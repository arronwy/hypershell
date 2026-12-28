mod acl_acceptance;
mod desktop;
mod guard_acceptance;
mod legacy_test_account;

fn io_ok(value: i32, api: &str) -> std::io::Result<()> {
    if value == 0 {
        Err(std::io::Error::other(format!(
            "{api}: {}",
            std::io::Error::last_os_error()
        )))
    } else {
        Ok(())
    }
}

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain([0]).collect()
}
