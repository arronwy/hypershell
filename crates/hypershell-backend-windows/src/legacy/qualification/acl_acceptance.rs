//! Account-owned-file permission test, not a production authorizer.
use super::super::acl as legacy_acl;
use super::io_ok;
use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io,
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::Path,
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{Authorization::ConvertStringSidToSidW, GetLengthSid},
    Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
        READ_CONTROL, WRITE_DAC,
    },
};

fn file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

pub(crate) fn plan(
    root: &Path,
    local_account: &str,
    task_sid: &str,
) -> io::Result<legacy_acl::PlannedAcl> {
    let task = task_sid
        .strip_prefix("S-1-9-")
        .ok_or_else(|| io::Error::other("invalid fixture task SID"))?
        .split('-')
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?;
    let words: [u32; 4] = task
        .try_into()
        .map_err(|_| io::Error::other("invalid fixture task SID length"))?;
    let account: Vec<u16> = OsStr::new(local_account).encode_wide().chain([0]).collect();
    let mut psid = null_mut();
    // SAFETY: local conversion only; consume the copied SID before freeing it.
    let account_bytes = unsafe {
        io_ok(
            ConvertStringSidToSidW(account.as_ptr(), &mut psid),
            "convert exact disposable account SID",
        )?;
        let bytes =
            std::slice::from_raw_parts(psid.cast::<u8>(), GetLengthSid(psid) as usize).to_vec();
        LocalFree(psid);
        bytes
    };
    let allowed = file(&root.join("allowed.txt"))?;
    let protected = file(&root.join("protected-world.txt"))?;
    let owner = legacy_acl::inspect_owner(&allowed)?;
    if legacy_acl::inspect_owner(&protected)? != owner {
        return Err(io::Error::other("unexpected different fixture owners"));
    }
    let targets = vec![
        legacy_acl::ExactTarget {
            _parent_pins: Vec::new(),
            expected: legacy_acl::FileIdentity::inspect(&allowed)?,
            file: allowed,
            access: legacy_acl::ExactAccess::ReadWrite,
            original_path: None,
        },
        legacy_acl::ExactTarget {
            _parent_pins: Vec::new(),
            expected: legacy_acl::FileIdentity::inspect(&protected)?,
            file: protected,
            access: legacy_acl::ExactAccess::ReadOnly,
            original_path: None,
        },
    ];
    legacy_acl::plan_exact_files(targets, &owner, &account_bytes, words)
}
