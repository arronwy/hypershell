//! Native identity and path queries for compiling Windows profiles.

use super::{PolicyError, invalid};
use std::{
    ffi::OsString,
    fs::OpenOptions,
    os::windows::{
        ffi::OsStringExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::null_mut,
};
use windows_sys::{
    Win32::{
        Security::{TOKEN_DUPLICATE, TOKEN_QUERY},
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
            GetFileInformationByHandle,
        },
        System::{
            Com::CoTaskMemFree,
            Environment::ExpandEnvironmentStringsForUserW,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
        UI::Shell::{
            FOLDERID_Profile, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX64,
            FOLDERID_ProgramFilesX86, FOLDERID_Windows, SHGetKnownFolderPath,
        },
    },
    core::GUID,
};

pub(super) fn account_home() -> Result<Option<PathBuf>, PolicyError> {
    known_folder(&FOLDERID_Profile)
}

pub(super) fn known_directory(binding: &str) -> Result<Option<PathBuf>, PolicyError> {
    let folder = match binding {
        "HOST_PROGRAM_FILES" => FOLDERID_ProgramFiles,
        "HOST_PROGRAM_FILES_X64" => FOLDERID_ProgramFilesX64,
        "HOST_PROGRAM_FILES_X86" => FOLDERID_ProgramFilesX86,
        "HOST_WINDOWS" => FOLDERID_Windows,
        _ => {
            return Err(invalid(format!(
                "unknown Windows directory binding: {binding}"
            )));
        }
    };
    known_folder(&folder)
}

fn known_folder(folder: &GUID) -> Result<Option<PathBuf>, PolicyError> {
    let mut raw = null_mut();
    // SAFETY: the result is an OS-allocated NUL-terminated path.
    let hr = unsafe { SHGetKnownFolderPath(folder, 0, null_mut(), &mut raw) };
    if hr < 0 || raw.is_null() {
        if !raw.is_null() {
            unsafe { CoTaskMemFree(raw.cast()) };
        }
        return Err(invalid(format!(
            "cannot resolve Windows known folder: {hr:#x}"
        )));
    }
    // SAFETY: SHGetKnownFolderPath allocated a string which is live until freed.
    let path = unsafe {
        let mut len = 0;
        while *raw.add(len) != 0 {
            len += 1;
        }
        let path = OsString::from_wide(std::slice::from_raw_parts(raw, len));
        CoTaskMemFree(raw.cast());
        PathBuf::from(path)
    };
    Ok(Some(path))
}

pub(super) fn local_app_data(home: &Path) -> Option<PathBuf> {
    // KnownFolder can expand a forged USERPROFILE. Query the real account's
    // token and require the path to remain inside the verified home.
    let mut token = null_mut();
    // SAFETY: OpenProcessToken writes an owned handle on success.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut token,
        )
    } == 0
    {
        return None;
    }
    // SAFETY: the successful OpenProcessToken call transferred ownership.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut path = vec![0; 32_767];
    // SAFETY: the token and NUL-terminated input are live, and path is writable.
    if unsafe {
        ExpandEnvironmentStringsForUserW(
            token.as_raw_handle(),
            windows_sys::w!("%LOCALAPPDATA%"),
            path.as_mut_ptr(),
            path.len() as u32,
        )
    } == 0
    {
        return None;
    }
    let len = path.iter().position(|unit| *unit == 0)?;
    let path = PathBuf::from(OsString::from_wide(&path[..len]));
    let relative = path.strip_prefix(home).ok()?;
    (!relative.as_os_str().is_empty()
        && path.is_dir()
        && path.canonicalize().ok()? == home.canonicalize().ok()?.join(relative))
    .then_some(path)
}

pub(super) fn singly_linked_file(path: &Path) -> bool {
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    else {
        return false;
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file owns the handle and info is a writable output buffer.
    let valid = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } != 0;
    valid
        && info.nNumberOfLinks == 1
        && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
        && file.metadata().is_ok_and(|metadata| metadata.is_file())
}
