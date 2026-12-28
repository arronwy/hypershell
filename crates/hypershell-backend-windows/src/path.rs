use hypershell_core::execution::ExecutionError;
use std::{
    ffi::OsStr,
    io,
    path::{Component, Path, Prefix},
};

pub(crate) fn text(value: &OsStr) -> Result<String, ExecutionError> {
    value
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| ExecutionError::Rejected("Windows requires Unicode task inputs".into()))
}

pub(crate) fn local_path(
    field: &str,
    path: &Path,
    allow_root: bool,
) -> Result<String, ExecutionError> {
    windows_path(field, path, allow_root, false)
}

pub(crate) fn windows_path(
    field: &str,
    path: &Path,
    allow_root: bool,
    allow_wildcards: bool,
) -> Result<String, ExecutionError> {
    let rejected =
        || ExecutionError::Unsupported(format!("{field} requires a local Windows drive path"));
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(rejected());
    };
    let drive = match prefix.kind() {
        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => drive,
        _ => return Err(rejected()),
    };
    if parts.next() != Some(Component::RootDir)
        || (!allow_root && parts.as_path().as_os_str().is_empty())
    {
        return Err(rejected());
    }
    let root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
    use windows_sys::Win32::{
        Storage::FileSystem::GetDriveTypeW,
        System::WindowsProgramming::{DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE},
    };
    // SAFETY: root is a NUL-terminated drive root and remains live for the call.
    if !matches!(
        unsafe { GetDriveTypeW(root.as_ptr()) },
        DRIVE_FIXED | DRIVE_RAMDISK | DRIVE_REMOVABLE
    ) {
        return Err(rejected());
    }
    for atom in parts {
        let Component::Normal(segment) = atom else {
            return Err(rejected());
        };
        let segment = text(segment)?;
        if segment.contains([':', '\0', '<', '>', '|', '"'])
            || segment.ends_with(['.', ' '])
            || (!allow_wildcards && segment.contains(['*', '?']))
        {
            return Err(rejected());
        }
    }
    text(path.as_os_str())
}

pub(crate) fn system_directory() -> io::Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::{
        Foundation::MAX_PATH, System::SystemInformation::GetSystemDirectoryW,
    };

    let mut buffer = [0; MAX_PATH as usize];
    // SAFETY: the pointer is writable for the supplied number of UTF-16 code units.
    let size = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), MAX_PATH) } as usize;
    if size == 0 {
        return Err(io::Error::last_os_error());
    }
    if size >= buffer.len() {
        return Err(io::Error::other(
            "Windows system directory exceeds MAX_PATH",
        ));
    }
    let directory = std::ffi::OsString::from_wide(&buffer[..size]);
    Ok(std::path::PathBuf::from(directory))
}

pub(crate) fn system_command_interpreter() -> io::Result<std::path::PathBuf> {
    Ok(system_directory()?.join("cmd.exe"))
}
