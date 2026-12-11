//! Single-component file operations relative to a pinned Legacy journal directory.
use std::{
    fs::File,
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle},
    ptr::{null, null_mut},
};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
            FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
        },
    },
    Win32::{
        Foundation::{
            OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ,
            FILE_TRAVERSE, FILE_TYPE_DISK, FileDispositionInfo, GetFileInformationByHandle,
            GetFileType, SYNCHRONIZE, SetFileInformationByHandle,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};

#[derive(Clone, Copy)]
pub(crate) enum JournalOpen {
    CreateNew,
    Read,
    Retire,
}

/// Caller supplies the held installer-validated directory, not a bare path.
/// The untrusted payload cannot choose a name: only one fixed-format leaf
/// is submitted relative to that handle. Sharing is refused while validating.
pub(crate) fn open_run_record(
    directory: BorrowedHandle<'_>,
    lease_id: u128,
    use_for: JournalOpen,
) -> io::Result<File> {
    if lease_id == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "zero Legacy journal lease ID",
        ));
    }
    open_fixed_leaf(directory, &format!("{lease_id:032x}.run"), use_for)
}

pub(crate) fn open_installation_record(
    directory: BorrowedHandle<'_>,
    use_for: JournalOpen,
) -> io::Result<File> {
    open_fixed_leaf(directory, "installation-v1", use_for)
}

pub(crate) fn open_registration_record(
    directory: BorrowedHandle<'_>,
    use_for: JournalOpen,
) -> io::Result<File> {
    open_fixed_leaf(directory, "registration-v1", use_for)
}

/// Open exactly one validated component under a live parent. Neither
/// intermediate reparses nor names chosen solely by an untrusted request
/// are allowed. Deny new data writes/deletes while the handle lives.
pub(crate) fn pin_component(
    directory: BorrowedHandle<'_>,
    component: &[u16],
    child_directory: bool,
) -> io::Result<File> {
    open_component(directory, component, child_directory, None)
}

pub(crate) fn open_component(
    directory: BorrowedHandle<'_>,
    component: &[u16],
    child_directory: bool,
    acl_rights: Option<u32>,
) -> io::Result<File> {
    if component.is_empty()
        || component.len() > 255
        || component
            .iter()
            .any(|&c| matches!(c, 0 | 0x2f | 0x3a | 0x5c))
        || component == [0x2e]
        || component == [0x2e, 0x2e]
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected one Legacy path component",
        ));
    }
    let mut name = component.to_vec();
    let len = (name.len() * size_of::<u16>()) as u16;
    let name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: name.as_mut_ptr(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: directory.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        ..Default::default()
    };
    let mut raw = null_mut();
    let mut iosb = IO_STATUS_BLOCK::default();
    let (access, kind) = if child_directory {
        (FILE_TRAVERSE, FILE_DIRECTORY_FILE)
    } else {
        (FILE_READ_DATA, FILE_NON_DIRECTORY_FILE)
    };
    // SAFETY: all native structures are live and the parent handle is held.
    let code = unsafe {
        NtCreateFile(
            &mut raw,
            acl_rights.unwrap_or(access) | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &attrs,
            &mut iosb,
            null(),
            0,
            FILE_SHARE_READ
                | if acl_rights.is_some() {
                    windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE
                } else {
                    0
                },
            FILE_OPEN,
            kind | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if code < 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(code) } as i32,
        ));
    }
    if raw.is_null() {
        return Err(io::Error::other("Legacy path pin returned no handle"));
    }
    Ok(unsafe { File::from_raw_handle(raw) })
}

pub(crate) fn open_worker_secret(
    directory: BorrowedHandle<'_>,
    use_for: JournalOpen,
) -> io::Result<File> {
    open_fixed_leaf(directory, "worker-dpapi-v1", use_for)
}

#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn open_namespace_record(
    directory: BorrowedHandle<'_>,
    mode: JournalOpen,
) -> io::Result<File> {
    open_fixed_leaf(directory, "namespace-v1", mode)
}

fn open_fixed_leaf(
    directory: BorrowedHandle<'_>,
    leaf: &str,
    use_for: JournalOpen,
) -> io::Result<File> {
    let mut name: Vec<u16> = leaf.encode_utf16().collect();
    let len = (name.len() * size_of::<u16>()) as u16;
    let name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: name.as_mut_ptr(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: directory.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        ..Default::default()
    };
    let (access, disposition) = match use_for {
        JournalOpen::CreateNew => (FILE_GENERIC_WRITE | FILE_GENERIC_READ, FILE_CREATE),
        JournalOpen::Read => (FILE_GENERIC_READ, FILE_OPEN),
        JournalOpen::Retire => (FILE_GENERIC_READ | DELETE, FILE_OPEN),
    };
    let mut raw = null_mut();
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: valid directory handle, live filename buffer and writable outputs.
    let code = unsafe {
        NtCreateFile(
            &mut raw,
            access,
            &attrs,
            &mut iosb,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            0,
            disposition,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if code < 0 {
        // SAFETY: conversion accepts any NTSTATUS.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(code) } as i32,
        ));
    }
    if raw.is_null() {
        return Err(io::Error::other(
            "no file handle for Legacy recovery record",
        ));
    }
    // SAFETY: success returned an independently owned handle.
    let file = unsafe { File::from_raw_handle(raw) };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle and output buffer are live.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.nNumberOfLinks != 1
        || info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Legacy journal record is not a single ordinary disk file",
        ));
    }
    Ok(file)
}

/// Delete the very handle already read and verified by the caller, never
/// another name that can be substituted between validation and deletion.
pub(crate) fn retire_record(file: File) -> io::Result<()> {
    let mut disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: retire opened a live handle with DELETE access.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&mut disposition as *mut FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    drop(file);
    Ok(())
}
