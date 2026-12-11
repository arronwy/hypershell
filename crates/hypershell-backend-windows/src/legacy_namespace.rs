//! Disposable worker paths under exact handles. A flushed marker blocks
//! further admissions after an interrupted transaction; never sweep by name.
use crate::{
    legacy_acl::FileIdentity,
    legacy_journal_dir::{TrustedJournalDir, verify_record_security},
    legacy_journal_io::{JournalOpen, open_namespace_record, retire_record},
};
use std::{
    ffi::OsStr,
    fs::{self, File},
    io::{self, Read, Write},
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
            FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
        },
    },
    Win32::{
        Foundation::{
            LocalFree, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError,
            UNICODE_STRING,
        },
        Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        },
        Storage::FileSystem::{
            DELETE, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE,
            READ_CONTROL, SYNCHRONIZE,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};

const MAX_OBJECTS: usize = 1024;
const MAX_DEPTH: usize = 16;

pub(crate) struct Namespace {
    marker: File,
    marker_text: Vec<u8>,
    reservations: Vec<File>,
    scratch: Option<(PathBuf, File)>,
}

impl Namespace {
    pub(crate) fn begin(
        root: &TrustedJournalDir,
        workspace: BorrowedHandle<'_>,
        workspace_path: &Path,
        workspace_id: FileIdentity,
        reserved: &[PathBuf],
        scratch: &Path,
        worker: &str,
    ) -> io::Result<Self> {
        crate::legacy_identity::pinned_sid(worker)?;
        let header = RecoveryHeader {
            boot: crate::legacy_boot::current()?,
            workspace: checked_text(workspace_path)?,
            workspace_serial: workspace_id.volume_serial,
            workspace_file: workspace_id.file_index,
            reserved: reserved
                .iter()
                .map(|p| checked_text(p))
                .collect::<io::Result<_>>()?,
            scratch: checked_text(scratch)?,
        };
        let mut marker_text = format!(
            "HSLNAMESPACE2\n{}\n",
            serde_json::to_string(&header).map_err(io::Error::other)?
        )
        .into_bytes();
        // Reserve space for every bounded full-path receipt before any mutation.
        let receipts_bytes = header
            .reserved
            .iter()
            .chain([&header.scratch])
            .map(|p| 27 + p.len())
            .sum::<usize>();
        if marker_text.len() + receipts_bytes > 4096 {
            return Err(io::Error::other("Legacy namespace record limit"));
        }
        let mut marker =
            open_namespace_record(root.as_handle(), JournalOpen::CreateNew).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("Legacy namespace requires a fresh transaction: {e}"),
                )
            })?;
        verify_record_security(&marker)?;
        marker.write_all(&marker_text)?;
        marker.sync_all()?;

        let locked = "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";
        // Keep cleanup access on normally inherited descendants, including
        // per-user Windows cache files whose creator default DACL omits SYSTEM.
        // Reserved project directories keep their separate non-inheriting ACL.
        let writable =
            format!("O:SYG:SYD:P(A;OICI;FA;;;SY)(A;;FA;;;BA)(A;OICI;0x1201bf;;;{worker})");
        let mut reservations = Vec::new();
        let setup = (|| -> io::Result<(PathBuf, File)> {
            for name in reserved {
                let leaf = name
                    .file_name()
                    .and_then(OsStr::to_str)
                    .filter(|name| matches!(*name, ".git" | ".agents" | ".codex"))
                    .ok_or_else(|| io::Error::other("unexpected reserved Legacy name"))?;
                let directory = create_protected(workspace, OsStr::new(leaf), locked)?;
                record_created(&mut marker, &mut marker_text, name, &directory)?;
                reservations.push(directory);
            }
            let leaf = scratch
                .file_name()
                .and_then(OsStr::to_str)
                .filter(|name| {
                    name.starts_with("hypershell-")
                        && name.len() < 64
                        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
                .ok_or_else(|| io::Error::other("unexpected Legacy scratch name"))?;
            let directory = create_protected(root.as_handle(), OsStr::new(leaf), &writable)?;
            record_created(&mut marker, &mut marker_text, scratch, &directory)?;
            Ok((scratch.to_owned(), directory))
        })();
        let scratch = match setup {
            Ok(scratch) => Some(scratch),
            Err(error) => {
                // Don't clear the marker on an uncertain create/persistence
                // failure; preserve identities for trusted recovery.
                return Err(error);
            }
        };
        Ok(Self {
            marker,
            marker_text,
            reservations,
            scratch,
        })
    }

    /// Caller may only invoke this once the same Job is confirmed empty and
    /// filesystem ACLs restored. A failed cleanup leaves the admission marker.
    pub(crate) fn finish(mut self, root: &TrustedJournalDir) -> io::Result<()> {
        let (path, scratch) = self
            .scratch
            .take()
            .ok_or_else(|| io::Error::other("missing Legacy scratch"))?;
        let mut left = MAX_OBJECTS;
        remove_descendants(&scratch, &path, 0, &mut left)
            .map_err(|error| io::Error::other(format!("Legacy scratch contents: {error}")))?;
        retire_record(scratch)
            .map_err(|error| io::Error::other(format!("Legacy scratch directory: {error}")))?;
        for directory in self.reservations.drain(..).rev() {
            // No recurse: these are protected reserved names; a surprise
            // entry blocks cleanup rather than losing a caller's file.
            retire_record(directory).map_err(|error| {
                io::Error::other(format!("Legacy protected reservation retirement: {error}"))
            })?;
        }
        retire_marker(root, self.marker, &self.marker_text)
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RecoveryHeader {
    boot: [u8; 16],
    workspace: String,
    workspace_serial: u32,
    workspace_file: u64,
    reserved: Vec<String>,
    scratch: String,
}

fn checked_text(path: &Path) -> io::Result<String> {
    path.to_str()
        .filter(|s| !s.contains(['\r', '\n']) && !s.contains('\0'))
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("Legacy namespace path is not canonical text"))
}

fn read_recovery_marker(root: &TrustedJournalDir) -> io::Result<(File, Vec<u8>, RecoveryHeader)> {
    let mut marker = open_namespace_record(root.as_handle(), JournalOpen::Read)?;
    verify_record_security(&marker)?;
    let mut bytes = Vec::new();
    (&mut marker).take(4097).read_to_end(&mut bytes)?;
    let header = parse_recovery_header(&bytes)?;
    Ok((marker, bytes, header))
}

fn parse_recovery_header(bytes: &[u8]) -> io::Result<RecoveryHeader> {
    let text = std::str::from_utf8(bytes).map_err(io::Error::other)?;
    let (line, _) = text
        .strip_prefix("HSLNAMESPACE2\n")
        .and_then(|body| body.split_once('\n'))
        .filter(|_| bytes.len() <= 4096 && bytes.ends_with(b"\n"))
        .ok_or_else(|| {
            io::Error::other("Legacy namespace recovery record is incomplete or unsupported")
        })?;
    let header: RecoveryHeader = serde_json::from_str(line).map_err(io::Error::other)?;
    if header.boot == [0; 16] || header.reserved.len() > 3 {
        return Err(io::Error::other("invalid Legacy namespace recovery header"));
    }
    Ok(header)
}

pub(crate) fn from_earlier_boot(root: &TrustedJournalDir, boot: [u8; 16]) -> io::Result<bool> {
    let (_, _, header) = read_recovery_marker(root)?;
    Ok(header.boot != boot)
}

pub(crate) fn recover(
    root: &TrustedJournalDir,
    install_path: &Path,
    caller: &[u8; 28],
    boot: [u8; 16],
) -> io::Result<()> {
    use crate::legacy_file_plan::same_local_path;
    let (marker, bytes, header) = read_recovery_marker(root)?;
    if header.boot == boot {
        return Err(io::Error::other(
            "Legacy recovery requires a full Windows restart",
        ));
    }
    let workspace = Path::new(&header.workspace);
    let workspace =
        crate::legacy_registration::Registration::pin_recovery_workspace(root, workspace, caller)?;
    if workspace.object.identity.volume_serial != header.workspace_serial
        || workspace.object.identity.file_index != header.workspace_file
        || header.workspace_serial != root.volume_serial()
    {
        return Err(io::Error::other(
            "Legacy recovery workspace identity changed",
        ));
    }
    let mut targets = std::collections::BTreeMap::new();
    for path in &header.reserved {
        let path = Path::new(path);
        let leaf = path
            .file_name()
            .and_then(OsStr::to_str)
            .filter(|name| matches!(*name, ".git" | ".agents" | ".codex"))
            .ok_or_else(|| io::Error::other("invalid Legacy reserved recovery name"))?;
        if !same_local_path(
            path.parent().unwrap_or(Path::new("")),
            Path::new(&header.workspace),
        )? || targets
            .insert(leaf, (path, workspace.handle(), false, None))
            .is_some()
        {
            return Err(io::Error::other("invalid Legacy reserved recovery path"));
        }
    }
    let scratch = Path::new(&header.scratch);
    let leaf = scratch
        .file_name()
        .and_then(OsStr::to_str)
        .filter(|name| scratch_leaf(name))
        .ok_or_else(|| io::Error::other("invalid Legacy scratch recovery name"))?;
    if !same_local_path(scratch.parent().unwrap_or(Path::new("")), install_path)?
        || targets
            .insert(leaf, (scratch, root.as_handle(), true, None))
            .is_some()
    {
        return Err(io::Error::other("invalid Legacy scratch recovery path"));
    }
    // The flushed header describes every intended creation. Refuse a path
    // that exists without a matching receipt, even after restart.
    let text = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
    for line in text.lines().skip(2) {
        let mut fields = line.splitn(3, ':');
        let serial = fields.next().and_then(|s| u32::from_str_radix(s, 16).ok());
        let index = fields.next().and_then(|s| u64::from_str_radix(s, 16).ok());
        let path = fields.next().map(Path::new);
        let Some((serial, index, path)) = serial.zip(index).zip(path).map(|((a, b), c)| (a, b, c))
        else {
            return Err(io::Error::other("invalid Legacy namespace receipt"));
        };
        let leaf = path.file_name().and_then(OsStr::to_str).unwrap_or_default();
        let (expected, _, _, id) = targets
            .get_mut(leaf)
            .ok_or_else(|| io::Error::other("unexpected Legacy namespace receipt"))?;
        if *expected != path || id.is_some() || index == 0 || serial != root.volume_serial() {
            return Err(io::Error::other(
                "invalid Legacy namespace receipt identity",
            ));
        }
        *id = Some(FileIdentity {
            volume_serial: serial,
            file_index: index,
            directory: true,
        });
    }

    // Validate all handles before touching any target. For a missing recorded
    // target, also verify it did not move elsewhere on the pinned volume.
    let mut pinned = Vec::new();
    for (leaf, (path, parent, is_scratch, id)) in targets {
        match relative(parent, OsStr::new(leaf), null_mut(), false) {
            Ok(file) if id == Some(FileIdentity::inspect(&file)?) => {
                if !is_scratch {
                    verify_record_security(&file)?;
                }
                pinned.push((path, file, is_scratch));
            }
            Ok(_) => {
                return Err(io::Error::other(
                    "Legacy recovery found an unrecognized directory",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if let Some(id) = id {
                    match crate::legacy_run_record::open_by_id(root, id, FILE_READ_ATTRIBUTES) {
                        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                        Err(error) => return Err(error),
                        Ok(_) => return Err(io::Error::other("Legacy recovery directory moved")),
                    }
                }
            }
            Err(error) => return Err(error),
        }
    }

    for (path, file, is_scratch) in pinned {
        if is_scratch {
            remove_descendants(&file, path, 0, &mut { MAX_OBJECTS })?;
        }
        // Protected reservations are deleted only if empty.
        retire_record(file)?;
    }
    retire_marker(root, marker, &bytes)
}

fn scratch_leaf(name: &str) -> bool {
    name.starts_with("hypershell-")
        && name.len() < 64
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

fn retire_marker(root: &TrustedJournalDir, marker: File, expected: &[u8]) -> io::Result<()> {
    let id = FileIdentity::inspect(&marker)?;
    drop(marker);
    let mut marker = open_namespace_record(root.as_handle(), JournalOpen::Retire)?;
    verify_record_security(&marker)?;
    let mut observed = Vec::new();
    (&mut marker).take(4097).read_to_end(&mut observed)?;
    if FileIdentity::inspect(&marker)? != id || observed != expected {
        return Err(io::Error::other("Legacy namespace record changed"));
    }
    retire_record(marker)
}

fn record_created(
    marker: &mut File,
    bytes: &mut Vec<u8>,
    path: &Path,
    file: &File,
) -> io::Result<()> {
    let id = FileIdentity::inspect(file)?;
    if !id.directory {
        return Err(io::Error::other("expected Legacy directory identity"));
    }
    let entry = format!(
        "{:08x}:{:016x}:{}\n",
        id.volume_serial,
        id.file_index,
        path.display()
    );
    if bytes.len() + entry.len() > 4096 {
        return Err(io::Error::other("Legacy namespace record limit"));
    }
    marker.write_all(entry.as_bytes())?;
    marker.sync_all()?;
    bytes.extend_from_slice(entry.as_bytes());
    Ok(())
}

fn create_protected(parent: BorrowedHandle<'_>, name: &OsStr, sddl: &str) -> io::Result<File> {
    let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut sd = null_mut();
    // SAFETY: bounded NUL-terminated descriptor and live out pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let file = relative(parent, name, sd, true);
    unsafe {
        LocalFree(sd);
    }
    file
}

fn relative(
    parent: BorrowedHandle<'_>,
    name: &OsStr,
    descriptor: *mut core::ffi::c_void,
    create: bool,
) -> io::Result<File> {
    let mut wide: Vec<u16> = name.encode_wide().collect();
    if wide.is_empty()
        || wide.len() > 255
        || wide == [46]
        || wide == [46, 46]
        || wide.iter().any(|c| matches!(c, 0 | 0x2f | 0x3a | 0x5c))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid relative Legacy namespace leaf",
        ));
    }
    let length = (wide.len() * 2) as u16;
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: wide.as_mut_ptr(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: descriptor.cast(),
        ..Default::default()
    };
    let mut raw = null_mut();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: live parent handle, local one-component relative no-follow,
    // live outputs. Never opens an alias following a workload's reparse.
    let code = unsafe {
        NtCreateFile(
            &mut raw,
            DELETE | READ_CONTROL | FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &attrs,
            &mut status,
            null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            if create { FILE_CREATE } else { FILE_OPEN },
            FILE_OPEN_REPARSE_POINT
                | FILE_SYNCHRONOUS_IO_NONALERT
                | if create { FILE_DIRECTORY_FILE } else { 0 },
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
        return Err(io::Error::other("Legacy namespace returned no handle"));
    }
    Ok(unsafe { File::from_raw_handle(raw) })
}

fn remove_descendants(root: &File, path: &Path, depth: usize, left: &mut usize) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other("Legacy scratch depth exceeded"));
    }
    let entries = fs::read_dir(path).map_err(|error| {
        io::Error::other(format!(
            "Legacy directory enumeration at depth {depth}: {error}"
        ))
    })?;
    for entry in entries {
        if *left == 0 {
            return Err(io::Error::other("Legacy scratch entry count exceeded"));
        }
        *left -= 1;
        let entry = entry?;
        let file =
            relative(root.as_handle(), &entry.file_name(), null_mut(), false).map_err(|error| {
                io::Error::other(format!(
                    "Legacy scratch object open at depth {depth}: {error}"
                ))
            })?;
        // An unexpected alias, link or reparse keeps the run fail-closed.
        if FileIdentity::inspect(&file)?.directory {
            remove_descendants(&file, &entry.path(), depth + 1, left)?;
        }
        retire_record(file).map_err(|error| {
            io::Error::other(format!(
                "Legacy scratch object retirement at depth {depth}: {error}"
            ))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_header_requires_version_complete_framing_and_boot_marker() {
        let mut record = RecoveryHeader {
            boot: [7; 16],
            workspace: "C:/Projects/Test".into(),
            workspace_serial: 123,
            workspace_file: 456,
            reserved: vec!["C:/Projects/Test/.git".into()],
            scratch: "C:/ProgramData/HyperShell/Legacy/hypershell-test".into(),
        };
        let encode = |record: &RecoveryHeader| {
            format!(
                "HSLNAMESPACE2\n{}\n",
                serde_json::to_string(record).unwrap()
            )
            .into_bytes()
        };
        let bytes = encode(&record);
        assert_eq!(parse_recovery_header(&bytes).unwrap().boot, [7; 16]);
        assert!(parse_recovery_header(&bytes[..bytes.len() - 1]).is_err());
        assert!(parse_recovery_header(b"HSLNAMESPACE1\n").is_err());
        record.boot = [0; 16];
        assert!(parse_recovery_header(&encode(&record)).is_err());
    }
}
