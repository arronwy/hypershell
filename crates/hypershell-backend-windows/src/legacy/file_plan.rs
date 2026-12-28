//! Read-only preflight for explicit Windows Legacy authorization.
//! A successful plan is not enforcement: the provisioner must protect against
//! namespace/ACL races while applying and verifying the plan before launch.

use super::acl::{self, ExactAccess, ExactTarget, FileIdentity, PlannedAcl};
use crate::path::ordinal_eq;
use hypershell_core::{
    execution::ExecutionError,
    policy::{v1::WINDOWS_LEGACY_BACKEND, PolicySnapshot},
};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle},
    },
    path::{Component, Path, PathBuf},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Storage::FileSystem::{
        FileCaseSensitiveInfo, GetDriveTypeW, GetFileInformationByHandleEx, GetVolumeInformationW,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_CASE_SENSITIVE_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_TRAVERSE,
        READ_CONTROL, WRITE_DAC,
    },
    System::WindowsProgramming::DRIVE_FIXED,
};

const MAX_OBJECTS: usize = 16_384;
const MAX_PATH_COMPONENTS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedObject {
    pub(crate) path: PathBuf,
    pub(crate) identity: FileIdentity,
    pub(crate) links: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LegacyFilePlan {
    /// The provisioner must create this exact absent leaf exclusively with a
    /// protected ACL, and re-check the parent by handle before creation.
    pub(crate) create_scratch: PathBuf,
    pub(crate) workspace: PathBuf,
    pub(crate) read_only: Vec<PathBuf>,
    /// These paths are optional only while absent. Re-check before launch.
    pub(crate) absent_optional: Vec<PathBuf>,
    /// For revalidation only: a snapshot is not a substitute for protected
    /// parent directories, handle-based mutation or serialization.
    pub(crate) workspace_objects: Vec<VerifiedObject>,
    pub(crate) writable_roots: Vec<PathBuf>,
}

fn refused(message: &str, path: &Path) -> ExecutionError {
    ExecutionError::Unsupported(format!("Legacy filesystem: {message}: {}", path.display()))
}

fn inspect_failed(path: &Path, error: io::Error) -> ExecutionError {
    io::Error::new(
        error.kind(),
        format!("Legacy filesystem: {}: {error}", path.display()),
    )
    .into()
}

#[derive(Debug)]
struct LocalPath {
    drive: u8,
    parts: Vec<Vec<u16>>,
}

fn local(path: &Path) -> Result<LocalPath, ExecutionError> {
    let invalid = || refused("expected a normalized local drive path", path);
    let (drive, _, components) = crate::path::disk_root(path).ok_or_else(invalid)?;
    let mut parts = Vec::new();
    for component in components {
        let Component::Normal(component) = component else {
            return Err(invalid());
        };
        let part = component.encode_wide().collect::<Vec<_>>();
        if parts.len() >= MAX_PATH_COMPONENTS
            || part.is_empty()
            || part.len() > 255
            || part.last().is_some_and(|end| matches!(*end, 0x20 | 0x2e))
            || part.iter().any(|unit| {
                matches!(
                    *unit,
                    0..=31 | 0x22 | 0x2a | 0x3a | 0x3c | 0x3e | 0x3f | 0x7c
                )
            })
        {
            return Err(invalid());
        }
        // Avoid DOS device aliases, including file extensions on these names.
        let text = component.to_string_lossy().to_ascii_uppercase();
        let base = text
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end_matches(' ');
        if matches!(base, "AUX" | "CON" | "CONIN$" | "CONOUT$" | "NUL" | "PRN")
            || ["COM", "LPT"].iter().any(|prefix| {
                base.strip_prefix(prefix).is_some_and(|suffix| {
                    matches!(
                        suffix,
                        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                    )
                })
            })
        {
            return Err(invalid());
        }
        parts.push(part);
    }
    Ok(LocalPath { drive, parts })
}

impl LocalPath {
    fn within(&self, parent: &Self) -> bool {
        self.drive == parent.drive
            && self.parts.len() >= parent.parts.len()
            && self
                .parts
                .iter()
                .zip(&parent.parts)
                .all(|(a, b)| ordinal_eq(a, b))
    }

    fn same(&self, other: &Self) -> bool {
        self.parts.len() == other.parts.len() && self.within(other)
    }
}

fn require_ntfs(path: &Path, key: &LocalPath) -> Result<(), ExecutionError> {
    let drive = [u16::from(key.drive), b':' as u16, b'\\' as u16, 0];
    let mut name = [0u16; 32];
    // SAFETY: a NUL-terminated drive root and the bounded out buffer are live.
    let fixed = unsafe { GetDriveTypeW(drive.as_ptr()) } == DRIVE_FIXED;
    let ok = fixed
        && unsafe {
            GetVolumeInformationW(
                drive.as_ptr(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                name.as_mut_ptr(),
                name.len() as u32,
            ) != 0
        };
    if !ok || &name[..5] != [b'N' as u16, b'T' as u16, b'F' as u16, b'S' as u16, 0] {
        return Err(refused("only fixed NTFS volumes are qualified", path));
    }
    Ok(())
}

fn is_system_image(key: &LocalPath) -> bool {
    crate::path::system_directory()
        .ok()
        .and_then(|path| local(&path).ok())
        .is_some_and(|system| key.within(&system) && !key.same(&system))
}

fn inspect(path: &Path, allow_image_links: bool) -> Result<VerifiedObject, ExecutionError> {
    // Open for attributes, not data or write access. Do not follow a final
    // reparse point. The planner also checks every existing ancestor.
    let handle = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .map_err(|error| inspect_failed(path, error))?;
    inspect_handle_with_links(&handle, path, allow_image_links)
}

fn inspect_handle(handle: &File, path: &Path) -> Result<VerifiedObject, ExecutionError> {
    inspect_handle_with_links(handle, path, false)
}

fn inspect_handle_with_links(
    handle: &File,
    path: &Path,
    allow_image_links: bool,
) -> Result<VerifiedObject, ExecutionError> {
    let (identity, links) =
        FileIdentity::observe(handle).map_err(|error| inspect_failed(path, error))?;
    if identity.directory {
        let mut case: FILE_CASE_SENSITIVE_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: the native call receives a live directory handle and a
        // suitably sized writable output buffer.
        if unsafe {
            GetFileInformationByHandleEx(
                handle.as_raw_handle(),
                FileCaseSensitiveInfo,
                (&mut case as *mut FILE_CASE_SENSITIVE_INFO).cast(),
                std::mem::size_of_val(&case) as u32,
            )
        } == 0
        {
            return Err(inspect_failed(path, io::Error::last_os_error()));
        }
        if case.Flags != 0 {
            return Err(refused(
                "case-sensitive directory or unknown directory name policy",
                path,
            ));
        }
    }

    if !identity.directory && (links == 0 || (links > 1 && !allow_image_links)) {
        return Err(refused("file has multiple or unknown hard links", path));
    }
    Ok(VerifiedObject {
        path: path.to_path_buf(),
        identity,
        links,
    })
}

fn checked_existing(
    path: &Path,
    key: &LocalPath,
    allow_image_links: bool,
) -> Result<VerifiedObject, ExecutionError> {
    // Outside-to-inside ordering ensures an already present reparse ancestor
    // is observed without first inspecting the object it points to.
    let ancestors = path.ancestors().collect::<Vec<_>>();
    let mut object = None;
    for ancestor in ancestors.into_iter().rev().filter(|p| p.has_root()) {
        let inspected = inspect(ancestor, ancestor == path && allow_image_links)?;
        if ancestor != path && !inspected.identity.directory {
            return Err(refused("non-directory ancestor", ancestor));
        }
        object = Some(inspected);
    }
    let canonical = fs::canonicalize(path).map_err(|error| inspect_failed(path, error))?;
    if !key.same(&local(&canonical)?) {
        return Err(refused("noncanonical alias or redirected path", path));
    }
    object.ok_or_else(|| refused("object unavailable", path))
}

/// Read-only identity preflight; a successful observation does not hold
/// the namespace stable or authorize execution.
#[cfg(test)]
fn inspect_job_object(path: &Path) -> Result<VerifiedObject, ExecutionError> {
    let key = local(path)?;
    if key.parts.is_empty() {
        return Err(refused("volume root cannot be a job object", path));
    }
    require_ntfs(path, &key)?;
    // Servicing may link the exact System32 PowerShell image into WinSxS.
    checked_existing(path, &key, is_system_image(&key))
}

pub(crate) struct PinnedObject {
    pub(crate) object: VerifiedObject,
    _chain: Vec<File>,
}

impl PinnedObject {
    pub(crate) fn handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self._chain.last().expect("pinned object").as_handle()
    }

    fn verify_anchor(&self, root: &Path, depth: usize, identity: FileIdentity) -> io::Result<()> {
        let anchor = inspect_handle(&self._chain[depth], root).map_err(io::Error::other)?;
        if anchor.identity == identity {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy admitted workspace identity changed",
        ))
    }

    /// Ownership can change while the directory is pinned in the admission queue.
    pub(crate) fn verify_workspace_owner(&self, caller: &[u8; 28]) -> io::Result<FileIdentity> {
        let file = self._chain.last().expect("pinned object");
        let identity = FileIdentity::inspect(file)?;
        if !identity.directory
            || identity != self.object.identity
            || super::acl::workspace_owner(file)? != caller
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Legacy workspace is outside the authenticated caller scope",
            ));
        }
        Ok(identity)
    }
}

/// Walk an exact local path one component at a time under native held
/// handles. The chain and final data reader remain pinned for the receipt.
pub(crate) fn same_local_path(left: &Path, right: &Path) -> io::Result<bool> {
    Ok(local(left)
        .map_err(io::Error::other)?
        .same(&local(right).map_err(io::Error::other)?))
}

pub(crate) fn local_path_within(path: &Path, parent: &Path) -> io::Result<bool> {
    Ok(local(path)
        .map_err(io::Error::other)?
        .within(&local(parent).map_err(io::Error::other)?))
}

pub(crate) fn pin_trusted_image(path: &Path) -> io::Result<PinnedObject> {
    pin_with_final_access(path, false, None, None, true, false).map_err(io::Error::other)
}

fn pin_with_final_access(
    path: &Path,
    is_directory: bool,
    acl_rights: Option<u32>,
    workspace_root_depth: Option<usize>,
    trusted_install: bool,
    allow_links: bool,
) -> Result<PinnedObject, ExecutionError> {
    let key = local(path)?;
    if key.parts.is_empty() {
        return Err(refused("volume root cannot be a job object", path));
    }
    require_ntfs(path, &key)?;
    let mut prefix = PathBuf::from(format!("{}:\\", key.drive as char));
    let inspect_security = if trusted_install {
        windows_sys::Win32::Storage::FileSystem::READ_CONTROL
    } else {
        0
    };
    let drive = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_TRAVERSE | inspect_security)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(&prefix)
        .map_err(|e| inspect_failed(&prefix, e))?;
    let root = inspect_handle(&drive, &prefix)?;
    if !root.identity.directory {
        return Err(refused("invalid volume root handle", &prefix));
    }
    if trusted_install {
        super::journal::verify_trusted_install_security(&drive, true)?;
    }
    let mut chain = vec![drive];
    let mut object = root.clone();
    for (index, component) in key.parts.iter().enumerate() {
        prefix.push(std::ffi::OsString::from_wide(component));
        let expect_dir = is_directory || index + 1 < key.parts.len();
        // A cross-directory rename opens its destination directory for
        // FILE_ADD_FILE. Share writes at the admitted workspace root so its
        // own DACL can decide that access. The native open still excludes
        // delete sharing and keeps the root identity pinned.
        let rights = acl_rights
            .filter(|_| index + 1 == key.parts.len())
            .or_else(|| (workspace_root_depth == Some(index + 1)).then_some(FILE_TRAVERSE));
        let handle = if let Some(rights) = rights {
            super::journal::open_component(
                chain.last().expect("pinned drive").as_handle(),
                component,
                expect_dir,
                Some(rights),
            )
        } else {
            super::journal::pin_component(
                chain.last().expect("pinned drive").as_handle(),
                component,
                expect_dir,
                trusted_install,
            )
        }
        .map_err(|e| inspect_failed(&prefix, e))?;
        // Trusted installations can use servicing hard links. Ordinary
        // workspace images still require a separately validated alias group.
        let allow_image_links =
            !expect_dir && (trusted_install || (allow_links && index + 1 == key.parts.len()));
        object = inspect_handle_with_links(&handle, &prefix, allow_image_links)?;
        if object.identity.directory != expect_dir
            || object.identity.volume_serial != root.identity.volume_serial
        {
            return Err(refused(
                "job path escaped its expected object type or volume",
                &prefix,
            ));
        }
        if trusted_install {
            super::journal::verify_trusted_install_security(&handle, false)?;
        }
        chain.push(handle);
    }
    let actual = fs::canonicalize(&prefix).map_err(|e| inspect_failed(&prefix, e))?;
    if !key.same(&local(&actual)?) {
        return Err(refused("noncanonical alias or redirected job path", path));
    }
    Ok(PinnedObject {
        object,
        _chain: chain,
    })
}

pub(crate) fn pin_program_data_scratch_parent() -> io::Result<PinnedObject> {
    let parent = super::installation::program_data()?;
    let pinned = pin_with_final_access(
        &parent,
        true,
        Some(FILE_TRAVERSE | READ_CONTROL),
        None,
        false,
        false,
    )
    .map_err(io::Error::other)?;
    // ProgramData may permit unprivileged creation of siblings. The parent
    // itself must be trusted and protected against untrusted deletion, ACL
    // edits or retargeting. Scratch creation is exclusive and handle-relative.
    super::journal::verify_program_data_scratch_parent(
        pinned._chain.last().expect("pinned ProgramData"),
    )?;
    Ok(pinned)
}

/// Pin a caller-selected workspace from the volume root. The directory must
/// be a local NTFS object owned by the authenticated caller.
pub(crate) fn pin_job_workspace(path: &Path, caller: &[u8; 28]) -> io::Result<PinnedObject> {
    let pin = pin_with_final_access(
        path,
        true,
        Some(FILE_TRAVERSE | READ_CONTROL),
        None,
        false,
        false,
    )
    .map_err(io::Error::other)?;
    pin.verify_workspace_owner(caller)?;
    Ok(pin)
}

/// Resolve directory links from the caller, never from the privileged broker.
pub(crate) fn resolve_job_image_alias(path: &Path) -> io::Result<Option<PathBuf>> {
    use std::os::windows::fs::MetadataExt;

    let mut image = path.to_path_buf();
    let mut redirected = false;
    for _ in 0..MAX_PATH_COMPONENTS {
        let key = local(&image).map_err(io::Error::other)?;
        require_ntfs(&image, &key).map_err(io::Error::other)?;
        let mut directory = PathBuf::from(format!("{}:\\", key.drive as char));
        let mut directories = key.parts.iter().peekable();
        let mut target = None;
        while let Some(part) = directories.next() {
            directory.push(std::ffi::OsString::from_wide(part));
            if directories.peek().is_none() {
                // The broker pins and validates the executable itself.
                break;
            }
            let Ok(metadata) = fs::symlink_metadata(&directory) else {
                // Leave unreadable ancestors to the broker's usual qualification.
                return Ok(None);
            };
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                let mut link = fs::read_link(&directory)?;
                local(&link).map_err(io::Error::other)?;
                link.extend(directories.map(|part| std::ffi::OsString::from_wide(part)));
                target = Some(link);
                break;
            }
        }
        let Some(target) = target else {
            return Ok(redirected.then_some(directory));
        };
        image = target;
        redirected = true;
    }
    Err(io::Error::other(
        "too many Legacy executable directory links",
    ))
}

#[cfg(test)]
pub(crate) fn pin_job_image(path: &Path) -> io::Result<PinnedObject> {
    pin_scoped_image(path, None)
}

/// Pin the executable, accepting non-system hard links only for worker output.
pub(crate) fn pin_scoped_image(
    path: &Path,
    workspace_worker: Option<(&PinnedObject, &[u8; 28])>,
) -> io::Result<PinnedObject> {
    let key = local(path).map_err(io::Error::other)?;
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy launch requires an explicit .exe image",
        ));
    }
    if is_system_image(&key) {
        return pin_trusted_image(path);
    }
    let error = match pin_with_final_access(path, false, None, None, false, false) {
        Ok(image) => return Ok(image),
        Err(error) => error,
    };
    let Some((workspace, worker)) = workspace_worker else {
        return Err(io::Error::other(error));
    };
    let root = &workspace.object;
    let root_key = local(&root.path).map_err(io::Error::other)?;
    if !key.within(&root_key) {
        return Err(io::Error::other(error));
    }
    let depth = root_key.parts.len();
    let image = pin_with_final_access(path, false, Some(READ_CONTROL), Some(depth), false, true)
        .map_err(io::Error::other)?;
    image.verify_anchor(&root.path, depth, root.identity)?;
    if image.object.links <= 1
        || super::acl::workspace_owner(image._chain.last().expect("pinned worker image"))? != worker
    {
        return Err(io::Error::other(error));
    }
    Ok(image)
}

/// Open a single scoped ACL target relative to a held native ancestor chain.
pub(crate) fn open_scoped_acl_target(
    expected: &VerifiedObject,
    root: &VerifiedObject,
    rights: u32,
) -> io::Result<(File, Vec<File>)> {
    let path = &expected.path;
    let child = local(path).map_err(io::Error::other)?;
    let root_key = local(&root.path).map_err(io::Error::other)?;
    if root_key.parts.is_empty() || !child.within(&root_key) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy ACL target is outside the admitted root",
        ));
    }
    let mut pinned = pin_with_final_access(
        path,
        expected.identity.directory,
        Some(rights),
        Some(root_key.parts.len()),
        false,
        expected.links > 1,
    )
    .map_err(io::Error::other)?;
    if pinned.object.identity != expected.identity
        || (!pinned.object.identity.directory && pinned.object.links != expected.links)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy ACL target identity or link count changed after inspection",
        ));
    }
    pinned.verify_anchor(&root.path, root_key.parts.len(), root.identity)?;
    let target = pinned._chain.pop().expect("pinned target");
    Ok((target, pinned._chain))
}

fn require_absent(path: &Path) -> Result<(), ExecutionError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(inspect_failed(path, error)),
        Ok(_) => Err(refused(
            "a path that must remain absent already exists",
            path,
        )),
    }
}

// Read the substitute name from a held, non-following NTFS junction handle.
// Reject symbolic links, unknown tags, and device or relative substitute paths.
fn read_junction_target(link: &File) -> io::Result<PathBuf> {
    use windows_sys::Win32::System::{Ioctl::FSCTL_GET_REPARSE_POINT, IO::DeviceIoControl};

    const MOUNT_POINT: u32 = 0xA0000003;
    let invalid = || io::Error::new(io::ErrorKind::PermissionDenied, "invalid Legacy junction");
    let mut buffer = [0u8; 16_384];
    let mut bytes = 0;
    // SAFETY: the file and buffers remain live for the synchronous call.
    if unsafe {
        DeviceIoControl(
            link.as_raw_handle(),
            FSCTL_GET_REPARSE_POINT,
            std::ptr::null(),
            0,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
            &mut bytes,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let data = buffer
        .get(..bytes as usize)
        .filter(|data| data.len() >= 16)
        .ok_or_else(invalid)?;
    let tag = u32::from_le_bytes(data[..4].try_into().expect("four-byte tag"));
    let length = |index| u16::from_le_bytes([data[index], data[index + 1]]) as usize;
    let start = 16 + length(8);
    let end = start + length(10);
    if tag != MOUNT_POINT || start % 2 != 0 || end % 2 != 0 || end > 8 + length(4) {
        return Err(invalid());
    }
    let target = data
        .get(start..end)
        .ok_or_else(invalid)?
        .chunks_exact(2)
        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
        .collect::<Vec<_>>();
    let prefix = [b'\\' as u16, b'?' as u16, b'?' as u16, b'\\' as u16];
    let target = target.strip_prefix(&prefix).ok_or_else(invalid)?;
    Ok(PathBuf::from(std::ffi::OsString::from_wide(target)))
}

fn check_junction(
    path: &Path,
    root: &VerifiedObject,
    root_key: &LocalPath,
    protected: &[LocalPath],
    worker: Option<&[u8; 28]>,
) -> Result<(), ExecutionError> {
    let parent = path
        .parent()
        .ok_or_else(|| refused("missing junction parent", path))?;
    if !local(parent)?.within(root_key) {
        return Err(refused("junction path is outside its admitted root", path));
    }
    let parent_pin = pin_with_final_access(parent, true, None, None, false, false)?;
    parent_pin
        .verify_anchor(&root.path, root_key.parts.len(), root.identity)
        .map_err(|error| inspect_failed(path, error))?;
    let leaf = path
        .file_name()
        .ok_or_else(|| refused("missing junction name", path))?;
    let link = super::journal::pin_component(
        parent_pin._chain.last().expect("pinned parent").as_handle(),
        &leaf.encode_wide().collect::<Vec<_>>(),
        true,
        worker.is_some(),
    )
    .map_err(|error| inspect_failed(path, error))?;
    if let Some(worker) = worker {
        if super::acl::workspace_owner(&link).map_err(|error| inspect_failed(path, error))?
            != worker
        {
            return Err(refused("Legacy junction is not worker-owned", path));
        }
    }
    let target = read_junction_target(&link).map_err(|error| inspect_failed(path, error))?;
    let source_key = local(path)?;
    let target_key = local(&target)?;
    if !target_key.within(root_key)
        || !checked_existing(&target, &target_key, false)?
            .identity
            .directory
    {
        return Err(refused(
            "junction target is outside its admitted root",
            path,
        ));
    }
    for protection in protected {
        if source_key.within(protection)
            || protection.within(&source_key)
            || target_key.within(protection)
            || protection.within(&target_key)
        {
            return Err(refused("Legacy junction overlaps a protected path", path));
        }
    }
    Ok(())
}

fn walk_workspace(
    root: VerifiedObject,
    junctions: &mut usize,
    protected: &[LocalPath],
    worker: Option<&[u8; 28]>,
) -> Result<Vec<VerifiedObject>, ExecutionError> {
    use std::os::windows::fs::MetadataExt;

    let root_key = local(&root.path)?;
    let mut objects = vec![root];
    let mut i = 0;
    while i < objects.len() {
        if objects[i].identity.directory {
            let entries = fs::read_dir(&objects[i].path)
                .map_err(|error| inspect_failed(&objects[i].path, error))?;
            for entry in entries {
                let path = entry
                    .map_err(|error| inspect_failed(&objects[i].path, error))?
                    .path();
                if objects.len() + *junctions >= MAX_OBJECTS {
                    return Err(refused("workspace exceeds bounded inspection", &path));
                }
                local(&path)?;
                let metadata =
                    fs::symlink_metadata(&path).map_err(|error| inspect_failed(&path, error))?;
                if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    check_junction(&path, &objects[0], &root_key, protected, worker)?;
                    *junctions += 1;
                } else {
                    objects.push(inspect(&path, true)?);
                }
            }
        }
        i += 1;
    }
    let mut aliases = std::collections::HashMap::new();
    for object in objects
        .iter()
        .filter(|object| !object.identity.directory && object.links > 1)
    {
        *aliases.entry(object.identity).or_insert(0u32) += 1;
    }
    for object in objects
        .iter()
        .filter(|object| !object.identity.directory && object.links > 1)
    {
        if aliases[&object.identity] != object.links {
            return Err(refused(
                "file has multiple or unknown hard links outside the admitted root",
                &object.path,
            ));
        }
    }
    Ok(objects)
}

pub(super) fn plan_exact(
    workspace: &PinnedObject,
    extra_roots: &[PinnedObject],
    plan: &LegacyFilePlan,
    sid: &[u8; 28],
    words: [u32; 4],
    caller: &[u8; 28],
) -> io::Result<PlannedAcl> {
    let denied = |reason| io::Error::new(io::ErrorKind::PermissionDenied, reason);
    let mut targets = Vec::new();
    if !same_local_path(&plan.workspace, &workspace.object.path)? {
        return Err(denied("Legacy workspace does not match the installed plan"));
    }
    let mut saw_root = false;
    for object in &plan.workspace_objects {
        let admitted = std::iter::once(workspace)
            .chain(extra_roots)
            .map(|pin| &pin.object)
            .filter(|root| local_path_within(&object.path, &root.path).unwrap_or(false))
            .max_by_key(|root| root.path.components().count())
            .ok_or_else(|| denied("unexpected object in Legacy workspace plan"))?;
        let is_root = same_local_path(&object.path, &admitted.path)?;
        saw_root |=
            object.identity.directory && is_root && admitted.identity == workspace.object.identity;
        let mut readonly = false;
        let mut protected_descendant = false;
        for protected in &plan.read_only {
            readonly |= local_path_within(&object.path, protected)?;
            protected_descendant |= local_path_within(protected, &object.path)?;
        }
        for protected in &plan.absent_optional {
            protected_descendant |= local_path_within(protected, &object.path)?;
        }
        let linked = !object.identity.directory && object.links > 1;
        // Task-owned artifacts retain their DACL, so qualify them without WRITE_DAC.
        if linked || (!is_root && !readonly && !protected_descendant) {
            let (file, _pins) = open_scoped_acl_target(object, admitted, READ_CONTROL)?;
            let owned = acl::workspace_owner(&file)? == sid;
            if linked && (!owned || readonly) {
                return Err(denied(
                    "Legacy hard-linked files must be writable worker-owned outputs",
                ));
            }
            if owned {
                continue;
            }
        }

        let access = match (object.identity.directory, readonly) {
            (true, true) => ExactAccess::DirectoryReadOnly,
            (true, false) if is_root || protected_descendant => ExactAccess::DirectoryCreate,
            (true, false) => ExactAccess::DirectoryCreateDelete,
            (false, true) => ExactAccess::ReadOnly,
            (false, false) if admitted.identity == workspace.object.identity => {
                ExactAccess::WorkspaceReadWriteExecuteDelete
            }
            (false, false) => ExactAccess::ReadWriteDelete,
        };
        if targets.len() == acl::MAX_TARGETS {
            return Err(denied(
                "Legacy workspace exceeds the exact ACL change budget",
            ));
        }
        let (file, pins) = open_scoped_acl_target(object, admitted, READ_CONTROL | WRITE_DAC)?;
        targets.push(ExactTarget {
            expected: object.identity,
            file,
            _parent_pins: pins,
            access,
            original_path: Some(object.path.to_string_lossy().into_owned()),
        });
    }
    if !saw_root {
        return Err(denied("Legacy trial workspace root is not pinned"));
    }
    acl::plan_scoped_files(targets, caller, sid, words)
}

pub(crate) fn plan(
    snapshot: &PolicySnapshot,
    worker: Option<&[u8; 28]>,
) -> Result<LegacyFilePlan, ExecutionError> {
    if snapshot.declaration().runtime.backend != WINDOWS_LEGACY_BACKEND {
        return Err(ExecutionError::Unsupported(
            "Legacy file plan requires an explicit windows.legacy policy".into(),
        ));
    }
    let policy = snapshot.fs();
    if !policy.deny().is_empty() || !policy.missing_denies().is_empty() {
        return Err(refused(
            "installed Legacy does not support explicit deny rules",
            snapshot.workspace_root(),
        ));
    }
    let workspace = snapshot.workspace_root();
    let scratch = snapshot.job_scratch_root();
    let writable = policy.writable();
    let work_key = local(workspace)?;
    let scratch_key = local(scratch)?;
    if work_key.parts.is_empty()
        || scratch_key.parts.is_empty()
        || work_key.within(&scratch_key)
        || scratch_key.within(&work_key)
    {
        return Err(refused(
            "workspace and scratch must be distinct non-root paths",
            workspace,
        ));
    }
    require_ntfs(workspace, &work_key)?;
    require_ntfs(scratch, &scratch_key)?;
    let root = checked_existing(workspace, &work_key, false)?;
    let scratch_root = scratch
        .parent()
        .ok_or_else(|| refused("missing scratch parent", scratch))?;
    let scratch_parent = checked_existing(scratch_root, &local(scratch_root)?, false)?;
    if !root.identity.directory || !scratch_parent.identity.directory {
        return Err(refused(
            "expected workspace and scratch parent directories",
            workspace,
        ));
    }
    require_absent(scratch)?;

    let mut saw_workspace = false;
    let mut saw_scratch = false;
    for path in writable {
        let key = local(path)?;
        saw_workspace |= key.same(&work_key);
        saw_scratch |= key.same(&scratch_key);
    }
    if !saw_workspace || !saw_scratch {
        return Err(refused(
            "writable grants must include the workspace and scratch",
            workspace,
        ));
    }
    let mut writable_roots = vec![workspace.to_path_buf()];
    let inside_work = |path: &Path| {
        let key = local(path)?;
        if !key.within(&work_key) || key.same(&work_key) {
            return Err(refused(
                "protected path must be a proper workspace descendant",
                path,
            ));
        }
        Ok(key)
    };
    let mut read_only = Vec::new();
    let mut absent_optional = policy.missing_readonly_if_exists().to_vec();
    let mut protected = Vec::new();
    for path in policy.readonly() {
        let key = inside_work(path)?;
        match checked_existing(path, &key, false) {
            Ok(_) => read_only.push(path.clone()),
            // A queued request or recovery may have observed an optional
            // reservation that has since disappeared. Required grants fail.
            Err(ExecutionError::Io(error))
                if error.kind() == io::ErrorKind::NotFound
                    && policy.active_readonly_if_exists().contains(path) =>
            {
                absent_optional.push(path.clone());
                continue;
            }
            Err(error) => return Err(error),
        }
        protected.push(key);
    }
    for path in &absent_optional {
        protected.push(inside_work(path)?);
        require_absent(path)?;
    }
    absent_optional.sort_unstable();
    let mut junctions = 0;
    let mut objects = walk_workspace(root, &mut junctions, &protected, worker)?;
    for path in writable {
        let key = local(path)?;
        if key.same(&work_key) || key.same(&scratch_key) {
            continue;
        }
        if key.within(&work_key) || work_key.within(&key) || key.within(&scratch_key) {
            return Err(refused(
                "external writable roots must not overlap the workspace or scratch",
                path,
            ));
        }
        require_ntfs(path, &key)?;
        let external = checked_existing(path, &key, false)?;
        if !external.identity.directory {
            return Err(refused("external writable root must be a directory", path));
        }
        writable_roots.push(path.to_path_buf());
        objects.extend(walk_workspace(
            external,
            &mut junctions,
            &protected,
            worker,
        )?);
    }
    objects.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    objects.dedup_by(|a, b| a.path == b.path);

    Ok(LegacyFilePlan {
        create_scratch: scratch.to_path_buf(),
        workspace: workspace.to_path_buf(),
        read_only,
        absent_optional,
        workspace_objects: objects,
        writable_roots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypershell_core::policy::{CompileContext, PolicyCompiler};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root =
                std::env::temp_dir().join(format!("legacy-plan-{}-{stamp}", std::process::id()));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn policy(root: &Path, extra_deny: Option<&str>) -> PolicySnapshot {
        let workspace = root.join("workspace");
        fs::create_dir_all(workspace.join(".agents")).unwrap();
        fs::write(workspace.join(".agents").join("protected"), "fixture").unwrap();
        let context = CompileContext {
            workspace,
            job_scratch: root.to_path_buf(),
            agent_root: root.to_path_buf(),
            uid: 0,
        };
        let source = include_str!("../../../../profiles/windows/legacy-tool-execution.toml");
        let patched =
            extra_deny.map(|rule| source.replace("deny = []", &format!("deny = [\"{rule}\"]")));
        PolicyCompiler::new(None)
            .compile_source(
                "windows-legacy",
                patched.as_deref().unwrap_or(source),
                &context,
                None,
            )
            .unwrap()
    }

    #[test]
    fn workspace_link_count_requires_all_aliases_inside_one_root() {
        let temp = TestDir::new();
        let workspace = temp.0.join("workspace");
        fs::create_dir(&workspace).unwrap();
        let image = workspace.join("generated.exe");
        let alias = workspace.join("cargo-artifact.exe");
        fs::write(&image, b"fixture").unwrap();
        fs::hard_link(&image, &alias).unwrap();
        let root = inspect(&workspace, false).unwrap();
        let planned = walk_workspace(root.clone(), &mut 0, &[], None).unwrap();
        assert_eq!(planned.iter().filter(|item| item.links == 2).count(), 2);
        let outside = temp.0.join("outside.exe");
        fs::hard_link(&image, &outside).unwrap();
        let error = walk_workspace(root, &mut 0, &[], None).unwrap_err();
        assert!(error.to_string().contains("outside the admitted root"));
    }

    #[test]
    fn vanished_optional_path_is_reserved_but_required_path_is_rejected() {
        let root = TestDir::new();
        let optional = policy(&root.0, None);
        let workspace = root.0.join("workspace");
        let protected = workspace.join(".agents");
        let source = include_str!("../../../../profiles/windows/legacy-tool-execution.toml");
        let required = source.replace(
            "read_only = []",
            &format!(
                "read_only = [{:?}]",
                protected.to_string_lossy().replace('\\', "/")
            ),
        );
        let required = PolicyCompiler::new(None)
            .compile_source(
                "windows-legacy",
                &required,
                &CompileContext {
                    workspace,
                    job_scratch: root.0.clone(),
                    agent_root: root.0.clone(),
                    uid: 0,
                },
                None,
            )
            .unwrap();
        fs::remove_dir_all(&protected).unwrap();
        let repaired = plan(&optional, None).unwrap();
        assert!(repaired
            .absent_optional
            .iter()
            .any(|path| same_local_path(path, &protected).unwrap()));
        assert!(plan(&required, None).is_err());
    }

    #[test]
    fn admitted_root_shares_destination_write_but_stays_pinned() {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ADD_FILE, FILE_SHARE_DELETE, FILE_SHARE_WRITE,
        };

        let temp = TestDir::new();
        let workspace = temp.0.join("workspace");
        fs::create_dir(&workspace).unwrap();
        let moved = temp.0.join("moved");
        let pin = pin_with_final_access(
            &workspace,
            true,
            Some(FILE_TRAVERSE | windows_sys::Win32::Storage::FileSystem::READ_CONTROL),
            None,
            false,
            false,
        )
        .unwrap();
        assert!(pin.verify_workspace_owner(&[0; 28]).is_err());
        let owner = crate::legacy::acl::workspace_owner(pin._chain.last().unwrap()).unwrap();
        if let Ok(caller) = owner.try_into() {
            let authorized = pin_job_workspace(&workspace, &caller).unwrap();
            let identity = authorized.verify_workspace_owner(&caller).unwrap();
            assert_eq!(identity.file_index, pin.object.identity.file_index);
        }
        let writer = OpenOptions::new()
            .access_mode(FILE_ADD_FILE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&workspace)
            .unwrap();
        drop(writer);
        assert!(fs::rename(&workspace, &moved).is_err());
        drop(pin);
        fs::rename(&workspace, &moved).unwrap();
    }

    #[test]
    fn explicit_job_preserves_readonly_and_never_creates_scratch() {
        let root = TestDir::new();
        let snapshot = policy(&root.0, None);
        let plan = plan(&snapshot, None).unwrap();
        let workspace = snapshot.workspace_root();
        assert_eq!(plan.workspace, workspace);
        assert_eq!(plan.read_only, [workspace.join(".agents")]);
        assert_eq!(plan.absent_optional, [workspace.join(".codex")]);
        assert_eq!(plan.create_scratch, snapshot.job_scratch_root());
        assert!(!plan.create_scratch.exists());
        assert!(plan
            .workspace_objects
            .iter()
            .any(|object| object.path == workspace.join(".agents").join("protected")));
    }

    #[test]
    fn generic_workspace_does_not_require_agents_or_codex() {
        let root = TestDir::new();
        let workspace = root.0.join("workspace");
        fs::create_dir(&workspace).unwrap();
        let context = CompileContext {
            workspace: workspace.clone(),
            job_scratch: root.0.clone(),
            agent_root: root.0.clone(),
            uid: 0,
        };
        let source = include_str!("../../../../profiles/windows/legacy-tool-execution.toml")
            .replace("\r\n", "\n")
            .replace(
                "read_only_if_exists = [\n    \"${WORKSPACE}/.agents\",\n    \"${WORKSPACE}/.codex\",\n]",
                "read_only_if_exists = []",
            );
        assert!(source.contains("read_only_if_exists = []"));
        let snapshot = PolicyCompiler::new(None)
            .compile_source("windows-legacy", &source, &context, None)
            .unwrap();
        let plan = plan(&snapshot, None).unwrap();
        assert!(plan.read_only.is_empty());
        assert!(plan.absent_optional.is_empty());
        assert_eq!(plan.workspace, workspace);
    }

    #[test]
    fn rejects_existing_and_missing_explicit_denies() {
        let root = TestDir::new();
        fs::create_dir_all(root.0.join("workspace").join("deny")).unwrap();
        for rule in ["${WORKSPACE}/deny", "${WORKSPACE}/absent"] {
            assert!(plan(&policy(&root.0, Some(rule)), None)
                .unwrap_err()
                .to_string()
                .contains("does not support explicit deny rules"));
        }
    }

    #[test]
    fn rejects_hardlink_to_an_object_outside_workspace() {
        let root = TestDir::new();
        let snapshot = policy(&root.0, None);
        let outside = root.0.join("unshared");
        fs::write(&outside, "fixture").unwrap();
        let shell_lookalike = snapshot.workspace_root().join("powershell.exe");
        fs::hard_link(&outside, &shell_lookalike).unwrap();
        assert!(inspect_job_object(&shell_lookalike).is_err());
        assert!(pin_job_image(&shell_lookalike).is_err());
        assert!(plan(&snapshot, None)
            .unwrap_err()
            .to_string()
            .contains("hard links"));
    }

    #[test]
    fn serviced_system_images_can_be_observed_and_pinned() {
        let system = crate::path::system_directory().expect("native system directory");
        for relative in [r"WindowsPowerShell\v1.0\powershell.exe", "whoami.exe"] {
            let path = system.join(relative);
            let observed = inspect_job_object(&path).unwrap();
            let pinned = pin_job_image(&path).unwrap();
            assert!(!observed.identity.directory);
            assert_eq!(observed.identity, pinned.object.identity);
        }
    }

    #[test]
    fn windows_matching_handles_case_and_prefix_but_not_siblings() {
        let root = local(Path::new(r"C:\Work")).unwrap();
        assert!(local(Path::new(r"\\?\c:\WORK\child"))
            .unwrap()
            .within(&root));
        assert!(!local(Path::new(r"C:\Workspace")).unwrap().within(&root));
        for invalid in [
            r"\\host\Share",
            r"C:\Work\x:stream",
            r"C:\Work\NUL.txt",
            r"C:\Work\parent\..\x",
        ] {
            assert!(local(Path::new(invalid)).is_err(), "{invalid}");
        }
    }
}
