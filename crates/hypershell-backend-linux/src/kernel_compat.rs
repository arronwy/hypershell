//! Equivalent Linux interface fallbacks selected by capabilities, not releases.
//! Child helpers use fixed buffers and raw syscalls: no allocation or locks.
use std::{
    ffi::CStr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::atomic::{AtomicU8, Ordering},
};

static MOUNT: AtomicU8 = AtomicU8::new(0);

/// Probe before fork. Only ENOSYS proves absence; a denied probe must not
/// silently select an alternative implementation.
pub(crate) fn initialize() {
    if MOUNT.load(Ordering::Acquire) != 0 {
        return;
    }
    let absent = unsafe {
        let attr = [0_u64; 4];
        libc::syscall(
            libc::SYS_mount_setattr,
            -1,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            attr.as_ptr(),
            32_usize,
        ) < 0
            && errno() == libc::ENOSYS
    };
    MOUNT.store(if absent { 2 } else { 1 }, Ordering::Release);
}

pub(crate) fn legacy_mounts() -> bool {
    MOUNT.load(Ordering::Acquire) == 2
}

fn errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

/// Identify the mount reached by a pinned descriptor, without pathname races.
/// Also usable after fork: only a syscall and stack storage are involved.
pub(crate) fn mount_id(fd: RawFd) -> Result<u64, i32> {
    let mut stat = std::mem::MaybeUninit::<libc::statx>::uninit();
    // SAFETY: fd is borrowed; the kernel initializes the supplied statx buffer.
    if unsafe {
        libc::statx(
            fd,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            stat.as_mut_ptr(),
        )
    } < 0
    {
        return Err(errno());
    }
    let stat = unsafe { stat.assume_init() };
    if stat.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(libc::EOPNOTSUPP);
    }
    Ok(stat.stx_mnt_id)
}

/// Open only a mount still visible at its recorded pathname. Covered entries
/// remain in mountinfo. ENOENT is ignored only when a reachable ancestor proves
/// that a different mount covers the recorded parent. Other errors fail closed.
/// Uses only stack storage/syscalls and is safe to call in the fork child.
pub(crate) fn open_visible_mount(
    root: RawFd,
    path: &CStr,
    id: u64,
    parent: u64,
) -> Result<Option<OwnedFd>, i32> {
    fn open(root: RawFd, path: &CStr) -> Result<OwnedFd, i32> {
        let resolve = if root == libc::AT_FDCWD { 0x06 } else { 0x0e };
        let how = [(libc::O_PATH | libc::O_CLOEXEC) as u64, 0, resolve];
        // SAFETY: path and open_how are live, and the resulting fd is owned.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root,
                path.as_ptr(),
                how.as_ptr(),
                24_usize,
            )
        } as RawFd;
        if fd < 0 {
            Err(errno())
        } else {
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        }
    }
    match open(root, path) {
        Ok(fd) => return Ok((mount_id(fd.as_raw_fd())? == id).then_some(fd)),
        Err(libc::ENOENT) => {}
        Err(error) => return Err(error),
    }
    let mut ancestor = [0_u8; libc::PATH_MAX as usize];
    let mut len = path.to_bytes().len();
    if len >= ancestor.len() {
        return Err(libc::ENAMETOOLONG);
    }
    ancestor[..len].copy_from_slice(path.to_bytes());
    loop {
        len = ancestor[..len]
            .iter()
            .rposition(|&b| b == b'/')
            .unwrap_or(0);
        let parent_path = if len == 0 {
            if path.to_bytes().starts_with(b"/") {
                c"/"
            } else {
                c"."
            }
        } else {
            ancestor[len] = 0;
            CStr::from_bytes_with_nul(&ancestor[..=len]).map_err(|_| libc::EINVAL)?
        };
        match open(root, parent_path) {
            Ok(fd) if mount_id(fd.as_raw_fd())? != parent => return Ok(None),
            Ok(_) => return Err(libc::ENOENT),
            Err(libc::ENOENT) if len > 0 => {}
            Err(error) => return Err(error),
        }
    }
}

fn fd_path(fd: RawFd, out: &mut [u8; 64]) -> Result<&CStr, i32> {
    if fd < 0 {
        return Err(libc::EBADF);
    }
    let prefix = b"/proc/self/fd/";
    out[..prefix.len()].copy_from_slice(prefix);
    let mut n = fd as u32;
    let mut digits = [0_u8; 10];
    let mut at = 10;
    loop {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out[prefix.len()..prefix.len() + 10 - at].copy_from_slice(&digits[at..]);
    let end = prefix.len() + 10 - at;
    out[end] = 0;
    CStr::from_bytes_with_nul(&out[..=end]).map_err(|_| libc::EINVAL)
}

fn mount_flags(attrs: u64, inherited: libc::c_ulong) -> Result<libc::c_ulong, i32> {
    // mount_setattr bits supported by the upstream callers, including NOSYMFOLLOW.
    if attrs & !(1 | 2 | 4 | 8 | 0x20_0000) != 0 {
        return Err(libc::EINVAL);
    }
    let mut f = libc::MS_REMOUNT | libc::MS_BIND;
    for (a, old, new) in [
        (1, libc::ST_RDONLY, libc::MS_RDONLY),
        (2, libc::ST_NOSUID, libc::MS_NOSUID),
        (4, libc::ST_NODEV, libc::MS_NODEV),
        (8, libc::ST_NOEXEC, libc::MS_NOEXEC),
        (0x20_0000, 0x2000, libc::MS_NOSYMFOLLOW),
    ] {
        if attrs & a != 0 || inherited & old != 0 {
            f |= new;
        }
    }
    // Preserve atime mode explicitly as well as the locked confinement bits.
    f |= inherited & (libc::MS_NOATIME | libc::MS_NODIRATIME | libc::MS_RELATIME);
    Ok(f)
}

unsafe fn remount_one(fd: RawFd, attrs: u64) -> Result<(), i32> {
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(fd, st.as_mut_ptr()) } < 0 {
        return Err(errno());
    }
    let flags = mount_flags(attrs, unsafe { st.assume_init() }.f_flag as libc::c_ulong)?;
    let mut p = [0_u8; 64];
    let name = fd_path(fd, &mut p)?;
    if unsafe {
        libc::mount(
            std::ptr::null(),
            name.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        )
    } < 0
    {
        return Err(errno());
    }
    // Do not claim a restriction from a successful return alone. Check the
    // attached clone, including inherited locked flags, before exec proceeds.
    let mut after = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(fd, after.as_mut_ptr()) } < 0 {
        return Err(errno());
    }
    let after = unsafe { after.assume_init() }.f_flag as libc::c_ulong;
    for (mount, stat) in [
        (libc::MS_RDONLY, libc::ST_RDONLY),
        (libc::MS_NOSUID, libc::ST_NOSUID),
        (libc::MS_NODEV, libc::ST_NODEV),
        (libc::MS_NOEXEC, libc::ST_NOEXEC),
        (libc::MS_NOSYMFOLLOW, 0x2000),
    ] {
        if flags & mount != 0 && after & stat == 0 {
            return Err(libc::EPERM);
        }
    }
    Ok(())
}

/// Stream mount IDs and decoded paths without buffering variable-length options.
pub(crate) unsafe fn scan_mounts(
    fd: RawFd,
    mut visit: impl FnMut(u64, u64, &CStr) -> Result<(), i32>,
) -> Result<(), i32> {
    let mut buffer = [0_u8; 4096];
    let mut path = [0_u8; libc::PATH_MAX as usize];
    let (mut field, mut len) = (0, 0);
    let mut ids = [0_u64; 2];
    loop {
        let count = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
        if count < 0 {
            let error = errno();
            if error == libc::EINTR {
                continue;
            }
            return Err(error);
        }
        if count == 0 {
            return if field == 0 {
                Ok(())
            } else {
                Err(libc::EINVAL)
            };
        }
        for &byte in &buffer[..count as usize] {
            match byte {
                b'\n' if field >= 5 => {
                    field = 0;
                    len = 0;
                    ids = [0; 2];
                }
                b'\n' => return Err(libc::EINVAL),
                b' ' => {
                    if field == 4 {
                        visit(ids[0], ids[1], decode_child_mount_path(&mut path, len)?)?;
                    }
                    field += 1;
                }
                _ if field < 2 => {
                    if !byte.is_ascii_digit() {
                        return Err(libc::EINVAL);
                    }
                    ids[field] = ids[field]
                        .checked_mul(10)
                        .and_then(|n| n.checked_add(u64::from(byte - b'0')))
                        .ok_or(libc::EOVERFLOW)?;
                }
                _ if field == 4 => {
                    if len == path.len() - 1 {
                        return Err(libc::ENAMETOOLONG);
                    }
                    path[len] = byte;
                    len += 1;
                }
                _ => {}
            }
        }
    }
}

fn decode_child_mount_path(path: &mut [u8], len: usize) -> Result<&CStr, i32> {
    let (mut source, mut target) = (0, 0);
    while source < len {
        if path[source] == b'\\' {
            let digits = path
                .get(source + 1..source + 4)
                .filter(|_| source + 4 <= len)
                .ok_or(libc::EINVAL)?;
            if digits.iter().any(|byte| !(b'0'..=b'7').contains(byte)) {
                return Err(libc::EINVAL);
            }
            let value = u16::from(digits[0] - b'0') * 64
                + u16::from(digits[1] - b'0') * 8
                + u16::from(digits[2] - b'0');
            if value == 0 || value > 255 {
                return Err(libc::EINVAL);
            }
            path[target] = value as u8;
            source += 4;
        } else {
            path[target] = path[source];
            source += 1;
        }
        target += 1;
    }
    path[target] = 0;
    CStr::from_bytes_with_nul(&path[..=target]).map_err(|_| libc::EINVAL)
}

/// The caller has attached this clone in a private mount namespace. No payload
/// exists yet. Tighten each mounted descendant, using descriptors rather than
/// source pathnames. A truncated mount table is a hard failure, not partial RO.
/// Unlike mount_setattr, remounts are not atomic across the tree. Each mount's
/// existing restrictions are preserved and read back; any failure aborts setup
/// before exec, so the workload never sees a partially protected tree.
pub(crate) unsafe fn attributes(fd: RawFd, attrs: u64, flags: u32) -> Result<(), i32> {
    if !legacy_mounts() || flags & !((libc::AT_EMPTY_PATH | libc::AT_RECURSIVE) as u32) != 0 {
        return Err(libc::ENOSYS);
    }
    unsafe {
        remount_one(fd, attrs)?;
    }
    if flags & libc::AT_RECURSIVE as u32 == 0 {
        return Ok(());
    }
    let mut p = [0_u8; 64];
    let name = fd_path(fd, &mut p)?;
    let mut root = [0_u8; 4096];
    let len = unsafe { libc::readlink(name.as_ptr(), root.as_mut_ptr().cast(), root.len()) };
    if len <= 0 || len as usize >= root.len() {
        return Err(libc::ENAMETOOLONG);
    }
    let root = &root[..len as usize];
    let info = unsafe {
        libc::open(
            c"/proc/self/mountinfo".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if info < 0 {
        return Err(errno());
    }
    let result = unsafe {
        scan_mounts(info, |id, parent, path| {
            let Some(relative) = path
                .to_bytes_with_nul()
                .strip_prefix(root)
                .and_then(|tail| tail.strip_prefix(b"/"))
            else {
                return Ok(());
            };
            let relative = CStr::from_bytes_with_nul(relative).map_err(|_| libc::EINVAL)?;
            if let Some(child) = open_visible_mount(fd, relative, id, parent)? {
                remount_one(child.as_raw_fd(), attrs)?;
            }
            Ok(())
        })
    };
    unsafe {
        libc::close(info);
    }
    result
}

/// Parent-only recovery of an already pinned scratch directory. The procfd
/// magic link refers to the held object, never a payload-controlled pathname.
pub(crate) fn restore_directory_mode(fd: RawFd) -> std::io::Result<()> {
    let mut buffer = [0; 64];
    let path = fd_path(fd, &mut buffer).map_err(std::io::Error::from_raw_os_error)?;
    if unsafe { libc::chmod(path.as_ptr(), 0o700) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Pin this process's FD directory while its procfs view is available.
pub(crate) fn open_fd_directory() -> Result<OwnedFd, i32> {
    let dir = unsafe {
        libc::open(
            c"/proc/self/fd".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir < 0 {
        Err(errno())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(dir) })
    }
}

/// Enumerate the actual FD table of the single-threaded child without a
/// guessed RLIMIT bound. The caller holds its own process's directory.
pub(crate) unsafe fn cloexec(dir: RawFd) -> Result<(), i32> {
    let mut buf = [0_u8; 8192];
    loop {
        let n = unsafe { libc::syscall(libc::SYS_getdents64, dir, buf.as_mut_ptr(), buf.len()) };
        if n < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return Err(errno());
        }
        if n == 0 {
            break;
        }
        let mut pos = 0;
        while pos < n as usize {
            if pos + 20 > n as usize {
                return Err(libc::EIO);
            }
            let length = u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]) as usize;
            if length < 20 || pos + length > n as usize {
                return Err(libc::EIO);
            }
            let name = &buf[pos + 19..pos + length];
            let end = name.iter().position(|b| *b == 0).ok_or(libc::EIO)?;
            if name[..end].iter().all(u8::is_ascii_digit) && end > 0 {
                let mut fd = 0_i32;
                for b in &name[..end] {
                    fd = fd
                        .checked_mul(10)
                        .and_then(|v| v.checked_add((b - b'0') as i32))
                        .ok_or(libc::EOVERFLOW)?;
                }
                if fd >= 3 && unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                    return Err(errno());
                }
            }
            pos += length;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::File,
        io::{Seek, Write},
    };

    #[test]
    fn mount_scan_streams_long_tables_and_reports_truncation() {
        let fd = unsafe { libc::memfd_create(c"mountinfo".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let mut table = unsafe { File::from_raw_fd(fd) };
        // The second line's path crosses a read boundary. Its mount options
        // exceed the former whole-table buffer.
        let first = b"1 0 0:1 / / rw - tmpfs tmpfs ";
        let second = b"2 1 0:2 / /test\\040path ro - tmpfs tmpfs ";
        table.write_all(first).unwrap();
        table
            .write_all(&vec![b'x'; 4096 - first.len() - 15])
            .unwrap();
        table.write_all(b"\n").unwrap();
        table.write_all(second).unwrap();
        table.write_all(&vec![b'x'; 256 * 1024]).unwrap();
        table.write_all(b"\n").unwrap();
        table.rewind().unwrap();
        let mut mounts = Vec::new();
        let scan = |table: &File, mounts: &mut Vec<_>| unsafe {
            scan_mounts(table.as_raw_fd(), |id, parent, path| {
                mounts.push((id, parent, path.to_owned()));
                Ok(())
            })
        };
        scan(&table, &mut mounts).unwrap();
        assert_eq!(
            mounts,
            [(1, 0, c"/".to_owned()), (2, 1, c"/test path".to_owned())]
        );
        table.set_len(table.metadata().unwrap().len() - 1).unwrap();
        table.rewind().unwrap();
        assert_eq!(scan(&table, &mut Vec::new()), Err(libc::EINVAL));
    }

    #[test]
    fn remount_preserves_existing_restrictions() {
        let f = mount_flags(1, libc::ST_NOEXEC | libc::ST_NOSUID | libc::ST_NODEV).unwrap();
        assert_eq!(
            f & (libc::MS_RDONLY | libc::MS_NOEXEC | libc::MS_NOSUID | libc::MS_NODEV),
            15
        );
        assert!(mount_flags(0x4000, 0).is_err());
        assert_ne!(
            mount_flags(0, libc::ST_RDONLY).unwrap() & libc::MS_RDONLY,
            0
        );
    }
    #[test]
    fn proc_escaping_and_fd_targets_are_exact() {
        let mut b = [0; 4096];
        let encoded = b"/tmp/a\\040b";
        b[..encoded.len()].copy_from_slice(encoded);
        assert_eq!(
            decode_child_mount_path(&mut b, encoded.len()).unwrap(),
            c"/tmp/a b"
        );
        let encoded = b"/a\\000";
        b[..encoded.len()].copy_from_slice(encoded);
        assert!(decode_child_mount_path(&mut b, encoded.len()).is_err());
        assert_eq!(
            fd_path(999999, &mut [0; 64]).unwrap().to_bytes(),
            b"/proc/self/fd/999999"
        );
    }
}
