//! With an externally managed mount tree there must be no mount, pivot,
//! path masking, UID map writes or private staging in the caller's view.
//! Landlock permissions are additive and attach to objects, not mount points.
use super::{
    cstring, invalid, stat_fd, DevicesDefault, Grant, LaunchError, MountIdentity, NamespacePlan,
    PreparedFilesystem, MAX_MOUNTS,
};
use crate::capabilities::NetMode;
use crate::enforcement::{landlock, reaper};
use std::os::{
    fd::{AsRawFd, RawFd},
    unix::ffi::OsStrExt,
};
use std::path::PathBuf;

unsafe fn unshare_network() -> Result<(), i32> {
    unsafe { super::cvt(libc::syscall(libc::SYS_unshare, libc::CLONE_NEWNET))? };
    Ok(())
}

impl NamespacePlan {
    /// NEWUSER would grant capabilities the external launch path never gets.
    /// Reproduce the credentials stage in a disposable child before NEWNET.
    pub(crate) fn probe_external_network(
        subject: &crate::identity::Subject,
        mode: NetMode,
    ) -> Result<(), LaunchError> {
        super::probe_attempt(|| unsafe {
            crate::identity::switch_identity(
                (subject.controller_uid, subject.controller_gid),
                (subject.uid, subject.gid),
                &subject.groups,
                subject.capabilities.mask,
            )?;
            unshare_network()?;
            if mode == NetMode::Proxy {
                // An outer policy can allow NEWNET but deny configuring lo
                // or creating the listener. Never hand off the probe socket.
                let listener = crate::network_bridge::open_sandbox_listener()?;
                libc::close(listener);
            }
            Ok(())
        })?
        .map_err(|errno| {
            let requirement = if mode == NetMode::Proxy {
                "network namespace with managed proxy listener"
            } else {
                "network namespace"
            };
            invalid(format!(
                "{requirement} unavailable for the external task identity: {}",
                std::io::Error::from_raw_os_error(errno)
            ))
        })
    }

    pub(crate) fn prepare_external(
        filesystem: &PreparedFilesystem,
        isolation: libc::c_int,
    ) -> Result<Self, LaunchError> {
        let (devices, allow) = filesystem.devices();
        if isolation & !libc::CLONE_NEWNET != 0
            || devices != DevicesDefault::All
            || !allow.is_empty()
            || !filesystem.denied().is_empty()
            || filesystem.private_tmp_path().is_some()
        {
            return Err(invalid(
                "external user/mount mode cannot create private filesystem views",
            ));
        }
        reaper::verify_proc_view()?;
        let mut grants = Vec::new();
        // "all" explicitly grants the inherited device tree. A writable
        // root already covers it. No mounts or device nodes are created.
        let devices = [PathBuf::from("/dev")];
        let device_grant = if filesystem
            .writable()
            .iter()
            .any(|p| devices[0].starts_with(p))
        {
            &[][..]
        } else {
            &devices[..]
        };
        // Validate the expanded path sets, including optional grants and Job
        // restrictions. A nested read-only mount cannot be emulated by adding
        // a read-only rule beneath an already writable Landlock grant.
        for (paths, writable) in [
            (filesystem.readonly(), false),
            (filesystem.writable(), true),
            (device_grant, true),
        ] {
            for path in paths {
                if !writable
                    && filesystem
                        .writable()
                        .iter()
                        .chain(device_grant)
                        .any(|p| path.starts_with(p))
                {
                    return Err(invalid(format!(
                        "external user/mount mode cannot make {} read-only below a writable grant",
                        path.display()
                    )));
                }
                let source = match filesystem.pin_scratch_grant(path)? {
                    Some(fd) => fd,
                    None => landlock::open_path(path).map_err(|error| {
                        invalid(format!(
                            "cannot pin external grant {}: {error}",
                            path.display()
                        ))
                    })?,
                };
                let stat = stat_fd(source.as_raw_fd())?;
                let directory = stat.st_mode & libc::S_IFMT == libc::S_IFDIR;
                if !directory && stat.st_mode & libc::S_IFMT != libc::S_IFREG {
                    return Err(invalid(
                        "external Landlock grants must be directories or regular files",
                    ));
                }
                let identity = MountIdentity::read(source.as_raw_fd())?;
                grants.push(Grant {
                    path: path.clone(),
                    host_path: cstring(path.as_os_str().as_bytes())?,
                    relative: c"".into(),
                    source,
                    writable,
                    directory,
                    device: false,
                    runtime: false,
                    identity,
                    nested_mounts: Vec::new(),
                });
            }
        }
        if grants.len() > MAX_MOUNTS {
            return Err(invalid("external grant count exceeds transport limit"));
        }
        let mut plan = Self::build_plan(grants, Vec::new(), false, None)?;
        plan.isolation = isolation;
        Ok(plan)
    }

    /// Called only in the single-threaded pre-exec child.
    pub(super) unsafe fn enter_external(&self, ingress: Option<RawFd>) -> Result<(), i32> {
        if self.isolation & !libc::CLONE_NEWNET != 0 || ingress.is_some() {
            return Err(libc::EINVAL);
        }
        crate::identity::verify_identity(self.uid, self.gid)?;
        if self.isolation == libc::CLONE_NEWNET {
            unsafe { unshare_network()? };
        }
        for grant in &self.grants {
            unsafe {
                libc::close(grant.source.as_raw_fd());
            }
        }
        Ok(())
    }
}
