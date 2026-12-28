//! Caller and worker access checks against pinned Legacy objects.
//! Identification-level pipe tokens are never used to impersonate a read.
use crate::{path::wide, process::check};
use std::{
    fs::OpenOptions,
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, BorrowedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{LocalFree, ERROR_SUCCESS},
    Security::{
        Authorization::{
            AuthzAccessCheck, AuthzFreeContext, AuthzFreeResourceManager,
            AuthzInitializeContextFromSid, AuthzInitializeResourceManager,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
            GetSecurityInfo, AUTHZ_ACCESS_REPLY, AUTHZ_ACCESS_REQUEST, AUTHZ_RM_FLAG_NO_AUDIT,
            SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        ImpersonateLoggedOnUser, RevertToSelf, ACL, DACL_SECURITY_INFORMATION,
        GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        FILE_EXECUTE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    },
};

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

pub(crate) struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: only Windows local-allocation APIs can supply the pointer.
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0.cast());
            }
        }
    }
}

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let wide = wide(sddl);
        let mut descriptor = Self(null_mut());
        // SAFETY: the NUL-terminated string and output pointer are live.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor.0,
                null_mut(),
            )
        })?;
        Ok(descriptor)
    }

    pub(crate) fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    /// Keep this descriptor alive through the call that uses the attributes.
    pub(crate) fn noninheritable_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.as_ptr(),
            bInheritHandle: 0,
        }
    }

    /// Owner and DACL pointers refer into the returned descriptor.
    pub(crate) fn file_owner_dacl(file: BorrowedHandle<'_>) -> io::Result<(Self, PSID, *mut ACL)> {
        let mut descriptor = Self(null_mut());
        let mut owner = null_mut();
        let mut dacl = null_mut();
        // SAFETY: the file and outputs are live. The descriptor owns the data.
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor.0,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok((descriptor, owner, dacl))
    }

    fn for_path(path: &Path) -> io::Result<Self> {
        let mut descriptor = Self(null_mut());
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide(path).as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor.0,
            )
        };
        if status != ERROR_SUCCESS || descriptor.0.is_null() {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(descriptor)
    }
}

fn sid_allows(sid: &[u8; 28], path: &Path, desired: u32) -> io::Result<()> {
    let descriptor = SecurityDescriptor::for_path(path)?;
    let mut manager = null_mut();
    check(unsafe {
        AuthzInitializeResourceManager(
            AUTHZ_RM_FLAG_NO_AUDIT,
            None,
            None,
            None,
            wide("HyperShellLegacy").as_ptr(),
            &mut manager,
        )
    })?;
    struct Manager(*mut core::ffi::c_void);
    impl Drop for Manager {
        fn drop(&mut self) {
            unsafe {
                AuthzFreeResourceManager(self.0);
            }
        }
    }
    let manager = Manager(manager);
    let mut context = null_mut();
    check(unsafe {
        AuthzInitializeContextFromSid(
            0,
            sid.as_ptr().cast_mut().cast(),
            manager.0,
            null(),
            Default::default(),
            null_mut(),
            &mut context,
        )
    })?;
    struct Context(*mut core::ffi::c_void);
    impl Drop for Context {
        fn drop(&mut self) {
            unsafe {
                AuthzFreeContext(self.0);
            }
        }
    }
    let context = Context(context);
    let request = AUTHZ_ACCESS_REQUEST {
        DesiredAccess: desired,
        PrincipalSelfSid: null_mut(),
        ObjectTypeList: null_mut(),
        ObjectTypeListLength: 0,
        OptionalArguments: null_mut(),
    };
    let mut granted = 0u32;
    let mut error = 0u32;
    let mut reply = AUTHZ_ACCESS_REPLY {
        ResultListLength: 1,
        GrantedAccessMask: &mut granted,
        SaclEvaluationResults: null_mut(),
        Error: &mut error,
    };
    check(unsafe {
        AuthzAccessCheck(
            0,
            context.0,
            &request,
            null_mut(),
            descriptor.as_ptr(),
            null(),
            0,
            &mut reply,
            null_mut(),
        )
    })?;
    if error != ERROR_SUCCESS || granted & desired != desired {
        return Err(denied(
            "Legacy caller lacks execute or traverse rights on a pinned object",
        ));
    }
    Ok(())
}

fn ancestors(path: &Path) -> Vec<PathBuf> {
    let mut chain = Vec::new();
    let mut current = path.parent();
    while let Some(parent) = current {
        if parent.as_os_str().is_empty() {
            break;
        }
        chain.push(parent.to_path_buf());
        if parent.parent() == Some(parent) {
            break;
        }
        current = parent.parent();
    }
    chain
}

/// Confirm the authenticated caller can traverse to and execute the pinned image
/// and can traverse into the selected workspace. SYSTEM readability is not enough.
pub(crate) fn caller_may_launch(
    caller: &[u8; 28],
    program: &Path,
    workspace: &Path,
) -> io::Result<()> {
    for directory in ancestors(program).into_iter().chain(ancestors(workspace)) {
        sid_allows(caller, &directory, FILE_TRAVERSE | FILE_READ_ATTRIBUTES)?;
    }
    sid_allows(
        caller,
        program,
        FILE_READ_DATA | FILE_EXECUTE | FILE_READ_ATTRIBUTES,
    )?;
    sid_allows(caller, workspace, FILE_TRAVERSE | FILE_READ_ATTRIBUTES)?;
    Ok(())
}

/// Confirm the caller can traverse into an extra writable root before ACL changes.
pub(crate) fn caller_may_use_directory(caller: &[u8; 28], directory: &Path) -> io::Result<()> {
    for ancestor in ancestors(directory) {
        sid_allows(caller, &ancestor, FILE_TRAVERSE | FILE_READ_ATTRIBUTES)?;
    }
    sid_allows(caller, directory, FILE_TRAVERSE | FILE_READ_ATTRIBUTES)?;
    Ok(())
}

struct WorkerImpersonation;

impl WorkerImpersonation {
    fn begin(token: BorrowedHandle<'_>) -> io::Result<Self> {
        check(unsafe { ImpersonateLoggedOnUser(token.as_raw_handle()) })?;
        Ok(Self)
    }
}

impl Drop for WorkerImpersonation {
    fn drop(&mut self) {
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// After workspace ACLs are in place, prove the restricted worker can open the
/// image and working directory. Restore the service identity before returning.
pub(crate) fn worker_may_launch(
    token: BorrowedHandle<'_>,
    program: &Path,
    workspace: &Path,
) -> io::Result<()> {
    let _impersonation = WorkerImpersonation::begin(token)?;
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(program)
        .map_err(|_| denied("Legacy worker cannot read the pinned executable"))?;
    OpenOptions::new()
        .access_mode(FILE_TRAVERSE | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(workspace)
        .map_err(|_| denied("Legacy worker cannot enter the authorized workspace"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::HANDLE,
        Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    fn current_sid() -> [u8; 28] {
        let mut token = HANDLE::default();
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) },
            0
        );
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut needed = 0;
        unsafe {
            GetTokenInformation(
                token.as_handle().as_raw_handle(),
                TokenUser,
                null_mut(),
                0,
                &mut needed,
            );
        }
        let mut buffer = vec![0u8; needed as usize];
        assert_ne!(
            unsafe {
                GetTokenInformation(
                    token.as_handle().as_raw_handle(),
                    TokenUser,
                    buffer.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            },
            0
        );
        let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
        let mut sid = [0u8; 28];
        let length = unsafe { windows_sys::Win32::Security::GetLengthSid(user.User.Sid) } as usize;
        assert!(length <= sid.len());
        unsafe {
            std::ptr::copy_nonoverlapping(user.User.Sid.cast::<u8>(), sid.as_mut_ptr(), length);
        }
        sid
    }

    #[test]
    fn current_user_can_launch_system_cmd_from_a_temp_workspace() {
        let program =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe");
        let workspace = std::env::temp_dir();
        caller_may_launch(&current_sid(), &program, &workspace).unwrap();
    }
}
