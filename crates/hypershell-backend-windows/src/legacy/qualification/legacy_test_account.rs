//! Disposable standard-account helper for the trusted Windows VM test controller.
//! Not install/provisioning logic and never a production dispatch path.

use std::{
    ffi::c_void,
    fs, io,
    mem::{offset_of, size_of},
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::atomic::{compiler_fence, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    NetworkManagement::NetManagement::{
        NERR_UserNotFound, NetApiBufferFree, NetGetJoinInformation, NetLocalGroupAddMembers,
        NetSetupUnjoined, NetSetupWorkgroupName, NetUserAdd, NetUserDel, NetUserGetInfo,
        LOCALGROUP_MEMBERS_INFO_0, UF_NORMAL_ACCOUNT, UF_SCRIPT, USER_INFO_2, USER_INFO_4,
        USER_PRIV_USER,
    },
    Security::{
        CreateWellKnownSid,
        Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
        GetLengthSid, GetTokenInformation, IsValidSid, LogonUserW, LookupAccountSidW, SidTypeAlias,
        TokenElevation, TokenGroups, TokenPrimary, TokenType, TokenUser, WinBuiltinUsersSid,
        LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, PSID, SID_AND_ATTRIBUTES,
        TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_USER,
    },
};

const HEX: &[u8; 16] = b"0123456789abcdef";
const LOCAL: [u16; 2] = [b'.' as u16, 0];
const TTL_SECONDS: u64 = 15 * 60;
const ADMINISTRATORS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];

/// Owned by the privileged test controller only; never pass its account
/// management handle or credentials into a workload.
pub(crate) struct DisposableAccount {
    name: String,
    name_wide: Vec<u16>,
    marker: Vec<u16>,
    sid: Option<Vec<u8>>,
    base: Option<OwnedHandle>,
    logon_grant: Option<(PathBuf, String)>,
    remove: bool,
}

impl DisposableAccount {
    /// Create on a disposable, workgroup/unjoined Windows test guest. This
    /// deliberately refuses machines joined to a domain. No profile is
    /// loaded; the caller still owns any separately created test artifacts.
    pub(crate) fn create() -> io::Result<Self> {
        Self::create_with_worker_password(|_, _| Ok(()))
    }

    pub(crate) fn create_with_worker_password(
        save: impl FnOnce(&Self, &[u16]) -> io::Result<()>,
    ) -> io::Result<Self> {
        Self::create_inner(None, save)
    }

    pub(crate) fn create_for_product_guard(
        grant_dir: &Path,
        save: impl FnOnce(&Self, &[u16]) -> io::Result<()>,
    ) -> io::Result<Self> {
        super::super::account_secret::require_system()?;
        Self::create_inner(Some(grant_dir), save)
    }

    fn create_inner(
        grant_dir: Option<&Path>,
        save: impl FnOnce(&Self, &[u16]) -> io::Result<()>,
    ) -> io::Result<Self> {
        assert_local_workgroup()?;
        let mut random = Secret([0u8; 48]);
        // SAFETY: buffer is live, SystemPreferredRng requires a null handle.
        let status = unsafe {
            BCryptGenRandom(
                null_mut(),
                random.0.as_mut_ptr(),
                random.0.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(io::Error::other(format!(
                "system RNG failed: NTSTATUS {status:#x}"
            )));
        }
        let name = format!("hsq{}", hex(&random.0[..8]));
        let marker = format!("HyperShell disposable test {}", hex(&random.0[8..24]));
        let mut password = Secret([0u16; 53]);
        for (index, byte) in random.0[24..].iter().copied().enumerate() {
            password.0[2 * index] = u16::from(HEX[(byte >> 4) as usize]);
            password.0[2 * index + 1] = u16::from(HEX[(byte & 15) as usize]);
        }
        password.0[48..52].copy_from_slice(&[b'Q' as u16, b'!' as u16, b'x' as u16, b'7' as u16]);
        drop(random);

        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| elapsed.as_secs().checked_add(TTL_SECONDS))
            .and_then(|seconds| u32::try_from(seconds).ok())
            .ok_or_else(|| invalid("cannot calculate test account expiration"))?;
        let mut account = Self {
            name_wide: wide(&name),
            name,
            marker: wide(&marker),
            sid: None,
            base: None,
            logon_grant: None,
            remove: false,
        };
        let info = USER_INFO_2 {
            usri2_name: account.name_wide.as_mut_ptr(),
            usri2_password: password.0.as_mut_ptr(),
            usri2_comment: account.marker.as_mut_ptr(),
            usri2_priv: USER_PRIV_USER,
            usri2_flags: UF_SCRIPT | UF_NORMAL_ACCOUNT,
            usri2_acct_expires: expires,
            usri2_max_storage: u32::MAX,
            ..Default::default()
        };
        let mut parameter = 0;
        // SAFETY: null server selects local SAM on the previously verified
        // standalone/workgroup guest. All UTF-16 buffers are live and terminated.
        let status = unsafe {
            NetUserAdd(
                null(),
                2,
                (&info as *const USER_INFO_2).cast(),
                &mut parameter,
            )
        };
        if status != 0 {
            // A collision cannot make this helper delete someone else's account.
            return Err(io::Error::other(format!(
                "local disposable account creation failed: status {status}, parameter {parameter}"
            )));
        }
        account.remove = true;
        let provision = (|| -> io::Result<()> {
            let sam = account
                .read_owned_sam()?
                .ok_or_else(|| invalid("created disposable account not found"))?;
            account.sid = Some(sam.sid);
            // NetUserAdd alone does not give a standalone SAM account Users
            // membership. Resolve the built-in alias by SID, not a localized name.
            add_to_builtin_users(account.account_sid())?;
            let sam = account
                .read_owned_sam()?
                .ok_or_else(|| invalid("disposable account disappeared during setup"))?;
            if sam.sid != account.account_sid()
                || sam.privilege != USER_PRIV_USER
                || sam.flags & UF_NORMAL_ACCOUNT == 0
                || sam.expires != expires
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "unexpected disposable account settings: privilege={}, flags={:#x}, expires={}, expected expiry={expires}",
                        sam.privilege, sam.flags, sam.expires,
                    ),
                ));
            }
            let token = match account.logon(&password.0) {
                Err(error) if super::super::account_secret::logon_denied(&error) => {
                    let Some(grant_dir) = grant_dir else {
                        return Err(error);
                    };
                    let sid = account.sid_text();
                    if super::super::identity::verify_local_account(&account.name, &sid)?
                        != account.account_sid()
                    {
                        return Err(invalid("unexpected worker SID before logon grant"));
                    }
                    let receipt = grant_dir.join(format!("{}-interactive-logon", account.name));
                    if receipt.try_exists()? {
                        return Err(invalid("disposable account grant receipt already exists"));
                    }
                    account.logon_grant = Some((receipt, sid));
                    let (receipt, sid) = account.logon_grant.as_ref().unwrap();
                    super::super::provision::set_logon_right_at(receipt, sid, true)?;
                    // A deny policy still wins. The normal setup failure path
                    // revokes any grant this fixture made before deleting SAM.
                    account.logon(&password.0)?
                }
                result => result?,
            };
            verify_base(token.as_handle(), account.account_sid())?;
            account.base = Some(token);
            save(&account, &password.0[..52])?;
            Ok(())
        })();
        drop(password);
        if let Err(error) = provision {
            if let Err(cleanup) = account.remove_owned() {
                return Err(io::Error::other(format!(
                    "disposable account setup failed: {error}; cannot confirm cleanup: {cleanup}"
                )));
            }
            return Err(error);
        }
        Ok(account)
    }

    fn logon(&self, password: &[u16; 53]) -> io::Result<OwnedHandle> {
        let mut token = null_mut();
        // SAFETY: buffers are live; "." restricts authentication to local SAM.
        if unsafe {
            LogonUserW(
                self.name_wide.as_ptr(),
                LOCAL.as_ptr(),
                password.as_ptr(),
                LOGON32_LOGON_INTERACTIVE,
                LOGON32_PROVIDER_DEFAULT,
                &mut token,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if token.is_null() {
            return Err(invalid("local logon returned no token"));
        }
        // SAFETY: LogonUserW transferred this token handle on success.
        Ok(unsafe { OwnedHandle::from_raw_handle(token) })
    }

    pub(crate) fn sid_text(&self) -> String {
        let mut sid = String::from("S-1-5");
        for word in self.account_sid()[8..].chunks_exact(4) {
            sid.push('-');
            sid.push_str(&u32::from_le_bytes(word.try_into().unwrap()).to_string());
        }
        sid
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn account_sid(&self) -> &[u8] {
        self.sid
            .as_deref()
            .expect("disposable account SID verified")
    }

    pub(crate) fn base_token(&self) -> BorrowedHandle<'_> {
        self.base
            .as_ref()
            .expect("disposable base token verified")
            .as_handle()
    }

    /// Prefer explicit cleanup after all children/derived tokens are gone.
    /// The name-based SAM API is not atomic against a different administrator
    /// replacing accounts; never run alongside a competing SAM administrator.
    pub(crate) fn cleanup(mut self) -> io::Result<()> {
        self.remove_owned()
    }

    fn remove_owned(&mut self) -> io::Result<()> {
        drop(self.base.take());
        if !self.remove {
            return Ok(());
        }
        let Some(sam) = self.read_owned_sam()? else {
            self.revoke_own_logon_grant()?;
            self.remove = false;
            return Ok(());
        };
        if self
            .sid
            .as_ref()
            .is_some_and(|expected| &sam.sid != expected)
        {
            return Err(invalid("refusing to remove a replaced account"));
        }
        self.revoke_own_logon_grant()?;
        // SAFETY: local SAM entry just matched random ownership marker and SID.
        let status = unsafe { NetUserDel(null(), self.name_wide.as_ptr()) };
        if status != 0 && status != NERR_UserNotFound {
            return Err(net_error("delete disposable local account", status));
        }
        self.remove = false;
        Ok(())
    }

    fn revoke_own_logon_grant(&mut self) -> io::Result<()> {
        if let Some((receipt, sid)) = &self.logon_grant {
            if receipt.try_exists()? {
                super::super::provision::set_logon_right_at(receipt, sid, false)?;
                fs::remove_file(receipt)?;
            }
            self.logon_grant = None;
        }
        Ok(())
    }

    fn read_owned_sam(&self) -> io::Result<Option<SamUser>> {
        let mut buffer = null_mut();
        // SAFETY: local API with output initialized to null; result is freed via NetApi.
        let status = unsafe { NetUserGetInfo(null(), self.name_wide.as_ptr(), 4, &mut buffer) };
        let buffer = NetBuffer(buffer.cast());
        if status == NERR_UserNotFound {
            return Ok(None);
        }
        if status != 0 {
            return Err(net_error("query disposable local account", status));
        }
        if buffer.0.is_null() {
            return Err(invalid("empty local SAM response"));
        }
        // SAFETY: successful level-4 local API provides the info and its
        // NUL-terminated strings and SID in this NetApi-owned buffer.
        let sam = unsafe { &*buffer.0.cast::<USER_INFO_4>() };
        if !unsafe { matching_string(sam.usri4_name, &self.name_wide) }
            || !unsafe { matching_string(sam.usri4_comment, &self.marker) }
        {
            return Err(invalid(
                "local SAM account does not match its ownership marker",
            ));
        }
        let sid = unsafe { trusted_sid(sam.usri4_user_sid)? }.to_vec();
        if sid.len() != 28 || !sid.starts_with(&[1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0]) {
            return Err(invalid("unexpected account SID in local SAM"));
        }
        Ok(Some(SamUser {
            sid,
            privilege: sam.usri4_priv,
            flags: sam.usri4_flags,
            expires: sam.usri4_acct_expires,
        }))
    }
}

impl Drop for DisposableAccount {
    fn drop(&mut self) {
        let _ = self.remove_owned();
    }
}

struct SamUser {
    sid: Vec<u8>,
    privilege: u32,
    flags: u32,
    expires: u32,
}

struct NetBuffer(*mut c_void);

impl Drop for NetBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: only used for NetApi allocations.
            unsafe { NetApiBufferFree(self.0) };
        }
    }
}

fn add_to_builtin_users(member_sid: &[u8]) -> io::Result<()> {
    let mut sid = [0u32; 17];
    let mut length = size_of::<[u32; 17]>() as u32;
    let ptr = sid.as_mut_ptr().cast();
    // SAFETY: aligned SID storage and size output live through the call.
    if unsafe { CreateWellKnownSid(WinBuiltinUsersSid, null_mut(), ptr, &mut length) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
    let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
    let mut kind = 0;
    // SAFETY: the known SID is valid and each UTF-16 output has its declared length.
    if unsafe {
        LookupAccountSidW(
            null(),
            ptr,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if kind != SidTypeAlias || name_len == 0 || name.get(name_len as usize) != Some(&0) {
        return Err(invalid("could not identify the local builtin Users alias"));
    }
    let info = LOCALGROUP_MEMBERS_INFO_0 {
        lgrmi0_sid: member_sid.as_ptr().cast_mut().cast(),
    };
    // SAFETY: the verified fresh local account SID and alias name stay live.
    let status = unsafe {
        NetLocalGroupAddMembers(
            null(),
            name.as_ptr(),
            0,
            (&info as *const LOCALGROUP_MEMBERS_INFO_0).cast(),
            1,
        )
    };
    if status != 0 && status != windows_sys::Win32::Foundation::ERROR_MEMBER_IN_ALIAS {
        return Err(net_error("add disposable account to builtin Users", status));
    }
    Ok(())
}

fn assert_local_workgroup() -> io::Result<()> {
    let mut name = null_mut();
    let mut join = 0;
    // SAFETY: null server uses the local machine; the optional name is freed.
    let status = unsafe { NetGetJoinInformation(null(), &mut name, &mut join) };
    let _name = NetBuffer(name.cast());
    if status != 0 {
        return Err(net_error("read local join state", status));
    }
    if join != NetSetupWorkgroupName && join != NetSetupUnjoined {
        return Err(invalid(
            "disposable account setup requires a non-domain-joined VM",
        ));
    }
    Ok(())
}

fn verify_base(token: BorrowedHandle<'_>, expected_sid: &[u8]) -> io::Result<()> {
    if query(token, TokenType)?.read::<u32>(0)? != TokenPrimary as u32
        || query(token, TokenElevation)?.read::<u32>(0)? != 0
    {
        return Err(invalid(
            "test logon did not return a non-elevated primary token",
        ));
    }
    let user = query(token, TokenUser)?;
    if user.sid(user.read::<TOKEN_USER>(0)?.User.Sid)? != expected_sid {
        return Err(invalid("local SAM SID and token SID disagree"));
    }
    let groups = query(token, TokenGroups)?;
    let count = groups.read::<u32>(0)? as usize;
    let start = offset_of!(TOKEN_GROUPS, Groups);
    let stride = size_of::<SID_AND_ATTRIBUTES>();
    if count > groups.used.saturating_sub(start) / stride {
        return Err(invalid("invalid base token group count"));
    }
    for index in 0..count {
        let group = groups.read::<SID_AND_ATTRIBUTES>(start + index * stride)?;
        if groups.sid(group.Sid)? == ADMINISTRATORS {
            return Err(invalid("test account has local Administrators membership"));
        }
    }
    Ok(())
}

struct TokenInfo {
    storage: Vec<usize>,
    used: usize,
}

impl TokenInfo {
    fn bytes(&self) -> &[u8] {
        // SAFETY: initialized allocation and used length checked by query.
        unsafe { std::slice::from_raw_parts(self.storage.as_ptr().cast(), self.used) }
    }

    fn read<T: Copy>(&self, offset: usize) -> io::Result<T> {
        let field = self
            .bytes()
            .get(offset..offset + size_of::<T>())
            .ok_or_else(|| invalid("incomplete token information"))?;
        // SAFETY: private callers use only valid for any bit pattern Win32 PODs.
        Ok(unsafe { field.as_ptr().cast::<T>().read_unaligned() })
    }

    fn sid(&self, pointer: PSID) -> io::Result<&[u8]> {
        let bytes = self.bytes();
        let offset = (pointer as usize)
            .checked_sub(bytes.as_ptr() as usize)
            .ok_or_else(|| invalid("SID outside the token buffer"))?;
        let sid = bytes
            .get(offset..)
            .ok_or_else(|| invalid("SID outside the token buffer"))?;
        if sid.len() < 8 || sid[0] != 1 || sid[1] > 15 {
            return Err(invalid("invalid SID in token"));
        }
        sid.get(..8 + 4 * usize::from(sid[1]))
            .ok_or_else(|| invalid("truncated SID in token"))
    }
}

fn query(token: BorrowedHandle<'_>, class: TOKEN_INFORMATION_CLASS) -> io::Result<TokenInfo> {
    let mut size = 0;
    // SAFETY: the first query supplies only the allocation size.
    unsafe { GetTokenInformation(token.as_raw_handle(), class, null_mut(), 0, &mut size) };
    if !(4..=128 * 1024).contains(&size) {
        return Err(invalid("unexpected base token information size"));
    }
    let mut storage = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
    let capacity = size;
    // SAFETY: initialized aligned buffer with at least capacity bytes.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            storage.as_mut_ptr().cast(),
            capacity,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if size > capacity {
        return Err(invalid("oversized base token information"));
    }
    Ok(TokenInfo {
        storage,
        used: size as usize,
    })
}

// SAFETY: caller provides a readable, NUL-terminated string and keeps its
// backing owned buffer alive. expected is known to end in NUL.
unsafe fn matching_string(pointer: *const u16, expected: &[u16]) -> bool {
    !pointer.is_null()
        && expected
            .iter()
            .enumerate()
            .all(|(i, expected)| *pointer.add(i) == *expected)
}

// SAFETY: pointer is the SAM-owned SID and the returned slice never escapes
// that owner's lifetime; current call site copies it immediately.
unsafe fn trusted_sid<'a>(pointer: PSID) -> io::Result<&'a [u8]> {
    if pointer.is_null() || IsValidSid(pointer) == 0 {
        return Err(invalid("invalid local SAM SID"));
    }
    let length = GetLengthSid(pointer);
    if !(8..=68).contains(&length) {
        return Err(invalid("invalid local SAM SID length"));
    }
    Ok(std::slice::from_raw_parts(pointer.cast(), length as usize))
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

fn hex(value: &[u8]) -> String {
    let mut result = String::with_capacity(value.len() * 2);
    for &byte in value {
        result.push(char::from(HEX[(byte >> 4) as usize]));
        result.push(char::from(HEX[(byte & 15) as usize]));
    }
    result
}

fn net_error(operation: &'static str, status: u32) -> io::Error {
    io::Error::other(format!("{operation}: Windows status {status}"))
}
fn invalid(detail: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, detail)
}

// Best effort for buffers owned by this module: do not log, store, or pass
// the password on argv. OS copies and compiler stack spills are not governed
// by this guard.
struct Secret<T: Copy + Default, const N: usize>([T; N]);
impl<T: Copy + Default, const N: usize> Drop for Secret<T, N> {
    fn drop(&mut self) {
        for value in &mut self.0 {
            // SAFETY: each value is a uniquely borrowed, initialized element.
            unsafe { std::ptr::write_volatile(value, T::default()) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_fit_legacy_user_limits_and_markers_encode_exactly() {
        let name = format!("hsq{}", hex(&[0xab; 8]));
        assert_eq!(name, "hsqabababababababab");
        assert!(name.len() <= 20);
        let expected = wide("HyperShell disposable test 0123");
        assert!(unsafe { matching_string(expected.as_ptr(), &expected) });
        let mismatch = wide("HyperShell disposable test 0124");
        let short = wide("HyperShell");
        assert!(!unsafe { matching_string(mismatch.as_ptr(), &expected) });
        assert!(!unsafe { matching_string(short.as_ptr(), &expected) });
    }
}
