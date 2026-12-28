//! Validate Windows Legacy accounts against their pinned identities.
//! The SID and account name must come from the trusted installer/controller,
//! never from task input, environment variables, or the account being queried.
use super::{
    journal::{open_worker_secret, JournalOpen, TrustedJournalDir},
    token,
};
use std::{
    ffi::c_void,
    io::{self, Read, Write},
    os::windows::io::{AsHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    slice,
};
use windows_sys::Win32::{
    Foundation::{
        LocalFree, ERROR_DOMAIN_CONTROLLER_NOT_FOUND, ERROR_LOGON_TYPE_NOT_GRANTED,
        ERROR_NO_LOGON_SERVERS, ERROR_NO_SUCH_DOMAIN, ERROR_NO_TOKEN, ERROR_TIMEOUT,
    },
    NetworkManagement::NetManagement::{
        NetApiBufferFree, NetUserGetInfo, UF_ACCOUNTDISABLE, UF_NORMAL_ACCOUNT, USER_INFO_4,
        USER_PRIV_USER,
    },
    Security::{
        Cryptography::{
            BCryptGenRandom, CryptProtectData, CryptUnprotectData, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
        GetLengthSid, IsValidSid, LogonUserW, LookupAccountNameW, LookupAccountSidW, SidTypeUser,
        LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, SID_NAME_USE, TOKEN_QUERY,
    },
    System::{
        Rpc::RPC_S_SERVER_UNAVAILABLE,
        Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken},
    },
};

pub(crate) fn random_marker() -> io::Result<[u8; 16]> {
    let mut marker = [0u8; 16];
    // SAFETY: the bounded writable buffer is live; the system selects its RNG.
    if unsafe {
        BCryptGenRandom(
            null_mut(),
            marker.as_mut_ptr(),
            marker.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
        || marker == [0; 16]
    {
        return Err(io::Error::other(
            "Legacy could not generate a recovery marker",
        ));
    }
    Ok(marker)
}

struct SamBuffer(*mut u8);
impl Drop for SamBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: NetUserGetInfo owns the returned buffer through NetApiBufferFree.
            unsafe {
                NetApiBufferFree(self.0.cast::<c_void>());
            }
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn local_name(name: &str) -> io::Result<Vec<u16>> {
    if name.is_empty()
        || name.len() > 20
        || !name.as_bytes()[0].is_ascii_alphabetic()
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        return Err(invalid("expected an unqualified local Legacy account name"));
    }
    Ok(name.encode_utf16().chain([0]).collect())
}

pub(crate) fn pinned_sid(text: &str) -> io::Result<[u8; 28]> {
    let mut fields = text
        .strip_prefix("S-1-5-21-")
        .ok_or_else(|| invalid("expected a canonical provisioned account SID"))?
        .split('-');
    let mut sid = [0; 28];
    sid[..12].copy_from_slice(&[1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0]);
    for field in sid[12..].chunks_exact_mut(4) {
        let value = fields
            .next()
            .ok_or_else(|| invalid("short provisioned account SID"))?;
        let number = value
            .parse::<u32>()
            .map_err(|_| invalid("invalid provisioned account SID field"))?;
        if value != number.to_string() {
            return Err(invalid("noncanonical provisioned account SID field"));
        }
        field.copy_from_slice(&number.to_le_bytes());
    }
    if fields.next().is_some() || u32::from_le_bytes(sid[24..].try_into().unwrap()) < 1000 {
        return Err(invalid("invalid dedicated account RID or SID length"));
    }
    Ok(sid)
}

pub(crate) fn validate_binding(name: &str, expected_sid: &str) -> io::Result<()> {
    local_name(name)?;
    pinned_sid(expected_sid)?;
    Ok(())
}

fn check_caller_user(kind: SID_NAME_USE, name: &[u16]) -> io::Result<()> {
    if kind != SidTypeUser || name.is_empty() || name.ends_with(&[b'$' as u16]) {
        return Err(invalid(
            "expected a user, excluding groups, computers and managed service accounts",
        ));
    }
    Ok(())
}

/// Setup only. Runtime authorization compares the pinned SID without name resolution.
#[allow(
    dead_code,
    reason = "only the Legacy installer and tests resolve caller identities"
)]
pub(crate) fn verify_caller(text: &str) -> io::Result<()> {
    let sid = pinned_sid(text)?;
    retry_caller_lookup(|| lookup_caller(sid)).map_err(|error| {
        if error.raw_os_error().is_some() {
            io::Error::other(format!(
                "cannot resolve the caller; check the SID and domain controller connectivity ({error})"
            ))
        } else {
            error
        }
    })
}

fn retry_caller_lookup(mut lookup: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    for _ in 0..2 {
        match lookup() {
            Err(error)
                if matches!(
                    error.raw_os_error().map(|code| code as u32),
                    Some(
                        ERROR_NO_LOGON_SERVERS
                            | ERROR_NO_SUCH_DOMAIN
                            | ERROR_DOMAIN_CONTROLLER_NOT_FOUND
                            | ERROR_TIMEOUT
                    )
                ) || error.raw_os_error() == Some(RPC_S_SERVER_UNAVAILABLE) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            result => return result,
        }
    }
    lookup()
}

fn lookup_caller(sid: [u8; 28]) -> io::Result<()> {
    #[repr(align(4))]
    struct AccountSid([u8; 28]);
    let mut expected = AccountSid(sid);
    let mut name = [0u16; 512];
    let mut domain = [0u16; 512];
    let mut name_len = name.len() as u32;
    let mut domain_len = domain.len() as u32;
    let mut kind = 0;
    // SAFETY: canonical SID and writable UTF-16 buffers with capacities in code units.
    if unsafe {
        LookupAccountSidW(
            null(),
            expected.0.as_mut_ptr().cast(),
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
    let name = &name[..name_len as usize];
    check_caller_user(kind, name)?;
    if domain_len == 0 {
        return Err(invalid("caller has no resolved domain"));
    }
    // A historical SID may resolve to the new name after a domain migration.
    let mut qualified = domain[..domain_len as usize].to_vec();
    qualified.push(b'\\' as u16);
    qualified.extend_from_slice(name);
    qualified.push(0);
    let mut actual = AccountSid([0; 28]);
    let mut size = actual.0.len() as u32;
    domain_len = domain.len() as u32;
    // SAFETY: NUL-terminated qualified name, aligned SID buffer sized in bytes,
    // and a separate domain buffer sized in UTF-16 code units.
    if unsafe {
        LookupAccountNameW(
            null(),
            qualified.as_ptr(),
            actual.0.as_mut_ptr().cast(),
            &mut size,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if kind != SidTypeUser || size as usize != expected.0.len() || actual.0 != expected.0 {
        return Err(invalid(
            "caller SID does not match the account's current SID",
        ));
    }
    Ok(())
}

/// Read the local SAM only; verify the exact installation-pinned identity.
/// This does not authenticate, load a profile, or substitute for validating
/// the primary token's user, group membership and integrity before launch.
pub(crate) fn verify_local_account(name: &str, expected_sid: &str) -> io::Result<[u8; 28]> {
    let name = local_name(name)?;
    let expected = pinned_sid(expected_sid)?;
    let mut raw = null_mut();
    // SAFETY: null server means local SAM, name is NUL-terminated, and raw
    // is an owned output slot until the local API returns.
    let status = unsafe { NetUserGetInfo(null(), name.as_ptr(), 4, &mut raw) };
    let buffer = SamBuffer(raw);
    if status != 0 {
        return Err(io::Error::other(format!(
            "cannot verify local Legacy account: NetAPI status {status}"
        )));
    }
    if buffer.0.is_null() {
        return Err(invalid("empty local Legacy account record"));
    }
    // SAFETY: a successful level-4 NetAPI response contains this structure
    // and keeps its SID valid until the owning buffer is freed.
    let user = unsafe { &*buffer.0.cast::<USER_INFO_4>() };
    if user.usri4_priv != USER_PRIV_USER
        || user.usri4_flags & UF_NORMAL_ACCOUNT == 0
        || user.usri4_flags & UF_ACCOUNTDISABLE != 0
        || user.usri4_user_sid.is_null()
        || unsafe { IsValidSid(user.usri4_user_sid) } == 0
        || unsafe { GetLengthSid(user.usri4_user_sid) } as usize != expected.len()
    {
        return Err(invalid(
            "expected an enabled, dedicated standard local Legacy account",
        ));
    }
    let actual =
        unsafe { std::slice::from_raw_parts(user.usri4_user_sid.cast::<u8>(), expected.len()) };
    if actual != expected {
        return Err(invalid(
            "local account SID does not match the trusted Legacy installation",
        ));
    }
    Ok(expected)
}

// The installer-owned credential is protected for LocalSystem and bound to the
// pinned SAM SID. It never enters argv, the environment, or IPC.
const MAX_SEALED: u64 = 8192;
const MAX_PASSWORD: usize = 128;

pub(crate) fn require_system() -> io::Result<()> {
    let mut raw = null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw) } != 0 {
        drop(unsafe { OwnedHandle::from_raw_handle(raw) });
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy credential access while impersonating",
        ));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_NO_TOKEN as i32) {
        return Err(error);
    }
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    if !token::is_local_system(token.as_handle())? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy credential access requires LocalSystem",
        ));
    }
    Ok(())
}

struct DpapiBuffer(CRYPT_INTEGER_BLOB);
impl DpapiBuffer {
    fn bytes(&self) -> io::Result<&[u8]> {
        if self.0.pbData.is_null() || self.0.cbData == 0 || u64::from(self.0.cbData) > MAX_SEALED {
            return Err(invalid("invalid protected Legacy worker credential"));
        }
        // SAFETY: DPAPI returned an initialized owned array of cbData bytes.
        Ok(unsafe { slice::from_raw_parts(self.0.pbData, self.0.cbData as usize) })
    }
}
impl Drop for DpapiBuffer {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            // SAFETY: buffer is from DPAPI and must be released with LocalFree.
            unsafe {
                for i in 0..self.0.cbData as usize {
                    self.0.pbData.add(i).write_volatile(0);
                }
                LocalFree(self.0.pbData.cast());
            }
        }
    }
}
struct Password([u16; MAX_PASSWORD + 1]);
impl Drop for Password {
    fn drop(&mut self) {
        for word in &mut self.0 {
            unsafe { std::ptr::write_volatile(word, 0) };
        }
    }
}
fn blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr().cast_mut(),
    }
}
fn entropy(sid: &[u8; 28]) -> Vec<u8> {
    [b"hypershell/local-worker/v1\0".as_slice(), sid.as_slice()].concat()
}

pub(crate) fn persist_worker(
    root: &TrustedJournalDir,
    account: &str,
    expected_sid: &str,
    password: &[u16],
) -> io::Result<()> {
    require_system()?;
    let sid = verify_local_account(account, expected_sid)?;
    if password.is_empty() || password.len() > MAX_PASSWORD || password.contains(&0) {
        return Err(invalid("invalid protected Legacy worker credential"));
    }
    // SAFETY: initialized UTF-16 storage. CryptProtectData reads it only.
    let bytes = unsafe { slice::from_raw_parts(password.as_ptr().cast(), password.len() * 2) };
    let mut sealed = DpapiBuffer(CRYPT_INTEGER_BLOB::default());
    let extra = entropy(&sid);
    if unsafe {
        CryptProtectData(
            &blob(bytes),
            null(),
            &blob(&extra),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut sealed.0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut file = open_worker_secret(root.as_handle(), JournalOpen::CreateNew)?;
    file.write_all(sealed.bytes()?)?;
    file.sync_all()
}

pub(crate) fn logon_worker(
    root: &TrustedJournalDir,
    account: &str,
    expected_sid: &str,
) -> io::Result<OwnedHandle> {
    require_system()?;
    let sid = verify_local_account(account, expected_sid)?;
    let file = open_worker_secret(root.as_handle(), JournalOpen::Read)?;
    let mut ciphertext = Vec::new();
    file.take(MAX_SEALED + 1).read_to_end(&mut ciphertext)?;
    if ciphertext.is_empty() || ciphertext.len() as u64 > MAX_SEALED {
        return Err(invalid("invalid protected Legacy worker credential"));
    }
    let extra = entropy(&sid);
    let mut decrypted = DpapiBuffer(CRYPT_INTEGER_BLOB::default());
    if unsafe {
        CryptUnprotectData(
            &blob(&ciphertext),
            null_mut(),
            &blob(&extra),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut decrypted.0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let bytes = decrypted.bytes()?;
    if bytes.len() % 2 != 0 || bytes.len() / 2 > MAX_PASSWORD {
        return Err(invalid("invalid protected Legacy worker credential"));
    }
    let mut password = Password([0; MAX_PASSWORD + 1]);
    for (word, bytes) in password.0.iter_mut().zip(bytes.chunks_exact(2)) {
        *word = u16::from_le_bytes([bytes[0], bytes[1]]);
        if *word == 0 {
            return Err(invalid("invalid protected Legacy worker credential"));
        }
    }
    drop(decrypted);
    let user: Vec<u16> = account.encode_utf16().chain([0]).collect();
    let domain = [b'.' as u16, 0];
    let mut raw = null_mut();
    if unsafe {
        LogonUserW(
            user.as_ptr(),
            domain.as_ptr(),
            password.0.as_ptr(),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &mut raw,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if raw.is_null() {
        return Err(invalid("invalid protected Legacy worker credential"));
    }
    // SAFETY: LogonUserW returned a new primary token owned by this caller.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    token::verify_user_sid(token.as_handle(), &sid)?;
    Ok(token)
}

pub(crate) fn logon_denied(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_LOGON_TYPE_NOT_GRANTED as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_caller_user_name_and_type() {
        use windows_sys::Win32::Security::{SidTypeComputer, SidTypeGroup};
        let user: Vec<_> = "alice".encode_utf16().collect();
        assert!(check_caller_user(SidTypeUser, &user).is_ok());
        assert!(check_caller_user(SidTypeGroup, &user).is_err());
        assert!(check_caller_user(SidTypeComputer, &user).is_err());
        assert!(check_caller_user(SidTypeUser, &[]).is_err());
        assert!(
            check_caller_user(SidTypeUser, &"svc$".encode_utf16().collect::<Vec<_>>()).is_err()
        );
    }

    #[test]
    fn domain_lookup_retries_only_temporary_errors() {
        for (code, expected_attempts) in [
            (ERROR_NO_LOGON_SERVERS, 3),
            (windows_sys::Win32::Foundation::ERROR_NONE_MAPPED, 1),
        ] {
            let mut attempts = 0;
            let error = retry_caller_lookup(|| {
                attempts += 1;
                Err(io::Error::from_raw_os_error(code as i32))
            })
            .unwrap_err();
            assert_eq!(attempts, expected_attempts);
            assert_eq!(error.raw_os_error(), Some(code as i32));
        }

        let mut attempts = 0;
        retry_caller_lookup(|| {
            attempts += 1;
            if attempts == 1 {
                return Err(io::Error::from_raw_os_error(RPC_S_SERVER_UNAVAILABLE));
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(attempts, 2);
    }

    #[test]
    fn rejects_unresolvable_domain_sid() {
        assert!(verify_caller("S-1-5-21-0-0-0-1001").is_err());
    }

    #[test]
    fn accepts_only_canonical_local_accounts() {
        assert!(local_name("hsqual012345").is_ok());
        for name in ["", ".", "MACHINE\\user", "someone@example.test", " user"] {
            assert!(local_name(name).is_err());
        }
        let sid = pinned_sid("S-1-5-21-1-2-3-1001").unwrap();
        assert_eq!(
            sid[12..],
            [1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 233, 3, 0, 0]
        );
        for bad in [
            "S-1-5-32-544",
            "S-1-5-21-1-2-3-500",
            "S-1-5-21-01-2-3-1000",
            "S-1-5-21-1-2-3-1000-4",
        ] {
            assert!(pinned_sid(bad).is_err(), "{bad}");
        }
    }
}
