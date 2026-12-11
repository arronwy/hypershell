//! Per-kernel-session marker for Legacy recovery. It is never reset by the
//! service, installer, or caller. Resuming the same kernel keeps its marker.
use std::{
    io,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
    Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_BINARY, REG_CREATED_NEW_KEY,
        REG_OPENED_EXISTING_KEY, REG_OPTION_VOLATILE, RRF_RT_REG_BINARY, RegCloseKey,
        RegCreateKeyExW, RegGetValueW, RegSetValueExW,
    },
    core::w,
};

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: this is the non-predefined handle returned by RegCreateKeyExW.
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

fn status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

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

// Only the trusted service uses this function. The parent is the system-owned
// Control key, not a per-user or installer-controlled registry hive. The
// service calls it while holding the exclusive installation binding.
pub(crate) fn current() -> io::Result<[u8; 16]> {
    crate::legacy_account_secret::require_system()?;
    let mut raw = null_mut();
    let mut disposition = 0;
    // SAFETY: fixed native path; all output pointers refer to live storage.
    status(unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Control\OpenEulerHyperShellLegacyBoot-v1"),
            0,
            null(),
            REG_OPTION_VOLATILE,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            null(),
            &mut raw,
            &mut disposition,
        )
    })?;
    let key = Key(raw);
    let mut marker = [0u8; 16];
    let mut len = marker.len() as u32;
    if disposition == REG_CREATED_NEW_KEY {
        marker = random_marker()?;
        // SAFETY: REG_BINARY stores exactly the live marker bytes.
        status(unsafe { RegSetValueExW(key.0, w!("Id"), 0, REG_BINARY, marker.as_ptr(), len) })?;
    } else if disposition == REG_OPENED_EXISTING_KEY {
        // Never recreate or update an existing key with missing/invalid data:
        // that could falsely establish that a kernel restart occurred.
        // SAFETY: live buffers hold the bounded binary value and byte count.
        status(unsafe {
            RegGetValueW(
                key.0,
                null(),
                w!("Id"),
                RRF_RT_REG_BINARY,
                null_mut(),
                marker.as_mut_ptr().cast(),
                &mut len,
            )
        })?;
    } else {
        return Err(io::Error::other("unexpected Legacy boot key disposition"));
    }
    if len != 16 || marker == [0; 16] {
        return Err(io::Error::other("invalid Legacy boot marker"));
    }
    Ok(marker)
}
