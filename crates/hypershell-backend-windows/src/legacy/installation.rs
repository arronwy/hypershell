//! Trust bootstrap for the local service and LocalSystem-only installer.
//! Neither the provisioning entry point nor its credential stream is available over IPC.
use super::{
    acl::PlannedAcl,
    identity,
    journal::{open_installation_record, JournalDirId, JournalOpen, TrustedJournalDir},
    run_guard::LegacyRunLease,
    run_record::TrustedRunJournal,
    token,
};
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStringExt,
        io::{AsHandle, BorrowedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut, NonNull},
};
use windows_sys::{
    core::{w, GUID},
    Win32::{
        System::{
            Com::CoTaskMemFree,
            Registry::{
                RegCloseKey, RegCreateKeyExW, RegGetValueW, RegSetValueExW, HKEY,
                HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_BINARY,
                REG_CREATED_NEW_KEY, REG_OPENED_EXISTING_KEY, REG_OPTION_VOLATILE,
                RRF_RT_REG_BINARY,
            },
        },
        UI::Shell::{
            FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath, KF_FLAG_DEFAULT_PATH,
        },
    },
};

const MAX_BYTES: u64 = 512;
const INSTALLATION_ID_LEN: usize = 32;

#[derive(Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallWire {
    version: u8,
    account: String,
    account_sid: String,
    caller_sid: String,
    runs_volume_serial: u32,
    runs_file_index: u64,
    installation_id: String,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct InstallRecord {
    pub(crate) account: String,
    pub(crate) account_sid: String,
    pub(crate) caller_sid: String,
    pub(crate) runs: JournalDirId,
    pub(crate) installation_id: String,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn valid_installation_id(value: &str) -> bool {
    value.len() == INSTALLATION_ID_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

impl InstallRecord {
    pub(crate) fn fresh(
        account: String,
        account_sid: String,
        caller_sid: String,
        runs: JournalDirId,
    ) -> io::Result<Self> {
        let marker = identity::random_marker()?;
        let installation_id = marker.iter().map(|byte| format!("{byte:02x}")).collect();
        let record = Self {
            account,
            account_sid,
            caller_sid,
            runs,
            installation_id,
        };
        record.encode()?;
        Ok(record)
    }

    pub(crate) fn verify_caller(&self, allow_domain: bool) -> io::Result<()> {
        let worker = identity::pinned_sid(&self.account_sid)?;
        let caller = identity::pinned_sid(&self.caller_sid)?;
        if worker[..24] != caller[..24] && !allow_domain {
            return Err(invalid("domain caller requires -AllowDomainCaller"));
        }
        identity::verify_caller(&self.caller_sid)
    }

    fn encode(&self) -> io::Result<Vec<u8>> {
        identity::validate_binding(&self.account, &self.account_sid)?;
        let worker = identity::pinned_sid(&self.account_sid)?;
        let caller = identity::pinned_sid(&self.caller_sid)?;
        if caller == worker
            || self.runs.file_index == 0
            || !valid_installation_id(&self.installation_id)
        {
            return Err(invalid(
                "installation requires distinct caller and worker SIDs and valid metadata",
            ));
        }
        let wire = InstallWire {
            version: 2,
            account: self.account.clone(),
            account_sid: self.account_sid.clone(),
            caller_sid: self.caller_sid.clone(),
            runs_volume_serial: self.runs.volume_serial,
            runs_file_index: self.runs.file_index,
            installation_id: self.installation_id.clone(),
        };
        let bytes = serde_json::to_vec(&wire)
            .map_err(|_| invalid("invalid installation binding serialization"))?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(invalid("oversized installation binding"));
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() as u64 > MAX_BYTES {
            return Err(invalid("oversized installation binding"));
        }
        let wire: InstallWire = serde_json::from_slice(bytes)
            .map_err(|_| invalid("invalid installation binding fields"))?;
        if wire.version != 2 {
            return Err(invalid("invalid installation binding version"));
        }
        let record = Self {
            account: wire.account,
            account_sid: wire.account_sid,
            caller_sid: wire.caller_sid,
            runs: JournalDirId {
                volume_serial: wire.runs_volume_serial,
                file_index: wire.runs_file_index,
            },
            installation_id: wire.installation_id,
        };
        if record.encode()? != bytes {
            return Err(invalid("noncanonical installation binding"));
        }
        Ok(record)
    }

    /// Creates once only; the installer must manage migrations and removal separately.
    pub(crate) fn persist(&self, root: &TrustedJournalDir) -> io::Result<()> {
        let content = self.encode()?;
        let mut file = open_installation_record(root.as_handle(), JournalOpen::CreateNew)?;
        file.write_all(&content)?;
        file.sync_all()?;
        drop(file);
        let (_reopened, observed) = read_pinned_binding(root)?;
        if observed != content {
            return Err(invalid("installation binding changed after persist"));
        }
        Ok(())
    }
}

fn read_pinned_binding(root: &TrustedJournalDir) -> io::Result<(File, Vec<u8>)> {
    let mut file = open_installation_record(root.as_handle(), JournalOpen::Read)?;
    let mut bytes = Vec::new();
    (&mut file).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    Ok((file, bytes))
}

pub(crate) struct InstalledController {
    _root: TrustedJournalDir,
    _exclusive_binding: File,
    records: TrustedJournalDir,
    record_path: PathBuf,
    binding: InstallRecord,
    caller: [u8; 28],
}

impl InstalledController {
    pub(crate) fn open() -> io::Result<Self> {
        Self::open_at(&installation_path()?)
    }

    #[cfg(test)]
    pub(crate) fn open_fixture_root(path: &Path) -> io::Result<Self> {
        Self::open_at(path)
    }

    fn open_at(path: &Path) -> io::Result<Self> {
        let root = TrustedJournalDir::open_installation_root(path)?;
        // Anchored open denies all sharing; the live handle is an interprocess
        // admission lock as well as keeping the verified install record pinned.
        let (file, bytes) = read_pinned_binding(&root)?;
        let binding = InstallRecord::decode(&bytes)?;
        let record_path = path.join("runs");
        let records = TrustedJournalDir::open(&record_path, binding.runs)?;
        identity::verify_local_account(&binding.account, &binding.account_sid)?;
        Ok(Self {
            _root: root,
            _exclusive_binding: file,
            records,
            record_path,
            caller: identity::pinned_sid(&binding.caller_sid)?,
            binding,
        })
    }

    /// The service must provide the actual authenticated local peer token.
    /// Single-run admission intentionally refuses any uncleared record.
    /// The coordinator holds exclusive admission while constructing a lease.
    fn authorize_local_peer(
        &self,
        peer: BorrowedHandle<'_>,
    ) -> io::Result<(&TrustedJournalDir, &str, &str)> {
        token::verify_installed_caller(peer, &self.caller)?;
        // LegacyRunLease::arm revalidates the worker before planning ACLs or installing filters.
        // The checked directory and every ancestor remain pinned without
        // DELETE sharing for the controller's lifetime.
        if !self.run_journal_empty()? {
            return Err(io::Error::other(
                "Legacy has an outstanding run requiring recovery",
            ));
        }
        Ok((
            &self.records,
            &self.binding.account,
            &self.binding.account_sid,
        ))
    }
    pub(crate) fn verify_status_peer(
        &self,
        peer: &super::local_pipe::AuthenticatedPeer,
    ) -> io::Result<()> {
        token::verify_installed_caller(peer.token(), &self.caller)
    }

    pub(crate) fn local_endpoint(&self) -> io::Result<super::local_pipe::LocalPipe> {
        super::local_pipe::LocalPipe::listen(&self.binding.caller_sid)
    }

    pub(crate) fn local_worker_endpoint(&self) -> io::Result<super::local_pipe::LocalPipe> {
        super::local_pipe::LocalPipe::listen_worker(&self.binding.caller_sid)
    }

    pub(crate) fn install_root(&self) -> &TrustedJournalDir {
        &self._root
    }

    pub(crate) fn run_journal_empty(&self) -> io::Result<bool> {
        TrustedRunJournal::is_empty(&self.record_path)
    }

    pub(crate) fn bound_caller_sid(&self) -> [u8; 28] {
        self.caller
    }

    pub(crate) fn cleanup_clear(&self) -> io::Result<bool> {
        if !self.run_journal_empty()? {
            return Ok(false);
        }
        match super::journal::open_namespace_record(self._root.as_handle(), JournalOpen::Read) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            Ok(_) => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn ready_or_recoverable(&self) -> io::Result<bool> {
        if self.cleanup_clear()? {
            return Ok(true);
        }
        super::namespace::from_earlier_boot(&self._root, current_boot()?)
    }

    pub(crate) fn recover_before_run(
        &self,
        peer: &super::local_pipe::AuthenticatedPeer,
    ) -> io::Result<()> {
        self.verify_status_peer(peer)?;
        self.recover_journal()
    }

    pub(crate) fn recover_offline(&self) -> io::Result<()> {
        identity::require_system()?;
        self.recover_journal()
    }

    fn recover_journal(&self) -> io::Result<()> {
        if self.cleanup_clear()? {
            return Ok(());
        }
        let boot = current_boot()?;
        if !super::namespace::from_earlier_boot(&self._root, boot)? {
            return Err(io::Error::other(
                "Legacy recovery requires a full Windows restart",
            ));
        }
        identity::verify_local_account(&self.binding.account, &self.binding.account_sid)?;
        // The exclusive configuration handle rules out another controller.
        // Pin the workspace recorded for this install instance before restoring
        // any file from the durable journal. Recovery never opens the target EXE.
        let _workspace = super::namespace::pin_recovery_workspace(
            &self._root,
            &self.caller,
            boot,
            &self.binding.installation_id,
        )?;
        let journal = TrustedRunJournal::new(&self.records);
        let pending = journal.read_pending(&self.record_path, || {
            super::namespace::require_completed_creation(&self._root)
        })?;
        if let Some(record) = pending {
            if record.fence.account != self.binding.account
                || record.fence.sid != self.binding.account_sid
            {
                return Err(invalid("pending Legacy run belongs to another worker"));
            }
            journal.cleanup_after_reap(&record, || {
                super::network::RetainedFenceKeys::from_journal_words(record.fence.keys)?
                    .retire_after_reap()
            })?;
        }
        let install_path = self
            .record_path
            .parent()
            .ok_or_else(|| invalid("missing Legacy install path"))?;
        super::namespace::recover(
            &self._root,
            install_path,
            &self.caller,
            &self.binding.account_sid,
            boot,
            &self.binding.installation_id,
        )
    }

    pub(crate) fn installed_worker(&self) -> (&str, &str) {
        (&self.binding.account, &self.binding.account_sid)
    }

    pub(crate) fn installed_caller(&self) -> &str {
        &self.binding.caller_sid
    }

    pub(crate) fn installation_id(&self) -> &str {
        &self.binding.installation_id
    }

    pub(crate) fn worker_sid(&self) -> &str {
        &self.binding.account_sid
    }

    /// Credentials are read by the trusted service, never sent over IPC.
    pub(crate) fn open_worker_primary(
        &self,
        peer: &super::local_pipe::AuthenticatedPeer,
    ) -> io::Result<std::os::windows::io::OwnedHandle> {
        self.verify_status_peer(peer)?;
        identity::logon_worker(
            &self._root,
            &self.binding.account,
            &self.binding.account_sid,
        )
    }

    pub(crate) fn scratch_parent(&self) -> io::Result<&Path> {
        self.record_path
            .parent()
            .ok_or_else(|| io::Error::other("missing Legacy install root"))
    }

    #[cfg(test)]
    pub(crate) fn arm_test_peer(
        &self,
        peer: BorrowedHandle<'_>,
        capability: [u32; 4],
        plan: impl FnOnce(&[u8; 28], [u32; 4]) -> io::Result<PlannedAcl>,
    ) -> io::Result<super::run_guard::LegacyRunGuard<'_>> {
        let (journal, name, sid) = self.authorize_local_peer(peer)?;
        super::run_guard::LegacyRunGuard::arm(journal, name, sid, capability, plan)
    }

    pub(crate) fn arm_lease(
        &self,
        peer: &super::local_pipe::AuthenticatedPeer,
        capability: [u32; 4],
        enforce_network: bool,
        plan: impl FnOnce(&[u8; 28], [u32; 4]) -> io::Result<PlannedAcl>,
    ) -> io::Result<LegacyRunLease<'_>> {
        let (journal, name, sid) = self.authorize_local_peer(peer.token())?;
        LegacyRunLease::arm(journal, name, sid, capability, enforce_network, plan)
    }
}

fn installation_path() -> io::Result<PathBuf> {
    Ok(program_data()?.join("HyperShell").join("Legacy"))
}

pub(crate) fn program_data() -> io::Result<PathBuf> {
    default_known_folder(&FOLDERID_ProgramData)
}

pub(crate) fn program_files() -> io::Result<PathBuf> {
    default_known_folder(&FOLDERID_ProgramFiles)
}

fn default_known_folder(folder: &GUID) -> io::Result<PathBuf> {
    let mut p = null_mut();
    // SAFETY: OS-known default directory, no environment or project parameter.
    let hr =
        unsafe { SHGetKnownFolderPath(folder, KF_FLAG_DEFAULT_PATH as u32, null_mut(), &mut p) };
    if hr < 0 {
        return Err(io::Error::other(format!(
            "cannot resolve default Windows known folder: {hr:#x}"
        )));
    }
    let p = NonNull::new(p).ok_or_else(|| invalid("OS returned no Windows known folder path"))?;
    let mut len = 0;
    // SAFETY: successfully allocated, NUL-terminated Windows COM string.
    let result = unsafe {
        while *p.as_ptr().add(len) != 0 {
            len += 1;
        }
        let path = OsString::from_wide(std::slice::from_raw_parts(p.as_ptr(), len));
        CoTaskMemFree(p.as_ptr().cast());
        path
    };
    Ok(PathBuf::from(result))
}

// The volatile registry key retains its marker through service restarts and
// resume. A new marker requires a new kernel session.
struct BootKey(HKEY);
impl Drop for BootKey {
    fn drop(&mut self) {
        // SAFETY: this is the non-predefined handle returned by RegCreateKeyExW.
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

fn registry_status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

// Only the trusted service uses this function. The parent is the system-owned
// Control key, not a per-user or installer-controlled registry hive. The
// service calls it while holding the exclusive installation binding.
pub(crate) fn current_boot() -> io::Result<[u8; 16]> {
    identity::require_system()?;
    let mut raw = null_mut();
    let mut disposition = 0;
    // SAFETY: fixed native path; all output pointers refer to live storage.
    registry_status(unsafe {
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
    let key = BootKey(raw);
    let mut marker = [0u8; 16];
    let mut len = marker.len() as u32;
    if disposition == REG_CREATED_NEW_KEY {
        marker = identity::random_marker()?;
        // SAFETY: REG_BINARY stores exactly the live marker bytes.
        registry_status(unsafe {
            RegSetValueExW(key.0, w!("Id"), 0, REG_BINARY, marker.as_ptr(), len)
        })?;
    } else if disposition == REG_OPENED_EXISTING_KEY {
        // Never recreate or update an existing key with missing/invalid data:
        // that could falsely establish that a kernel restart occurred.
        // SAFETY: live buffers hold the bounded binary value and byte count.
        registry_status(unsafe {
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

struct Secret {
    ascii: [u8; 53],
    wide: [u16; 52],
}
impl Drop for Secret {
    fn drop(&mut self) {
        for item in &mut self.ascii {
            unsafe { std::ptr::write_volatile(item, 0) };
        }
        for item in &mut self.wide {
            unsafe { std::ptr::write_volatile(item, 0) };
        }
    }
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn ascii(value: &OsStr) -> io::Result<&str> {
    value
        .to_str()
        .filter(|text| text.is_ascii())
        .ok_or_else(|| invalid_input("expected an ASCII account name or SID"))
}

pub fn provision_legacy(args: &[OsString]) -> io::Result<()> {
    identity::require_system()?;
    let [verb, rest @ ..] = args else {
        return Err(invalid_input("missing Legacy provisioning operation"));
    };
    match (ascii(verb)?, rest) {
        ("check-caller", [sid]) => return identity::verify_caller(ascii(sid)?),
        ("revoke-logon", [account, sid]) => {
            let sid = ascii(sid)?;
            identity::verify_local_account(ascii(account)?, sid)?;
            return set_logon_right(sid, false);
        }
        _ => {}
    }
    if verb == "recover" && rest.is_empty() {
        let controller = InstalledController::open()?;
        controller.recover_offline()?;
        println!("{}", serde_json::json!({ "cleanup_completed": true }));
        return Ok(());
    }
    if verb == "uninstall-check" && rest.is_empty() {
        // Holding the install record proves the still-installed service is
        // not running. Share violations and ambiguous marker state fail closed.
        let controller = InstalledController::open()?;
        if !controller.cleanup_clear()? {
            return Err(io::Error::other(
                "Legacy recovery is pending; leave its account and records intact",
            ));
        }
        let (account, sid) = controller.installed_worker();
        let caller = controller.installed_caller();
        println!(
            "{}",
            serde_json::json!({ "account": account, "sid": sid, "caller": caller })
        );
        return Ok(());
    }
    if verb != "prepare" || !(3..=5).contains(&rest.len()) {
        return Err(invalid_input("invalid Legacy provisioning arguments"));
    }
    let [worker, worker_sid, caller_sid, optional @ ..] = rest else {
        unreachable!("checked preparation arity");
    };
    let worker = ascii(worker)?;
    let worker_sid = ascii(worker_sid)?;
    let caller_sid = ascii(caller_sid)?;
    identity::verify_local_account(worker, worker_sid)?;
    let path = installation_path()?;
    let root = TrustedJournalDir::open_installation_root(&path)?;
    let runs = TrustedJournalDir::open_installation_root(&path.join("runs"))?;
    let mut allow_domain = false;
    let mut grant = false;
    for flag in optional {
        match ascii(flag)? {
            "--domain-caller" => allow_domain = true,
            "--grant-logon" => grant = true,
            _ => return Err(invalid_input("invalid Legacy provisioning option")),
        }
    }
    let binding = InstallRecord::fresh(
        worker.into(),
        worker_sid.into(),
        caller_sid.into(),
        runs.identity(),
    )?;
    binding.verify_caller(allow_domain)?;

    // The trusted caller closes stdin after this one fixed-size credential;
    // never log it or put it in arguments, an environment value, or a file.
    let mut secret = Secret {
        ascii: [0; 53],
        wide: [0; 52],
    };
    let mut input = io::stdin().lock();
    input.read_exact(&mut secret.ascii[..52])?;
    if input.read(&mut secret.ascii[52..])? != 0
        || !secret.ascii[..52]
            .iter()
            .all(|byte| (33..=126).contains(byte))
    {
        return Err(invalid_input("invalid framed Legacy setup credential"));
    }
    for (word, byte) in secret.wide.iter_mut().zip(secret.ascii.iter().copied()) {
        *word = u16::from(byte);
    }

    // Publish the authoritative binding last. CreateNew on both records
    // refuses an existing installation instead of overwriting it.
    identity::persist_worker(&root, worker, worker_sid, &secret.wide)?;
    // Exercise the same DPAPI and interactive logon path as a real job
    // before publishing installation metadata.
    if let Err(error) = identity::logon_worker(&root, worker, worker_sid) {
        if !identity::logon_denied(&error) {
            return Err(error);
        }
        if !grant {
            eprintln!(
                "[HS_WORKER_LOGON_DENIED] Worker logon denied (1385). Check deny policy or approve -GrantWorkerInteractiveLogon."
            );
            return Err(error);
        }
        set_logon_right(worker_sid, true)?;
        identity::logon_worker(&root, worker, worker_sid).inspect_err(|e| {
            if identity::logon_denied(e) {
                eprintln!("[HS_WORKER_LOGON_DENIED] Worker logon still denied (1385). Check SeDenyInteractiveLogonRight and group policy.");
            }
        })?;
    }
    binding.persist(&root)
}

// Only invoked by the SYSTEM installer for its verified local worker. Record
// intent before the LSA call so a killed helper can still be rolled back.
fn set_logon_right(sid: &str, grant: bool) -> io::Result<()> {
    let marker = installation_path()?.join("worker-logon-grant");
    set_logon_right_at(&marker, sid, grant)
}

pub(super) fn set_logon_right_at(marker: &Path, sid: &str, grant: bool) -> io::Result<()> {
    use std::{
        fs,
        io::Write,
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::STATUS_OBJECT_NAME_NOT_FOUND,
        Security::Authentication::Identity::{
            LsaAddAccountRights, LsaClose, LsaEnumerateAccountRights, LsaFreeMemory,
            LsaNtStatusToWinError, LsaOpenPolicy, LsaRemoveAccountRights, LSA_OBJECT_ATTRIBUTES,
            LSA_UNICODE_STRING, POLICY_CREATE_ACCOUNT, POLICY_LOOKUP_NAMES,
        },
    };
    fn check(status: i32) -> io::Result<()> {
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(
                unsafe { LsaNtStatusToWinError(status) } as i32,
            ))
        }
    }

    if !grant && fs::read(marker)? != sid.as_bytes() {
        return Err(invalid_input("grant receipt does not match worker SID"));
    }
    #[repr(align(4))]
    struct Sid([u8; 28]);
    let mut binary = Sid(identity::pinned_sid(sid)?);
    let account = binary.0.as_mut_ptr().cast();
    let mut name: Vec<_> = "SeInteractiveLogonRight".encode_utf16().collect();
    let length = (name.len() * 2) as u16;
    let right = LSA_UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: name.as_mut_ptr(),
    };
    let mut policy = 0;
    let access = POLICY_LOOKUP_NAMES | if grant { POLICY_CREATE_ACCOUNT } else { 0 };
    let attr = LSA_OBJECT_ATTRIBUTES {
        Length: size_of::<LSA_OBJECT_ATTRIBUTES>() as u32,
        ..Default::default()
    };
    // SAFETY: local policy only, aligned SAM SID and counted UTF-16 name live
    // through each synchronous call. Free the LSA array before closing policy.
    unsafe {
        check(LsaOpenPolicy(null(), &attr, access as u32, &mut policy))?;
        let result = (|| {
            let mut entries = null_mut();
            let mut count = 0;
            let status = LsaEnumerateAccountRights(policy, account, &mut entries, &mut count);
            let mut present = false;
            if status != STATUS_OBJECT_NAME_NOT_FOUND {
                check(status)?;
                for index in 0..count {
                    let entry = &*entries.add(index as usize);
                    if entry.Length == length
                        && std::slice::from_raw_parts(entry.Buffer, name.len()) == name
                    {
                        present = true;
                    }
                }
                if !entries.is_null() {
                    LsaFreeMemory(entries.cast());
                }
            }
            if grant && !present {
                let mut receipt = fs::File::create_new(marker)?;
                receipt.write_all(sid.as_bytes())?;
                receipt.sync_all()?;
                check(LsaAddAccountRights(policy, account, &right, 1))?;
            } else if !grant && present {
                check(LsaRemoveAccountRights(policy, account, false, &right, 1))?;
            }
            Ok(())
        })();
        LsaClose(policy);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_foreign_duplicate_or_unframed_identity() {
        let mut binding = InstallRecord {
            account: "hslegacy".into(),
            account_sid: "S-1-5-21-11-12-13-1001".into(),
            caller_sid: "S-1-5-21-11-12-13-1002".into(),
            runs: JournalDirId {
                volume_serial: 33,
                file_index: 61,
            },
            installation_id: "ab".repeat(16),
        };
        let wire = binding.encode().unwrap();
        assert_eq!(InstallRecord::decode(&wire).unwrap(), binding);
        assert!(InstallRecord::decode(&wire[..wire.len() - 1]).is_err());
        binding.caller_sid = binding.account_sid.clone();
        assert!(binding.encode().is_err());
        binding.caller_sid = "S-1-5-21-13-13-13-1002".into();
        let wire = binding.encode().unwrap();
        assert_eq!(InstallRecord::decode(&wire).unwrap(), binding);
        assert!(binding.verify_caller(false).is_err());
        binding.caller_sid = "S-1-5-21-11-12-13-1002".into();
        binding.installation_id = "zz".repeat(16);
        assert!(binding.encode().is_err());
    }
}
