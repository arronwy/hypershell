//! Feature-gated Legacy execution using an installed workspace and exact-file grants.
#![forbid(unsafe_op_in_unsafe_fn)]
use crate::{
    legacy_acl::{self, ExactAccess, ExactTarget, PlannedAcl},
    legacy_file_plan::LegacyFilePlan,
    legacy_installation::InstalledController,
    legacy_launch,
    legacy_local_pipe::{AuthenticatedPeer, LocalPipe},
    legacy_run_guard::{CaptureLimits, CapturedRun},
    legacy_run_request::RunIntent,
};
use std::{
    ffi::{OsStr, OsString},
    fs::OpenOptions,
    io,
    os::windows::{fs::OpenOptionsExt, io::AsHandle},
    path::Path,
    ptr::{null, null_mut},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC,
    },
    System::StationsAndDesktops::{
        CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW,
        GetProcessWindowStation, HDESK, HWINSTA, SetProcessWindowStation,
    },
};

pub(crate) const ID: &str = "internal-trial";
pub(crate) const GENERATION: u64 = 1;
pub(crate) const OUTPUT: usize = 2 * 1024 * 1024;
pub(crate) const WALL: Duration = Duration::from_secs(120);
const STREAM: usize = 1024 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct TrialLimits {
    wall: Duration,
    output: usize,
}

impl TrialLimits {
    fn from_restrictions(timeout: Option<Duration>, output: Option<u64>) -> Self {
        Self {
            wall: timeout
                .unwrap_or(WALL)
                .min(WALL)
                .max(Duration::from_millis(1)),
            output: output.unwrap_or(OUTPUT as u64).min(OUTPUT as u64) as usize,
        }
    }
}

const RESULT_MAGIC: &[u8; 8] = b"HSLRES3\0";
const HEADER: usize = 28;

pub(crate) struct TrialResult {
    pub kind: u32,
    pub code: u32,
    pub pid: Option<u32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub(crate) fn reply(run: CapturedRun) -> Vec<u8> {
    use crate::legacy_run_guard::CapturedExit::*;
    let (kind, code): (u32, u32) = match run.status {
        Exited(code) => (0, code),
        Cancelled => (1, 130),
        Timeout => (2, 124),
        OutputLimit => (3, 125),
    };
    let mut frame = Vec::with_capacity(HEADER + run.stdout.len() + run.stderr.len());
    frame.extend_from_slice(RESULT_MAGIC);
    frame.extend_from_slice(&code.to_le_bytes());
    frame.extend_from_slice(&kind.to_le_bytes());
    frame.extend_from_slice(&run.pid.to_le_bytes());
    frame.extend_from_slice(&(run.stdout.len() as u32).to_le_bytes());
    frame.extend_from_slice(&(run.stderr.len() as u32).to_le_bytes());
    frame.extend_from_slice(&run.stdout);
    frame.extend_from_slice(&run.stderr);
    frame
}

pub(crate) fn rejected_reply(error: io::Error, cleanup_confirmed: bool) -> Vec<u8> {
    // This is visible only to the explicitly Registered caller in a trial build.
    // Report an admission or cleanup error without returning workload stdout.
    let mut stderr = format!("hypershell: internal Legacy trial: {error}\n").into_bytes();
    stderr.truncate(512);
    let mut frame = Vec::with_capacity(HEADER + stderr.len());
    frame.extend_from_slice(RESULT_MAGIC);
    frame.extend_from_slice(&125u32.to_le_bytes());
    frame.extend_from_slice(&(if cleanup_confirmed { 4u32 } else { 5u32 }).to_le_bytes());
    frame.extend_from_slice(&0u32.to_le_bytes());
    frame.extend_from_slice(&0u32.to_le_bytes());
    frame.extend_from_slice(&(stderr.len() as u32).to_le_bytes());
    frame.extend(stderr);
    frame
}

pub(crate) fn request(
    expected_pid: impl Fn() -> io::Result<u32>,
    document_hash: &str,
    workspace: &Path,
    argv: &[std::ffi::OsString],
    input: &[u8],
    limits: TrialLimits,
    cancelled: impl Fn() -> bool,
    mut started: impl FnMut(u32),
) -> io::Result<TrialResult> {
    let string = |s: &OsStr| {
        s.to_str()
            .map(str::to_owned)
            .ok_or_else(|| refused("non-Unicode trial arguments"))
    };
    let (program, args) = argv
        .split_first()
        .ok_or_else(|| refused("missing trial program"))?;
    let request = RunIntent {
        registration: ID.to_owned(),
        generation: GENERATION,
        args: args.iter().map(|s| string(s)).collect::<io::Result<_>>()?,
        trial: crate::legacy_run_request::TrialBinding {
            program: string(program)?,
            workspace: string(workspace.as_os_str())?,
            document_hash: document_hash.to_owned(),
            stdin_length: u32::try_from(input.len()).map_err(io::Error::other)?,
            timeout_ms: Some(limits.wall.as_millis() as u64),
            max_output_bytes: Some(limits.output as u64),
        },
    };
    let mut observed_pid = None;
    let result = crate::legacy_local_pipe::call_trial(
        expected_pid,
        &crate::legacy_run_request::encode(&request)?,
        input,
        HEADER + limits.output.max(512),
        limits.wall + Duration::from_secs(23),
        cancelled,
        |pid| {
            observed_pid = Some(pid);
            started(pid);
        },
    )?;
    if result.len() < HEADER || !result.starts_with(RESULT_MAGIC) {
        return Err(refused(
            "Legacy trial was refused; no workload result returned",
        ));
    }
    let code = u32::from_le_bytes(result[8..12].try_into().unwrap());
    let kind = u32::from_le_bytes(result[12..16].try_into().unwrap());
    let pid = u32::from_le_bytes(result[16..20].try_into().unwrap());
    if kind > 5
        || (kind >= 4) != (pid == 0)
        || (kind == 1 && code != 130)
        || (kind == 2 && code != 124)
        || (kind >= 3 && code != 125)
    {
        return Err(refused("invalid Legacy trial termination status"));
    }
    if kind < 4 && observed_pid != Some(pid) {
        return Err(refused(
            "Legacy broker reported a different workload identity",
        ));
    }
    let stdout = u32::from_le_bytes(result[20..24].try_into().unwrap()) as usize;
    let stderr = u32::from_le_bytes(result[24..28].try_into().unwrap()) as usize;
    if result.len() != HEADER + stdout + stderr {
        return Err(refused("malformed Legacy trial result"));
    }
    Ok(TrialResult {
        kind,
        code,
        pid: (pid != 0).then_some(pid),
        stdout: result[HEADER..HEADER + stdout].to_vec(),
        stderr: result[HEADER + stdout..].to_vec(),
    })
}

/// Shared runtime adapter for the installed, explicit scoped Legacy profile.
#[derive(Debug)]
pub(crate) struct TrialPrepared {
    job: hypershell_core::execution::JobSpec,
    report: hypershell_core::backend::PreparationReport,
    effective: serde_json::Value,
}

impl TrialPrepared {
    pub(crate) fn prepare(
        mut job: hypershell_core::execution::JobSpec,
    ) -> Result<Self, hypershell_core::execution::ExecutionError> {
        use hypershell_core::backend::PreparationReport;
        use hypershell_core::execution::{CleanupScope, ExecutionError};
        if job.snapshot.document_hash()
            != crate::legacy_registration::legacy_profile()?.document_hash()
            || job.snapshot.declaration().runtime.backend != "windows.legacy"
            || !job.env.is_empty()
            || job.pool.is_some()
            || job.interactive_stdio
        {
            return Err(ExecutionError::Rejected(
                "unsupported internal Legacy run parameters".into(),
            ));
        }
        let workspace = job.snapshot.workspace_root();
        if let Some(cwd) = &job.cwd {
            if !crate::legacy_file_plan::same_local_path(cwd, workspace)? {
                return Err(ExecutionError::Rejected(
                    "Legacy cwd must be the authorized workspace".into(),
                ));
            }
        }
        let restrictions = job.snapshot.job_restrictions();
        if !restrictions.capability_drop.is_empty() || !restrictions.additional_deny.is_empty() {
            return Err(ExecutionError::Rejected(
                "unsupported Legacy capability or deny override".into(),
            ));
        }
        if let Some(fs) = &restrictions.filesystem {
            if fs.read_write.is_some()
                || !fs.deny.is_empty()
                || fs.read_only.as_ref().is_some_and(|paths| !paths.is_empty())
            {
                return Err(ExecutionError::Rejected(
                    "unsupported Legacy filesystem override".into(),
                ));
            }
            if job.python.is_some() && fs.read_only.is_some() {
                return Err(ExecutionError::Rejected(
                    "job.filesystem.read_only excludes the Python runtime installation".into(),
                ));
            }
        }
        if let Some(python) = &job.python {
            if let hypershell_core::execution::PythonJob::Path { path } = python {
                if !crate::legacy_file_plan::local_path_within(path, workspace)? {
                    return Err(ExecutionError::Rejected(
                        "Legacy Python script is outside the authorized workspace".into(),
                    ));
                }
            }
            let (argv, _library, input) =
                crate::python::prepare(python, workspace, job.stdin.as_deref())?;
            job.argv = argv.into_iter().map(OsString::from).collect();
            job.stdin = Some(input);
        }
        if job.argv.is_empty()
            || job
                .stdin
                .as_ref()
                .is_some_and(|bytes| bytes.len() > crate::legacy_run_request::MAX_INPUT)
        {
            return Err(ExecutionError::Rejected(
                "Legacy requires a command and at most 1 MiB of stdin".into(),
            ));
        }
        Ok(Self {
            job,
            report: PreparationReport {
                backend: "windows.legacy",
                cleanup_scope: CleanupScope::ProcessTree,
                controls: crate::backend::legacy_controls(true),
                details: crate::backend::legacy_boundary_details(serde_json::json!({})),
            },
            effective: crate::backend::legacy_boundary_details(serde_json::json!({
                "direct_network": "deny",
                "live_checks_at_launch": true,
            })),
        })
    }

    fn execute_with(
        &self,
        limits: TrialLimits,
        stopped: impl Fn() -> bool,
        revoked: impl Fn() -> bool,
        started: impl FnMut(u32),
    ) -> Result<hypershell_core::backend::TaskOutcome, hypershell_core::execution::ExecutionError>
    {
        use hypershell_core::{backend::TaskOutcome, execution::TerminationReason};
        let start = std::time::Instant::now();
        let outcome = crate::legacy_service::run_legacy_trial(
            self.job.snapshot.document_hash(),
            self.job.snapshot.workspace_root(),
            &self.job.argv,
            self.job.stdin.as_deref().unwrap_or_default(),
            limits,
            stopped,
            started,
        );
        let result = match outcome {
            Ok(result) => result,
            Err(error) => TrialResult {
                kind: 5,
                code: 125,
                pid: None,
                stdout: Vec::new(),
                stderr: format!("hypershell: internal Legacy trial: {error}\n").into_bytes(),
            },
        };
        let reason = match result.kind {
            0 => TerminationReason::Exited {
                code: result.code as i32,
            },
            1 if revoked() => TerminationReason::Revoked,
            1 => TerminationReason::Killed,
            2 => TerminationReason::Timeout,
            3 => TerminationReason::OutputLimit,
            _ => TerminationReason::RuntimeError {
                message: String::from_utf8_lossy(&result.stderr).trim().to_owned(),
            },
        };
        Ok(TaskOutcome {
            pid: result.pid,
            reason,
            exit_code: result.code as i32,
            stdout: result.stdout,
            // Broker diagnostics belong to the termination reason, not
            // workload stderr and not its byte budget.
            stderr: if result.kind < 4 {
                result.stderr
            } else {
                Vec::new()
            },
            elapsed: start.elapsed(),
            queue_duration: Duration::ZERO,
            cleanup_completed: result.kind <= 4,
            details: crate::backend::legacy_boundary_details(serde_json::json!({})),
        })
    }
}

impl hypershell_core::backend::PreparedTask for TrialPrepared {
    fn report(&self) -> &hypershell_core::backend::PreparationReport {
        &self.report
    }
    fn effective_policy(&self) -> &serde_json::Value {
        &self.effective
    }
    fn discard(self: Box<Self>) -> Result<(), hypershell_core::execution::ExecutionError> {
        Ok(())
    }
    fn execute(
        self: Box<Self>,
        control: std::sync::Arc<hypershell_core::backend::TaskControl>,
    ) -> Result<hypershell_core::backend::TaskOutcome, hypershell_core::execution::ExecutionError>
    {
        use hypershell_core::backend::{TaskSignal, TaskStop};
        let limits = TrialLimits::from_restrictions(
            self.job.timeout.into_iter().chain(control.timeout()).min(),
            self.job
                .max_output_bytes
                .into_iter()
                .chain([control.output_limit() as u64])
                .min(),
        );
        let outcome = self.execute_with(
            limits,
            || {
                control.stop_reason().is_some()
                    || control
                        .take_signals()
                        .any(|s| !matches!(s, TaskSignal::WindowChanged))
            },
            || control.stop_reason() == Some(TaskStop::Revoked),
            |pid| control.mark_started(pid),
        )?;
        Ok(outcome)
    }
}

fn refused(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

fn random_cap() -> io::Result<[u32; 4]> {
    let mut words = [0u32; 4];
    // SAFETY: the byte view covers exactly the fully writable array.
    let rc = unsafe {
        BCryptGenRandom(
            null_mut(),
            words.as_mut_ptr().cast(),
            16,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if rc != 0 || words == [0; 4] {
        return Err(io::Error::other(
            "Legacy trial capability generation failed",
        ));
    }
    Ok(words)
}

fn plan_exact(
    root: &Path,
    plan: &LegacyFilePlan,
    sid: &[u8; 28],
    words: [u32; 4],
    (caller, root_id): ([u8; 28], crate::legacy_file_plan::FileIdentity),
) -> io::Result<PlannedAcl> {
    use crate::legacy_file_plan::{local_path_within, same_local_path};
    let mut targets = Vec::new();
    let mut capture = |object: &crate::legacy_file_plan::VerifiedObject,
                       access,
                       retain_owned|
     -> io::Result<()> {
        let expected = legacy_acl::FileIdentity {
            volume_serial: object.identity.volume_serial,
            file_index: object.identity.file_index,
            directory: object.directory,
        };
        let (file, pins) = crate::legacy_file_plan::open_scoped_acl_target(
            &object.path,
            object.directory,
            root,
            root_id,
            READ_CONTROL | WRITE_DAC,
        )?;
        if legacy_acl::FileIdentity::inspect(&file)? != expected {
            return Err(refused("Legacy trial object changed after policy compile"));
        }
        let owner = legacy_acl::inspect_workspace_owner(&file)?;
        if retain_owned && owner == sid {
            // Existing task-owned artifacts in the approved writable subtree
            // keep their own DACL. The broker must not grant more rights to
            // them or treat them as a protected/installer-owned target.
            return Ok(());
        }
        if owner != caller {
            return Err(refused(
                "Legacy ACL target is not owned by its registered principal",
            ));
        }
        targets.push(ExactTarget {
            expected,
            file,
            _parent_pins: pins,
            access,
        });
        Ok(())
    };
    if !same_local_path(&plan.workspace, root)? {
        return Err(refused(
            "Legacy workspace does not match the installed plan",
        ));
    }
    if plan.workspace_objects.len() > legacy_acl::MAX_TARGETS {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Legacy workspace contains {} objects; the current limit is {} (including the workspace root)",
                plan.workspace_objects.len(),
                legacy_acl::MAX_TARGETS,
            ),
        ));
    }
    let mut saw_root = false;
    for object in &plan.workspace_objects {
        if !local_path_within(&object.path, root)? {
            return Err(refused("unregistered object in Legacy workspace plan"));
        }
        let is_root = same_local_path(&object.path, root)?;
        saw_root |= object.directory && is_root;
        let mut readonly = false;
        for protected in &plan.read_only {
            readonly |= local_path_within(&object.path, protected)?;
        }
        let access = match (object.directory, readonly) {
            (true, true) => ExactAccess::DirectoryReadOnly,
            (true, false) => ExactAccess::DirectoryCreate,
            (false, true) => ExactAccess::ReadOnly,
            (false, false) => ExactAccess::ReadWrite,
        };
        capture(object, access, !is_root && !readonly)?;
    }
    if !saw_root {
        return Err(refused("Legacy trial workspace root is not pinned"));
    }
    legacy_acl::plan_scoped_files(targets, &caller, sid, words)
}

pub(crate) fn run(
    installed: &mut InstalledController,
    peer: &AuthenticatedPeer,
    request: &RunIntent,
    connection: &mut LocalPipe,
    stopped: impl Fn() -> bool,
) -> io::Result<CapturedRun> {
    if request.registration != ID || request.generation != GENERATION {
        return Err(refused("Legacy trial registration is unavailable"));
    }
    let binding = &request.trial;
    if stopped() || !connection.connected() {
        return Err(refused("Legacy trial client disconnected before admission"));
    }
    let profile = crate::legacy_registration::legacy_profile()?;
    if binding.document_hash != profile.document_hash() {
        return Err(refused(
            "Legacy trial requires the exact installed built-in profile",
        ));
    }
    let input = connection.receive_trial_input(binding.stdin_length as usize, |sender| {
        installed.verify_status_peer(sender)
    })?;
    if stopped() || !connection.idle_client_alive() {
        return Err(refused(
            "Legacy trial client disconnected or cancelled during admission",
        ));
    }
    installed.recover_before_run(peer)?;
    let (receipt, plan) = installed.preflight_registered_run(peer, request)?;
    let workspace_id = receipt.workspace_identity();
    let caller = installed.bound_caller_sid();
    let root = receipt.workspace().to_owned();
    let program = receipt.program().to_owned();
    let worker = installed.open_worker_primary(peer)?;
    let words = random_cap()?;
    let desktop = Desktop::create(installed.worker_sid(), words)?;
    let system = std::env::var_os("SystemRoot").ok_or_else(|| refused("missing SystemRoot"))?;
    let root_control = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&root)?;
    let root_id = legacy_acl::FileIdentity::inspect(&root_control)?;
    if !root_id.directory
        || root_id.volume_serial != installed.install_root().volume_serial()
        || root_id.volume_serial != workspace_id.volume_serial
        || root_id.file_index != workspace_id.file_index
        || legacy_acl::inspect_workspace_owner(&root_control)? != caller
    {
        return Err(refused(
            "Legacy trial needs an authorized same-volume workspace root",
        ));
    }
    for missing in &plan.absent_optional {
        if !missing.parent().is_some_and(|parent| {
            crate::legacy_file_plan::same_local_path(parent, &root).unwrap_or(false)
        }) {
            return Err(refused(
                "Legacy namespace reservation escaped the registered root",
            ));
        }
    }
    let environment = legacy_launch::private_environment(Path::new(&system), &plan.create_scratch)?;
    if !installed.run_journal_empty()? {
        return Err(refused(
            "Legacy run journal requires authenticated recovery",
        ));
    }
    let namespace = crate::legacy_namespace::Namespace::begin(
        installed.install_root(),
        receipt.workspace_pin(),
        &root,
        root_id,
        &plan.absent_optional,
        &plan.create_scratch,
        installed.worker_sid(),
    )?;
    drop(receipt);
    let result = (|| -> io::Result<CapturedRun> {
        let guard = installed.arm_registered(
            peer,
            request,
            profile.document_hash(),
            words,
            |registered_again, sid, cap| {
                if registered_again.workspace() != root || registered_again.program() != program {
                    return Err(refused("Legacy trial workspace changed after preflight"));
                }
                if registered_again.workspace_identity() != workspace_id {
                    return Err(refused("Legacy caller-owned workspace identity changed"));
                }
                plan_exact(
                    registered_again.workspace(),
                    &plan,
                    sid,
                    cap,
                    (caller, workspace_id),
                )
            },
        )?;
        let limits = TrialLimits::from_restrictions(
            binding.timeout_ms.map(Duration::from_millis),
            binding.max_output_bytes,
        );
        guard.capture(
            worker.as_handle(),
            &environment,
            OsStr::new(&desktop.selector),
            input,
            CaptureLimits {
                wall: limits.wall,
                stdout: limits.output.min(STREAM),
                stderr: limits.output.min(STREAM),
                combined: limits.output,
            },
            |pid| connection.trial_started(pid),
            || stopped() || !connection.idle_client_alive(),
        )
    })();
    // A failed reply or early cancellation may still have reaped the exact
    // Job. The run record is retired only after reap + ACL/WFP restoration.
    // Never remove namespace state while that recovery record survives.
    if installed.run_journal_empty()? {
        namespace.finish(installed.install_root())?;
    } else if result.is_ok() {
        return Err(refused("Legacy runtime left a pending recovery record"));
    }
    result
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

struct Desktop {
    selector: String,
    desktop: HDESK,
    station: HWINSTA,
}

impl Desktop {
    fn create(account: &str, cap: [u32; 4]) -> io::Result<Self> {
        crate::legacy_identity::pinned_sid(account)?;
        let [a, b, c, d] = cap;
        let capability = format!("S-1-9-{a}-{b}-{c}-{d}");
        let label = format!("HyperShellTrial-{a}-{b}-{c}-{d}");
        let selector = format!(r"{label}\Task");
        let sddl = wide(&format!(
            "O:SYD:P(A;;GA;;;SY)(A;;GA;;;{account})(A;;GA;;;{capability})"
        ));
        // SAFETY: fixed station/desktop, copied local descriptors, noninheritable
        // handles. This service's single launch thread is the only USER32 caller.
        unsafe {
            let mut sd = null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            struct Local(*mut core::ffi::c_void);
            impl Drop for Local {
                fn drop(&mut self) {
                    unsafe {
                        LocalFree(self.0);
                    }
                }
            }
            let own = Local(sd);
            let attrs = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: own.0,
                bInheritHandle: 0,
            };
            let previous = GetProcessWindowStation();
            if previous.is_null() {
                return Err(io::Error::last_os_error());
            }
            let station = CreateWindowStationW(wide(&label).as_ptr(), 0, 0x1000_0000, &attrs);
            if station.is_null() {
                return Err(io::Error::last_os_error());
            }
            if SetProcessWindowStation(station) == 0 {
                let error = io::Error::last_os_error();
                CloseWindowStation(station);
                return Err(error);
            }
            let desktop = CreateDesktopW(
                wide("Task").as_ptr(),
                null(),
                null(),
                0,
                0x1000_0000,
                &attrs,
            );
            let error = desktop.is_null().then(io::Error::last_os_error);
            if SetProcessWindowStation(previous) == 0 {
                std::process::abort();
            }
            if let Some(error) = error {
                CloseWindowStation(station);
                return Err(error);
            }
            Ok(Self {
                selector,
                desktop,
                station,
            })
        }
    }
}
impl Drop for Desktop {
    fn drop(&mut self) {
        unsafe {
            CloseDesktop(self.desktop);
            CloseWindowStation(self.station);
        }
    }
}
