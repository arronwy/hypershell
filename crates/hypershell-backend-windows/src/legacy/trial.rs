//! Windows Legacy execution for a caller-selected policy and workspace.
#![forbid(unsafe_op_in_unsafe_fn)]
use super::{
    acl::{self, ExactAccess, ExactTarget, PlannedAcl},
    file_plan::{pin_job_workspace, pin_scoped_image, LegacyFilePlan, PinnedObject},
    installation::InstalledController,
    launch::{self, Launch},
    local_pipe::{AuthenticatedPeer, LocalPipe},
    run_guard::{CaptureLimits, CapturedRun},
    run_request::{Delivery, RunV2},
};
use hypershell_core::{
    execution::{JobSpec, OutputUsage},
    policy::{CompileContext, JobRestrictions, PolicyCompiler, PolicyDeclaration, PolicySnapshot},
};
use std::{
    ffi::{OsStr, OsString},
    io,
    os::windows::io::AsHandle,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{READ_CONTROL, WRITE_DAC},
    System::StationsAndDesktops::{
        CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW,
        GetProcessWindowStation, SetProcessWindowStation, HDESK, HWINSTA,
    },
};

impl CaptureLimits {
    fn wall_limit(policy_ms: Option<u64>, timeout: Option<Duration>) -> Option<Duration> {
        policy_ms
            .map(Duration::from_millis)
            .into_iter()
            .chain(timeout)
            .min()
            .map(|limit| limit.max(Duration::from_millis(1)))
    }

    fn from_snapshot(
        snapshot: &PolicySnapshot,
        timeout: Option<Duration>,
        output: Option<u64>,
    ) -> Self {
        let resources = &snapshot.declaration().resources;
        let combined = resources.output_budget().into_iter().chain(output).min();
        Self {
            wall: Self::wall_limit(snapshot.limits().timeout_ms(), timeout),
            stdout: resources.stdout_max as usize,
            stderr: resources.stderr_max as usize,
            combined: combined.unwrap_or(0) as usize,
        }
    }
}

const RESULT_MAGIC: &[u8; 8] = b"HSLRES4\0";
const HEADER: usize = 36;
const SHARED_CLEANUP_PENDING: u32 = 1 << 31;

pub(crate) struct TrialResult {
    pub kind: u32,
    pub pending_shared_cleanup: bool,
    pub code: u32,
    pub pid: Option<u32>,
    pub queue_duration: Duration,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl TrialResult {
    fn encode(self) -> Vec<u8> {
        let mut frame = Vec::with_capacity(HEADER + self.stdout.len() + self.stderr.len());
        frame.extend_from_slice(RESULT_MAGIC);
        frame.extend_from_slice(&self.code.to_le_bytes());
        let flags = if self.pending_shared_cleanup {
            SHARED_CLEANUP_PENDING
        } else {
            0
        };
        frame.extend_from_slice(&(self.kind | flags).to_le_bytes());
        frame.extend_from_slice(&self.pid.unwrap_or(0).to_le_bytes());
        frame.extend_from_slice(&(self.stdout.len() as u32).to_le_bytes());
        frame.extend_from_slice(&(self.stderr.len() as u32).to_le_bytes());
        frame.extend_from_slice(&(self.queue_duration.as_millis() as u64).to_le_bytes());
        frame.extend_from_slice(&self.stdout);
        frame.extend_from_slice(&self.stderr);
        frame
    }
}

pub(crate) fn reply(
    run: CapturedRun,
    pending_shared_cleanup: bool,
    queue_duration: Duration,
) -> Vec<u8> {
    use super::run_guard::CapturedExit::*;
    let (kind, code): (u32, u32) = match run.status {
        Exited(code) => (0, code),
        Cancelled => (1, 130),
        Timeout => (2, 124),
        OutputLimit => (3, 125),
    };
    TrialResult {
        kind,
        pending_shared_cleanup,
        code,
        pid: Some(run.pid),
        queue_duration,
        stdout: run.stdout,
        stderr: run.stderr,
    }
    .encode()
}

#[derive(Debug)]
pub(crate) enum TrialFailure {
    QueueFull,
    QueueTimeout(Duration),
    Cancelled(Duration),
    CleanupBlocked(Duration),
    Other(io::Error, Duration),
}

impl From<io::Error> for TrialFailure {
    fn from(error: io::Error) -> Self {
        Self::Other(error, Duration::ZERO)
    }
}

pub(crate) fn rejected_reply(
    failure: TrialFailure,
    cleanup_clear: impl FnOnce() -> bool,
) -> Vec<u8> {
    // Only the first three cases are known to precede any workspace changes.
    // Another job's active lease may legitimately keep the global journal open.
    let (error, queued, cleanup_confirmed) = match failure {
        TrialFailure::QueueFull => (
            "Legacy execution queue is full".into(),
            Duration::ZERO,
            true,
        ),
        TrialFailure::QueueTimeout(wait) => (
            format!(
                "Legacy workspace admission timed out after {} seconds",
                QUEUE_BUDGET.as_secs()
            ),
            wait,
            true,
        ),
        TrialFailure::Cancelled(wait) => (
            "Legacy admission cancelled before launch".into(),
            wait,
            true,
        ),
        TrialFailure::CleanupBlocked(wait) => (
            "Legacy admission blocked by unconfirmed cleanup".into(),
            wait,
            false,
        ),
        TrialFailure::Other(error, wait) => (error.to_string(), wait, cleanup_clear()),
    };
    // Report an admission or cleanup error without returning workload stdout.
    let mut stderr = format!("hypershell: internal Legacy trial: {error}\n").into_bytes();
    stderr.truncate(512);
    TrialResult {
        kind: if cleanup_confirmed { 4 } else { 5 },
        pending_shared_cleanup: false,
        code: 125,
        pid: None,
        queue_duration: queued,
        stdout: Vec::new(),
        stderr,
    }
    .encode()
}

pub(crate) fn request(
    expected_pid: impl Fn() -> io::Result<u32>,
    plan: &TrialPrepared,
    limits: CaptureLimits,
    terminal_input: Option<&std::sync::mpsc::Receiver<Vec<u8>>>,
    cancelled: impl Fn() -> bool,
    mut started: impl FnMut(u32),
    on_output: impl FnMut(bool, &[u8]) -> io::Result<()>,
) -> io::Result<(TrialResult, OutputUsage)> {
    let job = &plan.job;
    let image = plan
        .program
        .as_deref()
        .ok_or_else(|| refused("inspection cannot launch a job"))?;
    let string = |s: &OsStr| {
        s.to_str()
            .map(str::to_owned)
            .ok_or_else(|| refused("non-Unicode trial arguments"))
    };
    let (program, args) = job
        .argv
        .split_first()
        .ok_or_else(|| refused("missing trial program"))?;
    let input = job.stdin.as_deref().unwrap_or_default();
    let policy = job
        .snapshot
        .legacy_source()
        .ok_or_else(|| refused("missing Legacy policy source"))?
        .as_bytes();
    let restrictions =
        serde_json::to_vec(job.snapshot.job_restrictions()).map_err(io::Error::other)?;
    let resources = crate::job::resolve_limits(job.resources).map_err(io::Error::other)?;
    let resolved_image = super::file_plan::resolve_job_image_alias(Path::new(image))?;
    let request = RunV2 {
        program: string(image)?,
        resolved_image: resolved_image
            .as_deref()
            .map(|p| string(p.as_os_str()))
            .transpose()?,
        submitted_program: (program != image).then(|| string(program)).transpose()?,
        args: args.iter().map(|s| string(s)).collect::<io::Result<_>>()?,
        max_memory_bytes: Some(resources.max_memory_bytes),
        max_cpu_percent: Some(resources.max_cpu_percent),
        max_processes: Some(resources.max_processes.into()),
        workspace: string(job.snapshot.workspace_root().as_os_str())?,
        document_hash: job.snapshot.document_hash().to_owned(),
        stdin_length: u32::try_from(input.len()).map_err(io::Error::other)?,
        interactive: terminal_input.is_some(),
        terminal_size: terminal_input.and_then(|_| crate::terminal::console_viewport()),
        timeout_ms: limits.wall.map(|wall| wall.as_millis() as u64),
        max_output_bytes: (limits.combined != 0).then_some(limits.combined as u64),
        policy_source_length: u32::try_from(policy.len()).map_err(io::Error::other)?,
        restrictions_length: u32::try_from(restrictions.len()).map_err(io::Error::other)?,
        agent_root: string(job.snapshot.context().agent_root.as_os_str())?,
        output: if terminal_input.is_some() {
            Delivery::Replay
        } else if job.forward_output.is_some() {
            Delivery::Forward
        } else if job.stream_output {
            Delivery::Replay
        } else {
            Delivery::Capture
        },
    };
    let mut observed_pid = None;
    let wire = super::run_request::encode(&request)?;
    let reply_cap = if request.output == Delivery::Capture {
        HEADER
            .checked_add(limits.combined.max(512))
            .ok_or_else(|| refused("Legacy output budget overflow"))?
    } else {
        HEADER + 512
    };
    let (result, usage) = super::local_pipe::call_trial(
        expected_pid,
        &wire,
        policy,
        &restrictions,
        input,
        reply_cap,
        QUEUE_BUDGET + super::local_pipe::REPLY_GRACE,
        limits.wall,
        terminal_input,
        cancelled,
        |pid| {
            observed_pid = Some(pid);
            started(pid);
        },
        on_output,
    )?;
    Ok((decode_reply(&result, observed_pid)?, usage))
}

fn decode_reply(result: &[u8], observed_pid: Option<u32>) -> io::Result<TrialResult> {
    if result.len() < HEADER || !result.starts_with(RESULT_MAGIC) {
        return Err(refused(
            "Legacy trial was refused; no workload result returned",
        ));
    }
    let code = u32::from_le_bytes(result[8..12].try_into().unwrap());
    let status = u32::from_le_bytes(result[12..16].try_into().unwrap());
    let pending_shared_cleanup = status & SHARED_CLEANUP_PENDING != 0;
    let kind = status & !SHARED_CLEANUP_PENDING;
    let pid = u32::from_le_bytes(result[16..20].try_into().unwrap());
    if kind > 5
        || (kind >= 4 && pending_shared_cleanup)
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
        pending_shared_cleanup,
        code,
        pid: (pid != 0).then_some(pid),
        queue_duration: Duration::from_millis(u64::from_le_bytes(
            result[28..36].try_into().unwrap(),
        )),
        stdout: result[HEADER..HEADER + stdout].to_vec(),
        stderr: result[HEADER + stdout..].to_vec(),
    })
}

/// Shared runtime adapter for caller-selected Legacy jobs.
#[derive(Debug)]
pub(crate) struct TrialPrepared {
    job: JobSpec,
    program: Option<OsString>,
    report: hypershell_core::backend::PreparationReport,
    effective: serde_json::Value,
}

impl TrialPrepared {
    pub(crate) fn prepare(
        mut job: JobSpec,
        inspection: bool,
    ) -> Result<Self, hypershell_core::execution::ExecutionError> {
        use hypershell_core::backend::PreparationReport;
        use hypershell_core::execution::{CleanupScope, ExecutionError};
        let resources = crate::job::resolve_limits(job.resources)?;
        if job.snapshot.declaration().runtime.backend != "windows.legacy"
            || !job.env.is_empty()
            || job.pool.is_some()
            || (job.interactive_stdio
                && (job.stdin.is_some() || job.python.is_some() || job.forward_output.is_some()))
        {
            return Err(ExecutionError::Rejected(
                "unsupported internal Legacy run parameters".into(),
            ));
        }
        let workspace = job.snapshot.workspace_root();
        if let Some(cwd) = &job.cwd {
            if !super::file_plan::same_local_path(cwd, workspace)? {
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
            if job.python.is_some() && fs.read_only.is_some() {
                return Err(ExecutionError::Rejected(
                    "job.filesystem.read_only excludes the Python runtime installation".into(),
                ));
            }
        }
        if let Some(python) = &job.python {
            if let hypershell_core::execution::PythonJob::Path { path } = python {
                if !super::file_plan::local_path_within(path, workspace)? {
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
                .is_some_and(|bytes| bytes.len() > super::run_request::MAX_INPUT)
        {
            return Err(ExecutionError::Rejected(
                "Legacy requires a command and at most 1 MiB of stdin".into(),
            ));
        }
        // The inspection placeholder is not a Windows executable.
        let program = (!inspection)
            .then(|| resolve_program(&job.argv[0], workspace))
            .transpose()?;
        let wall_time_ms = job.snapshot.limits().timeout_ms();
        let host = job.snapshot.declaration().legacy_host_network();
        let direct_deny = job
            .snapshot
            .declaration()
            .network
            .as_ref()
            .is_some_and(|network| network.is_legacy_direct_deny());
        let mut controls = super::backend::legacy_controls(true);
        if host {
            use hypershell_core::backend::ControlSupport;
            for name in ["network", "windows.legacy.direct_network"] {
                controls.insert(name.into(), ControlSupport::Unsupported);
            }
        }
        Ok(Self {
            job,
            program,
            report: PreparationReport {
                backend: "windows.legacy",
                cleanup_scope: CleanupScope::ProcessTree,
                controls,
                details: super::backend::legacy_boundary_details(serde_json::json!({
                    "resource_budget": {"resources": resources, "wall_time_ms": wall_time_ms},
                })),
            },
            effective: super::backend::legacy_boundary_details(serde_json::json!({
                "direct_network": if host { "host" } else if direct_deny { "deny" } else { "restricted" },
                "resources": resources,
                "wall_time_ms": wall_time_ms,
                "live_checks_at_launch": true,
            })),
        })
    }

    fn execute_with(
        &self,
        control: &hypershell_core::backend::TaskControl,
        limits: CaptureLimits,
        terminal_input: Option<&std::sync::mpsc::Receiver<Vec<u8>>>,
        stopped: impl Fn() -> bool,
        revoked: impl Fn() -> bool,
        started: impl FnMut(u32),
        on_output: impl FnMut(bool, &[u8]) -> io::Result<()>,
    ) -> Result<hypershell_core::backend::TaskOutcome, hypershell_core::execution::ExecutionError>
    {
        use hypershell_core::{backend::TaskOutcome, execution::TerminationReason};
        let start = std::time::Instant::now();
        let outcome = super::service::run_legacy_trial(
            self,
            limits,
            terminal_input,
            stopped,
            started,
            on_output,
        );
        let result = match outcome {
            Ok((result, usage)) => {
                if terminal_input.is_some() || self.job.forward_output.is_some() {
                    control.finish_forwarding(usage);
                }
                result
            }
            Err(error) => TrialResult {
                kind: 5,
                pending_shared_cleanup: false,
                code: 125,
                pid: None,
                queue_duration: Duration::ZERO,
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
            queue_duration: result.queue_duration,
            cleanup_completed: result.kind <= 4,
            details: super::backend::legacy_boundary_details(serde_json::json!({
                "shared_workspace_cleanup_pending": result.pending_shared_cleanup
            })),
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
        use hypershell_core::backend::{CapturedStream, OutputStream, TaskSignal, TaskStop};
        let limits = CaptureLimits::from_snapshot(
            &self.job.snapshot,
            self.job.timeout.into_iter().chain(control.timeout()).min(),
            self.job
                .max_output_bytes
                .into_iter()
                .chain((control.output_limit() != 0).then_some(control.output_limit() as u64))
                .min(),
        );
        let terminal = self
            .job
            .interactive_stdio
            .then(crate::terminal::Terminal::new);
        if let Some((terminal, _)) = &terminal {
            control.attach_terminal(terminal.clone());
        }
        let mut stdout = CapturedStream::default();
        let mut stderr = CapturedStream::default();
        let deliver = |is_stderr, bytes: &[u8]| {
            if let Some((terminal, _)) = &terminal {
                return terminal.publish(bytes);
            }
            use std::sync::mpsc::TrySendError;
            let (stream, replay) = if is_stderr {
                (OutputStream::Stderr, &mut stderr)
            } else {
                (OutputStream::Stdout, &mut stdout)
            };
            let Some(queue) = &self.job.forward_output else {
                replay.append(Some(&control), stream, bytes);
                return Ok(());
            };
            let start = std::time::Instant::now();
            let mut chunk = (stream, bytes.to_vec());
            loop {
                match queue.try_send(chunk) {
                    Ok(()) => return Ok(()),
                    Err(TrySendError::Disconnected(_)) => {
                        return Err(io::ErrorKind::BrokenPipe.into());
                    }
                    Err(TrySendError::Full(value)) => chunk = value,
                }
                if control.stop_reason().is_some() || start.elapsed() >= Duration::from_secs(5) {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Legacy output consumer stalled",
                    ));
                }
                std::thread::sleep(Duration::from_millis(4));
            }
        };
        self.execute_with(
            &control,
            limits,
            terminal.as_ref().map(|(_, receiver)| receiver),
            || {
                control.stop_reason().is_some()
                    || control
                        .take_signals()
                        .any(|s| !matches!(s, TaskSignal::WindowChanged))
            },
            || control.stop_reason() == Some(TaskStop::Revoked),
            |pid| control.mark_started(pid),
            deliver,
        )
    }
}

fn resolve_program(
    program: &OsStr,
    workspace: &Path,
) -> Result<OsString, hypershell_core::execution::ExecutionError> {
    use hypershell_core::execution::ExecutionError;
    let path = Path::new(program);
    if path.is_absolute() {
        return Ok(program.to_owned());
    }
    let joined = workspace.join(path);
    if joined.is_file() {
        return Ok(joined.into_os_string());
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(path);
            if candidate.is_file() {
                return Ok(candidate.into_os_string());
            }
            let exe = candidate.with_extension("exe");
            if path.extension().is_none() && exe.is_file() {
                return Ok(exe.into_os_string());
            }
        }
    }
    Err(ExecutionError::Rejected(
        "Legacy requires an absolute executable path".into(),
    ))
}

fn refused(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

fn random_cap() -> io::Result<[u32; 4]> {
    let bytes = super::identity::random_marker()?;
    Ok(std::array::from_fn(|i| {
        u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap())
    }))
}

fn plan_exact(
    workspace: &PinnedObject,
    extra_roots: &[PinnedObject],
    plan: &LegacyFilePlan,
    sid: &[u8; 28],
    words: [u32; 4],
    caller: &[u8; 28],
) -> io::Result<PlannedAcl> {
    use super::file_plan::{local_path_within, same_local_path};
    let mut targets = Vec::new();
    if !same_local_path(&plan.workspace, &workspace.object.path)? {
        return Err(refused(
            "Legacy workspace does not match the installed plan",
        ));
    }
    let mut saw_root = false;
    for object in &plan.workspace_objects {
        let admitted = std::iter::once(workspace)
            .chain(extra_roots)
            .map(|pin| &pin.object)
            .filter(|root| local_path_within(&object.path, &root.path).unwrap_or(false))
            .max_by_key(|root| root.path.components().count())
            .ok_or_else(|| refused("unexpected object in Legacy workspace plan"))?;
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
            let (file, _pins) =
                super::file_plan::open_scoped_acl_target(object, admitted, READ_CONTROL)?;
            let owned = acl::workspace_owner(&file)? == sid;
            if linked && (!owned || readonly) {
                return Err(refused(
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
            return Err(refused(
                "Legacy workspace exceeds the exact ACL change budget",
            ));
        }
        let (file, pins) =
            super::file_plan::open_scoped_acl_target(object, admitted, READ_CONTROL | WRITE_DAC)?;
        targets.push(ExactTarget {
            expected: object.identity,
            file,
            _parent_pins: pins,
            access,
            original_path: Some(object.path.to_string_lossy().into_owned()),
        });
    }
    if !saw_root {
        return Err(refused("Legacy trial workspace root is not pinned"));
    }
    acl::plan_scoped_files(targets, caller, sid, words)
}

// The compiler issues a new scratch path on every invocation. Task scratch
// is private; compare the grants and reservations that actually share ACLs.
#[derive(Debug, PartialEq, Eq)]
struct LeasePolicy {
    document_hash: String,
    restrictions: JobRestrictions,
    writable: Vec<PathBuf>,
    readonly: Vec<PathBuf>,
    absent: Vec<PathBuf>,
}

impl LeasePolicy {
    fn new(snapshot: &PolicySnapshot) -> Self {
        let fs = snapshot.fs();
        Self {
            document_hash: snapshot.document_hash().to_owned(),
            restrictions: snapshot.job_restrictions().clone(),
            writable: fs
                .writable()
                .iter()
                .filter(|p| p.as_path() != snapshot.job_scratch_root())
                .cloned()
                .collect(),
            readonly: fs.readonly().to_vec(),
            absent: fs.missing_readonly_if_exists().to_vec(),
        }
    }

    fn can_share(&self, candidate: &Self) -> bool {
        // The active lease holds exact handles to its formerly absent
        // reservations. A new compile may see them as existing optional
        // read-only directories, but they are the same protection.
        self.document_hash == candidate.document_hash
            && self.restrictions == candidate.restrictions
            && self.writable == candidate.writable
            && self.readonly.iter().eq(candidate
                .readonly
                .iter()
                .filter(|path| !self.absent.contains(path)))
            && candidate
                .absent
                .iter()
                .all(|path| self.absent.contains(path))
            && self
                .absent
                .iter()
                .all(|path| candidate.absent.contains(path) || candidate.readonly.contains(path))
    }
}

struct ActiveWorkspace<'a> {
    workspace: PinnedObject,
    policy: LeasePolicy,
    lease: super::run_guard::LegacyRunLease<'a>,
    namespace: super::namespace::Namespace,
    extra_roots: Vec<PinnedObject>,
    jobs: usize,
    retire_when_empty: bool,
    unconfirmed: bool,
}

struct AuthorizedRun {
    program: PinnedObject,
    workspace: PinnedObject,
    argv: Vec<OsString>,
}

impl AuthorizedRun {
    fn checked_argv(request: &RunV2, declaration: &PolicyDeclaration) -> io::Result<Vec<OsString>> {
        use hypershell_core::policy::{ExecAction, ExecRuleSource};
        let mut argv = Vec::with_capacity(1 + request.args.len());
        argv.push(OsString::from(&request.program));
        argv.extend(request.args.iter().map(OsString::from));
        let rules = declaration.document().exec_rules.as_ref();
        let denied = || refused("Legacy command was denied by the selected profile");
        if let Some(submitted) = &request.submitted_program {
            // An explicit deny on the resolved image still takes precedence.
            if rules.is_some_and(|r| matches!(r.evaluate(&argv).source, ExecRuleSource::Deny(_))) {
                return Err(denied());
            }
            argv[0] = submitted.into();
        }
        if rules.is_some_and(|r| r.evaluate(&argv).action == ExecAction::Deny) {
            return Err(denied());
        }
        if let (Some(rules), Some(resolved)) = (rules, &request.resolved_image) {
            let original = std::mem::replace(&mut argv[0], resolved.into());
            if rules.evaluate(&argv).action == ExecAction::Deny {
                return Err(denied());
            }
            argv[0] = original;
        }
        Ok(argv)
    }

    fn open(
        request: &RunV2,
        caller: &[u8; 28],
        worker: &[u8; 28],
        declaration: &PolicyDeclaration,
    ) -> io::Result<Self> {
        let argv = Self::checked_argv(request, declaration)?;
        let workspace = pin_job_workspace(Path::new(&request.workspace), caller)?;
        let path = Path::new(request.resolved_image.as_ref().unwrap_or(&request.program));
        if request.resolved_image.is_some() {
            use super::file_plan::local_path_within;
            let root = &workspace.object.path;
            if local_path_within(Path::new(&request.program), root)?
                && !local_path_within(path, root)?
            {
                return Err(refused(
                    "Legacy executable directory link escaped the workspace",
                ));
            }
        }
        let program = pin_scoped_image(path, Some((&workspace, worker)))?;
        Ok(Self {
            program,
            workspace,
            argv,
        })
    }

    fn verify_linked_image(
        &self,
        snapshot: &PolicySnapshot,
        plan: Option<&LegacyFilePlan>,
    ) -> io::Result<()> {
        use super::file_plan::{local_path_within, same_local_path};

        let image = &self.program.object;
        if image.links <= 1 || !local_path_within(&image.path, &self.workspace.object.path)? {
            return Ok(());
        }
        let generated;
        let plan = if let Some(plan) = plan {
            plan
        } else {
            generated = super::file_plan::plan(snapshot, None).map_err(io::Error::other)?;
            &generated
        };
        let mut found = false;
        for alias in plan
            .workspace_objects
            .iter()
            .filter(|object| object.identity == image.identity)
        {
            found |= alias.links == image.links && same_local_path(&alias.path, &image.path)?;
            for protected in &plan.read_only {
                if local_path_within(&alias.path, protected)? {
                    return Err(refused(
                        "Legacy linked executable overlaps a protected path",
                    ));
                }
            }
        }
        if !found {
            return Err(refused(
                "Legacy linked executable escaped the compiled plan",
            ));
        }
        Ok(())
    }

    fn launch<'a>(
        &'a self,
        environment: &'a [(OsString, OsString)],
        desktop: &'a OsStr,
    ) -> Launch<'a> {
        Launch {
            program: &self.program.object.path,
            args: &self.argv[1..],
            cwd: &self.workspace.object.path,
            environment,
            private_desktop: desktop,
        }
    }
}

#[derive(Default)]
struct Admission<'a> {
    tickets: std::collections::VecDeque<u64>,
    next_ticket: u64,
    active: Option<ActiveWorkspace<'a>>,
    failed_cleanup: bool,
}

pub(crate) struct TrialCoordinator<'a> {
    installed: &'a InstalledController,
    admission: std::sync::Mutex<Admission<'a>>,
    changed: std::sync::Condvar,
    authorizing: std::sync::atomic::AtomicBool,
    connections: std::sync::atomic::AtomicUsize,
}

const RUN_CONNECTIONS: usize = 4;
// Preserve the original four 143-second admission slots as a single fixed
// wait budget. A running job's wall_time never extends another caller's wait.
const QUEUE_BUDGET: Duration = Duration::from_secs(572);

impl Admission<'_> {
    fn check_waiter(
        &mut self,
        ticket: u64,
        elapsed: Duration,
        cancelled: bool,
    ) -> Result<(), TrialFailure> {
        let failure = if self.failed_cleanup || self.active.as_ref().is_some_and(|a| a.unconfirmed)
        {
            TrialFailure::CleanupBlocked(elapsed)
        } else if cancelled {
            TrialFailure::Cancelled(elapsed)
        } else if elapsed >= QUEUE_BUDGET {
            TrialFailure::QueueTimeout(elapsed)
        } else {
            return Ok(());
        };
        self.tickets.retain(|waiting| *waiting != ticket);
        Err(failure)
    }
}

struct RunConnection<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for RunConnection<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

impl<'a> TrialCoordinator<'a> {
    pub(crate) fn new(installed: &'a InstalledController) -> Self {
        Self {
            installed,
            admission: Default::default(),
            changed: Default::default(),
            authorizing: Default::default(),
            connections: Default::default(),
        }
    }

    pub(crate) fn ready(&self) -> bool {
        self.authorizing.load(std::sync::atomic::Ordering::Acquire)
            || self.installed.ready_or_recoverable().unwrap_or(false)
    }

    fn reserve_connection(&self) -> Result<RunConnection<'_>, TrialFailure> {
        use std::sync::atomic::Ordering;
        self.connections
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < RUN_CONNECTIONS).then_some(count + 1)
            })
            .map_err(|_| TrialFailure::QueueFull)?;
        Ok(RunConnection(&self.connections))
    }

    fn lock_admission(&self) -> io::Result<std::sync::MutexGuard<'_, Admission<'a>>> {
        self.admission
            .lock()
            .map_err(|_| io::Error::other("Legacy admission lock poisoned"))
    }

    fn enter(
        &self,
        peer: &AuthenticatedPeer,
        receipt: &AuthorizedRun,
        compile: impl Fn() -> io::Result<PolicySnapshot>,
        cancelled: impl Fn() -> io::Result<bool>,
    ) -> Result<(Duration, PolicySnapshot), TrialFailure> {
        let mut candidate = None;
        let begin = std::time::Instant::now();
        let mut state = self.lock_admission()?;
        let ticket = state.next_ticket;
        state.next_ticket = state
            .next_ticket
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Legacy admission ticket exhausted"))?;
        state.tickets.push_back(ticket);
        loop {
            let control = cancelled();
            if let Err(failure) = state.check_waiter(
                ticket,
                begin.elapsed(),
                control.as_ref().copied().unwrap_or(true),
            ) {
                self.changed.notify_all();
                control.map_err(|error| TrialFailure::Other(error, begin.elapsed()))?;
                return Err(failure);
            }
            let first = state.tickets.front() == Some(&ticket);
            // Compatible jobs may join a running lease ahead of waiters.
            // Only the FIFO head may reuse or replace a lease once it drains.
            let reusable = state.active.as_ref().is_some_and(|active| {
                (first || active.jobs != 0)
                    && !active.retire_when_empty
                    && active.workspace.object.identity == receipt.workspace.object.identity
                    && super::file_plan::same_local_path(
                        &active.workspace.object.path,
                        &receipt.workspace.object.path,
                    )
                    .unwrap_or(false)
            });
            let replace = first && state.active.as_ref().is_none_or(|active| active.jobs == 0);
            // A request must qualify before it can replace an existing lease.
            if state.active.is_some() && (reusable || replace) && candidate.is_none() {
                match compile() {
                    Ok(snapshot) => {
                        candidate = Some((LeasePolicy::new(&snapshot), snapshot));
                    }
                    Err(error) => {
                        state.tickets.retain(|waiting| *waiting != ticket);
                        self.changed.notify_all();
                        return Err(TrialFailure::Other(error, begin.elapsed()));
                    }
                }
            }
            if let (Some(active), Some((policy, snapshot))) =
                (state.active.as_mut(), candidate.as_ref())
            {
                if reusable && active.policy.can_share(policy) {
                    let verified = receipt
                        .workspace
                        .verify_workspace_owner(&self.installed.bound_caller_sid())
                        .and_then(|_| receipt.verify_linked_image(snapshot, None));
                    if let Err(error) = verified {
                        active.retire_when_empty = true;
                        let idle = active.jobs == 0;
                        let queued = begin.elapsed();
                        state.tickets.retain(|waiting| *waiting != ticket);
                        self.changed.notify_all();
                        if idle {
                            self.retire(&mut state)
                                .map_err(|error| TrialFailure::Other(error, queued))?;
                        }
                        return Err(TrialFailure::Other(error, queued));
                    }
                    active.jobs += 1;
                    state.tickets.retain(|waiting| *waiting != ticket);
                    self.changed.notify_all();
                    return Ok((
                        begin.elapsed(),
                        candidate.take().expect("compiled policy").1,
                    ));
                }
            }
            if replace {
                state.tickets.pop_front();
                let queued = begin.elapsed();
                if state.active.is_some() {
                    self.retire(&mut state)
                        .map_err(|error| TrialFailure::Other(error, queued))?;
                }
                self.authorizing
                    .store(true, std::sync::atomic::Ordering::Release);
                // An earlier lease may have removed its optional directory
                // reservations while this request was waiting.
                let prepared = self
                    .installed
                    .recover_before_run(peer)
                    .and_then(|()| compile())
                    .and_then(|snapshot| {
                        self.prepare(peer, receipt, &snapshot)
                            .map(|active| (active, snapshot))
                    });
                if prepared.is_err() {
                    self.authorizing
                        .store(false, std::sync::atomic::Ordering::Release);
                }
                self.changed.notify_all();
                let (active, snapshot) =
                    prepared.map_err(|error| TrialFailure::Other(error, queued))?;
                state.active = Some(active);
                return Ok((queued, snapshot));
            }
            (state, _) = self
                .changed
                .wait_timeout(state, Duration::from_millis(25))
                .map_err(|_| io::Error::other("Legacy admission lock poisoned"))?;
        }
    }

    fn prepare(
        &self,
        peer: &AuthenticatedPeer,
        receipt: &AuthorizedRun,
        snapshot: &PolicySnapshot,
    ) -> io::Result<ActiveWorkspace<'a>> {
        let install = self.installed.scratch_parent()?;
        let worker = super::identity::pinned_sid(self.installed.worker_sid())?;
        let plan = super::file_plan::plan(snapshot, Some(&worker)).map_err(io::Error::other)?;
        receipt.verify_linked_image(snapshot, Some(&plan))?;
        let caller = self.installed.bound_caller_sid();
        let root = receipt.workspace.object.path.as_path();
        let workspace_id = receipt.workspace.object.identity;
        if workspace_id.volume_serial != self.installed.install_root().volume_serial() {
            return Err(refused(
                "Legacy trial needs an authorized same-volume workspace root",
            ));
        }
        let mut extra_roots = Vec::new();
        for path in &plan.writable_roots {
            if super::file_plan::local_path_within(path, install)?
                || super::file_plan::local_path_within(install, path)?
            {
                return Err(refused(
                    "Legacy writable roots must not overlap the Broker control directory",
                ));
            }
            if super::file_plan::same_local_path(path, root)? {
                continue;
            }
            let pin = pin_job_workspace(path, &caller)?;
            if pin.object.identity.volume_serial != workspace_id.volume_serial {
                return Err(refused(
                    "Legacy writable roots on another volume are not supported yet",
                ));
            }
            super::access::caller_may_use_directory(&caller, path)?;
            extra_roots.push(pin);
        }
        let workspace = pin_job_workspace(root, &caller)?;
        if workspace.object.identity != workspace_id {
            return Err(refused(
                "Legacy workspace identity changed during admission",
            ));
        }
        let root_id = workspace.verify_workspace_owner(&caller)?;
        for missing in &plan.absent_optional {
            if !missing.parent().is_some_and(|parent| {
                super::file_plan::same_local_path(parent, root).unwrap_or(false)
            }) {
                return Err(refused(
                    "Legacy namespace reservation escaped the pinned root",
                ));
            }
        }
        let words = random_cap()?;
        let namespace = super::namespace::Namespace::begin(
            self.installed.install_root(),
            workspace.handle(),
            root,
            root_id,
            &plan.absent_optional,
            &plan.create_scratch,
            self.installed.worker_sid(),
            self.installed.installation_id(),
        )?;
        let fenced = !snapshot.declaration().legacy_host_network();
        let lease = self.installed.arm_lease(peer, words, fenced, |sid, cap| {
            plan_exact(&receipt.workspace, &extra_roots, &plan, sid, cap, &caller)
        });
        let lease = match lease {
            Ok(lease) => lease,
            Err(error) => {
                if self.installed.run_journal_empty()? {
                    namespace.finish(self.installed.install_root())?;
                }
                return Err(error);
            }
        };
        let mut policy = LeasePolicy::new(snapshot);
        policy.readonly = plan.read_only;
        policy.absent = plan.absent_optional;
        Ok(ActiveWorkspace {
            workspace,
            policy,
            lease,
            namespace,
            extra_roots,
            jobs: 1,
            retire_when_empty: false,
            unconfirmed: false,
        })
    }

    fn leave(&self, reaped: bool, retain_lease: bool) -> io::Result<bool> {
        let mut state = self.lock_admission()?;
        let active = state
            .active
            .as_mut()
            .ok_or_else(|| io::Error::other("missing Legacy authorization"))?;
        active.unconfirmed |= !reaped;
        active.retire_when_empty |= !reaped || !retain_lease;
        active.jobs -= 1;
        // Only the broker-managed workspace may retain authorization between jobs.
        if active.jobs != 0 || (!active.retire_when_empty && active.extra_roots.is_empty()) {
            self.changed.notify_all();
            return Ok(true);
        }
        self.retire(&mut state).map(|()| false)
    }

    pub(crate) fn shutdown(&self) -> io::Result<()> {
        let mut state = self.lock_admission()?;
        if state.active.as_ref().is_some_and(|active| active.jobs > 0) || state.failed_cleanup {
            return Err(refused("Legacy shared workspace cleanup remains pending"));
        }
        if state.active.is_some() {
            self.retire(&mut state)?;
        }
        Ok(())
    }

    fn retire(&self, state: &mut Admission<'a>) -> io::Result<()> {
        let active = state.active.take().unwrap();
        debug_assert_eq!(active.jobs, 0);
        // Leave the journal, fence and namespace marker for restart recovery
        // if even one process tree could not be confirmed empty.
        let result = if active.unconfirmed {
            Err(refused(
                "Legacy process tree cleanup could not be confirmed",
            ))
        } else {
            active
                .lease
                .finish_after_reap()
                .and_then(|()| active.namespace.finish(self.installed.install_root()))
        };
        state.failed_cleanup = result.is_err();
        self.authorizing
            .store(false, std::sync::atomic::Ordering::Release);
        self.changed.notify_all();
        result
    }

    pub(crate) fn run(
        &self,
        peer: &AuthenticatedPeer,
        request: &RunV2,
        connection: &mut LocalPipe,
        stopped: impl Fn() -> bool,
    ) -> Result<(CapturedRun, bool, Duration), TrialFailure> {
        let _connection = self.reserve_connection()?;
        if stopped() || !connection.connected() {
            return Err(TrialFailure::Cancelled(Duration::ZERO));
        }
        self.installed.verify_status_peer(peer)?;
        let verify = |sender: &AuthenticatedPeer| self.installed.verify_status_peer(sender);
        let policy = connection.receive_bounded(
            request.policy_source_length as usize,
            super::run_request::MAX_POLICY,
            "policy",
            verify,
        )?;
        let restrictions = connection.receive_bounded(
            request.restrictions_length as usize,
            super::run_request::MAX_RESTRICTIONS,
            "restrictions",
            verify,
        )?;
        let input = connection.receive_trial_input(request.stdin_length as usize, verify)?;
        let source = std::str::from_utf8(&policy)
            .map_err(|_| refused("Legacy policy source is not UTF-8"))?;
        let declaration = PolicyDeclaration::parse(source).map_err(|error| {
            TrialFailure::Other(io::Error::other(error.to_string()), Duration::ZERO)
        })?;
        if declaration.document_hash() != request.document_hash {
            return Err(refused("Legacy policy digest does not match the frozen source").into());
        }
        if declaration.document().legacy_network().is_none()
            && !declaration.document().legacy_host_network()
        {
            return Err(refused("Legacy policy is not enforceable by this backend").into());
        }
        let job_restrictions = serde_json::from_slice(&restrictions)
            .map_err(|_| refused("Legacy job restrictions are not valid JSON"))?;
        let receipt = AuthorizedRun::open(
            request,
            &self.installed.bound_caller_sid(),
            &super::identity::pinned_sid(self.installed.worker_sid())?,
            &declaration,
        )?;
        let program = &receipt.program.object.path;
        let workspace = &receipt.workspace.object.path;
        super::access::caller_may_launch(&self.installed.bound_caller_sid(), program, workspace)?;
        let context = CompileContext {
            workspace: workspace.clone(),
            job_scratch: super::installation::program_data()?,
            agent_root: PathBuf::from(&request.agent_root),
            uid: 0,
        };
        let compile = || {
            PolicyCompiler::new(None)
                .prepare(
                    "windows-legacy",
                    &declaration,
                    &context,
                    0,
                    &job_restrictions,
                )
                .map_err(|error| io::Error::other(error.to_string()))
        };
        let worker = self.installed.open_worker_primary(peer).map_err(|error| {
            if super::account_secret::logon_denied(&error) {
                refused("[HS_WORKER_LOGON_DENIED] Windows policy denied worker logon (1385)")
            } else {
                error
            }
        })?;
        let logon = super::token::logon_sid_text(worker.as_handle())?;
        let words = random_cap()?;
        let [a, b, c, d] = words;
        let leaf = format!("task-{a:08x}{b:08x}{c:08x}{d:08x}");
        let job = crate::job::Job::with_limits(request.resources()?, 0)?;
        let (queue_duration, snapshot) = self.enter(peer, &receipt, compile, || {
            if stopped() {
                Ok(true)
            } else {
                connection.poll_cancelled()
            }
        })?;
        let mut reaped = true;
        let mut control_error = None;
        let result = (|| {
            let (token, scratch, ingress) = {
                let state = self.lock_admission()?;
                let active = state
                    .active
                    .as_ref()
                    .ok_or_else(|| io::Error::other("missing Legacy authorization"))?;
                let token = active.lease.token(worker.as_handle())?;
                let scratch = active.namespace.task_scratch(OsStr::new(&leaf), &logon)?;
                (token, scratch, active.lease.service_ingress())
            };
            let result = (|| {
                let desktop = Desktop::create(&logon, words)?;
                let system =
                    std::env::var_os("SystemRoot").ok_or_else(|| refused("missing SystemRoot"))?;
                let mut environment =
                    launch::private_environment(Path::new(&system), scratch.path())?;
                merge_profile_environment(&mut environment, &snapshot, scratch.path())?;
                if !environment
                    .iter()
                    .any(|(key, _)| key.eq_ignore_ascii_case("ComSpec"))
                {
                    environment.push((
                        "ComSpec".into(),
                        crate::path::system_command_interpreter()?.into_os_string(),
                    ));
                }
                let git_root = discover_git_root(program)?;
                launch::add_command_environment(
                    &mut environment,
                    Path::new(&system),
                    program,
                    workspace,
                    git_root.as_deref(),
                    snapshot
                        .declaration()
                        .identity
                        .inherit_environment
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case("PATH")),
                )?;
                super::access::worker_may_launch(token.as_handle(), program, workspace)?;
                let limits = CaptureLimits::from_snapshot(
                    &snapshot,
                    request.timeout_ms.map(Duration::from_millis),
                    request.max_output_bytes,
                );
                let _static_network = match snapshot.declaration().legacy_network() {
                    Some(network) => ingress.open_static(program, &logon, network)?,
                    None => None,
                };
                reaped = false;
                let launch = receipt.launch(&environment, OsStr::new(&desktop.selector));
                if request.interactive {
                    return super::run_guard::capture_terminal_job(
                        &job,
                        token.as_handle(),
                        launch,
                        limits,
                        request.terminal_size,
                        connection,
                        |sender| self.installed.verify_status_peer(sender),
                        &stopped,
                        &mut reaped,
                    );
                }
                super::run_guard::capture_job(
                    &job,
                    token.as_handle(),
                    launch,
                    input,
                    limits,
                    |pid| connection.trial_started(pid),
                    || {
                        stopped()
                            || connection.poll_cancelled().unwrap_or_else(|error| {
                                control_error = Some(error);
                                true
                            })
                    },
                    &mut reaped,
                    request.output == Delivery::Capture,
                    |stderr, offset, bytes| connection.trial_output(stderr, offset, bytes),
                )
            })();
            if reaped {
                scratch.finish()?;
            }
            result
        })();
        drop(job);
        let failure = |error| TrialFailure::Other(error, queue_duration);
        let retain_lease = result.as_ref().is_ok_and(|captured| {
            matches!(captured.status, super::run_guard::CapturedExit::Exited(0))
        }) && control_error.is_none()
            && !stopped();
        let pending_shared_cleanup = self.leave(reaped, retain_lease).map_err(failure)?;
        let captured = result.map_err(failure)?;
        if let Some(error) = control_error {
            return Err(failure(error));
        }
        Ok((captured, pending_shared_cleanup, queue_duration))
    }
}

fn same_private_root(value: &OsStr, scratch: &Path, scratch_root: &Path) -> bool {
    let path = Path::new(value);
    path == scratch
        || path == scratch_root
        || super::file_plan::same_local_path(path, scratch).unwrap_or(false)
        || super::file_plan::same_local_path(path, scratch_root).unwrap_or(false)
}

fn merge_profile_environment(
    values: &mut Vec<(OsString, OsString)>,
    snapshot: &PolicySnapshot,
    scratch: &Path,
) -> io::Result<()> {
    let Some(task) = snapshot.task_policy() else {
        return Ok(());
    };
    for (key, value) in &task.environment {
        let previous = values
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case(key));
        if previous
            .as_ref()
            .is_some_and(|(_, current)| current == value)
        {
            continue;
        }
        if launch::PRIVATE_DIRECTORIES
            .iter()
            .any(|name| key.eq_ignore_ascii_case(name))
        {
            // The compiler binds SANDBOX_TMP to the root. The launch has a
            // separate private child unless the profile selects workspace state.
            let path = Path::new(value);
            if same_private_root(value, scratch, snapshot.job_scratch_root()) {
                continue;
            }
            if !super::file_plan::local_path_within(path, snapshot.workspace_root())? {
                return Err(refused(
                    "Legacy directory override requires a workspace-local path",
                ));
            }
            if let Some((_, current)) = previous {
                *current = launch::environment_path(path)?;
            }
        } else if key.eq_ignore_ascii_case("SYSTEMROOT") {
            return Err(refused(
                "Legacy profile environment conflicts with a reserved system key",
            ));
        } else if previous.is_some() {
            return Err(refused(
                "Legacy profile environment repeats an application key with a different value",
            ));
        } else {
            values.push((key.clone(), value.clone()));
        }
    }
    Ok(())
}

fn discover_git_root(program: &Path) -> io::Result<Option<PathBuf>> {
    let root = super::installation::program_files()?.join("Git");
    let git = root.join(r"cmd\git.exe");
    if !git.is_file() {
        return Ok(None);
    }
    match super::file_plan::pin_trusted_image(&git) {
        Ok(_) => Ok(Some(root)),
        Err(error) if super::file_plan::local_path_within(program, &root).unwrap_or(false) => {
            Err(error)
        }
        Err(_) => Ok(None),
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

static DESKTOP_CREATION: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Desktop {
    selector: String,
    desktop: HDESK,
    station: HWINSTA,
}

impl Desktop {
    fn create(logon: &str, cap: [u32; 4]) -> io::Result<Self> {
        let _station_change = DESKTOP_CREATION
            .lock()
            .map_err(|_| io::Error::other("Legacy desktop lock poisoned"))?;
        let [a, b, c, d] = cap;
        let capability = format!("S-1-9-{a}-{b}-{c}-{d}");
        let label = format!("HyperShellTrial-{a}-{b}-{c}-{d}");
        let selector = format!(r"{label}\Task");
        let sddl = wide(&format!(
            "O:SYD:P(A;;GA;;;SY)(A;;GA;;;{logon})(A;;GA;;;{capability})"
        ));
        // SAFETY: fixed station/desktop, copied local descriptors, noninheritable
        // handles. Desktop creation holds the process window station lock.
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
        let _station_change = DESKTOP_CREATION
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        unsafe {
            CloseDesktop(self.desktop);
            CloseWindowStation(self.station);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_matches_original_argv_but_honors_resolved_image_denials() {
        let source = include_str!("../../../../profiles/windows/legacy-tool-execution.toml");
        let (base, _) = source.split_once("[exec_rules]").unwrap();
        let policy = format!(
            r#"{base}[exec_rules]
default = "deny"
allowlist = [["payload", "*"]]
denylist = [['C:\fixture\payload.exe', "blocked"]]
"#
        );
        let declaration = PolicyDeclaration::parse(&policy).unwrap();
        let mut request = crate::legacy::run_request::test_request();
        request.submitted_program = Some("payload".into());
        request.args = vec!["ok".into()];
        let argv = AuthorizedRun::checked_argv(&request, &declaration).unwrap();
        assert_eq!(argv, ["payload", "ok"].map(OsString::from));
        request.args[0] = "blocked".into();
        assert!(AuthorizedRun::checked_argv(&request, &declaration).is_err());
    }

    #[test]
    fn broker_applies_command_denials_to_both_directory_link_paths() {
        let source = include_str!("../../../../profiles/windows/legacy-tool-execution.toml");
        let (base, _) = source.split_once("[exec_rules]").unwrap();
        let policy = format!(
            r#"{base}[exec_rules]
default = "allow"
denylist = [['C:\fixture\payload.exe', "alias"], ['D:\tools\payload.exe', "target"]]
"#
        );
        let declaration = PolicyDeclaration::parse(&policy).unwrap();
        let mut request = crate::legacy::run_request::test_request();
        request.submitted_program = Some("payload".into());
        request.resolved_image = Some(r"D:\tools\payload.exe".into());
        for argument in ["ok", "alias", "target"] {
            request.args = vec![argument.into()];
            assert_eq!(
                AuthorizedRun::checked_argv(&request, &declaration).is_ok(),
                argument == "ok"
            );
        }
    }

    #[test]
    fn inspection_allows_unlimited_output_without_relaxing_execution() {
        use crate::legacy::backend::WindowsLegacyBackend;
        use hypershell_core::{
            backend::{Backend, BackendDescriptor, BackendProbe, BackendRegistry, PreparedTask},
            execution::{ExecutionBackend, ExecutionError, Runtime},
        };
        use std::sync::Arc;

        // Replace only the service probe; exercise both real preparation paths.
        struct Ready;
        impl Backend for Ready {
            fn descriptor(&self) -> BackendDescriptor {
                WindowsLegacyBackend.descriptor()
            }
            fn probe(&self) -> Result<BackendProbe, ExecutionError> {
                Ok(BackendProbe {
                    controls: crate::legacy::backend::legacy_controls(true),
                    blockers: vec![],
                    details: serde_json::Value::Null,
                })
            }
            fn supports_output_streaming(&self) -> bool {
                true
            }
            fn prepare(&self, job: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
                WindowsLegacyBackend.prepare(job)
            }
            fn prepare_inspection(
                &self,
                job: &JobSpec,
            ) -> Result<Box<dyn PreparedTask>, ExecutionError> {
                WindowsLegacyBackend.prepare_inspection(job)
            }
        }
        let runtime = Runtime::new(BackendRegistry::new(vec![Arc::new(Ready)]).unwrap()).unwrap();
        let root = std::env::temp_dir().join(format!("legacy-inspect-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let context = CompileContext {
            workspace: root.join("workspace"),
            job_scratch: root.clone(),
            agent_root: root.clone(),
            uid: 0,
        };
        std::fs::create_dir(&context.workspace).unwrap();
        let source = include_str!("../../../../profiles/windows/legacy-tool-execution.toml")
            .replace("stdout_max = \"1MiB\"", "stdout_max = \"unlimited\"");
        for source in [&source, &source.replace("1MiB", "unlimited")] {
            let snapshot = PolicyCompiler::new(None)
                .compile_source("windows-legacy", source, &context, None)
                .unwrap();
            let mut job = JobSpec::new(
                Arc::new(snapshot),
                [std::env::current_exe().unwrap().into_os_string()],
            );
            runtime.inspect_policy(job.snapshot.clone()).unwrap();
            for replay in [false, true] {
                job.stream_output = replay;
                assert!(
                    matches!(runtime.prepare(&job), Err(ExecutionError::Rejected(message)) if message.contains("unlimited output"))
                );
                job.max_output_bytes = Some(1024);
                runtime.prepare(&job).unwrap().discard().unwrap();
                job.max_output_bytes = None;
            }
            job.stream_output = false;
            job.interactive_stdio = true;
            runtime.prepare(&job).unwrap().discard().unwrap();
            job.interactive_stdio = false;
            job.forward_output = Some(std::sync::mpsc::sync_channel(1).0);
            runtime.prepare(&job).unwrap().discard().unwrap();
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn result_frames_preserve_the_hslres4_wire_layout() {
        let frame = reply(
            CapturedRun {
                pid: 0x1234,
                status: super::super::run_guard::CapturedExit::Exited(259),
                stdout: b"out".to_vec(),
                stderr: b"err".to_vec(),
            },
            true,
            Duration::from_millis(0x0102),
        );
        assert_eq!(
            frame,
            b"HSLRES4\0\x03\x01\0\0\0\0\0\x80\x34\x12\0\0\x03\0\0\0\x03\0\0\0\x02\x01\0\0\0\0\0\0outerr"
        );
        let decoded = decode_reply(&frame, Some(0x1234)).unwrap();
        assert!(decoded.pending_shared_cleanup);
        assert_eq!(decoded.queue_duration, Duration::from_millis(0x0102));
        assert!(decode_reply(&frame, Some(0x1235)).is_err());

        let frame = rejected_reply(
            TrialFailure::CleanupBlocked(Duration::from_millis(7)),
            || panic!("an explicit cleanup block must not call the cleanup probe"),
        );
        let diagnostic =
            b"hypershell: internal Legacy trial: Legacy admission blocked by unconfirmed cleanup\n";
        let mut expected = b"HSLRES4\0\x7d\0\0\0\x05\0\0\0\0\0\0\0\0\0\0\0".to_vec();
        expected.extend_from_slice(&(diagnostic.len() as u32).to_le_bytes());
        expected.extend_from_slice(b"\x07\0\0\0\0\0\0\0");
        expected.extend_from_slice(diagnostic);
        assert_eq!(frame, expected);
        let decoded = decode_reply(&frame, None).unwrap();
        assert_eq!(
            (decoded.kind, decoded.pid, decoded.pending_shared_cleanup),
            (5, None, false)
        );
        assert_eq!(decoded.queue_duration, Duration::from_millis(7));
    }

    #[test]
    fn admission_rejections_preserve_wait_and_report_only_this_jobs_cleanup() {
        let limit = Duration::from_secs(572);
        let mut state = Admission::default();
        state.tickets.extend([1, 2, 3, 4]);
        state
            .check_waiter(1, limit - Duration::from_millis(1), false)
            .unwrap();
        let timed = state.check_waiter(1, limit, false).unwrap_err();
        let cancelled = state
            .check_waiter(2, Duration::from_secs(3), true)
            .unwrap_err();
        state.failed_cleanup = true;
        let blocked = state.check_waiter(3, limit, true).unwrap_err();
        assert_eq!(state.tickets, [4]);
        for (failure, message, queued, kind) in [
            (timed, "timed out after 572 seconds", limit, 4),
            (
                cancelled,
                "cancelled before launch",
                Duration::from_secs(3),
                4,
            ),
            (TrialFailure::QueueFull, "queue is full", Duration::ZERO, 4),
            (blocked, "unconfirmed cleanup", limit, 5),
        ] {
            let frame = rejected_reply(failure, || panic!("unrelated global journal queried"));
            let result = decode_reply(&frame, None).unwrap();
            assert_eq!((result.code, result.kind, result.pid), (125, kind, None));
            assert_eq!(result.queue_duration, queued);
            assert!(String::from_utf8_lossy(&result.stderr).contains(message));
        }
    }

    #[test]
    fn authorization_failures_still_require_cleanup_confirmation() {
        for confirmed in [false, true] {
            let frame = rejected_reply(io::Error::other("authorization failed").into(), || {
                confirmed
            });
            let result = decode_reply(&frame, None).unwrap();
            assert_eq!(result.kind, if confirmed { 4 } else { 5 });
        }
    }

    #[test]
    fn legacy_profiles_preserve_private_scratch_and_report_selected_network() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("legacy-env-{}-{stamp}", std::process::id()));
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let source = include_str!("../../../../profiles/windows/legacy-tool-execution.toml");
        let context = CompileContext {
            workspace: workspace.clone(),
            job_scratch: root.clone(),
            agent_root: root.clone(),
            uid: 0,
        };
        let compile = |source: &str| {
            PolicyCompiler::new(None)
                .compile_source("windows-legacy", source, &context, None)
                .unwrap()
        };
        let snapshot = compile(source);
        let another = compile(source);
        assert_ne!(snapshot.job_scratch_root(), another.job_scratch_root());
        assert_eq!(LeasePolicy::new(&snapshot), LeasePolicy::new(&another));
        let reservation = workspace.join(".agents");
        std::fs::create_dir(&reservation).unwrap();
        let observes_reservation = LeasePolicy::new(&compile(source));
        assert_ne!(LeasePolicy::new(&snapshot), observes_reservation);
        assert!(LeasePolicy::new(&snapshot).can_share(&observes_reservation));
        std::fs::remove_dir(reservation).unwrap();
        let task = root.join("task-fixture");
        std::fs::create_dir_all(&task).unwrap();
        let system = std::env::var_os("SystemRoot").unwrap();
        let environment_for = |snapshot: &PolicySnapshot| {
            let mut environment = launch::private_environment(Path::new(&system), &task).unwrap();
            merge_profile_environment(&mut environment, snapshot, &task)?;
            Ok::<_, io::Error>(environment)
        };
        let environment = environment_for(&snapshot).unwrap();
        let temp = environment
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("TEMP"))
            .map(|(_, value)| PathBuf::from(value))
            .unwrap();
        assert_eq!(temp, task);
        let state = workspace.join("state");
        std::fs::create_dir_all(&state).unwrap();
        let host = source.replace(
            "[identity.environment]",
            "[identity.environment]\nHOME = \"${WORKSPACE}/state\"",
        );
        let (before, after) = host.split_once("[network]").unwrap();
        let after = after.split_once("[resources]").unwrap().1;
        let host = format!("{before}[resources]{after}")
            .replace(", \"windows.legacy.direct_network\"", "");
        let host_snapshot = compile(&host);
        assert!(host_snapshot.declaration().legacy_host_network());
        let environment = environment_for(&host_snapshot).unwrap();
        let home = environment
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("HOME"))
            .unwrap();
        assert!(crate::legacy::file_plan::same_local_path(Path::new(&home.1), &state).unwrap());
        let invalid = host.replace("${WORKSPACE}/state", r"C:/outside");
        let invalid = compile(&invalid);
        assert!(environment_for(&invalid).is_err());
        let system_override = source.replace(
            "[identity.environment]",
            "[identity.environment]\nSystemRoot = \"C:/invalid\"",
        );
        let error = environment_for(&compile(&system_override)).unwrap_err();
        assert!(error.to_string().contains("reserved system key"));
        let paths = source.replace(
            "[identity.environment]",
            "[identity.environment]\nPATH = \"C:/first\"\nPath = \"C:/second\"",
        );
        let error = environment_for(&compile(&paths)).unwrap_err();
        assert!(error.to_string().contains("different value"));
        let custom = source.replace("ingress_default = \"deny\"", "ingress_default = \"allow\"");
        let custom = format!("# private-source-marker\n{custom}");
        let enabled = compile(&custom);
        assert_ne!(enabled.document_hash(), snapshot.document_hash());
        assert_eq!(enabled.legacy_source(), Some(custom.as_str()));
        assert!(!format!("{enabled:?}").contains("private-source-marker"));
        assert!(!serde_json::to_string(&enabled)
            .unwrap()
            .contains("private-source-marker"));
        for (policy, expected) in [(snapshot, "deny"), (enabled, "restricted")] {
            let argv = vec![std::env::current_exe().unwrap().into_os_string()];
            let job = JobSpec::new(std::sync::Arc::new(policy), argv);
            let prepared = TrialPrepared::prepare(job, false).unwrap();
            assert_eq!(prepared.effective["direct_network"], expected);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn broker_enforces_its_ceiling_even_if_the_request_omits_it() {
        let long = Duration::from_secs(900);
        let short = Duration::from_secs(1);
        let wall = CaptureLimits::wall_limit;
        assert_eq!(wall(None, None), None);
        assert_eq!(wall(None, Some(long)), Some(long));
        assert_eq!(wall(Some(120_000), Some(short)), Some(short));
        for job in [None, Some(long)] {
            assert_eq!(wall(Some(120_000), job), Some(Duration::from_secs(120)));
        }
    }
}
