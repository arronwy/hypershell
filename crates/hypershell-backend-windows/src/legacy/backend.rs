use super::{
    protocol::{refused, Delivery, RunV2, TrialResult},
    run_guard::CaptureLimits,
};
use hypershell_core::{
    backend::{
        Backend, BackendDescriptor, BackendProbe, Boundary, ControlSupport, PreparationReport,
        PreparedTask,
    },
    execution::{CleanupScope, ExecutionError, JobSpec, OutputUsage},
    policy::v1::{
        WINDOWS_LEGACY_BACKEND, WINDOWS_LEGACY_DIRECT_NETWORK_CONTROL,
        WINDOWS_LEGACY_WORKSPACE_CONTROL,
    },
};
use serde_json::json;
use std::{collections::BTreeMap, io};
use std::{
    ffi::{OsStr, OsString},
    path::Path,
    time::Duration,
};

const LEGACY_RUNTIME_BLOCKER: &str = "Windows legacy execution is not available: trusted account provisioning, filesystem enforcement and the direct network fence are not qualified";

/// Explicit Windows compatibility profile; never substitutes for native MXC.
pub struct WindowsLegacyBackend;

impl Backend for WindowsLegacyBackend {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: WINDOWS_LEGACY_BACKEND,
            boundary: Boundary::Process,
            cleanup_scope: CleanupScope::ProcessTree,
        }
    }

    fn supports_output_streaming(&self) -> bool {
        true
    }

    fn probe(&self) -> Result<BackendProbe, ExecutionError> {
        let (ready, reachable, probe_error) = match super::service::probe_infrastructure() {
            Ok(true) => (true, true, None),
            Ok(false) => (false, true, Some(io::ErrorKind::Unsupported.into())),
            Err(error) => (false, super::service::probe_status().is_ok(), Some(error)),
        };
        Ok(BackendProbe {
            controls: legacy_controls(ready),
            blockers: if ready {
                Vec::new()
            } else {
                let mut blockers = vec![LEGACY_RUNTIME_BLOCKER.into()];
                blockers.extend(probe_error.map(|error: io::Error| {
                    format!(
                        "Legacy infrastructure probe: {:?}, OS status {:?}",
                        error.kind(),
                        error.raw_os_error()
                    )
                }));
                blockers
            },
            details: legacy_boundary_details(json!({
                "local_status_reachable": reachable,
                "infrastructure_ready": ready,
                "system_dns_policy": "inherit",
                "system_dns_enforced": false,
                "direct_network_available": ready,
                "direct_network_enforced": false,
            })),
        })
    }

    fn prepare(&self, job: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        Self::prepare_legacy(job, false)
    }

    fn prepare_inspection(&self, job: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        Self::prepare_legacy(job, true)
    }
}

impl WindowsLegacyBackend {
    fn prepare_legacy(
        job: &JobSpec,
        inspection: bool,
    ) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        let declaration = job.snapshot.declaration();
        if declaration.legacy_network().is_none() && !declaration.legacy_host_network() {
            return Err(ExecutionError::Unsupported(
                "windows.legacy requires an explicit Legacy policy with inherited DNS and enforceable static direct traffic".into(),
            ));
        }
        TrialPrepared::prepare(job.clone(), inspection)
            .map(|prepared| Box::new(prepared) as Box<dyn PreparedTask>)
    }
}

// Report the scoped grants separately from host permissions that the
// compatibility profile does not override.
pub(crate) fn legacy_boundary_details(mut details: serde_json::Value) -> serde_json::Value {
    details["filesystem_scope"] = json!("caller_workspace");
    details["global_reads"] = json!("host_acl");
    details["world_writable_writes"] = json!("host_acl");
    details["system_dns"] = json!("inherit");
    details["system_service_egress"] = json!("not_enforced");
    details["offline_boundary"] = json!(false);
    details["direct_network_fence_survives_bfe_restart"] = json!(false);
    details
}

pub(crate) fn legacy_controls(ready: bool) -> BTreeMap<String, ControlSupport> {
    let native = if ready {
        ControlSupport::Native
    } else {
        ControlSupport::Unsupported
    };
    let general = if ready {
        ControlSupport::Partial
    } else {
        ControlSupport::Unsupported
    };
    [
        ("identity".into(), native),
        ("filesystem".into(), general),
        ("network".into(), general),
        (WINDOWS_LEGACY_WORKSPACE_CONTROL.into(), native),
        (WINDOWS_LEGACY_DIRECT_NETWORK_CONTROL.into(), native),
    ]
    .into()
}

/// Shared runtime adapter for caller-selected Legacy jobs.
#[derive(Debug)]
pub(crate) struct TrialPrepared {
    job: JobSpec,
    program: Option<OsString>,
    report: PreparationReport,
    effective: serde_json::Value,
}

impl TrialPrepared {
    pub(crate) fn prepare(mut job: JobSpec, inspection: bool) -> Result<Self, ExecutionError> {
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
                .is_some_and(|bytes| bytes.len() > super::protocol::MAX_INPUT)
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
        let mut controls = legacy_controls(true);
        if host {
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
                details: legacy_boundary_details(serde_json::json!({
                    "resource_budget": {"resources": resources, "wall_time_ms": wall_time_ms},
                })),
            },
            effective: legacy_boundary_details(serde_json::json!({
                "direct_network": if host { "host" } else if direct_deny { "deny" } else { "restricted" },
                "resources": resources,
                "wall_time_ms": wall_time_ms,
                "live_checks_at_launch": true,
            })),
        })
    }
}

impl PreparedTask for TrialPrepared {
    fn report(&self) -> &PreparationReport {
        &self.report
    }
    fn effective_policy(&self) -> &serde_json::Value {
        &self.effective
    }
    fn discard(self: Box<Self>) -> Result<(), ExecutionError> {
        Ok(())
    }
    fn execute(
        self: Box<Self>,
        control: std::sync::Arc<hypershell_core::backend::TaskControl>,
    ) -> Result<hypershell_core::backend::TaskOutcome, ExecutionError> {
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
        use hypershell_core::{backend::TaskOutcome, execution::TerminationReason};
        let start = std::time::Instant::now();
        let terminal_input = terminal.as_ref().map(|(_, receiver)| receiver);
        let outcome = request(
            &self.job,
            self.program.as_deref(),
            limits,
            terminal_input,
            || {
                control.stop_reason().is_some()
                    || control
                        .take_signals()
                        .any(|s| !matches!(s, TaskSignal::WindowChanged))
            },
            |pid| control.mark_started(pid),
            deliver,
        );
        let result = match outcome {
            Ok((result, usage)) => {
                if terminal_input.is_some() || self.job.forward_output.is_some() {
                    control.finish_forwarding(usage);
                }
                result
            }
            Err(error) => TrialResult::internal_error(error, Duration::ZERO, false),
        };
        let reason = match result.kind {
            0 => TerminationReason::Exited {
                code: result.code as i32,
            },
            1 if control.stop_reason() == Some(TaskStop::Revoked) => TerminationReason::Revoked,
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
            details: legacy_boundary_details(serde_json::json!({
                "shared_workspace_cleanup_pending": result.pending_shared_cleanup
            })),
        })
    }
}

fn resolve_program(program: &OsStr, workspace: &Path) -> Result<OsString, ExecutionError> {
    use ExecutionError;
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

fn request(
    job: &JobSpec,
    image: Option<&OsStr>,
    limits: CaptureLimits,
    terminal_input: Option<&std::sync::mpsc::Receiver<Vec<u8>>>,
    cancelled: impl Fn() -> bool,
    started: impl FnMut(u32),
    on_output: impl FnMut(bool, &[u8]) -> io::Result<()>,
) -> io::Result<(TrialResult, OutputUsage)> {
    let image = image.ok_or_else(|| refused("inspection cannot launch a job"))?;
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
    super::local_pipe::call_trial(
        super::service::running_service_pid()?,
        &request,
        policy,
        &restrictions,
        input,
        limits,
        terminal_input,
        cancelled,
        started,
        on_output,
    )
}

#[cfg(test)]
mod legacy_tests {
    use super::*;
    use hypershell_core::backend::BackendRegistry;
    use std::sync::Arc;

    #[test]
    fn legacy_selection_requires_a_qualified_service() {
        let registry = BackendRegistry::new(vec![Arc::new(WindowsLegacyBackend)]).unwrap();
        let report = WindowsLegacyBackend.probe().unwrap();
        let ready = report.details["infrastructure_ready"] == true;
        assert_eq!(report.blockers.is_empty(), ready);
        assert_eq!(report.controls, legacy_controls(ready));
        for requested in ["auto", WINDOWS_LEGACY_BACKEND] {
            let result = registry.select(requested, &[], Boundary::Process, &[]);
            if ready {
                assert_eq!(result.unwrap().descriptor().id, WINDOWS_LEGACY_BACKEND);
            } else {
                assert!(matches!(result, Err(reason) if reason.contains(LEGACY_RUNTIME_BLOCKER)));
            }
        }
        assert_eq!(report.details["filesystem_scope"], "caller_workspace");
        assert_eq!(report.details["system_dns_policy"], "inherit");
        assert_eq!(report.details["system_dns_enforced"], false);
        assert_eq!(report.details["direct_network_enforced"], false);
        assert_eq!(report.details["global_reads"], "host_acl");
        assert_eq!(report.details["world_writable_writes"], "host_acl");
        assert_eq!(report.details["system_service_egress"], "not_enforced");
        assert_eq!(report.details["offline_boundary"], false);
        assert_eq!(
            report.details["direct_network_fence_survives_bfe_restart"],
            false
        );
    }
}
