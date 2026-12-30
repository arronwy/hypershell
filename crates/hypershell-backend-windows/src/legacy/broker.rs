//! Windows Legacy execution for a caller-selected policy and workspace.
#![forbid(unsafe_op_in_unsafe_fn)]
use super::{
    file_plan::{pin_job_workspace, pin_scoped_image, plan_exact, LegacyFilePlan, PinnedObject},
    installation::InstalledController,
    launch::{self, Launch},
    local_pipe::{AuthenticatedPeer, LocalPipe},
    protocol::{refused, Delivery, RunV2},
    run_guard::{CaptureLimits, CapturedRun},
};
use hypershell_core::policy::{
    CompileContext, JobRestrictions, PolicyCompiler, PolicyDeclaration, PolicySnapshot,
};
use std::{
    ffi::{OsStr, OsString},
    io,
    os::windows::io::AsHandle,
    path::{Path, PathBuf},
    time::Duration,
};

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

fn random_cap() -> io::Result<[u32; 4]> {
    let bytes = super::identity::random_marker()?;
    Ok(std::array::from_fn(|i| {
        u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap())
    }))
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

pub(crate) struct RunCoordinator<'a> {
    installed: &'a InstalledController,
    admission: std::sync::Mutex<Admission<'a>>,
    changed: std::sync::Condvar,
    authorizing: std::sync::atomic::AtomicBool,
    connections: std::sync::atomic::AtomicUsize,
}

const RUN_CONNECTIONS: usize = 4;
// Preserve the original four 143-second admission slots as a single fixed
// wait budget. A running job's wall_time never extends another caller's wait.
pub(super) const QUEUE_BUDGET: Duration = Duration::from_secs(572);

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

impl<'a> RunCoordinator<'a> {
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
        // Plan against pinned objects only. Wait for both operations before
        // arming the lease, applying ACLs or admitting a worker.
        let (namespace, acl) = std::thread::scope(|scope| -> io::Result<_> {
            let reserve = std::thread::Builder::new().spawn_scoped(scope, || {
                super::namespace::Namespace::begin(
                    self.installed.install_root(),
                    workspace.handle(),
                    root,
                    root_id,
                    &plan.absent_optional,
                    &plan.create_scratch,
                    self.installed.worker_sid(),
                    self.installed.installation_id(),
                )
            })?;
            let acl = plan_exact(
                &receipt.workspace,
                &extra_roots,
                &plan,
                &worker,
                words,
                &caller,
            );
            let namespace = reserve
                .join()
                .map_err(|_| io::Error::other("namespace reservation panicked"))??;
            Ok((namespace, acl))
        })?;
        let fenced = !snapshot.declaration().legacy_host_network();
        let lease = self.installed.arm_lease(peer, words, fenced, |_, _| acl);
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
            super::protocol::MAX_POLICY,
            "policy",
            verify,
        )?;
        let restrictions = connection.receive_bounded(
            request.restrictions_length as usize,
            super::protocol::MAX_RESTRICTIONS,
            "restrictions",
            verify,
        )?;
        let input = connection.receive_bounded(
            request.stdin_length as usize,
            super::protocol::MAX_INPUT,
            "stdin",
            verify,
        )?;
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
            if super::identity::logon_denied(&error) {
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
                let desktop = launch::Desktop::create(&logon, words)?;
                let system =
                    std::env::var_os("SystemRoot").ok_or_else(|| refused("missing SystemRoot"))?;
                let mut environment =
                    launch::private_environment(Path::new(&system), scratch.path())?;
                launch::merge_profile_environment(&mut environment, &snapshot, scratch.path())?;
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
                let launch = receipt.launch(&environment, OsStr::new(&desktop.selector));
                if request.interactive {
                    return super::run_guard::capture_terminal_job(
                        &job,
                        crate::terminal::create_console(request.terminal_size)?,
                        |console| {
                            launch::start_terminal(
                                token.as_handle(),
                                job.as_handle(),
                                launch,
                                console,
                            )
                        },
                        limits,
                        connection,
                        |sender| self.installed.verify_status_peer(sender),
                        &stopped,
                        &mut reaped,
                    );
                }
                reaped = false;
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

#[cfg(test)]
mod tests {
    use super::super::{
        backend::TrialPrepared,
        protocol::{decode_reply, rejected_reply},
    };
    use super::*;
    use hypershell_core::{backend::PreparedTask, execution::JobSpec};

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
        let mut request = crate::legacy::protocol::test_request();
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
        let mut request = crate::legacy::protocol::test_request();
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
            execution::{ExecutionError, Runtime},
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
            launch::merge_profile_environment(&mut environment, snapshot, &task)?;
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
            assert_eq!(prepared.effective_policy()["direct_network"], expected);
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
