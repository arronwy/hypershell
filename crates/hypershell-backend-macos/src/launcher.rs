use crate::{seatbelt::LaunchPlan, terminal::Pty};
use hypershell_core::{
    backend::{
        CapturedStream, OutputStream, Stage, TaskControl, TaskOutcome, TaskSignal, TaskStop,
    },
    execution::{ExecutionError, TerminationReason},
    unix_capture::{drain, nonblocking, Readiness},
};
use serde_json::json;
use std::{
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::process::{CommandExt, ExitStatusExt},
    },
    process::{Child, Command, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Default)]
pub(super) struct Launcher {
    gate: Mutex<()>,
}
impl Launcher {
    pub fn execute(
        &self,
        plan: &mut LaunchPlan,
        control: &TaskControl,
    ) -> Result<TaskOutcome, ExecutionError> {
        let queued = Instant::now();
        let _guard = self
            .gate
            .lock()
            .map_err(|_| ExecutionError::WorkerStopped)?;
        let queue_duration = queued.elapsed();
        if let Some(stop) = control.stop_reason() {
            let reason = stop_reason(stop);
            return Ok(unstarted(reason, queue_duration));
        }
        match Self::launch(plan, control, queue_duration) {
            // No child to reap. LaunchPlan::execute still checks scratch cleanup.
            Err(error) if !plan.active && plan.pty_deny.is_some() => {
                let mut outcome = unstarted(
                    TerminationReason::RuntimeError {
                        message: error.to_string(),
                    },
                    queue_duration,
                );
                outcome.exit_code = error.exit_code();
                Ok(outcome)
            }
            result => result,
        }
    }

    fn launch(
        plan: &mut LaunchPlan,
        control: &TaskControl,
        queue_duration: Duration,
    ) -> Result<TaskOutcome, ExecutionError> {
        let mut terminal = plan.open_terminal()?;
        let mut fds = [0; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut ready = unsafe { File::from_raw_fd(fds[0]) };
        let notify = unsafe { File::from_raw_fd(fds[1]) };
        nonblocking(ready.as_raw_fd())?;
        for fd in [ready.as_raw_fd(), notify.as_raw_fd()] {
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg("__seatbelt_exec")
            .arg(&plan.profile)
            .arg(&plan.executable)
            .args(&plan.spec.argv)
            .current_dir(&plan.spec.cwd)
            .env_clear()
            .envs(plan.spec.env.iter().map(|(key, value)| {
                let mut name = std::ffi::OsString::from(super::seatbelt::TARGET_ENV_PREFIX);
                name.push(key);
                (name, value)
            }));
        if let Some(pty) = &mut terminal {
            pty.redirect(&mut cmd)?;
        } else {
            cmd.stdin(match plan.spec.stdin.as_deref() {
                Some(data) => Stdio::from(crate::input::stdin_file(data)?),
                None => Stdio::null(),
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        }
        let interactive = terminal.is_some();
        let read_fd = ready.as_raw_fd();
        let write_fd = notify.as_raw_fd();
        let umask = plan.spec.umask as libc::mode_t;
        unsafe {
            cmd.pre_exec(move || {
                libc::umask(umask);
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                // Command has already mapped the private slave to 0, 1, 2.
                // Acquire it after setsid, before the helper installs Seatbelt.
                if interactive
                    && (libc::ioctl(0, libc::TIOCSCTTY.into(), 0) < 0
                        || libc::tcsetpgrp(0, libc::getpid()) < 0)
                {
                    return Err(io::Error::last_os_error());
                }
                libc::close(read_fd);
                if write_fd != 3 && libc::dup2(write_fd, 3) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if write_fd != 3 {
                    libc::close(write_fd);
                }
                if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = match cmd.spawn() {
            Ok(child) => child,
            Err(error) => {
                return Ok(unstarted(
                    TerminationReason::SetupFailed {
                        stage: Stage::Chdir,
                        errno: error.raw_os_error().unwrap_or(libc::EIO),
                    },
                    queue_duration,
                ));
            }
        };
        drop(cmd); // The parent must not keep a slave open.
        plan.active = true;
        drop(notify);
        let pty = terminal.as_ref();
        let mut child = ChildGuard {
            child,
            reaped: false,
            pty,
            cleanup_jobs: interactive && plan.descendants_possible,
        };
        let pid = child.child.id();
        let stdout = child.child.stdout.take();
        let stderr = child.child.stderr.take();
        let output_fd = match pty {
            Some(terminal) => terminal.master_fd(),
            None => {
                let fd = stdout.as_ref().expect("piped stdout").as_raw_fd();
                nonblocking(fd)?;
                fd
            }
        };
        if let Some(stderr) = &stderr {
            nonblocking(stderr.as_raw_fd())?;
        }
        let start = Instant::now();
        let mut handshake = Vec::new();
        let mut out = CapturedStream::default();
        let mut err = CapturedStream::default();
        let mut exceeded = false;
        let limit = control.output_limit();
        // Core already combined the optional policy deadline and the job timeout.
        let timeout = control.timeout();
        let stdout_max = plan.spec.stdout_max;
        let stderr_max = plan.spec.stderr_max;
        let pump = |out: &mut CapturedStream,
                    err: &mut CapturedStream,
                    exceeded: &mut bool|
         -> io::Result<usize> {
            let mut consumed = drain(
                output_fd,
                limit
                    .saturating_sub(out.len() + err.len())
                    .min(stdout_max.saturating_sub(out.len())),
                exceeded,
                |bytes| {
                    out.append(Some(control), OutputStream::Stdout, bytes);
                    if let Some(terminal) = pty {
                        terminal.mirror(bytes);
                    }
                },
            )?;
            if let Some(stderr) = stderr.as_ref().filter(|_| !*exceeded) {
                consumed += drain(
                    stderr.as_raw_fd(),
                    limit
                        .saturating_sub(out.len() + err.len())
                        .min(stderr_max.saturating_sub(err.len())),
                    exceeded,
                    |bytes| err.append(Some(control), OutputStream::Stderr, bytes),
                )?;
            }
            Ok(consumed)
        };
        let mut started_at: Option<Instant> = None;
        let mut eof = false;
        let mut confirmed_setup_failure = false;
        let exit = super::probe::exit_notification(pid)?;
        let mut readiness = Readiness::new([
            output_fd,
            stderr.as_ref().map_or(-1, AsRawFd::as_raw_fd),
            ready.as_raw_fd(),
            exit.as_raw_fd(),
        ]);
        let reason = loop {
            if !eof {
                let mut buffer = [0; 32];
                match ready.read(&mut buffer) {
                    Ok(0) => eof = true,
                    Ok(n) => {
                        if handshake.len() + n > 8 {
                            return Err(ExecutionError::Rejected("invalid exec handshake".into()));
                        }
                        handshake.extend_from_slice(&buffer[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
                if eof && handshake == b"R" {
                    control.mark_started(pid);
                    started_at = Some(Instant::now());
                    if let Some(terminal) = pty {
                        terminal.attach(control);
                    }
                } else if eof {
                    confirmed_setup_failure = handshake.len() == 6 && handshake.starts_with(b"RE");
                    break TerminationReason::SetupFailed {
                        stage: Stage::Exec,
                        errno: if confirmed_setup_failure {
                            i32::from_ne_bytes(handshake[2..6].try_into().unwrap())
                        } else {
                            libc::EPERM
                        },
                    };
                }
            }
            // The PTY also carries helper diagnostics. Read the exec result
            // first so a tiny budget cannot mask an interpreter error.
            if !interactive || started_at.is_some() {
                pump(&mut out, &mut err, &mut exceeded)?;
                if exceeded {
                    break TerminationReason::OutputLimit;
                }
            }
            if let Some(stop) = control.stop_reason() {
                break stop_reason(stop);
            }
            if started_at.is_some() || !interactive {
                for signal in control.take_signals() {
                    let signal = match signal {
                        TaskSignal::Interrupt => libc::SIGINT,
                        TaskSignal::Terminate => libc::SIGTERM,
                        TaskSignal::WindowChanged => continue, // TIOCSWINSZ notifies the PTY.
                        TaskSignal::Hangup if interactive => {
                            // Notify the still-owned session leader once. A shell
                            // can relay HUP to its own jobs within the CLI grace.
                            if !exited(pid)? {
                                unsafe { libc::kill(pid as i32, libc::SIGHUP) };
                            }
                            continue;
                        }
                        TaskSignal::Hangup => continue,
                    };
                    if let Some(terminal) = pty {
                        if let Err(error) = terminal.signal_foreground(signal) {
                            if !exited(pid)? {
                                return Err(error.into());
                            }
                        }
                    } else {
                        unsafe { libc::kill(-(pid as i32), signal) };
                    }
                }
            }
            if started_at
                .zip(timeout)
                .is_some_and(|(at, limit)| at.elapsed() >= limit)
            {
                break TerminationReason::Timeout;
            }
            if started_at.is_none() && start.elapsed() > Duration::from_secs(3) {
                break TerminationReason::SetupFailed {
                    stage: Stage::Ready,
                    errno: libc::ETIMEDOUT,
                };
            }
            if started_at.is_some() && exited(pid)? {
                break TerminationReason::Exited { code: 0 };
            }
            readiness.wait(if let Some(at) = started_at {
                timeout.map(|t| t.saturating_sub(at.elapsed()))
            } else {
                Some(Duration::from_secs(3).saturating_sub(start.elapsed()))
            })?;
        };
        let job_cleanup = child.stop(!matches!(reason, TerminationReason::Exited { .. }))?;
        let status = child.child.wait()?;
        child.reaped = true;
        // The group-number probe below runs after the leader is reaped and the
        // freed group number is no longer pinned. It is only needed when the
        // policy allows forks: then surviving descendants must be awaited
        // until the whole group is gone. When the policy denies process-fork
        // the reaped leader was the only member the group could ever have, so
        // the group is already empty and probing would only race with the
        // kernel handing the freed number to an unrelated process group:
        // kill(-pgid, 0) then reports EPERM from a foreign-credential member
        // and fails a job whose cleanup is actually confirmed.
        if plan.descendants_possible {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if unsafe { libc::kill(-(pid as i32), 0) } != 0 {
                    let error = io::Error::last_os_error();
                    match error.raw_os_error() {
                        Some(libc::ESRCH) => break,
                        Some(libc::EINTR) if Instant::now() < deadline => continue,
                        // Darwin can briefly return EPERM while a PTY group
                        // is disappearing. Retry only the signal-zero probe
                        // under the same deadline. Only ESRCH confirms cleanup.
                        Some(libc::EPERM) if interactive && Instant::now() < deadline => {}
                        _ => {
                            return Err(io::Error::other(format!(
                                "process group cleanup unconfirmed; scratch retained: {error}"
                            ))
                            .into());
                        }
                    }
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::other(
                        "process group cleanup unconfirmed; scratch retained",
                    )
                    .into());
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        while !exceeded && pump(&mut out, &mut err, &mut exceeded)? > 0 {}
        let reason = if matches!(reason, TerminationReason::Exited { .. }) {
            if let Some(code) = status.code() {
                TerminationReason::Exited { code }
            } else {
                TerminationReason::Signaled {
                    signal: status.signal().unwrap_or(libc::SIGKILL),
                }
            }
        } else {
            reason
        };
        let reason = if exceeded
            && matches!(
                reason,
                TerminationReason::Exited { .. } | TerminationReason::Signaled { .. }
            ) {
            TerminationReason::OutputLimit
        } else {
            reason
        };
        let exit_code = exit_code(&reason);
        if confirmed_setup_failure {
            // The helper reported failure before entering payload code, and
            // the group is gone. Its prepared scratch can be discarded.
            plan.active = false;
        }
        if started_at.is_some() && !plan.descendants_possible {
            // The policy denies process-fork, so no descendant can escape the
            // process group; the empty group is authoritative and the scratch
            // is safe to discard.
            plan.active = false;
        }
        let mut outcome = TaskOutcome {
            pid: started_at.map(|_| pid),
            reason,
            exit_code,
            stdout: out.take_local(),
            stderr: err.take_local(),
            elapsed: started_at.unwrap_or(start).elapsed(),
            queue_duration,
            // The backend guarantees process-group cleanup. Scratch stays
            // pinned on disk when descendants may have left the group.
            cleanup_completed: started_at.is_some() || confirmed_setup_failure,
            details: json!({
                "enforcement_installed": started_at.is_some(),
                "process_group_reaped": true,
                "descendant_cleanup": if started_at.is_none() {
                    "no_payload"
                } else if plan.descendants_possible {
                    "unconfirmed"
                } else {
                    "not_applicable_no_fork"
                },
                "scratch_retained": plan.active,
                "payload_exit_code": exit_code,
            }),
        };
        if let Some(status) = job_cleanup {
            outcome.details["pty_job_cleanup"] = json!(status);
        }
        Ok(outcome)
    }
}

fn unstarted(reason: TerminationReason, queue_duration: Duration) -> TaskOutcome {
    TaskOutcome {
        pid: None,
        exit_code: exit_code(&reason),
        reason,
        stdout: Vec::new(),
        stderr: Vec::new(),
        elapsed: Duration::ZERO,
        queue_duration,
        cleanup_completed: true,
        details: json!({"enforcement_installed": false}),
    }
}

fn exit_code(reason: &TerminationReason) -> i32 {
    match reason {
        TerminationReason::Exited { code } => *code,
        TerminationReason::Signaled { signal } => 128 + signal,
        TerminationReason::Timeout => 124,
        TerminationReason::Killed | TerminationReason::Revoked => 128 + libc::SIGKILL,
        TerminationReason::SetupFailed {
            stage: Stage::Exec,
            errno: libc::ENOENT,
        } => 127,
        TerminationReason::SetupFailed {
            stage: Stage::Exec,
            errno: libc::EPERM | libc::EACCES,
        } => 126,
        _ => 125,
    }
}

fn stop_reason(stop: TaskStop) -> TerminationReason {
    match stop {
        TaskStop::Killed => TerminationReason::Killed,
        TaskStop::Revoked => TerminationReason::Revoked,
    }
}

pub(super) struct ChildGuard<'a> {
    pub(super) child: Child,
    pub(super) reaped: bool,
    pub(super) pty: Option<&'a Pty>,
    pub(super) cleanup_jobs: bool,
}
impl ChildGuard<'_> {
    fn stop(&self, forced: bool) -> io::Result<Option<&'static str>> {
        // WNOWAIT keeps the session leader's ID pinned until our sole wait.
        let pid = self.child.id();
        if forced {
            if let Some(pty) = self.pty {
                let _ = pty.signal_foreground(libc::SIGKILL);
            }
        }
        if self.pty.is_some() {
            exited(pid)?;
        }
        // Only the unreaped leader pins this fixed group. Other groups in
        // the session may survive, so descendant cleanup stays unconfirmed.
        unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
        Ok(self.cleanup_jobs.then(|| super::session::stop_jobs(pid)))
    }
}
impl Drop for ChildGuard<'_> {
    fn drop(&mut self) {
        if !self.reaped && self.stop(true).is_ok() {
            let _ = self.child.wait();
        }
    }
}

pub(super) fn exited(pid: u32) -> io::Result<bool> {
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::waitid(
                libc::P_PID,
                pid,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        } == 0
        {
            return Ok(info.si_pid != 0);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}
/// Fresh helper: close inherited FDs, apply Seatbelt, then confirm target exec.
pub fn exec_helper(argv: &[std::ffi::OsString]) -> ! {
    if unsafe { libc::fcntl(3, libc::F_GETFD) } < 0 {
        std::process::exit(125);
    }
    let mut notify = unsafe { File::from_raw_fd(3) };
    close_inherited_fds(3).unwrap_or_else(|_| std::process::exit(125));
    let setup = (|| {
        use std::os::unix::ffi::OsStrExt;
        if argv.len() < 3 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let profile = std::ffi::CString::new(argv[0].as_bytes())
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        super::seatbelt::apply(&profile)?;
        if unsafe { libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    setup.unwrap_or_else(|error| helper_failed(&mut notify, error, false));
    if notify.write_all(b"R").is_err() {
        std::process::exit(125);
    }
    // Payload-controlled loader/runtime variables only reach the confined target.
    let error = Command::new(&argv[1])
        .arg0(&argv[2])
        .args(&argv[3..])
        .env_clear()
        .envs(std::env::vars_os().filter_map(|(key, value)| {
            use std::os::unix::ffi::{OsStrExt, OsStringExt};
            let name = key
                .as_bytes()
                .strip_prefix(super::seatbelt::TARGET_ENV_PREFIX.as_bytes())?;
            Some((std::ffi::OsString::from_vec(name.to_vec()), value))
        }))
        .exec();
    helper_failed(&mut notify, error, true)
}

fn helper_failed(notify: &mut File, error: io::Error, ready: bool) -> ! {
    eprintln!("hypershell helper: {error}");
    let mut frame = *b"RE\0\0\0\0";
    frame[2..].copy_from_slice(&error.raw_os_error().unwrap_or(libc::EPERM).to_ne_bytes());
    let _ = notify.write_all(&frame[usize::from(ready)..]);
    std::process::exit(126)
}

pub(super) fn close_inherited_fds(keep_through: i32) -> io::Result<()> {
    // std::Command closes its own pipes, but does not close caller-inherited FDs.
    // Enumerate first so closing cannot invalidate the directory iterator.
    let inherited = std::fs::read_dir("/dev/fd").and_then(|entries| {
        entries
            .map(|entry| entry.map(|e| e.file_name().to_string_lossy().parse::<i32>().ok()))
            .collect::<io::Result<Vec<_>>>()
    });
    let inherited = inherited?;
    for fd in inherited
        .into_iter()
        .flatten()
        .filter(|fd| *fd > keep_through)
    {
        unsafe {
            libc::close(fd);
        }
    }
    Ok(())
}
