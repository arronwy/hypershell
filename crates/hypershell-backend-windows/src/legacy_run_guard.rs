//! Controller-owned lifetime for an already-authorized Legacy workload.
//! This is an internal boundary. It does not accept task-supplied installer
//! identities, expose a broker endpoint, or make a backend advertise readiness.
use crate::{
    job::Job,
    legacy_acl::{AppliedAcl, PlannedAcl},
    legacy_identity,
    legacy_journal::FenceRecord,
    legacy_journal_dir::TrustedJournalDir,
    legacy_launch::{self, Launch, StartedProcess, StdioPipes},
    legacy_network::RetainedFenceKeys,
    legacy_registration::RegisteredIntent,
    legacy_run_record::{RunRecord, TrustedRunJournal},
    legacy_token::{self, LegacyWritePolicy},
};
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read, Write},
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle},
    ptr::null_mut,
    thread,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{ERROR_BROKEN_PIPE, ERROR_NO_DATA},
    System::Pipes::PeekNamedPipe,
};

pub(crate) struct LegacyRunGuard<'a> {
    job: Job,
    journal: TrustedRunJournal<'a>,
    record: RunRecord,
    fence: RetainedFenceKeys,
    sid: [u8; 28],
    capability: [u32; 4],
    files: Option<AppliedAcl>,
    start_attempted: bool,
}

/// A registered run owns the exact immutable request and held path chain.
/// Field order ensures guard cleanup is attempted before the pins are released.
pub(crate) struct RegisteredLegacyRun<'a> {
    guard: LegacyRunGuard<'a>,
    registration: RegisteredIntent,
}

/// Limits come from the broker's effective policy, never from the raw run
/// intent. Caps here also bound untrusted output before the transport sees it.
pub(crate) struct CaptureLimits {
    pub wall: Duration,
    pub stdout: usize,
    pub stderr: usize,
    pub combined: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CapturedExit {
    Exited(u32),
    Cancelled,
    Timeout,
    OutputLimit,
}

pub(crate) struct CapturedRun {
    pub pid: u32,
    pub status: CapturedExit,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

fn peer_closed(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA)
    )
}

/// The broker is the only reader of each host end. Limit each pump so a busy
/// stdout producer cannot starve stderr or prevent stop/disconnect checks.
fn collect_ready(
    reader: &mut File,
    output: &mut Vec<u8>,
    stream_limit: usize,
    combined_remaining: &mut usize,
) -> io::Result<bool> {
    let mut available = 0;
    // SAFETY: a live NT pipe and a valid pointer for the available byte count.
    if unsafe {
        PeekNamedPipe(
            reader.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut available,
            null_mut(),
        )
    } == 0
    {
        let error = io::Error::last_os_error();
        return if peer_closed(&error) {
            Ok(false)
        } else {
            Err(error)
        };
    }
    if available == 0 {
        return Ok(false);
    }
    let mut buffer = [0; 8192];
    let next = (available as usize).min(buffer.len());
    let read = reader.read(&mut buffer[..next])?;
    let keep = read
        .min(stream_limit.saturating_sub(output.len()))
        .min(*combined_remaining);
    output.extend_from_slice(&buffer[..keep]);
    *combined_remaining -= keep;
    Ok(keep < read)
}

impl<'a> RegisteredLegacyRun<'a> {
    pub(crate) fn new(guard: LegacyRunGuard<'a>, registration: RegisteredIntent) -> Self {
        Self {
            guard,
            registration,
        }
    }

    pub(crate) fn start(
        &mut self,
        base: BorrowedHandle<'_>,
        environment: &[(OsString, OsString)],
        private_desktop: &OsStr,
        pipes: StdioPipes<'_>,
    ) -> io::Result<StartedProcess> {
        self.guard.start(
            base,
            self.registration.launch(environment, private_desktop),
            pipes,
        )
    }

    /// Run the exact registered workload and return output only after the
    /// same Job is reaped and its network/ACL lease finishes. The callback
    /// is a trusted nonblocking check for service stop or client cancellation.
    pub(crate) fn capture(
        mut self,
        base: BorrowedHandle<'_>,
        environment: &[(OsString, OsString)],
        private_desktop: &OsStr,
        input: Vec<u8>,
        limits: CaptureLimits,
        on_start: impl FnOnce(u32) -> io::Result<()>,
        mut cancelled: impl FnMut() -> bool,
    ) -> io::Result<CapturedRun> {
        const CLEANUP: Duration = Duration::from_secs(5);
        const MAX_INPUT: usize = 1024 * 1024;
        const MAX_BUFFER: usize = 8 * 1024 * 1024;
        let launched = (|| {
            if input.len() > MAX_INPUT
                || limits.combined > MAX_BUFFER
                || limits.wall.is_zero()
                || limits.wall > Duration::from_secs(600)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid Legacy job limits",
                ));
            }
            if cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Legacy job cancelled before launch",
                ));
            }
            let pipes = legacy_launch::WorkloadPipes::new()?;
            let start = Instant::now();
            let child = self.start(base, environment, private_desktop, pipes.workload())?;
            Ok((child, pipes.into_host(), start))
        })();
        let (
            child,
            legacy_launch::HostStdio {
                mut stdin,
                mut stdout,
                mut stderr,
            },
            start,
        ) = match launched {
            Ok(value) => value,
            Err(error) => {
                self.finish(CLEANUP)?;
                return Err(error);
            }
        };
        if let Err(error) = on_start(child.id()) {
            self.finish(CLEANUP)?;
            return Err(error);
        }
        let writer = thread::Builder::new()
            .name("legacy-stdin".into())
            .spawn(move || match stdin.write_all(&input) {
                Err(error) if peer_closed(&error) => Ok(()),
                result => result,
            });
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut remaining = limits.combined;
        let capture: io::Result<CapturedExit> = (|| {
            writer
                .as_ref()
                .map_err(|error| io::Error::new(error.kind(), error.to_string()))?;
            loop {
                if cancelled() {
                    return Ok(CapturedExit::Cancelled);
                }
                if start.elapsed() >= limits.wall {
                    return Ok(CapturedExit::Timeout);
                }
                if collect_ready(&mut stdout, &mut out, limits.stdout, &mut remaining)?
                    | collect_ready(&mut stderr, &mut err, limits.stderr, &mut remaining)?
                {
                    return Ok(CapturedExit::OutputLimit);
                }
                if let Some(code) = child.wait(Duration::ZERO)? {
                    // Reap descendants immediately; an inherited writer can
                    // otherwise keep the pipe alive indefinitely.
                    return Ok(CapturedExit::Exited(code));
                }
                thread::sleep(Duration::from_millis(4));
            }
        })();
        self.finish(CLEANUP)?;
        let mut status = capture?;
        if matches!(status, CapturedExit::Exited(_)) {
            // After confirmed reap there are no more producers. Drain only
            // the residual buffered bytes without a blocking read.
            loop {
                let lengths = (out.len(), err.len());
                if collect_ready(&mut stdout, &mut out, limits.stdout, &mut remaining)?
                    | collect_ready(&mut stderr, &mut err, limits.stderr, &mut remaining)?
                {
                    status = CapturedExit::OutputLimit;
                    break;
                }
                if lengths == (out.len(), err.len()) {
                    break;
                }
            }
        }
        if let Ok(writer) = writer {
            // Normally reaping closes every reader and the writer exits.
            // Never hold a privileged service indefinitely on an I/O thread.
            let start = Instant::now();
            while !writer.is_finished() && start.elapsed() < Duration::from_millis(250) {
                thread::sleep(Duration::from_millis(2));
            }
            if !writer.is_finished() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Legacy stdin did not close after reap",
                ));
            }
            writer
                .join()
                .map_err(|_| io::Error::other("Legacy stdin worker failed"))??;
        }
        Ok(CapturedRun {
            pid: child.id(),
            status,
            stdout: out,
            stderr: err,
        })
    }

    pub(crate) fn finish(self, budget: Duration) -> io::Result<()> {
        let Self {
            guard,
            registration,
        } = self;
        let result = guard.finish(budget);
        drop(registration);
        result
    }
}

impl<'a> LegacyRunGuard<'a> {
    /// The installed controller prepares a read-only, handle-pinned plan.
    /// Flush the full recovery record, install the fence, then change ACLs.
    /// Any incomplete arm never yields a runnable guard.
    pub(crate) fn arm(
        directory: &'a TrustedJournalDir,
        account: &str,
        expected_sid: &str,
        capability: [u32; 4],
        plan_for: impl FnOnce(&[u8; 28], [u32; 4]) -> io::Result<PlannedAcl>,
    ) -> io::Result<Self> {
        if capability == [0; 4] {
            return Err(io::Error::other("empty Legacy task capability"));
        }
        let sid = legacy_identity::verify_local_account(account, expected_sid)?;
        let plan = plan_for(&sid, capability)?;
        if !plan.matches_task(&sid, capability) {
            return Err(io::Error::other(
                "file authorization does not match this Legacy account and task",
            ));
        }
        plan.verify_recovery_volume(directory)?;
        let job = Job::new()?;
        let fence = RetainedFenceKeys::new()?;
        let keys = fence.journal_words();
        let journal = TrustedRunJournal::new(directory);
        let record = RunRecord {
            fence: FenceRecord {
                lease_id: keys[0],
                account: account.to_owned(),
                sid: expected_sid.to_owned(),
                keys,
            },
            files: plan.recovery_entries(),
        };
        let mut journal_written = false;
        let applied = plan.apply_after(|entries| {
            if entries != record.files {
                return Err(io::Error::other(
                    "Legacy ACL plan changed before journaling",
                ));
            }
            journal.write_before_install(&record)?;
            journal_written = true;
            fence.install(expected_sid)
        });
        let files = match applied {
            Ok(files) => files,
            Err(error) if journal_written => {
                // No worker has ever joined this fresh Job. Only retire the
                // exact lease after independently rechecking the persisted
                // DACL state via the existing recovery path. Ambiguity keeps
                // the journal and fence in place.
                let recovered = job
                    .terminate_and_confirm(Duration::from_secs(5))
                    .and_then(|()| journal.restore_files_after_reap(&record))
                    .and_then(|()| fence.retire_after_reap())
                    .and_then(|()| journal.remove_after_cleanup(&record));
                if let Err(recovery) = recovered {
                    return Err(io::Error::other(format!(
                        "{error}; Legacy cleanup remains pending: {recovery}"
                    )));
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        Ok(Self {
            job,
            journal,
            record,
            fence,
            sid,
            capability,
            files: Some(files),
            start_attempted: false,
        })
    }

    /// A trusted caller supplies a base token for the installed account.
    /// The task capability is the one fixed at authorization time.
    /// The Job, retained network blocks, and ACL transaction are inseparable.
    pub(crate) fn start(
        &mut self,
        base: BorrowedHandle<'_>,
        launch: Launch<'_>,
        pipes: StdioPipes<'_>,
    ) -> io::Result<StartedProcess> {
        if std::mem::replace(&mut self.start_attempted, true) {
            return Err(io::Error::other(
                "a Legacy lease permits only one workload launch",
            ));
        }
        let token = legacy_token::create_task_token(
            base,
            &self.sid,
            self.capability,
            LegacyWritePolicy::CodexCompatible,
        )?;
        legacy_launch::start(token.as_handle(), self.job.as_handle(), launch, pipes)
    }

    /// The sole normal cleanup path is gated on the same Job that was given
    /// to CreateProcessAsUserW. A consumer cannot pass an unrelated empty Job.
    pub(crate) fn finish(mut self, budget: Duration) -> io::Result<()> {
        self.reap_and_restore(budget)?;
        self.fence.retire_after_reap()?;
        self.journal.remove_after_cleanup(&self.record)
    }

    fn reap_and_restore(&mut self, budget: Duration) -> io::Result<()> {
        self.job.terminate_and_confirm(budget)?;
        if let Some(files) = self.files.take() {
            files.release_for_journal_recovery();
        }
        self.journal.restore_files_after_reap(&self.record)
    }
}

impl Drop for LegacyRunGuard<'_> {
    fn drop(&mut self) {
        if self.files.is_some() {
            // On an interrupted controller, try to reap and restore the ACL
            // while leaving network protection and the durable record in place.
            let _ = self.reap_and_restore(Duration::from_secs(5));
            if let Some(files) = self.files.take() {
                // Unconfirmed reap: never apply the in-memory Drop rollback.
                // Closing our Job next still requests kernel termination.
                files.release_for_journal_recovery();
            }
        }
    }
}
