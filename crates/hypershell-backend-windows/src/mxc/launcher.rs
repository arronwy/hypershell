use super::{console, spawn, standby::Slot, LaunchRequest};
use crate::{
    job::Job,
    process::exit_status,
    terminal::{ConsoleInput, Terminal},
};
use hypershell_core::execution::ResolvedResourceLimits;
use mxc_sdk::v1::WaitResult;
use std::{
    io::{self, Read, Write},
    os::windows::{
        io::{AsHandle, OwnedHandle},
        process::CommandExt,
    },
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use windows_sys::Win32::System::{
    JobObjects::IsProcessInJob,
    Threading::{GetCurrentProcess, CREATE_NO_WINDOW, DETACHED_PROCESS},
};

// Keep temporary inheritable console handles out of host commands without a handle list.
pub(crate) static START_LOCK: Mutex<()> = Mutex::new(());
const REQUEST_MAX: usize = 8 * 1024 * 1024;
// The initial word is the workload PID. Zero introduces a bounded diagnostic.
pub(super) const LAUNCH_ERROR_PID: u32 = 0;
pub(super) const LAUNCH_ERROR_MAX: usize = 4096;

pub(super) fn write_launch_error(mut output: impl Write, error: io::Error) -> io::Result<()> {
    let message = error.to_string();
    let bytes = message.as_bytes();
    output.write_all(&LAUNCH_ERROR_PID.to_le_bytes())?;
    output.write_all(&bytes[..bytes.len().min(LAUNCH_ERROR_MAX)])
}

// Validate the exact bytes that will be sent, before acquiring launch resources.
pub(crate) fn encode_request(request: &LaunchRequest) -> io::Result<Vec<u8>> {
    let payload = serde_json::to_vec(request)?;
    check_size(payload.len())?;
    Ok(payload)
}

fn check_size(len: usize) -> io::Result<()> {
    if len >= REQUEST_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("MXC launch request is too large (must be less than {REQUEST_MAX} bytes)"),
        ));
    }
    Ok(())
}

pub(crate) struct Started {
    pub process: OwnedHandle,
    pub stdout: Box<dyn Read + Send>,
    pub stderr: Option<Box<dyn Read + Send>>,
    pub status: Option<io::PipeReader>,
    pub terminal: Option<(Arc<Terminal>, ConsoleInput)>,
}

pub(crate) fn try_exit(process: &OwnedHandle) -> io::Result<Option<i32>> {
    exit_status(process.as_handle(), Duration::ZERO).map(|status| status.map(|code| code as i32))
}

#[derive(Debug)]
struct Idle {
    limits: ResolvedResourceLimits,
    job: Job,
    child: Child,
}

impl Idle {
    fn retire(self) {
        // Closing the Job also enforces kill-on-close if termination fails.
        let _ = self.job.terminate_and_confirm(Duration::from_secs(1));
        drop(self.job);
        let _ = exit_status(self.child.as_handle(), Duration::from_secs(1));
    }

    fn bind(mut self, limits: ResolvedResourceLimits, job: &mut Job) -> Option<Child> {
        if self.limits != limits || !matches!(self.child.try_wait(), Ok(None)) {
            self.retire();
            return None;
        }
        *job = self.job;
        Some(self.child)
    }
}

#[derive(Debug, Default)]
pub(crate) struct Standby(Mutex<Slot<Idle>>);

impl Standby {
    fn take_and_refill(&self, limits: ResolvedResourceLimits, job: &mut Job) -> Option<Child> {
        // A host may enroll serve after startup. Even an unlimited immediate
        // Job can have a constrained ancestor. Never spend its quota on a spare.
        let mut enrolled = 0;
        // SAFETY: a null Job queries any membership for the current process.
        let known =
            unsafe { IsProcessInJob(GetCurrentProcess(), std::ptr::null_mut(), &mut enrolled) };
        if known == 0 || enrolled != 0 {
            let pending = std::mem::take(&mut *self.0.lock().ok()?);
            Self::retire_pending(pending);
            return None;
        }
        let ready = self.0.lock().ok()?.checkout(|tx| {
            let _ = thread::Builder::new()
                .name("mxc-standby".into())
                .spawn(move || {
                    let Ok(job) = Job::with_limits(limits, 1) else {
                        return;
                    };
                    // The idle helper only uses pipes. The SDK still creates
                    // the workload with its own hidden console.
                    let Ok(child) = spawn_helper(&job, DETACHED_PROCESS) else {
                        return;
                    };
                    if let Err(unsent) = tx.send(Idle { limits, job, child }) {
                        unsent.0.retire();
                    }
                });
        });
        ready?.bind(limits, job)
    }

    fn retire_pending(slot: Slot<Idle>) {
        if let Slot::Pending(rx) = slot {
            // A late refill retires its own helper when send fails.
            if let Ok(idle) = rx.recv_timeout(Duration::from_millis(100)) {
                idle.retire();
            }
        }
    }
}

impl Drop for Standby {
    fn drop(&mut self) {
        Self::retire_pending(std::mem::take(
            self.0.get_mut().unwrap_or_else(|e| e.into_inner()),
        ));
    }
}

fn spawn_helper(job: &Job, flags: u32) -> io::Result<Child> {
    let _start = START_LOCK.lock().unwrap();
    let mut helper = Command::new(std::env::current_exe()?)
        .arg("--__hypershell-mxc")
        .creation_flags(flags)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Err(error) = job.assign(&helper) {
        let _ = helper.kill();
        let _ = helper.wait();
        return Err(error);
    }
    Ok(helper)
}

pub(crate) fn start(
    job: &mut Job,
    standby: Option<(Arc<Standby>, ResolvedResourceLimits)>,
    payload: Vec<u8>,
    stdin: &Option<Vec<u8>>,
    interactive: bool,
) -> io::Result<Started> {
    check_size(payload.len())?;
    if interactive {
        let _start = START_LOCK.lock().unwrap();
        return console::start_mxc(job, payload);
    }
    let mut helper = match standby.and_then(|(pool, limits)| pool.take_and_refill(limits, job)) {
        Some(helper) => helper,
        None => spawn_helper(job, CREATE_NO_WINDOW)?,
    };
    // The helper waits for the framed request, task input and EOF before launch.
    let mut input = helper.stdin.take().expect("launcher stdin is piped");
    let stdin = stdin.clone();
    let stdout = Box::new(helper.stdout.take().expect("launcher stdout is piped"));
    let stderr = Box::new(helper.stderr.take().expect("launcher stderr is piped"));
    thread::spawn(move || {
        let result = input
            .write_all(&(payload.len() as u32).to_le_bytes())
            .and_then(|()| input.write_all(&payload));
        if let (Ok(()), Some(stdin)) = (result, stdin) {
            let _ = input.write_all(&stdin);
        }
    });
    Ok(Started {
        process: helper.into(),
        stdout,
        stderr: Some(stderr),
        status: None,
        terminal: None,
    })
}

// The helper's stdout can buffer partial lines. Forward each read before
// blocking for more input so callers can react to prompts without a newline.
fn relay(mut input: impl Read, mut output: impl Write, buffer: &mut [u8]) -> io::Result<()> {
    loop {
        let n = match input.read(buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        output.write_all(&buffer[..n])?;
        output.flush()?;
    }
}

fn spawn_relay(
    receiver: std::sync::mpsc::Receiver<impl Read + Send + 'static>,
    output: impl Write + Send + 'static,
) -> io::Result<thread::JoinHandle<io::Result<()>>> {
    let mut buffer = vec![0; 8192];
    thread::Builder::new().spawn(move || {
        let input = receiver.recv().map_err(io::Error::other)?;
        relay(input, output, &mut buffer)
    })
}

pub fn run_helper() -> io::Result<()> {
    match std::env::args().nth(2).as_deref() {
        Some("proxy") => return super::peer::serve(),
        Some("terminal") => return console::run_mxc_helper(),
        _ => {}
    }
    let mut input = io::stdin().lock();
    let mut length = [0; 4];
    input.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length);
    if length as usize >= REQUEST_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MXC launch request is too large",
        ));
    }
    let mut data = vec![0; length as usize];
    input.read_exact(&mut data)?;
    let request: LaunchRequest = serde_json::from_slice(&data)?;
    if request.terminal {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MXC terminal requests require a console",
        ));
    }
    let mut payload = Vec::new();
    // Python jobs prepend a length and serialized task to the caller's
    // stdin. This internal bound covers the combined launcher payload.
    const INPUT_MAX: u64 = 10 * 1024 * 1024;
    input.take(INPUT_MAX + 1).read_to_end(&mut payload)?;
    if payload.len() as u64 > INPUT_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MXC stdin is too large",
        ));
    }
    // Reserve relay threads and initialize stdio before workload commits
    // can exhaust the shared Job Object memory budget.
    let (out_tx, out_rx) = std::sync::mpsc::sync_channel(1);
    let (err_tx, err_rx) = std::sync::mpsc::sync_channel(1);
    let (in_tx, in_rx) = std::sync::mpsc::sync_channel(1);
    let out_thread = spawn_relay(out_rx, io::stdout())?;
    let err_thread = spawn_relay(err_rx, io::stderr())?;
    fn write_input(mut pipe: impl Write, data: &[u8]) {
        let _ = pipe.write_all(data);
    }
    thread::Builder::new().spawn(move || {
        if let Ok(pipe) = in_rx.recv() {
            write_input(pipe, &payload)
        }
    })?;
    let mut child = match spawn(&request) {
        Ok(child) => child,
        Err(error) => {
            let mut output = io::stdout().lock();
            write_launch_error(&mut output, error)?;
            return output.flush();
        }
    };
    let stdout = child
        .take_stdout()
        .ok_or_else(|| io::Error::other("missing workload stdout"))?;
    let stderr = child
        .take_stderr()
        .ok_or_else(|| io::Error::other("missing workload stderr"))?;
    {
        let mut output = io::stdout().lock();
        output.write_all(&child.id().to_le_bytes())?;
        output.flush()?;
    }
    out_tx
        .send(stdout)
        .map_err(|_| io::Error::other("stdout relay closed"))?;
    err_tx
        .send(stderr)
        .map_err(|_| io::Error::other("stderr relay closed"))?;
    if let Some(pipe) = child.take_stdin() {
        let _ = in_tx.send(pipe);
    }
    drop(in_tx);
    let outcome = child.wait()?;
    drop(child);
    for stream in [out_thread, err_thread] {
        stream
            .join()
            .map_err(|_| io::Error::other("MXC output relay panicked"))??;
    }
    match outcome {
        WaitResult::Exited(code) => std::process::exit(code),
        WaitResult::TimedOut => std::process::exit(124),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idle() -> Idle {
        let limits = crate::job::resolve_limits(Default::default()).unwrap();
        let job = Job::with_limits(limits, 1).unwrap();
        let child = Command::new(std::env::var_os("ComSpec").unwrap())
            .args(["/d", "/q"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        job.assign(&child).unwrap();
        Idle { limits, job, child }
    }

    #[test]
    fn matching_helper_replaces_the_prepared_job() {
        let idle = idle();
        let limits = idle.limits;
        let mut job = Job::new().unwrap();
        let child = idle.bind(limits, &mut job).unwrap();
        assert_eq!(job.active_processes().unwrap(), 1);
        Idle { limits, job, child }.retire();
    }

    #[test]
    fn changed_budget_reaps_unused_helper_and_preserves_prepared_job() {
        let idle = idle();
        let process = idle.child.as_handle().try_clone_to_owned().unwrap();
        let mut limits = idle.limits;
        limits.max_processes = 1;
        let mut job = Job::with_limits(limits, 1).unwrap();
        assert!(idle.bind(limits, &mut job).is_none());
        assert_eq!(job.active_processes().unwrap(), 0);
        assert!(try_exit(&process).unwrap().is_some());
    }

    #[test]
    fn shutdown_reaps_ready_helper_and_stops_waiting_for_busy_refill() {
        let idle = idle();
        let process = idle.child.as_handle().try_clone_to_owned().unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        tx.send(idle).unwrap();
        drop(Standby(Mutex::new(Slot::Pending(rx))));
        assert!(try_exit(&process).unwrap().is_some());

        let (tx, rx) = std::sync::mpsc::sync_channel(0);
        drop(Standby(Mutex::new(Slot::Pending(rx))));
        let late = tx.send(self::idle()).unwrap_err().0;
        late.retire();
    }

    #[test]
    fn relay_flushes_each_binary_chunk_without_waiting_for_a_newline() {
        #[derive(Default)]
        struct Sink {
            bytes: Vec<u8>,
            flushed: Vec<usize>,
        }

        impl Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.bytes.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                self.flushed.push(self.bytes.len());
                Ok(())
            }
        }

        let mut sink = Sink::default();
        let input = b"first".as_slice().chain(b"\x00\xff".as_slice());
        relay(input, &mut sink, &mut [0; 8192]).unwrap();
        assert_eq!(sink.bytes, b"first\x00\xff");
        assert_eq!(sink.flushed, [5, 7]);
    }

    #[test]
    fn preparation_limits_the_encoded_request_including_json_escapes() {
        let mut request = LaunchRequest {
            terminal: false,
            ingress: true,
            network: crate::mxc::network_plan::LaunchNetwork::Proxy {
                url: "http://127.0.0.1:54321".into(),
                peer: "test".into(),
            },
            argv: vec!["test".into()],
            cwd: r"C:\work".into(),
            environment: Vec::new(),
            read_only: Vec::new(),
            read_write: Vec::new(),
            deny: vec![r"C:\work\test".into()],
        };
        let encoded = encode_request(&request).unwrap();
        let decoded: LaunchRequest = serde_json::from_slice(&encoded).unwrap();
        assert!(decoded.ingress);
        assert_eq!(decoded.network, request.network);
        let overhead = encoded.len();
        request.deny[0].push_str(&"x".repeat(REQUEST_MAX - 1 - overhead));
        assert_eq!(encode_request(&request).unwrap().len(), REQUEST_MAX - 1);
        request.deny[0].push('x');
        let error = encode_request(&request).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error
            .to_string()
            .contains("MXC launch request is too large"));
    }
}
