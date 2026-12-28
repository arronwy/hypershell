//! Bounded request transport for the local Legacy controller. The transport
//! authenticates the message writer; only the controller can authorize a run.
use super::{
    access::SecurityDescriptor,
    identity,
    protocol::{self, invalid, refused},
};
use std::{
    io,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr::null_mut,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        LocalFree, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING,
        ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE,
    },
    Security::{
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        IsWellKnownSid, RevertToSelf, WinLocalSystemSid, OWNER_SECURITY_INFORMATION, TOKEN_QUERY,
    },
    Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    },
    System::{
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeServerProcessId,
            ImpersonateNamedPipeClient, PeekNamedPipe, PIPE_NOWAIT, PIPE_READMODE_MESSAGE,
            PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
        },
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

const PIPE: &str = r"\\.\pipe\HyperShell.Legacy.Auth.v2";
const STATUS: &[u8; 8] = b"HSLSTA2\0";
const INPUT_ACK: &[u8; 8] = b"HSLACK1\0";
pub(super) const INPUT_WINDOW: usize = 32;
const CANCEL: &[u8; 8] = b"HSLCAN2\0";

fn validate_cancel(frame: &[u8]) -> io::Result<bool> {
    if frame != CANCEL {
        return Err(invalid("invalid Legacy cancellation frame"));
    }
    Ok(true)
}
const INFRA_PROBE: &[u8; 8] = b"HSLPRV2\0";
const INFRA_READY: &[u8; 8] = b"HSLRDV2\0";
const RUN_UNAVAILABLE: &[u8; 8] = b"HSLNRU2\0";
const CALLER_ACCESS: u32 = 0x120183; // add only FILE_WRITE_ATTRIBUTES for pipe mode
pub(super) const CHUNK: usize = 3072;
pub(super) const POLL: Duration = Duration::from_millis(15);
const PIPE_QUOTA: u32 = 64 * 1024;
pub(crate) const SERVICE_INSTANCES: u32 = 8;
pub(crate) const HELLO: &[u8; 8] = b"HSLHEL2\0";

pub(crate) struct LocalPipe(OwnedHandle);
pub(crate) struct AuthenticatedPeer(OwnedHandle);

pub(crate) enum Request {
    Status,
    InfrastructureProbe,
    Run(Box<protocol::RunV2>),
}

fn decode_request(message: &[u8]) -> io::Result<Request> {
    if message == INFRA_PROBE {
        return Ok(Request::InfrastructureProbe);
    }
    if message == HELLO {
        Ok(Request::Status)
    } else {
        protocol::decode_run(message)
            .map(Box::new)
            .map(Request::Run)
    }
}

impl AuthenticatedPeer {
    pub(crate) fn token(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl LocalPipe {
    pub(crate) fn listen(caller: &str) -> io::Result<Self> {
        Self::open(PIPE, caller, "O:SY", true, SERVICE_INSTANCES)
    }

    pub(crate) fn listen_worker(caller: &str) -> io::Result<Self> {
        Self::open(PIPE, caller, "O:SY", false, SERVICE_INSTANCES)
    }

    fn open(
        name: &str,
        caller: &str,
        owner: &str,
        first: bool,
        instances: u32,
    ) -> io::Result<Self> {
        identity::pinned_sid(caller)?;
        // Specific READ/WRITE_DATA, READ_ATTRIBUTES, READ_CONTROL, and SYNCHRONIZE.
        // Generic write would grant FILE_CREATE_PIPE_INSTANCE; no owner or ACL
        // modification right is granted to the caller.
        let descriptor = SecurityDescriptor::from_sddl(&format!(
            "{owner}D:P(A;;GA;;;SY)(A;;0x{CALLER_ACCESS:x};;;{caller})S:(ML;;NW;;;ME)"
        ))?;
        let attributes = descriptor.noninheritable_attributes();
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: descriptor and fixed name are live until the API copies them.
        let pipe = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX
                    | if first {
                        FILE_FLAG_FIRST_PIPE_INSTANCE
                    } else {
                        0
                    },
                PIPE_TYPE_MESSAGE
                    | PIPE_READMODE_MESSAGE
                    | PIPE_REJECT_REMOTE_CLIENTS
                    | PIPE_NOWAIT,
                instances,
                PIPE_QUOTA,
                PIPE_QUOTA,
                0,
                &attributes,
            )
        };
        if pipe == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful call returned an owned non-inheritable handle.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(pipe) }))
    }

    /// One bounded message per connection. Authenticate that exact message's
    /// writer and return a query-only handle after dropping impersonation.
    pub(crate) fn receive_request(
        &mut self,
        budget: Duration,
    ) -> io::Result<(AuthenticatedPeer, Request)> {
        let mut packet = vec![0; protocol::MAX_HEADER + 1];
        let n = self.read_message(budget, &mut packet)?;
        let request = decode_request(&packet[..n])?;
        Ok((self.last_writer()?, request))
    }

    #[cfg(test)]
    pub(crate) fn receive(&mut self, budget: Duration) -> io::Result<AuthenticatedPeer> {
        let (peer, request) = self.receive_request(budget)?;
        match request {
            Request::Status => Ok(peer),
            _ => Err(invalid("expected Legacy status request")),
        }
    }

    #[cfg(test)]
    pub(crate) fn receive_run(
        &mut self,
        budget: Duration,
    ) -> io::Result<(AuthenticatedPeer, protocol::RunV2)> {
        let (peer, request) = self.receive_request(budget)?;
        match request {
            Request::Run(intent) => Ok((peer, *intent)),
            _ => Err(invalid("expected Legacy run request")),
        }
    }

    fn read_message(&mut self, budget: Duration, message: &mut [u8]) -> io::Result<usize> {
        let start = Instant::now();
        let raw = self.0.as_raw_handle();
        loop {
            if !self.arm()? {
                pause(start, budget)?;
                continue;
            }
            match read_pipe(raw, message) {
                Err(error)
                    if matches!(
                        error.raw_os_error().map(|code| code as u32),
                        Some(ERROR_NO_DATA) | Some(ERROR_PIPE_LISTENING)
                    ) =>
                {
                    pause(start, budget)?;
                }
                result => return result,
            }
        }
    }

    pub(crate) fn reset(&mut self) -> io::Result<()> {
        let raw = self.0.as_raw_handle();
        // SAFETY: only the owning server instance, never the client handle.
        unsafe {
            DisconnectNamedPipe(raw);
        }
        // A disconnected nonblocking instance must be armed again before
        // another CreateFile can reach it.
        self.arm().map(|_| ())
    }

    pub(super) fn arm(&self) -> io::Result<bool> {
        // SAFETY: pipe is in nonblocking message mode; no overlapped storage.
        if unsafe { ConnectNamedPipe(self.0.as_raw_handle(), null_mut()) } != 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error().map(|code| code as u32) {
            Some(ERROR_PIPE_LISTENING) => Ok(false),
            Some(ERROR_PIPE_CONNECTED) => Ok(true),
            _ => Err(error),
        }
    }

    /// Hold the reply on the instance until the client reads and closes it.
    /// Do not block in FlushFileBuffers on a stalled or malicious local client.
    pub(crate) fn reply_status(&self, budget: Duration) -> io::Result<()> {
        self.reply(STATUS, budget)
    }

    pub(crate) fn reply_infrastructure(&self, ready: bool, budget: Duration) -> io::Result<()> {
        self.reply(if ready { INFRA_READY } else { RUN_UNAVAILABLE }, budget)
    }

    fn reply(&self, message: &[u8], budget: Duration) -> io::Result<()> {
        let raw = self.0.as_raw_handle();
        write_message(raw, message)?;
        let start = Instant::now();
        loop {
            if let Err(error) = peek_available(raw) {
                return if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                    Ok(())
                } else {
                    Err(error)
                };
            }
            pause(start, budget)?;
        }
    }

    pub(crate) fn trial_started(&self, pid: u32) -> io::Result<()> {
        let mut notice = *b"HSLPID1\0\0\0\0\0";
        notice[8..12].copy_from_slice(&pid.to_le_bytes());
        self.write_trial_frame(&notice, Instant::now(), Duration::from_secs(1))
    }

    pub(crate) fn trial_output(&self, stderr: bool, offset: u64, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > CHUNK {
            return Err(invalid("Legacy output chunk exceeds its limit"));
        }
        let mut notice = Vec::with_capacity(16 + bytes.len());
        notice.extend_from_slice(if stderr { b"HSLSTE1\0" } else { b"HSLSTO1\0" });
        notice.extend_from_slice(&offset.to_le_bytes());
        notice.extend_from_slice(bytes);
        self.write_trial_frame(&notice, Instant::now(), Duration::from_secs(5))
    }

    fn write_trial_frame(
        &self,
        message: &[u8],
        started: Instant,
        budget: Duration,
    ) -> io::Result<()> {
        let raw = self.0.as_raw_handle();
        write_wait(raw, &(message.len() as u32).to_le_bytes(), started, budget)?;
        for chunk in message.chunks(CHUNK) {
            write_wait(raw, chunk, started, budget)?;
        }
        Ok(())
    }

    pub(super) fn acknowledge_input(&self) -> io::Result<()> {
        self.write_trial_frame(INPUT_ACK, Instant::now(), Duration::from_secs(1))
    }

    pub(crate) fn terminal_input(
        &self,
        verify: impl Fn(&AuthenticatedPeer) -> io::Result<()>,
    ) -> io::Result<Option<Vec<u8>>> {
        let raw = self.0.as_raw_handle();
        if peek_available(raw)? == 0 {
            return Ok(None);
        }
        let mut frame = vec![0; crate::terminal::MAX_FRAME];
        let read = read_pipe(raw, &mut frame)?;
        frame.truncate(read);
        verify(&self.last_writer()?)?;
        if frame == CANCEL {
            return Err(io::ErrorKind::Interrupted.into());
        }
        crate::terminal::validate_input(&frame)?;
        Ok(Some(frame))
    }

    pub(crate) fn reply_trial(&self, message: &[u8], budget: Duration) -> io::Result<()> {
        let started = Instant::now();
        self.write_trial_frame(message, started, budget)?;
        loop {
            if !self.connected() {
                return Ok(());
            }
            pause(started, budget)?;
        }
    }

    pub(crate) fn connected(&self) -> bool {
        peek_available(self.0.as_raw_handle()).is_ok()
    }

    pub(crate) fn receive_bounded(
        &mut self,
        length: usize,
        limit: usize,
        label: &'static str,
        verify: impl Fn(&AuthenticatedPeer) -> io::Result<()>,
    ) -> io::Result<Vec<u8>> {
        if length > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Legacy {label} is too long"),
            ));
        }
        let start = Instant::now();
        let budget = Duration::from_secs(6);
        let mut input = Vec::with_capacity(length);
        let mut chunk = [0; CHUNK + 1];
        while input.len() < length {
            let remaining = budget.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("incomplete Legacy {label}"),
                ));
            }
            let count = self.read_message(remaining, &mut chunk)?;
            if count != (length - input.len()).min(CHUNK) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("malformed Legacy {label} chunk"),
                ));
            }
            verify(&self.last_writer()?)?;
            input.extend_from_slice(&chunk[..count]);
        }
        Ok(input)
    }

    pub(crate) fn poll_cancelled(&self) -> io::Result<bool> {
        let raw = self.0.as_raw_handle();
        let available = peek_available(raw)?;
        if available == 0 {
            return Ok(false);
        }

        // The only legal post-request message is one complete control frame.
        if available != CANCEL.len() {
            return Err(invalid("invalid Legacy control length"));
        }
        let mut frame = [0; CANCEL.len()];
        let read = read_pipe(raw, &mut frame)?;
        validate_cancel(&frame[..read])
    }

    fn last_writer(&self) -> io::Result<AuthenticatedPeer> {
        // SAFETY: server handle, after receiving exactly one whole message.
        if unsafe { ImpersonateNamedPipeClient(self.0.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut raw: HANDLE = null_mut();
        let ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw) };
        let error = (ok == 0).then(io::Error::last_os_error);
        // Never proceed to any action if Windows cannot drop impersonation.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
        if let Some(error) = error {
            return Err(error);
        }
        if raw.is_null() {
            return Err(io::Error::other("local pipe returned no peer token"));
        }
        Ok(AuthenticatedPeer(unsafe {
            OwnedHandle::from_raw_handle(raw)
        }))
    }

    #[cfg(test)]
    pub(crate) fn listen_for_test(caller: &str) -> io::Result<Self> {
        Self::open(&test_name(), caller, "O:SY", true, 1)
    }
}

/// Verify the security descriptor attached to this exact local kernel file
/// object. A standard account cannot assign LocalSystem as owner. This also
/// disambiguates pipe name squatting from re-use of a stale SCM process ID.
fn verify_system_owner(raw: HANDLE) -> io::Result<()> {
    let mut descriptor = null_mut();
    let mut owner = null_mut();
    // SAFETY: output pointers are live; owner is borrowed from the returned
    // security descriptor and used only until the descriptor is freed.
    let result = unsafe {
        let status = GetSecurityInfo(
            raw,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        );
        let trusted = status == ERROR_SUCCESS
            && !owner.is_null()
            && IsWellKnownSid(owner, WinLocalSystemSid) != 0;
        if !descriptor.is_null() {
            LocalFree(descriptor);
        }
        (status, trusted)
    };
    if result.0 != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result.0 as i32));
    }
    if result.1 {
        Ok(())
    } else {
        Err(refused("Legacy pipe is not owned by LocalSystem"))
    }
}

#[cfg(test)]
pub(crate) fn listen_as_fixture_owner(caller: &str) -> io::Result<LocalPipe> {
    LocalPipe::open(&test_name(), caller, "", true, 1)
}

/// Verify the kernel's server PID against SCM before sending even the fixed
/// non-sensitive greeting, then confirm again after the bounded response.
pub(crate) fn query_status(expected_pid: impl Fn() -> io::Result<u32>) -> io::Result<()> {
    query_status_at(PIPE, expected_pid)
}

#[cfg(test)]
pub(crate) fn query_fixture_status(expected_pid: impl Fn() -> io::Result<u32>) -> io::Result<()> {
    query_status_at(&test_name(), expected_pid)
}

fn query_status_at(name: &str, expected_pid: impl Fn() -> io::Result<u32>) -> io::Result<()> {
    let result = exchange_at(
        name,
        expected_pid,
        HELLO,
        STATUS.len(),
        Duration::from_secs(1),
    )?;
    if result != STATUS {
        return Err(invalid("unexpected Legacy status reply"));
    }
    Ok(())
}

/// Returns readiness only after the SCM peer has been authenticated.
pub(crate) fn query_infrastructure(expected_pid: impl Fn() -> io::Result<u32>) -> io::Result<bool> {
    let result = exchange_at(
        PIPE,
        expected_pid,
        INFRA_PROBE,
        INFRA_READY.len(),
        Duration::from_secs(2),
    )?;
    decode_infrastructure_reply(&result)
}

fn decode_infrastructure_reply(message: &[u8]) -> io::Result<bool> {
    if message == INFRA_READY {
        Ok(true)
    } else if message == RUN_UNAVAILABLE {
        Ok(false)
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Legacy infrastructure is not ready",
        ))
    }
}

pub(crate) const REPLY_GRACE: Duration = Duration::from_secs(23);

fn after_start(elapsed: Duration, wall: Option<Duration>) -> Duration {
    wall.map_or(Duration::MAX, |limit| elapsed + limit + REPLY_GRACE)
}

fn bounded_reply(budget: Duration, elapsed: Duration) -> Duration {
    budget.min(elapsed + REPLY_GRACE)
}

pub(crate) fn call_trial(
    expected_pid: impl Fn() -> io::Result<u32>,
    request: &protocol::RunV2,
    policy: &[u8],
    restrictions: &[u8],
    input: &[u8],
    limits: super::run_guard::CaptureLimits,
    terminal_input: Option<&std::sync::mpsc::Receiver<Vec<u8>>>,
    cancelled: impl Fn() -> bool,
    mut started: impl FnMut(u32),
    mut on_output: impl FnMut(bool, &[u8]) -> io::Result<()>,
) -> io::Result<(
    protocol::TrialResult,
    hypershell_core::execution::OutputUsage,
)> {
    use windows_sys::Win32::System::Pipes::SetNamedPipeHandleState;
    if policy.is_empty()
        || policy.len() > protocol::MAX_POLICY
        || restrictions.len() > protocol::MAX_RESTRICTIONS
        || input.len() > protocol::MAX_INPUT
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Legacy trial request, policy or stdin exceeds its limit",
        ));
    }
    let wire = protocol::encode(request)?;
    let max_reply = protocol::reply_capacity(request.output, limits.combined)?;
    let pid = expected_pid()?;
    let pipe = connect_wait(PIPE, Duration::from_secs(2))?;
    let raw = pipe.as_raw_handle();
    verify_peer(raw, pid, &expected_pid)?;
    // FILE_WRITE_ATTRIBUTES affects only this handle's wait mode; does not
    // grant creation of another pipe instance or access to the server handle.
    if unsafe { SetNamedPipeHandleState(raw, &PIPE_NOWAIT, null_mut(), null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let begin = Instant::now();
    let send_budget = Duration::from_secs(30);
    write_wait(raw, &wire, begin, send_budget)?;
    for payload in [policy, restrictions, input] {
        for chunk in payload.chunks(CHUNK) {
            if cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Legacy request cancelled before admission",
                ));
            }
            write_wait(raw, chunk, begin, send_budget)?;
        }
    }
    let receive_start = Instant::now();
    let mut cancel_budget = None;
    let mut pending = None;
    let sent = std::cell::Cell::new(0);
    let mut read = |data: &mut [u8], budget: Duration, live: bool| -> io::Result<()> {
        let mut offset = 0;
        while offset < data.len() {
            if cancel_budget.is_none() && cancelled() {
                let until = bounded_reply(budget, receive_start.elapsed());
                write_wait(raw, CANCEL, receive_start, until)?;
                cancel_budget = Some(until);
            }
            if live && cancel_budget.is_none() && sent.get() < INPUT_WINDOW {
                if let Some(receiver) = terminal_input {
                    if pending.is_none() {
                        pending = receiver.try_recv().ok();
                    }
                    if let Some(frame) = &pending {
                        match write_pipe(raw, frame) {
                            Ok(written) if written == frame.len() => {
                                sent.set(sent.get() + 1);
                                pending = None;
                            }
                            Ok(0) => {}
                            Ok(_) => {
                                return Err(io::Error::other(
                                    "partial Legacy terminal input message",
                                ))
                            }
                            Err(error) if error.raw_os_error() == Some(ERROR_NO_DATA as i32) => {}
                            Err(error) => return Err(error),
                        }
                    }
                }
            }
            let receive_budget = cancel_budget.unwrap_or(budget).min(budget);
            if receive_start.elapsed() >= receive_budget {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Legacy result timed out",
                ));
            }
            match read_pipe(raw, &mut data[offset..]) {
                Err(error) if error.raw_os_error() == Some(ERROR_NO_DATA as i32) => {
                    pause(receive_start, receive_budget)?;
                }
                Err(error) => return Err(error),
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "empty Legacy result read",
                    ));
                }
                Ok(count) => offset += count,
            }
        }
        Ok(())
    };
    let mut observed_pid = None;
    let mut usage = hypershell_core::execution::OutputUsage::default();
    let mut budget = super::broker::QUEUE_BUDGET + REPLY_GRACE;
    loop {
        let mut size = [0; 4];
        read(&mut size, budget, observed_pid.is_some())?;
        let bytes = u32::from_le_bytes(size) as usize;
        let frame_limit = max_reply.max(16 + CHUNK);
        if bytes == 0 || bytes > frame_limit {
            return Err(invalid("invalid Legacy result frame length"));
        }
        let mut content = vec![0; bytes];
        read(
            &mut content,
            bounded_reply(budget, receive_start.elapsed()),
            observed_pid.is_some(),
        )?;
        verify_peer(raw, pid, &expected_pid)?;
        if content.len() == 12 && content.starts_with(b"HSLPID1\0") {
            let child = u32::from_le_bytes(content[8..12].try_into().unwrap());
            if observed_pid.is_some() || child == 0 {
                return Err(invalid("invalid Legacy Job start notice"));
            }
            observed_pid = Some(child);
            // Only a verified start notice can lift the admission deadline.
            budget = after_start(receive_start.elapsed(), limits.wall);
            started(child);
        } else if content.as_slice() == INPUT_ACK {
            if sent.get() != INPUT_WINDOW {
                return Err(invalid("unexpected Legacy input acknowledgement"));
            }
            sent.set(0);
        } else if content.starts_with(b"HSLSTO1\0") || content.starts_with(b"HSLSTE1\0") {
            if observed_pid.is_none() || content.len() <= 16 {
                return Err(invalid("invalid Legacy output notice"));
            }
            let offset = u64::from_le_bytes(content[8..16].try_into().unwrap());
            let payload = &content[16..];
            let stderr = content.starts_with(b"HSLSTE1\0");
            let expected = if stderr {
                &mut usage.stderr
            } else {
                &mut usage.stdout
            };
            if offset != *expected {
                return Err(invalid("Legacy output offset is out of order"));
            }
            *expected = offset
                .checked_add(payload.len() as u64)
                .ok_or_else(|| invalid("Legacy output offset overflow"))?;
            on_output(stderr, payload)?;
        } else if bytes > max_reply {
            return Err(invalid("Legacy final result exceeds its limit"));
        } else {
            // Admission, launch and cleanup errors can precede the notice.
            // Let the result decoder preserve their status and diagnostics.
            return Ok((protocol::decode_reply(&content, observed_pid)?, usage));
        }
    }
}

fn exchange_at(
    name: &str,
    expected_pid: impl Fn() -> io::Result<u32>,
    request: &[u8],
    max_reply: usize,
    budget: Duration,
) -> io::Result<Vec<u8>> {
    let pid = expected_pid()?;
    let pipe = connect_wait(name, budget)?;
    let raw = pipe.as_raw_handle();
    verify_peer(raw, pid, &expected_pid)?;
    // Status is a single fixed request/reply, with no mode change.
    write_message(raw, request)?;
    let start = Instant::now();
    loop {
        let available = peek_available(raw)?;
        if available != 0 {
            if available > max_reply {
                return Err(invalid("unexpected Legacy reply size"));
            }
            let mut bytes = vec![0; available];
            if read_pipe(raw, &mut bytes)? != available {
                return Err(invalid("unexpected Legacy reply"));
            }
            verify_peer(raw, pid, &expected_pid)?;
            return Ok(bytes);
        }
        pause(start, budget)?;
    }
}

fn connect_wait(name: &str, budget: Duration) -> io::Result<OwnedHandle> {
    let start = Instant::now();
    loop {
        match connect(name) {
            Err(err)
                if err.raw_os_error()
                    == Some(windows_sys::Win32::Foundation::ERROR_PIPE_BUSY as i32) =>
            {
                pause(start, budget)?
            }
            result => return result,
        }
    }
}

fn connect(name: &str) -> io::Result<OwnedHandle> {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            CALLER_ACCESS,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn verify_peer(
    raw: HANDLE,
    pid: u32,
    expected_pid: impl Fn() -> io::Result<u32>,
) -> io::Result<()> {
    verify_system_owner(raw)?;
    let mut actual = 0;
    if unsafe { GetNamedPipeServerProcessId(raw, &mut actual) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 || actual != pid || expected_pid()? != pid {
        return Err(refused(
            "Legacy pipe does not belong to the running SCM service",
        ));
    }
    Ok(())
}

pub(super) fn peek_available(raw: HANDLE) -> io::Result<usize> {
    let mut available = 0;
    // SAFETY: callers keep the pipe handle alive; only the byte count is requested.
    if unsafe { PeekNamedPipe(raw, null_mut(), 0, null_mut(), &mut available, null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(available as usize)
}

fn read_pipe(raw: HANDLE, buffer: &mut [u8]) -> io::Result<usize> {
    let mut read = 0;
    // SAFETY: callers keep the synchronous pipe handle alive and supply bounded buffers.
    if unsafe {
        ReadFile(
            raw,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            &mut read,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(read as usize)
}

fn write_wait(raw: HANDLE, message: &[u8], start: Instant, budget: Duration) -> io::Result<()> {
    loop {
        if start.elapsed() >= budget {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Legacy pipe write timed out",
            ));
        }
        match write_message(raw, message) {
            Err(e) if e.kind() == io::ErrorKind::WriteZero => pause(start, budget)?,
            result => return result,
        }
    }
}

fn write_pipe(raw: HANDLE, message: &[u8]) -> io::Result<usize> {
    let mut written = 0;
    if unsafe {
        WriteFile(
            raw,
            message.as_ptr(),
            message.len() as u32,
            &mut written,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(written as usize)
}

fn write_message(raw: HANDLE, message: &[u8]) -> io::Result<()> {
    if write_pipe(raw, message)? == message.len() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "incomplete Legacy message",
        ))
    }
}

fn pause(start: Instant, budget: Duration) -> io::Result<()> {
    let remaining = budget.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Legacy peer greeting timed out",
        ));
    }
    thread::sleep(remaining.min(POLL));
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_name() -> String {
    format!("{PIPE}-fixture-{}", std::process::id())
}

#[cfg(test)]
mod request_tests {
    use super::*;

    #[test]
    fn verified_start_replaces_admission_budget_but_cancellation_stays_bounded() {
        let secs = Duration::from_secs;
        assert_eq!(after_start(secs(570), Some(secs(120))), secs(713));
        let unlimited = after_start(secs(570), None);
        assert_eq!(unlimited, Duration::MAX);
        assert_eq!(bounded_reply(unlimited, secs(900)), secs(923));
        assert_eq!(bounded_reply(secs(595), secs(590)), secs(595));
    }

    fn terminal_pair(suffix: &str) -> io::Result<(LocalPipe, OwnedHandle)> {
        let name = format!("{}-{suffix}", test_name());
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: the private test pipe uses the process default descriptor.
        let raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE
                    | PIPE_READMODE_MESSAGE
                    | PIPE_REJECT_REMOTE_CLIENTS
                    | PIPE_NOWAIT,
                1,
                PIPE_QUOTA,
                PIPE_QUOTA,
                0,
                std::ptr::null(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let server = LocalPipe(unsafe { OwnedHandle::from_raw_handle(raw) });
        let client = connect(&name)?;
        Ok((server, client))
    }

    #[test]
    fn full_terminal_input_still_cancels_and_reaps_the_job() -> io::Result<()> {
        use super::super::{
            launch::StartedProcess,
            run_guard::{capture_terminal_job, CaptureLimits, CapturedExit},
        };
        use std::{
            io::{Read, Write},
            process::{Command, Stdio},
        };

        let (server, client) = terminal_pair("backpressure")?;
        let job = crate::job::Job::new()?;
        let root = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let mut child = Command::new(root.join(r"System32\cmd.exe"))
            .args(["/d", "/q"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        job.assign(&child)?;
        writeln!(child.stdin.as_mut().unwrap(), "cmd.exe /d /q")?;
        let start = Instant::now();
        while job.active_processes()? < 2 {
            pause(start, Duration::from_secs(5))?;
        }

        // An unread pipe makes backpressure deterministic regardless of ConPTY buffering.
        let (_unread, writer) = io::pipe()?;
        let (console, output, _input) = crate::terminal::create_console(None)?;
        // The first window fits in the pipe. Only that window may be acknowledged.
        for _ in 0..INPUT_WINDOW {
            write_message(client.as_raw_handle(), &[1, 1, 0, b'a'])?;
        }
        let mut frame = vec![b'x'; 1027];
        frame[..3].copy_from_slice(&[1, 0, 4]);
        for _ in 0..INPUT_WINDOW {
            write_message(client.as_raw_handle(), &frame)?;
        }
        write_message(client.as_raw_handle(), CANCEL)?;
        let mut reaped = false;
        let start = Instant::now();
        let result = capture_terminal_job(
            &job,
            (console, output, writer),
            |_| StartedProcess::from_test_child(&child),
            CaptureLimits {
                wall: Some(Duration::from_secs(10)),
                stdout: 0,
                stderr: 0,
                combined: 0,
            },
            &server,
            |_| Ok(()),
            || false,
            &mut reaped,
        )?;
        assert_eq!(result.status, CapturedExit::Cancelled);
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(reaped);
        assert_eq!(job.active_processes()?, 0);
        child.wait()?;
        let mut notices = [0; 4 + 12 + 4 + 8];
        assert_eq!(peek_available(client.as_raw_handle())?, notices.len());
        std::fs::File::from(client).read_exact(&mut notices)?;
        assert_eq!(&notices[20..], INPUT_ACK);
        Ok(())
    }

    #[test]
    fn terminal_input_authenticates_and_accepts_current_cancel() -> io::Result<()> {
        use super::super::token::logon_sid_text;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let (server, client) = terminal_pair("terminal")?;
        let mut raw_token = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };
        let expected = logon_sid_text(token.as_handle())?;
        let verify = |peer: &AuthenticatedPeer| {
            assert_eq!(logon_sid_text(peer.token())?, expected);
            Ok(())
        };

        assert_eq!(server.terminal_input(verify)?, None);
        let input = [1, 1, 0, b'x'];
        write_message(client.as_raw_handle(), &input)?;
        assert_eq!(server.terminal_input(verify)?, Some(input.to_vec()));

        write_message(client.as_raw_handle(), HELLO)?;
        assert_eq!(
            server.terminal_input(verify).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        write_message(client.as_raw_handle(), CANCEL)?;
        assert_eq!(
            server
                .terminal_input(|peer| {
                    verify(peer)?;
                    Err(io::ErrorKind::PermissionDenied.into())
                })
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        write_message(client.as_raw_handle(), CANCEL)?;
        assert_eq!(
            server.terminal_input(verify).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        write_message(client.as_raw_handle(), b"HSLCAN1\0")?;
        assert_eq!(
            server.terminal_input(verify).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        Ok(())
    }

    #[test]
    fn only_the_current_cancel_frame_is_a_valid_control_message() {
        assert!(validate_cancel(CANCEL).unwrap());
        assert!(validate_cancel(HELLO).is_err());
        assert!(validate_cancel(&CANCEL[..7]).is_err());
    }

    #[test]
    fn infrastructure_reply_requires_an_exact_ready_or_unavailable_frame() {
        assert!(decode_infrastructure_reply(INFRA_READY).unwrap());
        assert!(!decode_infrastructure_reply(RUN_UNAVAILABLE).unwrap());
        for invalid in [STATUS.as_slice(), &RUN_UNAVAILABLE[..7], b"HSLNRU2\0\0"] {
            assert_eq!(
                decode_infrastructure_reply(invalid).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
        }
    }

    #[test]
    fn only_exact_greeting_is_status() {
        assert!(matches!(decode_request(HELLO).unwrap(), Request::Status));
        assert!(decode_request(&HELLO[..7]).is_err());
        assert!(decode_request(b"HSLHEL2\0\0").is_err());
        assert!(decode_request(STATUS).is_err());
        assert!(decode_request(RUN_UNAVAILABLE).is_err());
    }

    #[test]
    fn run_framing_is_distinct_from_status() {
        let intent = protocol::test_request();
        let wire = protocol::encode(&intent).unwrap();
        assert!(matches!(decode_request(&wire).unwrap(), Request::Run(value) if *value == intent));
        assert!(decode_request(&wire[..wire.len() - 1]).is_err());
    }
}
