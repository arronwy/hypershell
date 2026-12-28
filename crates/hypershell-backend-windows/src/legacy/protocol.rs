//! Wire framing for the local Legacy broker. A decoded request is only
//! intent: it is never authority to launch or to change ACLs.
use super::{
    broker::{TrialFailure, QUEUE_BUDGET},
    run_guard::CapturedRun,
};
use serde::{Deserialize, Serialize};
use std::io;
use std::time::Duration;

const MAGIC: &[u8; 8] = b"HSLIPC2\0";
const HEADER: usize = MAGIC.len() + 4;
pub(crate) const MAX_HEADER: usize = 4096;
const MAX_ARGS: usize = 256;
pub(crate) const MAX_INPUT: usize = 1024 * 1024;
pub(crate) const MAX_POLICY: usize = 256 * 1024;
pub(crate) const MAX_RESTRICTIONS: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Delivery {
    Capture,
    Replay,
    Forward,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunV2 {
    pub(crate) program: String,
    /// The local executable reached through a directory link in `program`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) resolved_image: Option<String>,
    /// Original relative argv[0] for command rules; never used to locate the image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) submitted_program: Option<String>,
    pub(crate) args: Vec<String>,
    pub(crate) workspace: String,
    pub(crate) document_hash: String,
    pub(crate) stdin_length: u32,
    // Mixed releases must reject interactive runs before either side waits for an ACK.
    #[serde(rename = "interactive_v2", default, skip_serializing_if = "is_false")]
    pub(crate) interactive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) terminal_size: Option<[i16; 2]>,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) max_output_bytes: Option<u64>,
    #[serde(default)]
    pub(crate) max_memory_bytes: Option<u64>,
    #[serde(default)]
    pub(crate) max_cpu_percent: Option<u64>,
    #[serde(default)]
    pub(crate) max_processes: Option<u64>,
    pub(crate) policy_source_length: u32,
    pub(crate) restrictions_length: u32,
    pub(crate) agent_root: String,
    pub(crate) output: Delivery,
}

impl RunV2 {
    pub(crate) fn resources(
        &self,
    ) -> io::Result<hypershell_core::execution::ResolvedResourceLimits> {
        crate::job::resolve_limits(hypershell_core::execution::JobResourceLimits {
            max_memory_bytes: self.max_memory_bytes,
            max_cpu_percent: self.max_cpu_percent,
            max_processes: self.max_processes,
        })
        .map_err(|_| invalid("invalid Legacy resource limits"))
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn valid_abs_path(value: &str) -> bool {
    value.len() > 2
        && value.len() <= 2048
        && !value.contains('\0')
        && value.as_bytes()[1] == b':'
        && matches!(value.as_bytes()[2], b'\\' | b'/')
}

fn validate(intent: &RunV2) -> io::Result<()> {
    if let Some(name) = &intent.submitted_program {
        use std::path::{Component, Path};
        let relative = Path::new(name);
        // Joining ".\tool.exe" to a directory removes its leading CurDir component.
        let relative = relative.strip_prefix(".").unwrap_or(relative);
        let image = Path::new(&intent.program);
        if name.contains('\0')
            || relative.file_name().is_none()
            || !relative
                .components()
                .all(|c| matches!(c, Component::CurDir | Component::Normal(_)))
            || !(image.ends_with(relative)
                || (relative.extension().is_none()
                    && image.ends_with(relative.with_extension("exe"))))
        {
            return Err(invalid(
                "Legacy command name does not match the resolved image",
            ));
        }
    }
    if let Some(resolved) = &intent.resolved_image {
        use std::path::Path;
        if !valid_abs_path(resolved)
            || Path::new(&intent.program).file_name() != Path::new(resolved).file_name()
        {
            return Err(invalid("invalid Legacy executable directory link target"));
        }
    }
    if intent.args.len() > MAX_ARGS
        || intent.args.iter().any(|arg| arg.contains('\0'))
        || intent
            .args
            .iter()
            .map(|arg| arg.encode_utf16().count() + 1)
            .sum::<usize>()
            > 16_384
    {
        return Err(invalid("Legacy argument limits exceeded"));
    }
    intent.resources()?;
    if !valid_abs_path(&intent.program)
        || !valid_abs_path(&intent.workspace)
        || (intent.interactive && (intent.stdin_length != 0 || intent.output != Delivery::Replay))
        || intent
            .terminal_size
            .is_some_and(|size| !intent.interactive || !crate::terminal::valid_size(size))
        || intent.stdin_length as usize > MAX_INPUT
        || intent.timeout_ms == Some(0)
        || intent.max_output_bytes == Some(0)
        || (!intent.interactive
            && intent.output != Delivery::Forward
            && intent.max_output_bytes.is_none())
        || !valid_hash(&intent.document_hash)
        || intent.policy_source_length == 0
        || intent.policy_source_length as usize > MAX_POLICY
        || intent.restrictions_length == 0
        || intent.restrictions_length as usize > MAX_RESTRICTIONS
        || (!intent.agent_root.is_empty() && !valid_abs_path(&intent.agent_root))
    {
        return Err(invalid("invalid Legacy run fields"));
    }
    Ok(())
}

pub(crate) fn decode_run(message: &[u8]) -> io::Result<RunV2> {
    if !(HEADER..=MAX_HEADER).contains(&message.len()) || !message.starts_with(MAGIC) {
        return Err(invalid("invalid Legacy request frame"));
    }
    let declared = u32::from_le_bytes(message[HEADER - 4..HEADER].try_into().unwrap()) as usize;
    if declared != message.len() - HEADER {
        return Err(invalid("Legacy request payload length mismatch"));
    }
    let value = serde_json::from_slice(&message[HEADER..])
        .map_err(|_| invalid("invalid Legacy run fields"))?;
    validate(&value)?;
    Ok(value)
}

pub(crate) fn encode(intent: &RunV2) -> io::Result<Vec<u8>> {
    validate(intent)?;
    let payload =
        serde_json::to_vec(intent).map_err(|_| invalid("cannot encode Legacy run fields"))?;
    if HEADER + payload.len() > MAX_HEADER {
        return Err(invalid("Legacy run header is too large"));
    }
    let mut message = Vec::with_capacity(HEADER + payload.len());
    message.extend_from_slice(MAGIC);
    message.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    message.extend_from_slice(&payload);
    Ok(message)
}

const RESULT_MAGIC: &[u8; 8] = b"HSLRES4\0";
const RESULT_HEADER: usize = 36;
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
    pub(super) fn internal_error(
        error: impl std::fmt::Display,
        queued: Duration,
        clean: bool,
    ) -> Self {
        Self {
            kind: if clean { 4 } else { 5 },
            pending_shared_cleanup: false,
            code: 125,
            pid: None,
            queue_duration: queued,
            stdout: Vec::new(),
            stderr: format!("hypershell: internal Legacy trial: {error}\n").into_bytes(),
        }
    }

    fn encode(self) -> Vec<u8> {
        let mut frame = Vec::with_capacity(RESULT_HEADER + self.stdout.len() + self.stderr.len());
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
    let mut result = TrialResult::internal_error(error, queued, cleanup_confirmed);
    result.stderr.truncate(512);
    result.encode()
}

pub(super) fn reply_capacity(delivery: Delivery, combined: usize) -> io::Result<usize> {
    let payload = if delivery == Delivery::Capture {
        combined.max(512)
    } else {
        512
    };
    RESULT_HEADER
        .checked_add(payload)
        .ok_or_else(|| refused("Legacy output budget overflow"))
}

pub(super) fn decode_reply(result: &[u8], observed_pid: Option<u32>) -> io::Result<TrialResult> {
    if result.len() < RESULT_HEADER || !result.starts_with(RESULT_MAGIC) {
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
    if result.len() != RESULT_HEADER + stdout + stderr {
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
        stdout: result[RESULT_HEADER..RESULT_HEADER + stdout].to_vec(),
        stderr: result[RESULT_HEADER + stdout..].to_vec(),
    })
}

pub(super) fn refused(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

#[cfg(test)]
pub(crate) fn test_request() -> RunV2 {
    RunV2 {
        program: r"C:\fixture\payload.exe".into(),
        resolved_image: None,
        submitted_program: None,
        args: vec![
            "".into(),
            "有空格 的字符串".into(),
            "literal \"quoted\"".into(),
        ],
        workspace: r"C:\fixture\work".into(),
        document_hash: "48".repeat(32),
        stdin_length: 0,
        interactive: false,
        terminal_size: None,
        timeout_ms: None,
        max_output_bytes: None,
        max_memory_bytes: None,
        max_cpu_percent: None,
        max_processes: None,
        policy_source_length: 12,
        restrictions_length: 2,
        agent_root: String::new(),
        output: Delivery::Forward,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn frame(payload: &str) -> Vec<u8> {
        let mut buf = Vec::from(MAGIC.as_slice());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(payload.as_bytes());
        buf
    }

    #[test]
    fn broker_defaults_and_rejections() {
        let mut wire = serde_json::to_value(test_request()).unwrap();
        for field in ["max_memory_bytes", "max_cpu_percent", "max_processes"] {
            wire.as_object_mut().unwrap().remove(field);
        }
        let decoded = decode_run(&frame(&wire.to_string())).unwrap();
        let limits = decoded.resources().unwrap();
        assert_eq!(limits.max_memory_bytes, 2 << 30);
        assert_eq!(limits.max_cpu_percent, 50);
        assert_eq!(limits.max_processes, 128);
        for (key, value) in [
            ("max_memory_bytes", 0),
            ("max_memory_bytes", 1),
            ("max_cpu_percent", 0),
            ("max_cpu_percent", 101),
            ("max_processes", 0),
            ("max_processes", u32::MAX),
        ] {
            let mut invalid = wire.clone();
            invalid[key] = value.into();
            assert!(decode_run(&frame(&invalid.to_string())).is_err());
        }
    }

    #[test]
    fn preserves_argument_boundaries_and_unicode() {
        let value = test_request();
        assert_eq!(decode_run(&encode(&value).unwrap()).unwrap(), value);
    }

    #[test]
    fn original_command_must_correspond_to_the_resolved_image() {
        for (name, valid) in [
            ("payload", true),
            ("payload.exe", true),
            (r".\payload.exe", true),
            (r"fixture\payload.exe", true),
            ("other.exe", false),
            ("payload.txt", false),
            (r"..\payload.exe", false),
            (r"D:\payload.exe", false),
        ] {
            let request = RunV2 {
                submitted_program: Some(name.into()),
                ..test_request()
            };
            assert_eq!(encode(&request).is_ok(), valid, "{name}");
        }
    }

    #[test]
    fn executable_directory_link_target_must_keep_the_filename() {
        for (target, valid) in [
            (r"D:\tools\payload.exe", true),
            (r"D:\tools\other.exe", false),
            (r"\\server\share\payload.exe", false),
            (r"tools\payload.exe", false),
        ] {
            let request = RunV2 {
                resolved_image: Some(target.into()),
                ..test_request()
            };
            assert_eq!(encode(&request).is_ok(), valid, "{target}");
        }
    }

    #[test]
    fn only_forward_and_interactive_can_omit_a_finite_budget() {
        for output in [Delivery::Capture, Delivery::Replay, Delivery::Forward] {
            let mut value = RunV2 {
                output,
                ..test_request()
            };
            assert_eq!(encode(&value).is_ok(), output == Delivery::Forward);
            value.max_output_bytes = Some(0);
            assert!(encode(&value).is_err());
            value.max_output_bytes = Some(128);
            assert_eq!(decode_run(&encode(&value).unwrap()).unwrap(), value);
            value.interactive = true;
            value.max_output_bytes = None;
            assert_eq!(encode(&value).is_ok(), output == Delivery::Replay);
        }
    }

    #[test]
    fn interactive_request_cannot_carry_finite_stdin() {
        let mut request = test_request();
        request.output = Delivery::Replay;
        request.max_output_bytes = Some(4096);
        request.interactive = true;
        assert_eq!(decode_run(&encode(&request).unwrap()).unwrap(), request);
        request.stdin_length = 1;
        assert!(encode(&request).is_err());
        request.stdin_length = 0;
        request.output = Delivery::Forward;
        assert!(encode(&request).is_err());
    }

    #[test]
    fn initial_terminal_size_is_optional_and_bounded() {
        let mut request = test_request();
        request.max_output_bytes = Some(4096);
        request.output = Delivery::Replay;
        request.terminal_size = Some([110, 34]);
        assert!(encode(&request).is_err());

        request.interactive = true;
        assert_eq!(decode_run(&encode(&request).unwrap()).unwrap(), request);
        for size in [[0, 24], [80, -1], [i16::MAX, i16::MAX]] {
            request.terminal_size = Some(size);
            assert!(encode(&request).is_err());
        }
    }

    #[test]
    fn trial_timeout_is_optional_and_positive() {
        let mut request = test_request();
        for timeout in [None, Some(1), Some(900_000)] {
            request.timeout_ms = timeout;
            assert_eq!(decode_run(&encode(&request).unwrap()).unwrap(), request);
        }
        request.timeout_ms = Some(0);
        assert!(encode(&request).is_err());
    }

    #[test]
    fn rejects_malformed_truncated_and_oversized_frames() {
        let buf = encode(&test_request()).unwrap();
        assert!(decode_run(&buf[..buf.len() - 1]).is_err());
        let mut long = buf.clone();
        long.push(b' ');
        assert!(decode_run(&long).is_err());
        assert!(decode_run(&vec![0; MAX_HEADER + 1]).is_err());
        let mut oversized = test_request();
        oversized.args = vec!["a".repeat(4000)];
        assert!(encode(&oversized).is_err());
        let mut request = test_request();
        request.restrictions_length = 0;
        assert!(encode(&request).is_err());
    }

    #[test]
    fn refuses_sender_chosen_authority_and_unknown_fields() {
        let valid = serde_json::to_string(&test_request()).unwrap();
        for field in [
            r#""account":"Other""#,
            r#""cwd":"C:\\work""#,
            r#""environment":{"PATH":"C:\\bad"}"#,
            r#""network":"unrestricted""#,
        ] {
            let input = format!("{},{}{}", valid.strip_suffix('}').unwrap(), field, "}");
            assert!(decode_run(&frame(&input)).is_err());
        }
    }

    #[test]
    fn refuses_relative_paths_and_invalid_arguments() {
        assert!(encode(&RunV2 {
            program: "payload.exe".into(),
            ..test_request()
        })
        .is_err());
        for args in [
            vec!["\0".into()],
            vec!["".into(); MAX_ARGS + 1],
            vec!["a".repeat(16_384)],
        ] {
            assert!(encode(&RunV2 {
                args,
                ..test_request()
            })
            .is_err());
        }
    }
}
