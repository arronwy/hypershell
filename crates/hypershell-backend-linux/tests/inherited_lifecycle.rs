#![cfg(target_os = "linux")]

#[path = "support/inherited.rs"]
mod support;

use hypershell_core::{
    backend::TaskSignal,
    execution::{ExecutionBackend, TerminationReason},
};
use std::{
    fs,
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};

const TREE: &str = r#"
import os, pathlib, signal, time
signal.signal(signal.SIGINT, signal.SIG_DFL)
if os.fork() == 0:
    if os.fork() == 0:
        pathlib.Path('grandchild.pending').write_text(str(os.getpid()))
        os.rename('grandchild.pending', 'grandchild')
        while True: time.sleep(1)
    os._exit(0)
while not pathlib.Path('grandchild').exists(): time.sleep(.01)
"#;

fn wait_file(path: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !path.is_file() {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
    true
}

#[test]
fn inherited_jobs_reap_double_forks_without_touching_other_children() {
    if !support::available() {
        return;
    }
    let runtime = support::runtime();
    for stop in [
        "exit",
        "timeout",
        "terminate",
        "interrupt",
        "kill",
        "revoke",
    ] {
        let fixture = support::Fixture::new();
        let tail = if stop == "exit" {
            "os._exit(37)"
        } else {
            "time.sleep(30)"
        };
        let mut job = fixture.job(&format!("{TREE}\n{tail}"));
        if stop == "timeout" {
            // Include time for Python startup on emulated legacy-kernel VMs.
            job.timeout = Some(Duration::from_secs(5));
        }
        let mut bystander = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let handle = runtime.execute(runtime.prepare(&job).unwrap()).unwrap();
        if !wait_file(&fixture.root.join("grandchild")) {
            runtime
                .terminate(handle.id(), TerminationReason::Killed)
                .unwrap();
            let result = runtime.wait(&handle, Duration::from_secs(12)).unwrap();
            bystander.kill().unwrap();
            bystander.wait().unwrap();
            panic!(
                "{stop} did not start: {:?}: {}",
                result.reason,
                String::from_utf8_lossy(&result.stderr)
            );
        }
        let pid = fs::read_to_string(fixture.root.join("grandchild")).unwrap();
        assert!(pid.trim().parse::<u32>().unwrap() > 1);
        let expected = match stop {
            "exit" => TerminationReason::Exited { code: 37 },
            "timeout" => TerminationReason::Timeout,
            "terminate" | "interrupt" => {
                let signal = if stop == "terminate" {
                    TaskSignal::Terminate
                } else {
                    TaskSignal::Interrupt
                };
                runtime.signal(&handle, signal).unwrap();
                // The fixture installs SIG_DFL for SIGINT so the workload is
                // actually terminated by the signal instead of raising KeyboardInterrupt.
                if stop == "terminate" {
                    TerminationReason::Signaled {
                        signal: libc::SIGTERM,
                    }
                } else {
                    TerminationReason::Signaled {
                        signal: libc::SIGINT,
                    }
                }
            }
            _ => {
                let reason = if stop == "kill" {
                    TerminationReason::Killed
                } else {
                    TerminationReason::Revoked
                };
                runtime.terminate(handle.id(), reason.clone()).unwrap();
                reason
            }
        };
        let result = runtime.wait(&handle, Duration::from_secs(12)).unwrap();
        let bystander_alive = bystander.try_wait().unwrap().is_none();
        bystander.kill().unwrap();
        bystander.wait().unwrap();
        assert!(bystander_alive, "unrelated child was signaled or reaped");
        assert_eq!(result.reason, expected, "{stop}: {result:?}");
        assert!(result.workload_executed && result.enforcement_installed && result.reaped);
        assert!(
            !Path::new(&format!("/proc/{}", pid.trim())).exists(),
            "descendant remains after {stop}"
        );
    }
}

#[test]
fn noninteractive_jobs_inherit_session_and_capture_pipes() {
    if !support::available() {
        return;
    }
    let runtime = support::runtime();
    let mut fixture = support::Fixture::new();
    fixture.source = fixture
        .source
        .replace("stdout_max='1MiB'", "stdout_max='0B'")
        .replace("stderr_max='1MiB'", "stderr_max='0B'");
    let expected_sid = unsafe { libc::getsid(0) };
    let mut job = fixture.job(&format!(
        r#"
import errno, os
assert not any(os.isatty(fd) for fd in range(3))
assert os.getpgrp() == os.getpid()
assert os.getsid(0) == {expected_sid}, 'noninteractive task unexpectedly changed session'
assert os.read(0, 32) == b'INPUT'
try: os.setpgid(0, 0)
except OSError as error: assert error.errno == errno.EPERM
else: raise AssertionError('process group escaped')
print('CAPTURE_OK')
"#
    ));
    job.stdin = Some(b"INPUT".to_vec());
    let result = runtime.run(job).unwrap();
    assert_eq!(
        result.reason,
        TerminationReason::Exited { code: 0 },
        "{result:?}"
    );
    assert_eq!(result.stdout, b"CAPTURE_OK\n");
    assert!(result.reaped && result.enforcement_installed);
}

#[test]
fn inherited_cleanup_rejects_session_escape_configuration() {
    if !support::available() {
        return;
    }
    let runtime = support::runtime();
    let mut fixture = support::Fixture::new();
    fixture.source = fixture
        .source
        .replace("notify = []", "notify = []\nsession_control = true");
    assert!(runtime
        .prepare(&fixture.job("print('must not run')"))
        .is_err());
}

#[test]
fn inherited_cleanup_contains_fork_churn_and_keeps_concurrent_job_alive() {
    if !support::available() {
        return;
    }
    let runtime = support::runtime();
    // Each backend owns one serial launcher; two backends exercise concurrent groups.
    let other_runtime = support::runtime();
    let other = support::Fixture::new();
    let mut busy = support::Fixture::new();
    busy.source = busy.source.replace(
        "[syscalls]",
        "[syscalls]\nallow_from_default=['setuid','setgid']",
    );
    let steady = other_runtime
        .execute(
            other_runtime
                .prepare(
                    &other
                        .job("import pathlib,time\npathlib.Path('ready').touch()\ntime.sleep(30)"),
                )
                .unwrap(),
        )
        .unwrap();
    let churn = runtime
        .execute(
            runtime
                .prepare(&busy.job(
                    r#"
import errno, os, pathlib, socket, time
# Same-identity changes exercise the opt-in without retaining capabilities.
os.setuid(os.getuid()); os.setgid(os.getgid())
try: os.setuid(65534 if os.getuid() == 0 else 0)
except OSError as e: assert e.errno in (errno.EPERM, errno.EINVAL)  # Unmapped UID in a user namespace.
else: raise AssertionError('unexpected identity change')
s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen()
pathlib.Path('port.pending').write_text(str(s.getsockname()[1]))
os.rename('port.pending', 'port')
children = set()
while True:
    for pid in list(children):
        if os.waitpid(pid, os.WNOHANG)[0]: children.remove(pid)
    if len(children) < 8:
        pid = os.fork()
        if pid == 0: time.sleep(.15); os._exit(0)
        children.add(pid)
    time.sleep(.005)
"#,
                ))
                .unwrap(),
        )
        .unwrap();
    assert!(wait_file(&other.root.join("ready")));
    let deadline = Instant::now() + Duration::from_secs(15);
    while !busy.root.join("port").exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    if !busy.root.join("port").exists() {
        eprintln!(
            "busy root={:?}, contents={:?}, pid={:?}, cwd={:?}",
            busy.root,
            fs::read_dir(&busy.root)
                .map(|items| items.flatten().map(|p| p.path()).collect::<Vec<_>>()),
            churn.pid(),
            churn
                .pid()
                .map(|pid| fs::read_link(format!("/proc/{pid}/cwd")))
        );
        other_runtime
            .terminate(steady.id(), TerminationReason::Killed)
            .unwrap();
        other_runtime.wait(&steady, Duration::from_secs(8)).unwrap();
        runtime
            .terminate(churn.id(), TerminationReason::Killed)
            .unwrap();
        let result = runtime.wait(&churn, Duration::from_secs(8)).unwrap();
        panic!(
            "fork fixture failed: {:?}: {}",
            result.reason,
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let port: u16 = fs::read_to_string(busy.root.join("port"))
        .unwrap()
        .parse()
        .unwrap();
    thread::sleep(Duration::from_millis(100));
    runtime
        .terminate(churn.id(), TerminationReason::Killed)
        .unwrap();
    let result = runtime.wait(&churn, Duration::from_secs(8)).unwrap();
    assert!(result.reaped && result.enforcement_installed, "{result:?}");
    assert!(std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).is_err());
    // A signal to the second job must still work: cleanup did not reap or kill it.
    other_runtime
        .signal(&steady, TaskSignal::Terminate)
        .unwrap();
    let result = other_runtime.wait(&steady, Duration::from_secs(8)).unwrap();
    assert_eq!(
        result.reason,
        TerminationReason::Signaled {
            signal: libc::SIGTERM
        }
    );
    assert!(result.reaped);
}

#[test]
fn inherited_jobs_reject_late_interactive_stdio() {
    if !support::available() {
        return;
    }
    let runtime = support::runtime();
    let mut fixture = support::Fixture::new();
    fixture.source = fixture
        .source
        .replace("stdout_max='1MiB'", "stdout_max='0B'")
        .replace("stderr_max='1MiB'", "stderr_max='0B'");
    let mut job = fixture.job("print('MUST_NOT_EXECUTE')");
    job.interactive_stdio = true;
    assert!(
        runtime.run(job).is_err(),
        "late PTY allocation bypassed the fixed-group contract"
    );
}
