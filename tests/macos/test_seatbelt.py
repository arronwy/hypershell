"""macOS acceptance tests for native Seatbelt and the v1 fail-closed boundary."""

from contextlib import contextmanager, nullcontext
import errno
import fcntl
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import termios
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
RUNTIME = Path(os.environ.get(
    "HYPERSHELL_TEST_RUNTIME",
    ROOT / "target/aarch64-apple-darwin/release/hypershell",
)).resolve()
PROFILE = ROOT / "tests/macos/private-views.toml"


@unittest.skipUnless(sys.platform == "darwin", "requires native macOS Seatbelt")
class SeatbeltTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="hypershell-seatbelt-test-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def cli(self, *args, env=None):
        return subprocess.run(
            [str(RUNTIME), *args],
            cwd=self.root,
            env=env,
            capture_output=True,
            timeout=10,
        )

    def test_explicit_job_limits_are_unsupported(self):
        for flag in ("--max-memory-bytes", "--max-cpu-percent", "--max-processes"):
            with self.subTest(flag=flag):
                result = self.cli("run", flag, "1", "--", "/usr/bin/touch", "unexpected")
                self.assertEqual(result.returncode, 126, result.stderr)
                self.assertFalse((self.root / "unexpected").exists())

    def profile(self):
        # Required controls and explicit field semantics are separate gates.
        # Use a valid declaration with no required-controls override to prove
        # the latter still refuses the unsupported private views.
        source = PROFILE.read_text().replace(
            'required_controls = ["identity", "filesystem", "isolation", "syscalls"]',
            "required_controls = []",
        )
        path = self.root / "policy.toml"
        path.write_text(source)
        return path, source

    def pty_profile(self, *, allow_children=False):
        source = (ROOT / "profiles/macos/tool-execution.toml").read_text()
        if not allow_children:
            source = source.replace("[execution]", "[execution]\nallow_child_processes = false")
        profile = self.root / "terminal.toml"
        profile.write_text(source + "\n[backend.macos.seatbelt]\nallow_pty = true\n")
        return profile

    @contextmanager
    def tty_pair(self):
        master, slave = os.openpty()
        with os.fdopen(master, "r+b", buffering=0) as tty, os.fdopen(slave, "rb") as caller:
            termios.tcsetwinsize(tty, (24, 80))
            yield tty, caller

    @contextmanager
    def outer_tty(self, profile, *args, pair=None):
        with (self.tty_pair() if pair is None else nullcontext(pair)) as (tty, caller):
            select.select([caller], [], [], 0)
            saved = termios.tcgetattr(caller)
            blocking = os.get_blocking(caller.fileno())
            command = [RUNTIME, "run", "--profile", profile, *args]
            with subprocess.Popen(command, cwd=self.root, stdin=caller, stdout=caller,
                                  stderr=caller) as process:
                try:
                    yield tty, process
                    process.wait(timeout=5)
                    if not tty.closed:
                        # Darwin clears its transient PENDIN bit on the next input poll.
                        select.select([caller], [], [], 0)
                        self.assertEqual(termios.tcgetattr(caller), saved)
                        self.assertEqual(os.get_blocking(caller.fileno()), blocking)
                finally:
                    if process.poll() is None:
                        process.kill()

    def read_tty(self, tty, process, marker=None):
        # The test keeps the slave open to check restoration, so EOF cannot
        # signal completion. Drain until the wrapper exits and no data remains.
        output = bytearray()
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            done = process.poll() is not None
            if select.select([tty], [], [], 0 if done else 0.05)[0]:
                chunk = tty.read(8192)
                if not chunk:
                    if marker is None:
                        return output
                    break
                output.extend(chunk)
                if marker and marker in output:
                    return output
            elif done:
                if marker is None:
                    return output
                break
        self.fail(f"waiting for {marker!r}, exit={process.poll()}, output={output[-512:]!r}")

    def test_pty_ttyname_and_device_isolation(self):
        profile = self.pty_profile(allow_children=True)
        script = """
            name=$(/usr/bin/tty) || exit 2
            test -c "$name" && test ! -e "$1" || exit 3
            for device in "$name" "$1"; do
                if { : <"$device" || : >>"$device"; } 2>/dev/null; then exit 4; fi
            done
            echo "$name"
        """
        # Keep the outer PTY open: its metadata must be hidden from the job.
        with self.tty_pair() as pair:
            outer = os.ttyname(pair[1].fileno())
            args = ("--", "/bin/bash", "-c", script, "bash", outer)
            with self.outer_tty(profile, *args, pair=pair) as (tty, process):
                output = self.read_tty(tty, process)
        self.assertEqual(process.returncode, 0, output)
        self.assertRegex(output.strip(), rb"^/dev/ttys[0-9]+$")
        self.assertNotEqual(output.strip(), os.fsencode(outer))

    def test_pty_foreground_interrupt_resize_and_terminal_restore(self):
        profile = self.pty_profile(allow_children=True)
        script = """
            test -t 0 && test -t 1 && test -t 2 || exit 2
            printf 'input>'
            read -r answer
            printf 'reply-%s>' "$answer"
            read -r next
            /bin/stty size
            /bin/bash --noprofile --norc -c 'printf "busy>"; exec /bin/sleep 6'
            printf 'resumed-%s>' "$?"
            exit 7
        """
        with self.outer_tty(profile, "--timeout-ms", "5000", "--", "/bin/bash",
                            "--noprofile", "--norc", "-i", "-c", script) as (tty, process):
            self.read_tty(tty, process, b"input>")
            termios.tcsetwinsize(tty, (42, 103))
            tty.write(b"hello\r")
            self.read_tty(tty, process, b"reply-hello>")
            tty.write(b"go\r")
            self.assertIn(b"42 103", self.read_tty(tty, process, b"busy>"))
            tty.write(b"\x03")
            output = self.read_tty(tty, process)
        self.assertEqual(process.returncode, 7, output)
        self.assertEqual(output.count(b"resumed-130>"), 1, output)

    def pty_audit(self, path):
        # The audit envelope moved event-specific fields under payload in !63.
        records = map(json.loads, path.read_text().splitlines())
        events = [(e["event_type"], e["payload"]) if "event_type" in e else (e["event"], e)
                  for e in records]
        self.assertEqual(events[-1][0], "SandboxExited")
        return events[-1][1], [data for kind, data in events if kind == "ResourceLimit"]

    def test_pty_tail_and_combined_budget(self):
        profile = self.pty_profile()
        # More than one mirror read. stderr shares the PTY and its budget.
        script = "test -t 1 || exit 2; printf 'begin%70000s' Z; printf end >&2"
        with self.outer_tty(profile, "--", "/bin/bash", "-c", script) as (tty, process):
            output = self.read_tty(tty, process)
        self.assertEqual(process.returncode, 0, output[-512:])
        self.assertEqual(output.count(b"begin"), 1)
        self.assertEqual(output.count(b"begin" + b" " * 69999 + b"Zend"), 1)
        with self.outer_tty(profile, "--max-output-bytes", "5", "--", "/bin/bash",
                            "-c", "printf ABC; printf DE >&2") as (tty, process):
            output = self.read_tty(tty, process)
        self.assertEqual((process.returncode, output), (0, b"ABCDE"))
        for source, limit in (("aggregate", 4), ("pty", 3)):
            audit = self.root / f"{source}.jsonl"
            if source == "pty":
                profile.write_text(profile.read_text().replace("1MiB", "3B"))
            with self.outer_tty(profile, "--audit-log", audit, "--max-output-bytes", "4",
                                "--", "/bin/bash", "-c", "printf ABC; printf DE >&2") as (tty, process):
                output = self.read_tty(tty, process)
            self.assertEqual(process.returncode, 125, output)
            self.assertTrue(output.startswith(b"ABCDE"[:limit]), output)
            self.assertNotIn(b"ABCDE"[:limit + 1], output)
            self.assertIn(b"output_limit", output)
            _, limits = self.pty_audit(audit)
            self.assertEqual([(e["limit"], e["audit_detail"]["source"]) for e in limits],
                             [(limit, source)])

    def test_pty_exec_failure_precedes_output_budget(self):
        script = self.root / "broken-script"
        script.write_text("#!/definitely/missing\n")
        script.chmod(0o700)
        audit = self.root / "exec.jsonl"
        with self.outer_tty(self.pty_profile(), "--audit-log", audit, "--max-output-bytes",
                            "1", "--", script) as (tty, process):
            output = self.read_tty(tty, process)
        self.assertEqual(process.returncode, 127, output)
        event, limits = self.pty_audit(audit)
        self.assertEqual(limits, [])
        self.assertEqual(event["reason"],
                         {"kind": "setup_failed", "stage": "Exec", "errno": errno.ENOENT})
        self.assertTrue(event["audit_detail"]["cleanup"]["completed"])

    def test_pty_closed_slave_does_not_signal_hangup(self):
        os.mkfifo(self.root / "closed")
        script = "exec </dev/null >/dev/null 2>&1; printf x >closed; exec /bin/sleep .5"
        with os.fdopen(os.open(self.root / "closed", os.O_RDWR | os.O_NONBLOCK), "rb") as ready:
            with self.outer_tty(self.pty_profile(), "--", "/bin/bash", "-c", script) as (tty, process):
                self.assertTrue(select.select([ready], [], [], 3)[0])
                tty.write(b"x")
                output = self.read_tty(tty, process)
        self.assertEqual(process.returncode, 0, output)

    def test_pty_keeps_different_terminals_separate(self):
        command = [RUNTIME, "run", "--profile", self.pty_profile(), "--", "/bin/bash",
                   "-c", "test -t 0 && exit 2; printf out; printf err >&2"]
        with self.tty_pair() as (out, caller), self.tty_pair() as (err, other):
            process = subprocess.run(command, cwd=self.root, stdin=caller, stdout=caller,
                                     stderr=other, timeout=5)
            self.assertEqual(process.returncode, 0)
            for tty, expected in ((out, b"out"), (err, b"err")):
                self.assertTrue(select.select([tty], [], [], 1)[0])
                self.assertEqual(tty.read(8192), expected)

    def test_pty_requires_policy_and_terminal(self):
        profile = self.pty_profile()
        args = ["--", "/bin/bash", "-c", "test -t 1 && exit 1; printf out; printf err >&2"]
        redirected = self.cli("run", "--profile", profile, *args)
        self.assertEqual((redirected.returncode, redirected.stdout, redirected.stderr),
                         (0, b"out", b"err"))
        default = ROOT / "profiles/macos/tool-execution.toml"
        with self.outer_tty(default, *args) as (tty, process):
            output = self.read_tty(tty, process)
        self.assertEqual(process.returncode, 0, output)
        self.assertIn(b"outerr", output)
        source = self.pty_profile(allow_children=True).read_text()
        for setting in [
            source.replace('deny = []', 'deny = ["/dev"]'),
            source.replace('stderr_max = "1MiB"', 'stderr_max = "512KiB"'),
            source.replace('signal_scope = "same_sandbox"', 'signal_scope = "deny"'),
        ]:
            profile.write_text(setting)
            with self.outer_tty(profile, "--", "/usr/bin/touch", "unexpected") as (tty, process):
                output = self.read_tty(tty, process)
            self.assertEqual(process.returncode, 126, output)
            self.assertFalse((self.root / "unexpected").exists())

    def test_pty_external_term_does_not_reach_another_session(self):
        profile = self.pty_profile(allow_children=True)
        command = ("--timeout-ms", "4000", "--", "/bin/bash", "-c", "printf ready; read -r line")
        # Keep a job in a second session under the same UID. The shell and
        # its independent background group must both survive target cleanup.
        os.mkfifo(self.root / "resume")
        script = """
            exec 3<>resume
            (printf 'peer-ready>'; read -t 5 -r value <&3 && printf 'peer-%s>' "$value") &
            job=$!
            read -r line
            printf '%s\\n' "$line" >&3
            wait "$job"
        """
        with self.outer_tty(profile, "--timeout-ms", "5000", "--", "/bin/bash",
                            "--noprofile", "--norc", "-i", "-c", script) as (first, observer):
            self.read_tty(first, observer, b"peer-ready>")
            with self.outer_tty(profile, *command) as (second, target):
                self.read_tty(second, target, b"ready")
                target.terminate()
                self.read_tty(second, target)
            self.assertEqual(target.returncode, 143)
            first.write(b"continue\r")
            self.assertIn(b"peer-continue>", self.read_tty(first, observer))
        self.assertEqual(observer.returncode, 0)

    def test_pty_rejects_second_owner_until_terminal_is_released(self):
        profile = self.pty_profile()
        script = 'printf ready; read -r line; printf "reply-%s" "$line"'
        other = ("--", "/bin/bash", "-c", "printf second")
        with self.tty_pair() as pair:
            with self.outer_tty(profile, "--timeout-ms", "5000", "--", "/bin/bash",
                                "-c", script, pair=pair) as (tty, owner):
                self.read_tty(tty, owner, b"ready")
                with self.outer_tty(profile, *other, pair=pair) as (_, rejected):
                    output = self.read_tty(tty, rejected)
                self.assertNotEqual(rejected.returncode, 0, output)
                self.assertIn(b"terminal is already in use", output)
                tty.write(b"continue\r")
                self.assertIn(b"reply-continue", self.read_tty(tty, owner))
            self.assertEqual(owner.returncode, 0)
            with self.outer_tty(profile, *other, pair=pair) as (tty, next_owner):
                output = self.read_tty(tty, next_owner)
            self.assertEqual((next_owner.returncode, output), (0, b"second"))

    def test_pty_root_group_cleanup_after_shell_exits(self):
        # A dying member of the root group can briefly cause EPERM on Darwin.
        profile = self.pty_profile(allow_children=True)
        with self.outer_tty(profile, "--", "/bin/bash", "--noprofile", "--norc",
                            "-c", "/bin/sleep 1 & /bin/sleep 0.14; exit 0") as (tty, process):
            output = self.read_tty(tty, process)
        self.assertEqual(process.returncode, 0, output)

    def test_pty_cleanup_reaches_background_job_in_another_group(self):
        profile = self.pty_profile(allow_children=True)
        os.mkfifo(self.root / "hold")
        # Foreground shell and background job have separate process groups.
        # The latter ignores HUP and is the only writer on the event FIFO.
        script = """
            (trap '' HUP; printf 'background-ready'; read -t 6 -r line <> hold) 3>event &
            read -r line
            if [ "$line" = limit ]; then printf '%2048s' X; fi
            exit 0
        """
        for mode, expected in (("exit", 0), ("timeout", 124), ("limit", 125)):
            with self.subTest(mode=mode):
                os.mkfifo(self.root / "event")
                with os.fdopen(os.open(self.root / "event", os.O_RDONLY | os.O_NONBLOCK),
                               "rb", buffering=0) as event:
                    timeout = "800" if mode == "timeout" else "4000"
                    audit = self.root / f"{mode}.jsonl"
                    with self.outer_tty(profile, "--audit-log", audit, "--timeout-ms", timeout,
                                        "--max-output-bytes", "1024", "--", "/bin/bash",
                                        "--noprofile", "--norc", "-i", "-c", script) as (tty, process):
                        self.read_tty(tty, process, b"background-ready")
                        if mode != "timeout":
                            tty.write(mode.encode() + b"\r")
                        output = self.read_tty(tty, process)
                    self.assertEqual(process.returncode, expected, output)
                    self.assertTrue(select.select([event], [], [], 1)[0])
                    self.assertEqual(event.read(1), b"")
                    event, _ = self.pty_audit(audit)
                    detail = event["audit_detail"]
                    self.assertIn(detail["pty_job_cleanup"], ("attempted", "incomplete"))
                    self.assertEqual(detail["descendant_cleanup"], "unconfirmed")
                (self.root / "event").unlink()

    def test_pty_slow_tail_cannot_extend_restore_deadline(self):
        audit = self.root / "audit.jsonl"
        with self.outer_tty(self.pty_profile(), "--audit-log", audit, "--", "/bin/bash",
                            "-c", "printf '%524288s' X") as (tty, process):
            self.assertTrue(select.select([tty], [], [], 5)[0])
            # Make steady progress within every one-second grace period, but
            # drain too little to finish the tail before the overall deadline.
            deadline = time.monotonic() + 3.5
            while process.poll() is None and time.monotonic() < deadline:
                if select.select([tty], [], [], 0)[0]:
                    tty.read(8192)
                time.sleep(0.15)
            self.assertEqual(process.poll(), 125)
        event, _ = self.pty_audit(audit)
        self.assertEqual(event["exit_code"], 0)

    def test_pty_timeout_restores_outer_terminal(self):
        with self.outer_tty(self.pty_profile(), "--timeout-ms", "300", "--",
                            "/bin/bash", "-c", "printf ready; read -r line") as (tty, process):
            output = self.read_tty(tty, process)
        self.assertEqual(process.returncode, 124, output)
        self.assertIn(b"ready", output)

    def check_pty_hangup(self, audit, *, children):
        event, _ = self.pty_audit(audit)
        self.assertEqual(event["reason"], {"kind": "signaled", "signal": signal.SIGHUP})
        self.assertFalse(event["reaped"])
        detail = event["audit_detail"]
        self.assertTrue(detail["pty"])
        self.assertEqual(detail["cleanup"], {"scope": "process_group", "completed": True})
        self.assertEqual(detail["descendant_cleanup"],
                         "unconfirmed" if children else "not_applicable_no_fork")
        self.assertEqual(detail["scratch_retained"], children)
        self.assertEqual("pty_job_cleanup" in detail, children)

    def test_pty_disconnect_stops_quiet_job_and_records_exit(self):
        profile = self.pty_profile()
        audit = self.root / "audit.jsonl"
        with self.outer_tty(profile, "--audit-log", audit, "--timeout-ms", "5000", "--",
                            "/bin/bash", "-c", "printf ready; exec /bin/sleep 6") as (tty, process):
            self.read_tty(tty, process, b"ready")
            tty.close()
            self.assertIn(process.wait(timeout=3), (125, 129))
        self.check_pty_hangup(audit, children=False)

    def test_pty_disconnect_lets_shell_notify_background_job(self):
        # The job holds the only writer. Expect its HUP acknowledgement and
        # EOF, even though the launcher can only attest to root group cleanup.
        os.mkfifo(self.root / "hold")
        os.mkfifo(self.root / "event")
        event = os.open(self.root / "event", os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, event)
        script = """
            (trap 'printf HUP >&3; exit 0' HUP
             printf 'background-ready'
             read -t 5 -r line <> hold) 3>event &
            wait
        """
        profile = self.pty_profile(allow_children=True)
        audit = self.root / "audit.jsonl"
        with self.outer_tty(profile, "--audit-log", audit, "--timeout-ms", "5000", "--",
                            "/bin/bash", "--noprofile", "--norc", "-i", "-c", script) as (tty, process):
            self.read_tty(tty, process, b"background-ready")
            tty.close()
            self.assertIn(process.wait(timeout=3), (125, 129))
        for expected in (b"HUP", b""):
            self.assertTrue(select.select([event], [], [], 1)[0])
            self.assertEqual(os.read(event, 3), expected)
        self.check_pty_hangup(audit, children=True)

    def test_wall_time_and_job_timeout(self):
        source = (ROOT / "profiles/macos/tool-execution.toml").read_text()
        source = source.replace("[execution]", "[execution]\nallow_child_processes = false")
        self.assertIn('wall_time = "5m"', source)
        profile = self.root / "wall-time.toml"
        for wall, options, seconds, expected in [
            ("unlimited", [], "1", 0),
            ("unlimited", ["--timeout-ms", "250"], "3", 124),
            ("250ms", [], "3", 124),
            ("250ms", ["--timeout-ms", "251"], "1", 126),
        ]:
            with self.subTest(wall=wall, options=options):
                profile.write_text(source.replace('wall_time = "5m"', f'wall_time = "{wall}"'))
                result = self.cli("run", "--profile", str(profile), *options,
                                  "--", "/bin/sleep", seconds)
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_native_network_allows_only_listed_localhost_tcp_ports(self):
        source = (ROOT / "profiles/macos/tool-execution.toml").read_text()
        source = source.replace("[execution]", "[execution]\nallow_child_processes = false")
        policy = self.root / "localhost.toml"
        argv = ["run", "--profile", str(policy), "--", "/usr/bin/nc", "-nvz", "-w", "2"]

        with socket.socket() as allowed, socket.socket() as other, socket.socket(
            socket.AF_INET6
        ) as allowed_v6:
            for listener in (allowed, other):
                listener.bind(("127.0.0.1", 0))
                listener.listen()
            port = allowed.getsockname()[1]
            allowed_v6.bind(("::1", port))
            allowed_v6.listen()
            native = (
                "\n[backend.macos.seatbelt.network]\n"
                f"localhost_tcp_connect_ports = [{port}]\n"
            )
            policy.write_text(source)
            inherited = self.cli(*argv, "127.0.0.1", str(port))
            self.assertEqual(inherited.returncode, 0, inherited.stderr)
            policy.write_text(source + native)
            for host in ("127.0.0.1", "::1"):
                result = self.cli(*argv, host, str(port))
                self.assertEqual(result.returncode, 0, result.stderr)
            result = self.cli(*argv, "127.0.0.1", str(other.getsockname()[1]))
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(b"Operation not permitted", result.stderr)

            offline = (
                '\n[network]\ningress_default = "deny"\ndns = "deny"\n'
                '[network.egress]\ndefault = "deny"\nallow = []\n'
                '[network.tls]\nmode = "passthrough"\n[network.http]\nrules = []\n'
            )
            policy.write_text(source + offline)
            blocked = self.cli(*argv, "127.0.0.1", str(port))
            self.assertEqual(blocked.returncode, 1, blocked.stderr)
            policy.write_text(source + offline + native)
            conflict = self.cli(*argv, "127.0.0.1", str(port))
            self.assertEqual(conflict.returncode, 126, conflict.stderr)
            self.assertIn(b"conflicts with", conflict.stderr)

    def test_native_probe_observes_read_denial_and_executable_success(self):
        helper = self.cli("__seatbelt_probe", env={})
        self.assertEqual(helper.returncode, 0, helper.stderr)
        self.assertEqual(helper.stdout, b"")
        self.assertEqual(
            helper.stderr, b"hypershell probe: hosts read denied with EPERM\n"
        )

        result = self.cli("check", "--probe-only", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["scope"], "probe_only")
        self.assertEqual(report["backend"], "macos.seatbelt")
        self.assertEqual(report["boundary"], "process")
        self.assertEqual(report["cleanup_scope"], "process_group")
        probe = report["probe"]
        self.assertEqual(probe["blockers"], [])
        self.assertTrue(probe["details"]["seatbelt"])
        self.assertEqual(probe["controls"]["isolation"], "partial")
        self.assertEqual(probe["controls"]["capabilities.linux"], "not_applicable")
        self.assertEqual(probe["controls"]["syscalls"], "unsupported")
        self.assertNotIn("seccomp_ok", probe["details"])

    def test_policy_validation_and_explanation_never_claim_installation(self):
        policy, _ = self.profile()
        checked = self.cli("policy", "check", str(policy), "--json")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        declaration = json.loads(checked.stdout)
        self.assertTrue(declaration["schema_valid"])
        self.assertIsNone(declaration["generation"])
        self.assertIsNone(declaration["policy_hash"])
        self.assertEqual(len(declaration["document_hash"]), 64)
        self.assertNotIn("probe", declaration)

        explained = self.cli(
            "policy", "explain", str(policy), "--workspace", str(self.root), "--json"
        )
        self.assertEqual(explained.returncode, 126, explained.stderr)
        report = json.loads(explained.stdout)
        self.assertEqual(report["document_hash"], declaration["document_hash"])
        self.assertIsNone(report["policy_hash"])
        self.assertFalse(report["enforcement_installed"])
        self.assertEqual(report["execution"], "unavailable")
        self.assertIn("private", report["preparation_error"])

    def test_unsupported_v1_never_runs_the_cli_payload(self):
        policy, _ = self.profile()
        result = self.cli(
            "run", "--profile", str(policy), "--workspace", str(self.root), "--",
            "/bin/sh", "-c", "printf unexpected > marker",
        )
        self.assertEqual(result.returncode, 126, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"Seatbelt", result.stderr)
        self.assertIn(b"private", result.stderr)
        self.assertFalse((self.root / "marker").exists())

    def test_protocol_v3_registration_and_refusal_match_cli_document(self):
        from hypershell import HypershellError
        from hypershell.client import Client

        policy, source = self.profile()
        checked = self.cli("policy", "check", str(policy), "--json")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        digest = json.loads(checked.stdout)["document_hash"]
        marker = str(self.root / "marker")
        with Client(binary=RUNTIME) as client:
            self.assertEqual(client.handshake["proto"], 3)
            registered = client.request(
                "policy.register", source=source, workspace=str(self.root)
            )
            self.assertEqual(registered["type"], "policy_ok")
            self.assertEqual(registered["document_hash"], digest)
            with self.assertRaises(HypershellError) as caught:
                client.request(
                    "job.run",
                    instance_id=registered["instance_id"],
                    generation=registered["generation"],
                    argv=["/bin/sh", "-c", 'printf unexpected > "$1"', "sh", marker],
                )
            self.assertEqual(caught.exception.code, "policy_unsupported")
            self.assertEqual(caught.exception.exit_code, 126)
            self.assertEqual(client.request("job.list")["jobs"], [])
        self.assertFalse(Path(marker).exists())

    def test_exec_rules_apply_to_native_stdio_tasks(self):
        from hypershell import HypershellError
        from hypershell.client import Client
        from hypershell.result import Result

        source = (ROOT / "profiles/macos/tool-execution.toml").read_text()
        source = source.replace("[execution]", "[execution]\nallow_child_processes = false")
        source = source.partition("\n[exec_rules]")[0] + (
            "\n[exec_rules]\ndefault = 'deny'\n"
            "allowlist = [['/bin/echo', 'one argument']]\n"
        )

        with Client(binary=RUNTIME) as client:
            registered = client.request(
                "policy.register", source=source, workspace=str(self.root)
            )
            policy = {
                "instance_id": registered["instance_id"],
                "generation": registered["generation"],
            }
            with self.assertRaises(HypershellError) as caught:
                client.request(
                    "job.run", **policy,
                    argv=["/bin/sh", "-c", "printf unexpected > marker"],
                )
            self.assertEqual(caught.exception.code, "command_permission_denied")
            self.assertEqual(caught.exception.exit_code, 126)
            self.assertNotIn("job_id", caught.exception.details)
            self.assertEqual(client.request("job.list")["jobs"], [])
            self.assertFalse((self.root / "marker").exists())

            started = client.request("job.run", **policy, argv=["/bin/echo", "one argument"])
            for _ in range(10):
                finished = client.request("job.wait", job_id=started["job_id"], timeout_ms=1000)
                if finished["type"] == "job.done":
                    break
            else:
                self.fail("allowed macOS command did not finish")
            result = Result.from_wire(finished)
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertEqual(result.stdout, b"one argument\n")

    def test_no_fork_job_streams_both_pipes_before_exit(self):
        from unittest.mock import patch

        from hypershell import Sandbox
        from hypershell.client import Client

        source = (ROOT / "profiles/macos/tool-execution.toml").read_text()
        policy = self.root / "stream.toml"
        policy.write_text(source.replace("[execution]", "[execution]\nallow_child_processes = false"))
        # /bin/sh may emit a Seatbelt denial for /private/var/select/sh on stderr.
        # Run bash directly and use only builtins until the reader signals release.
        # Keep both ends open so the test can signal before bash enters read.
        fifo = self.root / "release"
        os.mkfifo(fifo)
        release = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        self.addCleanup(os.close, release)
        script = "printf out; printf err >&2; read -r signal < release && printf tail"
        argv = ["/bin/bash", "--noprofile", "--norc", "-c", script]
        seen = {"stdout": bytearray(), "stderr": bytearray()}
        with patch("hypershell.sandbox.Client", lambda: Client(binary=RUNTIME)):
            with Sandbox.from_file(policy, workspace=self.root) as sandbox:
                with sandbox.start(argv, timeout=5) as job:
                    for chunk in job.iter_output():
                        seen[chunk.stream].extend(chunk.data)
                        if seen["stdout"] == b"out" and seen["stderr"] == b"err":
                            os.write(release, b"go\n")
                    result = job.wait()
        self.assertTrue(result.ok, result.reason)
        self.assertEqual((result.stdout, result.stderr), (b"outtail", b"err"))
        self.assertEqual((seen["stdout"], seen["stderr"]), (result.stdout, result.stderr))

    def test_sandbox_refuses_unsupported_isolation_and_closes_cleanly(self):
        from unittest.mock import patch

        from hypershell import HypershellError, Sandbox
        from hypershell.client import Client

        policy, _ = self.profile()
        marker = self.root / "marker"
        with patch("hypershell.sandbox.Client", lambda: Client(binary=RUNTIME)):
            with Sandbox.from_file(policy, workspace=self.root) as sandbox:
                with self.assertRaises(HypershellError) as caught:
                    sandbox.run(
                        ["/bin/sh", "-c", 'printf unexpected > "$1"', "sh", str(marker)]
                    )
        self.assertEqual(caught.exception.code, "policy_unsupported")
        self.assertEqual(caught.exception.exit_code, 126)
        self.assertFalse(marker.exists())

    def helper(self, profile, argv, *, inherited=(), environment=None):
        # This entry installs the test SBPL in a separate disposable process.
        # Normal authoring/launch only goes through the v1 public policy path.
        read_fd, write_fd = os.pipe()
        try:
            keep = tuple(sorted({3, write_fd, *inherited}))

            def setup():
                os.dup2(write_fd, 3, inheritable=True)

            helper_environment = {
                "HYPERSHELL_TARGET_ENV_" + key: value
                for key, value in (environment or {}).items()
            }
            with subprocess.Popen(
                [str(RUNTIME), "__seatbelt_exec", profile, *argv],
                env=helper_environment,
                pass_fds=keep,
                preexec_fn=setup,
                start_new_session=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as process:
                os.close(write_fd)
                write_fd = None
                try:
                    stdout, stderr = process.communicate(timeout=5)
                finally:
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=5)
                frame = os.read(read_fd, 32)
                return process.returncode, stdout, stderr, frame
        finally:
            os.close(read_fd)
            if write_fd is not None:
                os.close(write_fd)

    def test_helper_reports_install_and_exec_failure_without_entering_target(self):
        marker = self.root / "must-not-exist"
        target = ["/bin/sh", "sh", "-c", 'printf unexpected > "$1"', "sh", str(marker)]
        cases = [
            ("(", target, errno.EPERM),
            ("(version 1)(allow default)(deny process-exec)", target, errno.EPERM),
            (
                "(version 1)(allow default)",
                [str(self.root / "missing-program"), "missing-program"],
                errno.ENOENT,
            ),
        ]
        for profile, argv, expected in cases:
            with self.subTest(profile=profile):
                code, stdout, stderr, frame = self.helper(profile, argv)
                self.assertEqual(code, 126, stderr)
                self.assertEqual(stdout, b"")
                self.assertEqual(frame, b"RE" + expected.to_bytes(4, sys.byteorder))
                self.assertFalse(marker.exists())

    def test_helper_confines_exact_file_read_and_closes_inherited_fd(self):
        fixture = self.root / 'sample " file'
        fixture.write_text("test-data")
        allowed = self.helper("(version 1)(allow default)", ["/bin/cat", "cat", str(fixture)])
        self.assertEqual((allowed[0], allowed[1], allowed[3]), (0, b"test-data", b"R"))
        profile = f"(version 1)(allow default)(deny file-read* (literal {json.dumps(str(fixture))}))"
        denied = self.helper(profile, ["/bin/cat", "cat", str(fixture)])
        self.assertNotEqual(denied[0], 0, denied[2])
        self.assertEqual(denied[1], b"")
        self.assertEqual(denied[3], b"R")

        with fixture.open("rb") as read_file:
            fd = fcntl.fcntl(read_file, fcntl.F_DUPFD_CLOEXEC, 10)
        try:
            closed = self.helper(
                "(version 1)(allow default)",
                ["/bin/cat", "cat", f"/dev/fd/{fd}"],
                inherited=(fd,),
            )
        finally:
            os.close(fd)
        self.assertNotEqual(closed[0], 0, closed[2])
        self.assertEqual(closed[1], b"")
        self.assertEqual(closed[3], b"R")
        self.assertEqual(fixture.read_text(), "test-data")

    def test_helper_passes_explicit_task_environment(self):
        status, stdout, stderr, frame = self.helper(
            "(version 1)(allow default)",
            ["/usr/bin/printenv", "printenv", "HYPERSHELL_TEST_VALUE"],
            environment={"HYPERSHELL_TEST_VALUE": "saved"},
        )
        self.assertEqual(status, 0, stderr)
        self.assertEqual(stdout, b"saved\n")
        self.assertEqual(frame, b"R")

    def test_cli_argument_errors_use_shared_exit_code(self):
        for argv in [
            ["bogus"],
            ["run", "--bogus", "--", "/usr/bin/true"],
            ["run"],
            ["serve"],
            ["run", "--job-scratch", str(self.root), "--", "/usr/bin/true"],
        ]:
            with self.subTest(argv=argv):
                result = self.cli(*argv)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"usage:", result.stderr)


if __name__ == "__main__":
    unittest.main()
