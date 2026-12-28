"""Verify the broker's queue duration reaches the Python SDK on Windows."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import shutil
import time

from hypershell import Sandbox
from legacy_deletion import acl_state, fixture_parent, reservation_paths, wait_for_marker


def lease_sid(powershell, workspace):
    [sddl] = acl_state(powershell, workspace, [workspace])
    capabilities = set(re.findall(r"S-1-9(?:-[0-9]+){4}(?=\))", sddl))
    assert len(capabilities) == 1, f"Expected one active Legacy lease capability in {sddl}"
    return capabilities.pop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace-parent", required=True, type=Path)
    parser.add_argument(
        "--legacy-profile", type=Path,
        default=Path(__file__).resolve().parents[2] / "profiles/windows/legacy-tool-execution.toml",
        help="source for an incompatible policy with identical workspace grants",
    )
    args = parser.parse_args()
    parent = args.workspace_parent.resolve(strict=True)
    root = fixture_parent(parent, "hs-legacy-queue-duration-")
    a, b = root / "a", root / "b"
    a.mkdir()
    b.mkdir()
    a_reservations = reservation_paths(a)
    b_reservations = reservation_paths(b)
    ps = str(Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe")

    def run(workspace, script, profile=None):
        sandbox = (
            Sandbox.from_file(profile, workspace=workspace)
            if profile is not None else Sandbox(profile="windows-legacy", workspace=workspace)
        )
        with sandbox:
            return sandbox.run([ps, "-NoProfile", "-Command", script], timeout=20)

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(run, a, "Set-Content ready yes; Start-Sleep -Seconds 7")
            assert wait_for_marker(a / "ready", first.done)
            second = executor.submit(run, b, "Write-Output second")
            one, two = first.result(), second.result()
        print(f"A1 queue={one.queue_duration}s; B1 queue={two.queue_duration}s")
        assert one.exit_code == two.exit_code == 0
        assert two.execution["shared_workspace_cleanup_pending"] is True
        assert two.queue_duration >= 2, two.queue_duration
        assert not (a / ".agents").exists(), "switch must remove the previous workspace reservation"

        reservation = b / ".agents"
        first_lease = lease_sid(ps, b)
        time.sleep(31)  # Exceed the former lease expiry.
        assert lease_sid(ps, b) == first_lease, "the retained lease must have no idle expiry"
        assert run(b, "Write-Output reused").exit_code == 0
        assert lease_sid(ps, b) == first_lease, "consecutive jobs must reuse the lease"

        source = args.legacy_profile.read_text(encoding="utf-8")
        alternate = root / "alternate.toml"
        alternate.write_text(source.replace('name = "windows-legacy"', 'name = "lease-test"'), encoding="utf-8")
        assert run(b, "Write-Output incompatible", alternate).exit_code == 0
        assert lease_sid(ps, b) != first_lease, "policy change must replace the lease"

        failure = run(b, "exit 23", alternate)
        assert failure.exit_code == 23
        assert failure.execution["shared_workspace_cleanup_pending"] is False
        assert not reservation.exists(), "failed workload must retire the lease"
        assert run(b, "Write-Output recovered", alternate).exit_code == 0
        assert reservation.is_dir()
        assert run(a, "exit 23").exit_code == 23
        assert not any(path.exists() for path in a_reservations + b_reservations)
        print("Verified workspace and policy switches, persistent lease reuse, and failure cleanup.")
    finally:
        if not any(path.exists() for path in a_reservations + b_reservations):
            shutil.rmtree(root)
        else:
            print(f"Retained fixture for cleanup inspection: {root}")


if __name__ == "__main__":
    main()
