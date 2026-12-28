"""Check native MXC default installation reads and workspace write boundaries."""

import argparse
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def quote(path):
    return "'" + str(path).replace("'", "''") + "'"


def run(runtime, shell, workspace, script, environment, profile="default", restrictions=None):
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    options = ["--restrictions", json.dumps(restrictions)] if restrictions else []
    subprocess.run(
        [str(runtime), "run", "--profile", str(profile), "--workspace", str(workspace), *options, "--", str(shell),
         "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        cwd=workspace, env=environment, check=True, timeout=45,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--profile-file", type=Path)
    args = parser.parse_args()
    system = Path(os.environ["SystemRoot"]) / "System32"
    shell = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    install_root = Path.home() / ".nvm" / "versions"
    new_parents = [path for path in (install_root, install_root.parent) if not path.exists()]
    install_root.mkdir(parents=True, exist_ok=True)
    try:
        with (tempfile.TemporaryDirectory(prefix="hs-install-", dir=install_root) as tool_dir,
              tempfile.TemporaryDirectory(prefix="hs-mxc-read-scope-") as fixture):
            root = Path(fixture)
            workspace, neighboring = root / "workspace", root / "neighboring"
            workspace.mkdir()
            neighboring.mkdir()
            private = neighboring / ".npmrc"
            private.write_text("synthetic credential", encoding="ascii")
            link = workspace / "host-alias"
            subprocess.run(
                [str(system / "cmd.exe"), "/d", "/c", "mklink", "/j", str(link), str(neighboring)],
                check=True, capture_output=True, timeout=10,
            )
            project = workspace / ".npmrc"
            project.write_text("project mirror", encoding="ascii")
            for path in (workspace / "one.txt", workspace / "two.txt"):
                path.write_text("disposable", encoding="ascii")
            tools = [Path(tool_dir) / version / "read-scope.exe" for version in ("v1", "v2")]
            for tool in tools:
                tool.parent.mkdir()
                shutil.copy2(system / "whoami.exe", tool)
            path_check = f"""
$paths = $env:PATH.Split(';')
if ($paths -contains {quote(neighboring)}) {{ throw 'unapproved directory in PATH' }}
if ([Array]::IndexOf($paths, {quote(tools[0].parent)}) -lt 0 -or
    [Array]::IndexOf($paths, {quote(tools[0].parent)}) -ge [Array]::IndexOf($paths, {quote(tools[1].parent)})) {{
    throw 'approved PATH directories missing or out of order'
}}
& read-scope.exe | Out-Null
if ($LASTEXITCODE) {{ throw 'approved tool failed via PATH' }}
"""
            script = f"""
$ErrorActionPreference = 'Stop'
if ((Get-Content -LiteralPath {quote(project)}) -ne 'project mirror') {{
    throw 'project configuration is unreadable'
}}
foreach ($tool in @({', '.join(quote(tool) for tool in tools)})) {{
    & $tool | Out-Null
    if ($LASTEXITCODE) {{ throw "approved tool failed: $tool" }}
    try {{
        [IO.File]::Delete($tool)
        throw "installation is writable: $tool"
    }} catch [System.UnauthorizedAccessException] {{}}
}}
foreach ($path in @({quote(private)}, {quote(link / private.name)})) {{
    try {{
        [IO.File]::ReadAllText($path) | Out-Null
        throw "host credential is readable: $path"
    }} catch [System.UnauthorizedAccessException] {{}}
}}
try {{
    [IO.File]::Delete({quote(private)})
    throw 'neighboring host credential is writable'
}} catch [System.UnauthorizedAccessException] {{}}
Remove-Item -LiteralPath @('one.txt', 'two.txt')
{path_check}
"""
            environment = os.environ | {
                "PROGRAMFILES": str(neighboring),
                "PROGRAMW6432": str(neighboring),
                "PROGRAMFILES(X86)": str(neighboring),
                "PATH": os.pathsep.join([str(neighboring), *(str(tool.parent) for tool in tools), os.environ["PATH"]]),
            }
            run(args.runtime.resolve(), shell, workspace, script, environment)
            if args.profile_file:
                for path in (workspace / "one.txt", workspace / "two.txt"):
                    path.write_text("disposable", encoding="ascii")
                run(args.runtime.resolve(), shell, workspace, script, environment,
                    profile=args.profile_file.resolve())
            narrowed = f"""
$ErrorActionPreference = 'Stop'
if ($env:PATH.Split(';') -contains {quote(tools[0].parent)}) {{
    throw 'denied directory returned to PATH'
}}
if ((Get-Command read-scope.exe).Source -ne {quote(tools[1])}) {{
    throw 'resolved tool did not come from the remaining approved directory'
}}
"""
            run(args.runtime.resolve(), shell, workspace, narrowed, environment,
                restrictions={"filesystem": {"deny": [tools[0].parent.as_posix()]}})
            assert all(tool.is_file() for tool in tools)
            assert private.read_text(encoding="ascii") == "synthetic credential"
            assert not (workspace / "one.txt").exists()
            assert not (workspace / "two.txt").exists()
            print("PASS MXC installation versions, project config, write boundary and bulk deletion")
    finally:
        for path in new_parents:
            try:
                path.rmdir()
            except OSError:
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
