"""Run real Linux development commands twice under the explicit default profile."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


FIRST_BUILD = r"""
test -z "$(ls -A "$HOME")"
test ! -r "$1"
test ! -w "$RUSTUP_HOME"
getent hosts registry.npmjs.org
curl --fail --silent --show-error https://registry.npmjs.org/is-number >/dev/null
npm install --no-audit --no-fund
npm run check
npm install --prefix .tooling --no-audit --no-fund pnpm@10.34.10
cd pnpm
../.tooling/node_modules/.bin/pnpm install --store-dir .pnpm-store
../.tooling/node_modules/.bin/pnpm run check
cd ..
python3 -m venv .venv
.venv/bin/python -m pip --disable-pip-version-check install idna==3.11
"""

REENTER = r"""
test -z "$(ls -A "$HOME")"
test ! -r "$1"
test ! -w "$RUSTUP_HOME"
npm run check
cd pnpm
../.tooling/node_modules/.bin/pnpm install --frozen-lockfile --store-dir .pnpm-store
../.tooling/node_modules/.bin/pnpm run check
cd ..
"""

BUILD = r"""
. .venv/bin/activate
python -c "import idna; assert idna.__version__ == '3.11'"
test "$(cargo run --quiet)" = 54
cc sample.c -o sample-c
c++ sample.cpp -o sample-cpp
test "$(./sample-c)" = C-54
test "$(./sample-cpp)" = C++-54
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    options = parser.parse_args()
    runtime = options.runtime.resolve(strict=True)

    with tempfile.TemporaryDirectory(prefix="hypershell-build-test-") as directory:
        root = Path(directory)
        workspace = root / "work"
        workspace.mkdir()
        outside = root / "outside.txt"
        outside.write_text("host fixture\n")
        (workspace / "pnpm").mkdir()
        (workspace / "src").mkdir()
        package = json.dumps({
            "scripts": {"check": "node check.cjs"},
            "dependencies": {"is-number": "7.0.0"},
        })
        for project in (workspace, workspace / "pnpm"):
            (project / "package.json").write_text(package)
            (project / "check.cjs").write_text(
                "if (!require('is-number')(54)) process.exit(1);\n"
            )
        (workspace / "Cargo.toml").write_text(
            '[package]\nname = "build-fixture"\nversion = "0.1.0"\nedition = "2021"\n'
            '[dependencies]\nitoa = "=1.0.19"\n'
        )
        (workspace / "src/main.rs").write_text(
            'fn main() { println!("{}", itoa::Buffer::new().format(54)); }\n'
        )
        (workspace / "sample.c").write_text('#include <stdio.h>\nint main(void){puts("C-54");}\n')
        (workspace / "sample.cpp").write_text(
            '#include <iostream>\nint main(){std::cout << "C++-54\\n";}\n'
        )

        command = [str(runtime), "run", "--profile", "default", "--workspace", str(workspace)]
        for phase, setup in (("first build", FIRST_BUILD), ("workspace reentry", REENTER)):
            print(phase, flush=True)
            subprocess.run(
                [*command, "--", "/bin/sh", "-ec", setup + BUILD, "sh", str(outside)],
                check=True,
                timeout=300,
            )
        assert outside.read_text() == "host fixture\n"


if __name__ == "__main__":
    main()
