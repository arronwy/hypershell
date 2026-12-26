# Toolchain environment defaults that a job can replace.
job_environment_defaults = ["HOME", "TMPDIR", "CARGO_HOME", "npm_config_cache", "npm_config_store_dir", "PIP_CACHE_DIR"]
read_host_root = true
interpret_scripts = true
rustup_home = ".rustup"
cargo_home = ".cargo"

[cache]
npm_config_cache = ".npm"
npm_config_store_dir = ".local/share/pnpm/store"
PIP_CACHE_DIR = ".cache/pip"

[environment]
HOME = "${SANDBOX_TMP}"
CARGO_HOME = "${SANDBOX_TMP}/cargo"
npm_config_cache = "${SANDBOX_TMP}/npm-cache"
npm_config_store_dir = "${SANDBOX_TMP}/pnpm-store"
PIP_CACHE_DIR = "${SANDBOX_TMP}/pip-cache"
