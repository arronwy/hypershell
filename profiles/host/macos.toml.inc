# Toolchain environment defaults that a job can replace.
job_environment_defaults = ["HOME", "TMPDIR", "CARGO_HOME", "npm_config_cache", "npm_config_store_dir", "PIP_CACHE_DIR"]
read_host_root = true
rustup_home = ".rustup"

[cache]
npm_config_cache = ".npm"
npm_config_store_dir = "Library/pnpm/store"
PIP_CACHE_DIR = "Library/Caches/pip"
