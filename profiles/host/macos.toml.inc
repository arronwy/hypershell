# Toolchain environment defaults that a job can replace.
job_environment_defaults = ["HOME", "TMPDIR", "CARGO_HOME", "npm_config_cache", "npm_config_store_dir", "PIP_CACHE_DIR"]
read_host_root = true
rustup_home = ".rustup"
optional_readonly_absolute = [
    # System shell selector and LibreSSL configuration/CA files used by toolchains.
    "/private/var/select",
    "/private/etc/ssl/openssl.cnf",
    "/private/etc/ssl/cert.pem",
]

[cache]
npm_config_cache = ".npm"
npm_config_store_dir = "Library/pnpm/store"
PIP_CACHE_DIR = "Library/Caches/pip"

[environment]
CARGO_HOME = "${SANDBOX_TMP}/cargo"
npm_config_cache = "${SANDBOX_TMP}/npm-cache"
npm_config_store_dir = "${SANDBOX_TMP}/pnpm-store"
PIP_CACHE_DIR = "${SANDBOX_TMP}/pip-cache"
