cargo_home = ".cargo"
install_roots = [
    ".nvm/versions",
    ".rustup/toolchains",
    ".local/opt",
    ".local/lib/node_modules",
    ".asdf/installs",
    ".local/share/mise/installs",
    "scoop/apps",
]
command_dirs = [
    ".cargo/bin",
    ".local/bin",
    ".volta/bin",
    ".asdf/shims",
    ".local/share/mise/shims",
    "AppData/Roaming/npm",
    "scoop/shims",
]
search_roots = [
    "AppData/Local/Programs",
]

system_roots = [
    "HOST_WINDOWS",
    "HOST_PROGRAM_FILES",
    "HOST_PROGRAM_FILES_X64",
    "HOST_PROGRAM_FILES_X86",
]

[cache]
npm_config_cache = "AppData/Local/npm-cache"
npm_config_store_dir = "AppData/Local/pnpm/store"
PIP_CACHE_DIR = "AppData/Local/pip/Cache"

[environment]
PATHEXT = ".COM;.EXE;.BAT;.CMD"
HOME = "${SANDBOX_TMP}"
USERPROFILE = "${SANDBOX_TMP}"
TMPDIR = "${SANDBOX_TMP}"
CARGO_HOME = "${SANDBOX_TMP}/cargo"
npm_config_cache = "${SANDBOX_TMP}/npm-cache"
npm_config_store_dir = "${SANDBOX_TMP}/pnpm-store"
PIP_CACHE_DIR = "${SANDBOX_TMP}/pip-cache"
