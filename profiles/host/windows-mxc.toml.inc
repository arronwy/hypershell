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
