use super::v1::PolicyDocumentV1;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    path::{Component, Path, PathBuf},
};

#[derive(Default)]
pub(super) struct DevelopmentEnvironment {
    pub(super) read_only: BTreeSet<PathBuf>,
    pub(super) read_write: BTreeSet<PathBuf>,
    pub(super) writable_files: BTreeSet<PathBuf>,
    pub(super) cargo_cache_source: Option<PathBuf>,
    pub(super) environment: BTreeMap<OsString, OsString>,
}

impl DevelopmentEnvironment {
    pub(super) fn for_default(
        document: &PolicyDocumentV1,
        host: &BTreeMap<OsString, OsString>,
    ) -> Self {
        if document.runtime.backend == "windows.legacy" {
            return Self::default();
        }
        let Some(home) = super::compiler::account_home()
            .ok()
            .flatten()
            .filter(|home| home.is_absolute() && home.parent().is_some())
        else {
            return Self::default();
        };
        let local_app_data = system_local_app_data(document, &home);
        let mut plan = Self::for_home(document, host, &home, &system_roots());
        if let Some(path) = local_app_data {
            // PSEC uses this base to provision its per-container AppContainer
            // profile. Supplying the base does not grant filesystem access.
            plan.environment.insert("LOCALAPPDATA".into(), path.into());
        }
        plan
    }

    fn for_home(
        document: &PolicyDocumentV1,
        host: &BTreeMap<OsString, OsString>,
        home: &Path,
        system_roots: &[PathBuf],
    ) -> Self {
        let Ok(real_home) = home.canonicalize() else {
            return Self::default();
        };
        let mut plan = Self::default();
        let installs = InstallationPaths::new(home, &real_home, system_roots);
        let fallback = document.identity.environment.get("PATH").map(OsStr::new);
        let host_path = host_value(host, "PATH")
            .into_iter()
            .flat_map(std::env::split_paths);
        let mut paths = Vec::new();
        for path in host_path {
            if !path.is_absolute()
                || path.parent().is_none()
                || paths.contains(&path)
                || !installs.allows(&path)
                || path
                    .components()
                    .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
            {
                continue;
            }
            let Ok(physical) = fs::canonicalize(&path) else {
                continue;
            };
            if !installs.allows(&physical) || !physical.is_dir() {
                continue;
            }
            paths.push(path.clone());
            // A version's bin dir and the tree containing its DLLs/libraries
            // may be separate names. Only grant the version root if bin did
            // not redirect elsewhere.
            let grant = installs
                .version_root(&path)
                .filter(|_| {
                    path.strip_prefix(home)
                        .is_ok_and(|relative| real_home.join(relative) == physical)
                })
                .unwrap_or(&path);
            plan.read_only.insert(grant.to_owned());
            if installs.shims.contains(&path) {
                plan.read_only.extend(installs.shim_targets(&path));
            }
        }
        for path in fallback.into_iter().flat_map(std::env::split_paths) {
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
        #[cfg(unix)]
        if !document.identity.environment.contains_key("RUSTUP_HOME")
            && uses_rustup(&paths, &real_home)
        {
            plan.rustup_installation(home, &real_home, host);
        }
        if let Ok(value) = std::env::join_paths(paths) {
            if !value.is_empty() {
                plan.environment.insert("PATH".into(), value);
            }
        }

        plan.host_caches(home, &real_home, host);
        plan
    }

    #[cfg(unix)]
    fn rustup_installation(
        &mut self,
        home: &Path,
        real_home: &Path,
        host: &BTreeMap<OsString, OsString>,
    ) {
        let rustup = home.join(".rustup");
        if host_value(host, "RUSTUP_HOME").is_some_and(|value| {
            Path::new(value) != rustup && Path::new(value) != real_home.join(".rustup")
        }) {
            return;
        }
        let settings = rustup.join("settings.toml");
        let directories = [rustup.join("toolchains"), rustup.join("update-hashes")];
        if cache_file(home, real_home, &settings)
            && directories
                .iter()
                .all(|path| cache_directory(home, real_home, path))
        {
            // Let rustup resolve the installed default or the workspace's
            // requested version. The root and mutable state remain ungranted.
            self.environment
                .insert("RUSTUP_HOME".into(), rustup.into_os_string());
            self.read_only
                .extend(directories.into_iter().chain([settings]));
        }
    }

    fn host_caches(&mut self, home: &Path, real_home: &Path, host: &BTreeMap<OsString, OsString>) {
        for (variable, relative) in [
            (
                "npm_config_cache",
                if cfg!(windows) {
                    "AppData/Local/npm-cache"
                } else {
                    ".npm"
                },
            ),
            ("npm_config_store_dir", PNPM_STORE),
            ("PIP_CACHE_DIR", PIP_CACHE),
        ] {
            let path = home.join(relative);
            if cache_directory(home, real_home, &path) {
                self.environment
                    .insert(variable.into(), path.as_os_str().to_owned());
                self.read_write.insert(path);
            }
        }
        if cfg!(any(target_os = "linux", windows)) {
            self.cargo_cache(home, real_home, host);
        }
    }

    fn cargo_cache(&mut self, home: &Path, real_home: &Path, host: &BTreeMap<OsString, OsString>) {
        let cargo = home.join(".cargo");
        // Linux mounts exact grants in a private view. MXC denies access to an
        // existing ungranted config file, which Cargo reports as a fatal error
        // instead of treating it as absent. Keep its task-private home in that case.
        if cfg!(windows) && !absent_cargo_config(&cargo) {
            return;
        }
        if host_value(host, "CARGO_HOME").is_some_and(|value| Path::new(value) != cargo) {
            return;
        }
        let registry = cargo.join("registry");
        let locks = [
            cargo.join(".package-cache"),
            cargo.join(".package-cache-mutate"),
        ];
        if !cache_directory(home, real_home, &registry)
            || locks.iter().any(|lock| !cache_file(home, real_home, lock))
        {
            return;
        }
        if cfg!(target_os = "linux") {
            // The launcher's private Cargo home keeps Git, configuration, and
            // the cache database separate from the shared registry.
            self.cargo_cache_source = Some(cargo);
            self.environment
                .insert("CARGO_CACHE_AUTO_CLEAN_FREQUENCY".into(), "never".into());
        } else {
            let database = cargo.join(".global-cache");
            if cache_file(home, real_home, &database) {
                self.writable_files.insert(database);
            } else if !missing(&database) {
                return;
            }
            self.environment
                .insert("CARGO_HOME".into(), cargo.into_os_string());
        }
        self.read_write.insert(registry);
        self.writable_files.extend(locks);
    }
}

#[cfg(windows)]
const PNPM_STORE: &str = "AppData/Local/pnpm/store";
#[cfg(target_os = "macos")]
const PNPM_STORE: &str = "Library/pnpm/store";
#[cfg(not(any(windows, target_os = "macos")))]
const PNPM_STORE: &str = ".local/share/pnpm/store";
#[cfg(windows)]
const PIP_CACHE: &str = "AppData/Local/pip/Cache";
#[cfg(target_os = "macos")]
const PIP_CACHE: &str = "Library/Caches/pip";
#[cfg(not(any(windows, target_os = "macos")))]
const PIP_CACHE: &str = ".cache/pip";

#[cfg(unix)]
fn uses_rustup(paths: &[PathBuf], real_home: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let bin = real_home.join(".cargo/bin");
    let Ok(proxy) = fs::symlink_metadata(bin.join("rustup")) else {
        return false;
    };
    if !proxy.is_file() {
        return false;
    }
    // rustup installs cargo/rustc as links to the same executable. Inspect
    // the first callable tool from the already filtered, effective PATH.
    ["cargo", "rustc"].iter().any(|program| {
        paths
            .iter()
            .find_map(|directory| {
                let entry = fs::metadata(directory.join(program)).ok()?;
                (entry.is_file() && entry.mode() & 0o111 != 0).then_some(entry)
            })
            .is_some_and(|entry| entry.dev() == proxy.dev() && entry.ino() == proxy.ino())
    })
}

fn host_value<'a>(host: &'a BTreeMap<OsString, OsString>, name: &str) -> Option<&'a OsStr> {
    host.get(OsStr::new(name))
        .or_else(|| {
            cfg!(windows)
                .then(|| {
                    host.iter()
                        .find(|(key, _)| key.eq_ignore_ascii_case(name))
                        .map(|(_, value)| value)
                })
                .flatten()
        })
        .map(OsString::as_os_str)
}

fn child_of(path: &Path, root: &Path) -> bool {
    if cfg!(windows) {
        let mut path = path.components();
        root.components().all(|part| {
            path.next()
                .is_some_and(|path| path.as_os_str().eq_ignore_ascii_case(part.as_os_str()))
        }) && path.next().is_some()
    } else {
        path != root && path.starts_with(root)
    }
}

#[cfg(windows)]
fn system_roots() -> Vec<PathBuf> {
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX64, FOLDERID_ProgramFilesX86, FOLDERID_Windows,
    };
    [
        FOLDERID_ProgramFiles,
        FOLDERID_ProgramFilesX64,
        FOLDERID_ProgramFilesX86,
        FOLDERID_Windows,
    ]
    .iter()
    .filter_map(|folder| super::compiler::windows_known_folder(folder).ok().flatten())
    .collect()
}

#[cfg(windows)]
fn system_local_app_data(document: &PolicyDocumentV1, home: &Path) -> Option<PathBuf> {
    if document.runtime.backend != "windows.mxc"
        || !document
            .identity
            .environment
            .get("LOCALAPPDATA")
            .is_some_and(|value| value == "${SANDBOX_TMP}")
    {
        return None;
    }
    let path = token_local_app_data()?;
    let real_home = home.canonicalize().ok()?;
    cache_directory(home, &real_home, &path).then_some(path)
}

#[cfg(windows)]
fn token_local_app_data() -> Option<PathBuf> {
    use std::{
        os::windows::{
            ffi::OsStringExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        ptr::null_mut,
    };
    use windows_sys::Win32::{
        Security::{TOKEN_DUPLICATE, TOKEN_QUERY},
        System::{
            Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    };

    // KnownFolder expansion for LocalAppData can use the process's USERPROFILE
    // even with an explicit token. Ask Userenv for the actual account's
    // environment without inheriting the current process environment.
    let mut token = null_mut();
    // SAFETY: OpenProcessToken writes one owned handle on success.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) }
        == 0
    {
        return None;
    }
    // SAFETY: This process owns the successful OpenProcessToken result.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut block = null_mut();
    // SAFETY: The token remains live and Userenv writes the resulting pointer here.
    if unsafe { CreateEnvironmentBlock(&mut block, token.as_raw_handle(), 0) } == 0 {
        return None;
    }
    // SAFETY: Userenv guarantees NUL-terminated UTF-16 entries followed by a
    // terminating NUL. Copy only the desired value before releasing the block.
    let path = unsafe {
        let mut entry = block.cast::<u16>();
        let mut path = None;
        while *entry != 0 {
            let mut length = 0;
            while *entry.add(length) != 0 {
                length += 1;
            }
            let units = std::slice::from_raw_parts(entry, length);
            if let Some(equals) = units.iter().position(|unit| *unit == u16::from(b'=')) {
                if OsString::from_wide(&units[..equals]).eq_ignore_ascii_case("LOCALAPPDATA") {
                    path = Some(PathBuf::from(OsString::from_wide(&units[equals + 1..])));
                    break;
                }
            }
            entry = entry.add(length + 1);
        }
        DestroyEnvironmentBlock(block);
        path
    };
    path
}

#[cfg(not(windows))]
fn system_local_app_data(_document: &PolicyDocumentV1, _home: &Path) -> Option<PathBuf> {
    None
}

#[cfg(not(windows))]
fn system_roots() -> Vec<PathBuf> {
    Vec::new()
}

struct InstallationPaths {
    shims: Vec<PathBuf>,
    trees: Vec<PathBuf>,
    versioned: Vec<PathBuf>,
}

impl InstallationPaths {
    fn new(home: &Path, real_home: &Path, system: &[PathBuf]) -> Self {
        const SHIMS: &[&str] = &[
            ".cargo/bin",
            ".local/bin",
            ".volta/bin",
            ".asdf/shims",
            ".local/share/mise/shims",
            "AppData/Roaming/npm",
            "scoop/shims",
        ];
        const TREES: &[&str] = &[".nvm/versions", "AppData/Local/Programs", "scoop/apps"];
        const VERSIONED: &[&str] = &[
            ".rustup/toolchains",
            ".local/opt",
            ".local/lib/node_modules",
            ".asdf/installs",
            ".local/share/mise/installs",
        ];
        let in_home = |names: &[&str]| {
            names
                .iter()
                .flat_map(|name| [home.join(name), real_home.join(name)])
                .collect::<Vec<_>>()
        };
        let mut trees = in_home(TREES);
        trees.extend(system.iter().cloned());
        trees.extend(system.iter().filter_map(|root| root.canonicalize().ok()));
        Self {
            shims: in_home(SHIMS),
            trees,
            versioned: in_home(VERSIONED),
        }
    }

    fn allows(&self, path: &Path) -> bool {
        self.shims.iter().any(|root| path == root)
            || self
                .trees
                .iter()
                .chain(&self.versioned)
                .any(|root| child_of(path, root))
            || (!cfg!(windows) && unix_installation(path))
    }

    fn version_root<'a>(&self, path: &'a Path) -> Option<&'a Path> {
        let root = path.parent()?;
        (path.file_name() == Some(OsStr::new("bin"))
            && self.versioned.iter().any(|base| child_of(root, base)))
        .then_some(root)
    }

    fn shim_targets<'a>(&'a self, shim: &Path) -> impl Iterator<Item = PathBuf> + 'a {
        fs::read_dir(shim)
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|entry| {
                if !entry.file_type().ok()?.is_symlink() {
                    return None;
                }
                let target = entry.path().canonicalize().ok()?;
                if !target.is_file() {
                    return None;
                }
                self.version_root(target.parent()?).map(Path::to_owned)
            })
    }
}

fn unix_installation(path: &Path) -> bool {
    [
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
    ]
    .iter()
    .any(|root| path == Path::new(root))
        || (path
            .file_name()
            .is_some_and(|leaf| leaf == "bin" || leaf == "MacOS")
            && ["/opt", "/Library/Developer", "/Applications"]
                .iter()
                .any(|root| child_of(path, Path::new(root))))
}

fn absent_cargo_config(home: &Path) -> bool {
    ["config", "config.toml"]
        .iter()
        .all(|name| missing(&home.join(name)))
}

fn missing(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

fn cache_file(home: &Path, real_home: &Path, path: &Path) -> bool {
    cache_path(home, real_home, path) && singly_linked_file(path)
}

#[cfg(unix)]
fn singly_linked_file(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file() && metadata.nlink() == 1)
}

#[cfg(windows)]
fn singly_linked_file(path: &Path) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
    };
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file owns the handle and info is a live writable out buffer.
    let valid = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } != 0;
    valid
        && info.nNumberOfLinks == 1
        && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
        && file.metadata().is_ok_and(|metadata| metadata.is_file())
}

#[cfg(not(any(unix, windows)))]
fn singly_linked_file(_path: &Path) -> bool {
    false
}

fn cache_directory(home: &Path, real_home: &Path, path: &Path) -> bool {
    path.is_dir() && cache_path(home, real_home, path)
}

fn cache_path(home: &Path, real_home: &Path, path: &Path) -> bool {
    path.strip_prefix(home).is_ok_and(|relative| {
        !relative.as_os_str().is_empty()
            && path
                .canonicalize()
                .is_ok_and(|real| real == real_home.join(relative))
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn cargo_config_must_be_absent_in_host_path_view() {
        let root =
            std::env::temp_dir().join(format!("hypershell-cargo-config-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        assert!(absent_cargo_config(&root));
        fs::write(root.join("config.toml"), "private config").unwrap();
        assert!(!absent_cargo_config(&root));
        fs::remove_file(root.join("config.toml")).unwrap();
        symlink(root.join("missing"), root.join("config")).unwrap();
        assert!(!absent_cargo_config(&root));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cargo_reuses_registry_but_not_git_configuration_or_shared_locks() {
        let home =
            std::env::temp_dir().join(format!("hypershell-cargo-cache-{}", std::process::id()));
        let cargo = home.join(".cargo");
        let registry = cargo.join("registry");
        let git = cargo.join("git/db/private-repository");
        fs::create_dir_all(&registry).unwrap();
        fs::create_dir_all(&git).unwrap();
        fs::write(git.join("config"), "private remote settings").unwrap();
        let lock = cargo.join(".package-cache");
        let mutate = cargo.join(".package-cache-mutate");
        fs::write(&lock, "").unwrap();
        fs::write(&mutate, "").unwrap();
        let mut plan = DevelopmentEnvironment::default();
        plan.cargo_cache(&home, &home, &BTreeMap::new());
        assert_eq!(plan.read_write, BTreeSet::from([registry]));
        assert_eq!(plan.writable_files, BTreeSet::from([lock.clone(), mutate]));
        assert_eq!(plan.cargo_cache_source, Some(cargo));
        assert!(!plan.environment.contains_key(OsStr::new("CARGO_HOME")));
        fs::hard_link(&lock, home.join("other-lock-name")).unwrap();
        let mut denied = DevelopmentEnvironment::default();
        denied.cargo_cache(&home, &home, &BTreeMap::new());
        assert!(denied.environment.is_empty());
        assert!(denied.read_write.is_empty());
        assert!(denied.writable_files.is_empty());
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn rustup_requires_a_selected_proxy_and_only_grants_installed_state() {
        use std::os::unix::fs::PermissionsExt;

        let home = std::env::temp_dir().join(format!("hypershell-rustup-{}", std::process::id()));
        let bin = home.join(".cargo/bin");
        let rustup = home.join(".rustup");
        let toolchains = rustup.join("toolchains");
        let hashes = rustup.join("update-hashes");
        for directory in [&bin, &toolchains, &hashes] {
            fs::create_dir_all(directory).unwrap();
        }
        let proxy = bin.join("rustup");
        fs::write(&proxy, "synthetic rustup image").unwrap();
        fs::set_permissions(&proxy, fs::Permissions::from_mode(0o700)).unwrap();
        fs::hard_link(&proxy, bin.join("cargo")).unwrap();
        let settings = rustup.join("settings.toml");
        fs::write(&settings, "synthetic settings").unwrap();
        let profile =
            PolicyDocumentV1::parse(include_str!("../../../../profiles/default.toml")).unwrap();
        let mut host = BTreeMap::from([("PATH".into(), bin.clone().into_os_string())]);
        let enabled = DevelopmentEnvironment::for_home(&profile, &host, &home, &[]);
        assert_eq!(
            enabled.environment.get(OsStr::new("RUSTUP_HOME")),
            Some(&rustup.into_os_string())
        );
        assert_eq!(
            enabled.read_only,
            BTreeSet::from([bin.clone(), hashes, settings, toolchains])
        );

        host.insert("RUSTUP_HOME".into(), home.join("custom").into_os_string());
        let custom_home = DevelopmentEnvironment::for_home(&profile, &host, &home, &[]);
        assert!(!custom_home
            .environment
            .contains_key(OsStr::new("RUSTUP_HOME")));
        host.remove(OsStr::new("RUSTUP_HOME"));
        fs::remove_file(bin.join("cargo")).unwrap();
        fs::write(bin.join("cargo"), "not a rustup proxy").unwrap();
        fs::set_permissions(bin.join("cargo"), fs::Permissions::from_mode(0o700)).unwrap();
        let direct = DevelopmentEnvironment::for_home(&profile, &host, &home, &[]);
        assert_eq!(direct.read_only, BTreeSet::from([bin]));
        assert!(!direct.environment.contains_key(OsStr::new("RUSTUP_HOME")));
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn default_limits_host_path_and_cache_grants() {
        let root =
            std::env::temp_dir().join(format!("hypershell-development-{}", std::process::id()));
        let home = root.join("home");
        let bin = home.join(".local/bin");
        let cache = home.join(".cache/pip");
        let private = home.join("private");
        let installation = home.join(".local/opt/demo");
        let npm = home.join(".local/lib/node_modules/npm");
        for path in [
            &bin,
            &cache,
            &private,
            &installation.join("bin"),
            &npm.join("bin"),
        ] {
            fs::create_dir_all(path).unwrap();
        }
        fs::write(installation.join("bin/tool"), "synthetic application").unwrap();
        fs::write(private.join("private-data"), "synthetic private").unwrap();
        symlink(installation.join("bin/tool"), bin.join("tool")).unwrap();
        fs::write(npm.join("bin/npm-cli.js"), "synthetic npm").unwrap();
        symlink(npm.join("bin/npm-cli.js"), bin.join("npm")).unwrap();
        symlink(private.join("private-data"), bin.join("private-data")).unwrap();
        fs::create_dir_all(home.join(".volta")).unwrap();
        symlink(&private, home.join(".volta/bin")).unwrap();
        symlink(&private, home.join(".npm")).unwrap();
        fs::create_dir_all(home.join(".local/share")).unwrap();
        symlink(&private, home.join(".local/share/pnpm")).unwrap();
        let host = BTreeMap::from([
            ("HOME".into(), home.clone().into_os_string()),
            (
                "PATH".into(),
                std::env::join_paths([&home, &bin, &private, &home.join(".volta/bin")]).unwrap(),
            ),
        ]);
        let document =
            PolicyDocumentV1::parse(include_str!("../../../../profiles/default.toml")).unwrap();
        let plan = DevelopmentEnvironment::for_home(&document, &host, &home, &[]);
        assert_eq!(
            plan.read_only,
            BTreeSet::from([bin.clone(), installation, npm])
        );
        assert_eq!(plan.read_write, BTreeSet::from([cache.clone()]));
        assert_eq!(
            plan.environment.get(OsStr::new("PIP_CACHE_DIR")),
            Some(&cache.into_os_string())
        );
        let path = plan.environment.get(OsStr::new("PATH")).unwrap();
        assert_eq!(std::env::split_paths(path).next(), Some(bin));
        assert!(!home.join(".cargo").exists());
        assert!(!private.join("store").exists());
        assert!(!plan.environment.contains_key(OsStr::new("CARGO_HOME")));
        assert!(!plan
            .environment
            .contains_key(OsStr::new("npm_config_cache")));
        fs::remove_dir_all(root).unwrap();
    }
}
