//! Host path data embedded alongside the built-in profiles.

use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

/// Host extensions selected only by the trusted built-in registry.
/// The explicit absolute fields are the only paths outside the verified account home.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HostProfile {
    pub read_host_root: bool,
    pub deny_home: Vec<PathBuf>,
    pub deny_absolute: Vec<PathBuf>,
    pub optional_readonly_absolute: Vec<PathBuf>,
    pub environment: BTreeMap<String, String>,
    pub interpret_scripts: bool,
    pub cache: BTreeMap<String, PathBuf>,
    pub job_environment_defaults: BTreeSet<String>,
    pub install_roots: Vec<PathBuf>,
    pub command_dirs: Vec<PathBuf>,
    pub search_roots: Vec<PathBuf>,
    pub system_roots: Vec<String>,
    pub rustup_home: Option<PathBuf>,
    pub cargo_home: Option<PathBuf>,
}

const DEVELOPER_SOURCE: &str = include_str!("../../../profiles/developer.toml");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeveloperProfiles {
    environment: BTreeMap<String, String>,
    unix: UnixHostProfile,
    linux: HostProfile,
    macos: HostProfile,
    windows_mxc: HostProfile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnixHostProfile {
    read_host_root: bool,
    rustup_home: PathBuf,
    job_environment_defaults: BTreeSet<String>,
    deny_home: Vec<PathBuf>,
    deny_absolute: Vec<PathBuf>,
}

impl HostProfile {
    /// Parse the reviewed host extension for a qualified built-in backend.
    /// Custom declarations cannot supply a host extension.
    pub fn for_backend(backend: &str) -> Result<Option<Self>, toml::de::Error> {
        let mut config: DeveloperProfiles = toml::from_str(DEVELOPER_SOURCE)?;
        let (mut profile, unix) = match backend {
            "linux.process" => (config.linux, Some(config.unix)),
            "macos.seatbelt" => (config.macos, Some(config.unix)),
            "windows.mxc" => (config.windows_mxc, None),
            _ => return Ok(None),
        };
        if let Some(unix) = unix {
            profile.read_host_root = unix.read_host_root;
            profile.rustup_home = Some(unix.rustup_home);
            profile.job_environment_defaults = unix.job_environment_defaults;
            if profile.read_host_root {
                profile.deny_home.extend(unix.deny_home);
                profile.deny_absolute.extend(unix.deny_absolute);
            }
        }
        config.environment.append(&mut profile.environment);
        profile.environment = config.environment;
        Ok(Some(profile))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Component;

    #[test]
    fn developer_overlay_is_not_a_standalone_policy() {
        assert!(crate::v1::PolicyDocumentV1::parse(DEVELOPER_SOURCE).is_err());
    }

    #[test]
    fn embedded_paths_have_their_declared_scope() {
        for backend in ["linux.process", "macos.seatbelt", "windows.mxc"] {
            let profile = HostProfile::for_backend(backend).unwrap().unwrap();
            assert_eq!(profile.read_host_root, backend != "windows.mxc");
            assert_eq!(profile.cache.len(), 3);
            if backend == "windows.mxc" {
                assert_eq!(
                    profile.system_roots,
                    [
                        "HOST_WINDOWS",
                        "HOST_PROGRAM_FILES",
                        "HOST_PROGRAM_FILES_X64",
                        "HOST_PROGRAM_FILES_X86",
                    ]
                );
            }
            assert!(profile
                .deny_absolute
                .iter()
                .all(|path| path.to_string_lossy().starts_with('/')));
            assert!(profile
                .cache
                .values()
                .chain(&profile.deny_home)
                .chain(&profile.install_roots)
                .chain(&profile.command_dirs)
                .chain(&profile.search_roots)
                .chain(&profile.rustup_home)
                .chain(&profile.cargo_home)
                .all(|path| !path.as_os_str().is_empty()
                    && path
                        .components()
                        .all(|part| matches!(part, Component::Normal(_)))));
        }
        assert!(HostProfile::for_backend("windows.legacy")
            .unwrap()
            .is_none());
    }
}
