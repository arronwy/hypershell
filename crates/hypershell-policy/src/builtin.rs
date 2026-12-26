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

impl HostProfile {
    /// Parse the reviewed host extension for a qualified built-in backend.
    /// Custom declarations cannot supply a host extension.
    pub fn for_backend(backend: &str) -> Result<Option<Self>, toml::de::Error> {
        let source = match backend {
            "linux.process" => include_str!("../../../profiles/host/linux.toml.inc"),
            "macos.seatbelt" => include_str!("../../../profiles/host/macos.toml.inc"),
            "windows.mxc" => include_str!("../../../profiles/host/windows-mxc.toml.inc"),
            _ => return Ok(None),
        };
        let mut profile: Self = toml::from_str(source)?;
        if profile.read_host_root {
            let sensitive: Self = toml::from_str(include_str!(
                "../../../profiles/host/unix-sensitive.toml.inc"
            ))?;
            profile.deny_home.extend(sensitive.deny_home);
            profile.deny_absolute.extend(sensitive.deny_absolute);
        }
        Ok(Some(profile))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Component;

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
