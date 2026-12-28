//! Optional Linux mechanisms. Policy intent is independent of kernel release.
use serde::{Deserialize, Serialize};

/// Ownership of the task's user and mount namespaces, independent of cgroups.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UserMountMode {
    #[default]
    Required,
    External,
}

impl UserMountMode {
    pub(super) fn is_required(&self) -> bool {
        *self == Self::Required
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxSyscallPolicy {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_from_default: Vec<String>,
}

/// One reviewed argument pattern, distinct from an entire syscall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParameterException {
    CloneNewUser,
    CloneNewPid,
    CloneNewNet,
    SchedSetSchedulerOther,
    IoctlFioAsync,
    FcntlSetOwn,
}

impl ParameterException {
    // Raw syscall names (e.g. "clone" or "fcntl") must never lift an argument guard.
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "clone_newuser" => Some(Self::CloneNewUser),
            "clone_newpid" => Some(Self::CloneNewPid),
            "clone_newnet" => Some(Self::CloneNewNet),
            "sched_setscheduler_other" => Some(Self::SchedSetSchedulerOther),
            "ioctl_fioasync" => Some(Self::IoctlFioAsync),
            "fcntl_setown" => Some(Self::FcntlSetOwn),
            _ => None,
        }
    }

    /// The syscall whose explicit denial takes precedence over this grant.
    pub fn syscall(self) -> &'static str {
        match self {
            Self::CloneNewUser | Self::CloneNewPid | Self::CloneNewNet => "clone",
            Self::SchedSetSchedulerOther => "sched_setscheduler",
            Self::IoctlFioAsync => "ioctl",
            Self::FcntlSetOwn => "fcntl",
        }
    }
}

impl LinuxSyscallPolicy {
    /// Keep the original name for reports and digests, and the typed grant for enforcement.
    pub fn parameter_grants(&self) -> impl Iterator<Item = (&str, ParameterException)> {
        self.allow_from_default.iter().filter_map(|name| {
            ParameterException::from_name(name).map(|grant| (name.as_str(), grant))
        })
    }

    pub fn validate_user_mount(&self, mode: UserMountMode) -> Result<(), &'static str> {
        if mode != UserMountMode::External
            && self.allow_from_default.iter().any(|name| {
                matches!(name.as_str(), "chroot" | "unshare")
                    || ParameterException::from_name(name).is_some()
            })
        {
            return Err("this syscall exception requires isolation.user_mount_mode = external");
        }
        Ok(())
    }

    /// Only reviewed exceptions are valid. The declaration's user/mount
    /// mode is checked separately, including at task preparation.
    pub fn validate(&mut self) -> Result<(), &'static str> {
        for name in &self.allow_from_default {
            if !matches!(
                name.as_str(),
                "setuid"
                    | "setreuid"
                    | "setresuid"
                    | "setfsuid"
                    | "setgid"
                    | "setregid"
                    | "setresgid"
                    | "setfsgid"
                    | "setgroups"
                    | "kcmp"
                    | "process_madvise"
                    | "process_mrelease"
                    | "quotactl_fd"
                    | "open_tree_attr"
                    | "setsid"
                    | "setpgid"
                    | "chroot"
                    | "unshare"
            ) && ParameterException::from_name(name).is_none()
            {
                return Err("unsupported default syscall exception");
            }
        }
        self.allow_from_default.sort();
        self.allow_from_default.dedup();
        Ok(())
    }

    pub fn validate_additional_deny<'a>(
        &self,
        names: impl IntoIterator<Item = &'a String>,
    ) -> Result<(), &'static str> {
        if names.into_iter().any(|name| {
            self.allow_from_default.contains(name)
                || self
                    .parameter_grants()
                    .any(|(_, grant)| name == grant.syscall())
        }) {
            return Err("default syscall exception conflicts with additional_deny");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResourceMode {
    #[default]
    Required,
    External,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SocketFamily {
    Unix,
    Inet,
    Inet6,
    Netlink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxSocketPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_families: Option<Vec<SocketFamily>>,
    #[serde(default)]
    pub deny_inet_raw: bool,
    #[serde(default)]
    pub deny_legacy_inet_packet: bool,
}
