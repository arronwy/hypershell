use super::{
    v1::{DevicesDefault, PolicyDocumentV1},
    *,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs,
    hash::{BuildHasher, RandomState},
    path::{Component, Path},
};

const DEFERRED: &[&str] = &["audit", "execution", "secrets", "updates", "workspace"];

/// Resolve a named user or embedded source. The returned boolean is true
/// only for an embedded source. A registered entry that cannot be read
/// never falls back to a potentially more permissive embedded profile.
pub fn resolve_named_profile(
    directory: Option<&Path>,
    name: &str,
    builtin: Option<&str>,
) -> Result<Option<(String, bool)>, PolicyError> {
    validate_profile_name(name).map_err(invalid)?;
    if let Some(directory) = directory {
        let path = directory.join(format!("{name}.toml"));
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let root = canonical(directory)?;
                let path = canonical(&path)?;
                if !path.starts_with(&root) {
                    return Err(invalid("user profile symlink escapes its registry"));
                }
                return fs::read_to_string(&path)
                    .map(|source| Some((source, false)))
                    .map_err(|source| PolicyError::Io { path, source });
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source) => return Err(PolicyError::Io { path, source }),
        }
    }
    Ok(builtin.map(|source| (source.to_owned(), true)))
}

/// Read only the user's registered entry.
pub fn read_user_profile(
    directory: Option<&Path>,
    name: &str,
) -> Result<Option<String>, PolicyError> {
    resolve_named_profile(directory, name, None).map(|entry| entry.map(|(source, _)| source))
}

impl PolicyCompiler {
    pub(crate) fn load(&self, name: &str) -> Result<PolicyDeclaration, PolicyError> {
        let builtin = self.builtins.get(name).map(String::as_str);
        match resolve_named_profile(self.user_dir.as_deref(), name, builtin)? {
            Some((source, true)) => PolicyDeclaration::parse_builtin(name, &source),
            Some((source, false)) => PolicyDeclaration::parse(&source),
            None => Err(invalid(format!("unknown profile {name}"))),
        }
    }

    /// A successful registration freezes the declaration and receives an
    /// instance-local ID. Pure validation and preparation never allocate IDs.
    pub fn next_registration(&mut self) -> Result<u64, PolicyError> {
        let generation = self.next_generation;
        self.next_generation = generation
            .checked_add(1)
            .ok_or_else(|| invalid("policy generation exhausted"))?;
        Ok(generation)
    }

    pub fn prepare(
        &self,
        name: &str,
        declaration: &PolicyDeclaration,
        context: &CompileContext,
        generation: u64,
        job: &JobRestrictions,
    ) -> Result<PolicySnapshot, PolicyError> {
        self.prepare_with_cwd(name, declaration, context, generation, job, None)
    }

    pub fn prepare_with_cwd(
        &self,
        name: &str,
        declaration: &PolicyDeclaration,
        context: &CompileContext,
        generation: u64,
        job: &JobRestrictions,
        cwd: Option<&Path>,
    ) -> Result<PolicySnapshot, PolicyError> {
        let document = declaration.document();
        validate_required_controls(document)?;
        let drop = checked_set("job.capability_drop", &job.capability_drop, |name| {
            name == "ALL" || v1::is_known_linux_capability(name)
        })?;
        if drop.contains("ALL") && drop.len() != 1 {
            return Err(invalid("job.capability_drop: ALL must appear alone"));
        }
        checked_set(
            "job.additional_deny",
            &job.additional_deny,
            hypershell_policy::syscalls::is_known_syscall,
        )?;
        if !document.syscalls.notify.is_empty() {
            return Err(unsupported("syscalls.notify is deferred"));
        }

        let cwd = match cwd {
            Some(path)
                if path.is_absolute()
                    && path.components().all(|part| {
                        matches!(
                            part,
                            Component::RootDir | Component::Prefix(_) | Component::Normal(_)
                        )
                    }) =>
            {
                TaskDirectory::Literal(path)
            }
            Some(path) => {
                let expression = path
                    .to_str()
                    .filter(|text| variable_path(text).is_some() && v1::valid_path_expression(text))
                    .ok_or_else(|| {
                        invalid("job.cwd must be an absolute path or a trusted path expression")
                    })?;
                TaskDirectory::Expression(expression)
            }
            None => TaskDirectory::Expression(&document.identity.working_directory),
        };
        let bindings = Bindings::for_task(document, context, &cwd)?;
        let backend = document.runtime.backend.as_str();
        let paths = if declaration.developer && name == DEVELOPER_PROFILE {
            DeveloperPaths::load(backend)?
        } else {
            None
        };
        let developer = paths.is_some();
        let home = account_home()?;
        let grants =
            compile_host_grants(paths.as_ref(), backend, home.as_deref(), &self.environment);
        let fs = compile_filesystem(document, &bindings, job.filesystem.as_ref(), &grants)?;
        let cwd = match cwd {
            TaskDirectory::Literal(path) => path.to_owned(),
            TaskDirectory::Expression(text) => bindings.path(text)?,
        };
        let mut task = self.compile_task(document, &bindings, cwd, developer)?;
        if developer {
            apply_host_environment(grants, &self.environment, &mut task, &fs, &bindings.scratch)?;
        }
        Ok(PolicySnapshot {
            schema: document.version,
            generation,
            profile_name: name.to_owned(),
            document_hash: declaration.document_hash.clone(),
            backend: document.runtime.backend.clone(),
            task,
            declaration: document.clone(),
            context: context.clone(),
            job: job.clone(),
            #[cfg(windows)]
            source: declaration.source.clone(),
            fs,
            limits: Limits {
                max_memory: None,
                max_processes: None,
                max_output_bytes: None,
                timeout_ms: document.resources.wall_time_ms(),
            },
            process: ProcessPolicy {
                clean_env: document.identity.clear_environment,
                no_new_privs: true,
                interactive: false,
                cleanup_scope: None,
            },
            workspace_root: context.workspace.clone(),
            job_scratch_root: bindings.scratch,
            enforcement: EnforcementCompilation::Pending,
        })
    }

    fn compile_task(
        &self,
        document: &PolicyDocumentV1,
        bindings: &Bindings<'_>,
        cwd: PathBuf,
        developer: bool,
    ) -> Result<TaskPolicy, PolicyError> {
        let isolation = &document.isolation;
        let identity = &document.identity;
        let inherited_environment = if identity.clear_environment {
            identity
                .inherit_environment
                .iter()
                .filter_map(|key| {
                    let value = host_value(&self.environment, key)?;
                    Some((OsString::from(key), value.to_owned()))
                })
                .collect()
        } else {
            self.environment.clone()
        };
        let mut environment = identity
            .environment
            .iter()
            .map(|(key, value)| Ok((OsString::from(key), bindings.environment(value)?)))
            .collect::<Result<BTreeMap<_, _>, PolicyError>>()?;
        let backend = document.runtime.backend.as_str();
        let mut job_environment_defaults = BTreeSet::new();
        if developer {
            for (name, value) in PRIVATE_CACHE_DEFAULTS {
                environment.insert(name.into(), bindings.environment(value)?);
            }
            if backend != "macos.seatbelt" {
                environment.insert("HOME".into(), bindings.scratch.clone().into_os_string());
            }
            if backend == "windows.mxc" {
                environment.insert("PATHEXT".into(), ".COM;.EXE;.BAT;.CMD".into());
                for name in ["TMPDIR", "USERPROFILE"] {
                    environment.insert(name.into(), bindings.scratch.clone().into_os_string());
                }
            } else {
                job_environment_defaults.extend(
                    ["HOME", "TMPDIR"]
                        .into_iter()
                        .chain(PRIVATE_CACHE_DEFAULTS.map(|(name, _)| name))
                        .map(str::to_owned),
                );
            }
        }
        Ok(TaskPolicy {
            cwd,
            inherited_environment,
            environment,
            job_environment_defaults,
            umask: identity.umask,
            pid_private: isolation.process_view == "private",
            ipc_private: isolation.ipc_scope == "private",
            uts_private: isolation.hostname_scope == "private",
            hostname: isolation.hostname.clone(),
            interpret_scripts: document.execution.script_launch == "interpret"
                || (developer && backend == "linux.process"),
            cargo_cache_source: None,
        })
    }
}

fn validate_required_controls(document: &PolicyDocumentV1) -> Result<(), PolicyError> {
    for control in &document.runtime.required_controls {
        if control == "resources" {
            return Err(unsupported(
                "runtime.required_controls requires resources, but resources.disk_max is deferred until managed workspace quotas are available",
            ));
        }
        if DEFERRED.contains(&control.as_str()) {
            return Err(unsupported(format!(
                "runtime.required_controls requires deferred control {control}"
            )));
        }
    }
    Ok(())
}

impl PolicySnapshot {
    pub(crate) fn effective_hash(&self, backend: &str, effective: &serde_json::Value) -> String {
        let devices_default = if backend == "linux.process" {
            self.fs.devices_default()
        } else {
            DevicesDefault::Deny
        };
        let encoded_paths = |paths: &[PathBuf]| {
            json!(paths
                .iter()
                .map(|path| digest::path_bytes(path))
                .collect::<Vec<_>>())
        };
        let mut filesystem = json!({"devices_default": devices_default});
        // MXC's native policy already includes the final grants after glob filtering
        // and any Python runtime grant added during preparation.
        if backend != "windows.mxc" {
            filesystem["read_only_paths_hex"] = encoded_paths(self.fs.readonly());
            filesystem["read_write_paths_hex"] = encoded_paths(self.fs.writable());
        }
        if backend == "linux.process" && !self.fs.devices_allow().is_empty() {
            filesystem["devices_allow_paths_hex"] = encoded_paths(self.fs.devices_allow());
        }
        let mut effective_policy = json!({
            "backend": backend,
            "native": effective,
            "identity_environment": {
                "umask": self.task.umask,
                "clear_environment": self.declaration.identity.clear_environment,
                "inherit_environment": self.declaration.identity.inherit_environment,
                "environment": self.task.environment.iter().map(|(key, value)| {
                    (key.to_string_lossy().into_owned(), digest::hex_bytes(value.as_encoded_bytes()))
                }).collect::<BTreeMap<_, _>>(),
            },
            "filesystem": filesystem,
            "isolation": self.declaration.isolation,
        });
        if !self.task.job_environment_defaults.is_empty() {
            effective_policy["identity_environment"]["job_environment_defaults"] =
                json!(self.task.job_environment_defaults);
        }
        if let Some(network) = &self.declaration.network {
            effective_policy["network"] = json!(network);
        }
        digest::policy_hash(&effective_policy)
    }
}

fn checked_set(
    path: &str,
    input: &[String],
    valid: impl Fn(&str) -> bool,
) -> Result<BTreeSet<String>, PolicyError> {
    let mut names = BTreeSet::new();
    for (index, name) in input.iter().enumerate() {
        if !valid(name) {
            return Err(invalid(format!("{path}[{index}]: unknown name {name:?}")));
        }
        if !names.insert(name.clone()) {
            return Err(invalid(format!("{path}[{index}]: duplicate name {name:?}")));
        }
    }
    Ok(names)
}

/// Compile order: profile grants, Job narrowing, Job additions, pending
/// read-only carve-outs, deny resolution/filtering, final carve-outs, verify.
/// `FsPolicy::added` records the grants the additions really added.
fn compile_filesystem(
    document: &PolicyDocumentV1,
    bindings: &Bindings<'_>,
    job: Option<&JobFilesystemRestrictions>,
    host: &HostGrants,
) -> Result<FsPolicy, PolicyError> {
    let default_read_root = host.read_root;
    let fields = &document.filesystem;
    let backend = document.runtime.backend.as_str();
    let linux = backend == "linux.process" || (backend == "auto" && cfg!(target_os = "linux"));
    let (devices_default, devices_allow) = if linux {
        if fields.devices_default == DevicesDefault::All && !fields.devices_allow.is_empty() {
            return Err(invalid(
                "filesystem.devices_allow must be empty when devices_default is all",
            ));
        }
        let allowed = fields
            .devices_allow
            .iter()
            .enumerate()
            .map(|(index, path)| {
                if !v1::valid_linux_device_path(path, fields.devices_default) {
                    return Err(invalid(format!(
                        "filesystem.devices_allow[{index}]: expected a normalized absolute child of /dev outside reserved paths"
                    )));
                }
                Ok(PathBuf::from(path))
            })
            .collect::<Result<Vec<_>, _>>()?;
        (fields.devices_default, allowed)
    } else {
        (DevicesDefault::Deny, Vec::new())
    };
    // Only an explicit Linux profile can opt in. Bindings and per-job
    // additions must never turn a workspace into a root grant.
    let root_access = backend == "linux.process" && fields.read_write.iter().any(|p| p == "/");
    let expand = |field: &str, values: &[String]| {
        values
            .iter()
            .map(|text| {
                let path = bindings.path(text)?;
                if path == Path::new("/") && field == "filesystem.read_write" && text != "/" {
                    return Err(invalid(
                        "filesystem.read_write cannot expand a variable to /",
                    ));
                }
                check_regular_filesystem_path(field, &path, linux)?;
                Ok(path)
            })
            .collect::<Result<BTreeSet<_>, _>>()
    };
    let mut deny = expand("filesystem.deny", &fields.deny)?;
    let mut readonly = expand("filesystem.read_only", &fields.read_only)?;
    if default_read_root {
        readonly.insert(PathBuf::from("/"));
    }
    let mut optional = expand(
        "filesystem.read_only_if_exists",
        &fields.read_only_if_exists,
    )?;
    let mut writable = expand("filesystem.read_write", &fields.read_write)?;
    readonly.extend(host.readonly.iter().cloned());
    optional.extend(host.optional_readonly.iter().cloned());
    writable.extend(host.caches.values().cloned());
    let mut optional_writable = BTreeSet::new();
    if let Some(cargo) = &host.cargo {
        writable.insert(cargo.registry());
        optional_writable.extend(cargo.files.iter().cloned());
        writable.extend(optional_writable.iter().cloned());
    }
    for path in expand(
        "filesystem.read_write_files_if_exists",
        &fields.read_write_files_if_exists,
    )? {
        if !path.starts_with(bindings.binding("WORKSPACE")?) {
            return Err(invalid(
                "filesystem.read_write_files_if_exists requires a workspace file",
            ));
        }
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() => {
                if !writable.contains(&path) {
                    optional_writable.insert(path.clone());
                    writable.insert(path);
                }
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(source) => return Err(PolicyError::Io { path, source }),
        }
    }

    let mut added = BTreeSet::new();
    // Pending read-only carve-outs: (writable grants, profile read-only paths).
    // Path checks and set insertion happen after deny resolution.
    let mut pending_carveouts = None;
    let windows = matches!(backend, "windows.mxc" | v1::WINDOWS_LEGACY_BACKEND);
    if let Some(job) = job {
        let profile_readonly = readonly.union(&optional).cloned().collect::<BTreeSet<_>>();
        let original_writes =
            (job.read_only.is_some() || job.read_write.is_some()).then(|| writable.clone());
        if let Some(paths) = &job.read_only {
            (readonly, optional) = narrow_grants(
                "job.filesystem.read_only",
                paths,
                &readonly,
                &writable,
                &optional,
                backend,
            )?;
        }
        if let Some(paths) = &job.read_write {
            (writable, _) = narrow_grants(
                "job.filesystem.read_write",
                paths,
                &writable,
                &BTreeSet::new(),
                &BTreeSet::new(),
                backend,
            )?;
        }
        if let Some(original_writes) = original_writes {
            // Narrowing cannot silently promote a read-only child. Only an
            // explicit add_read_write below can request that promotion.
            for grant in &writable {
                let target = physical_location(grant)?;
                if deepest_cover(grant, &target, &profile_readonly)?
                    > deepest_cover(grant, &target, &original_writes)?
                {
                    return Err(invalid(
                        "job.filesystem.read_write would upgrade a read-only path",
                    ));
                }
            }
        }
        // Additions come after narrowing, so a narrowing list never has to
        // name them. The calling Agent approved them; only shape is checked.
        // Whether a path is already writable is judged against the policy
        // before any addition: a path added alongside its parent must not be
        // skipped as covered by that parent, or the parent's read-only
        // carve-out would take the approved write away again.
        let base_writable = writable.clone();
        // Permission decisions must still see the original profile read-only
        // boundary even when Job narrowing dropped it from the active lists.
        let base_readonly = readonly
            .union(&optional)
            .chain(profile_readonly.iter())
            .cloned()
            .collect::<BTreeSet<_>>();
        for path in job_paths(
            "job.filesystem.add_read_write",
            &job.add_read_write,
            backend,
            v1::valid_backend_path,
        )? {
            if path == Path::new("/") {
                return Err(invalid(
                    "job.filesystem.add_read_write must not grant the host root",
                ));
            }
            // Checked before the coverage skip below: physical_location()
            // also resolves missing paths.
            require_existing(&path)?;
            let source = physical_location(&path)?;
            // Already writable: the deepest grant covering it is writable.
            // A read-only grant at or below that depth (the same path, or a
            // carve-out inside the writable tree) is upgraded.
            let writable_depth = deepest_cover(&path, &source, &base_writable)?;
            if writable_depth.is_some()
                && writable_depth > deepest_cover(&path, &source, &base_readonly)?
            {
                continue;
            }
            // Upgrades a read-only grant of the same path.
            readonly.remove(&path);
            optional.remove(&path);
            writable.insert(path.clone());
            added.insert(ExpansionEntry {
                mode: AccessMode::ReadWrite,
                path,
            });
        }
        for path in job_paths(
            "job.filesystem.add_read_only",
            &job.add_read_only,
            backend,
            v1::valid_backend_path,
        )? {
            if path == Path::new("/") {
                return Err(invalid(
                    "job.filesystem.add_read_only must not grant the host root",
                ));
            }
            // Checked before the coverage skip below: physical_location()
            // also resolves missing paths.
            require_existing(&path)?;
            let source = physical_location(&path)?;
            // Already readable. Inserting it below a writable grant would also
            // turn it into a read-only carve-out and take access away. The
            // path exists, so a read_only_if_exists grant covering it exists
            // too and is active. covered_by() only resolves grants that are
            // path prefixes of it, so unrelated optional grants (say, a
            // dangling link under a deny) are never touched before the deny
            // filtering below.
            if covered_by(&path, &source, &writable)?
                || covered_by(&path, &source, &readonly)?
                || covered_by(&path, &source, &optional)?
            {
                continue;
            }
            optional.remove(&path);
            readonly.insert(path.clone());
            added.insert(ExpansionEntry {
                mode: AccessMode::ReadOnly,
                path,
            });
        }
        // A profile read-only path inside an added writable grant stays read-only.
        // An upgraded path is itself writable and gets no carve-out. Applied
        // once the denies are resolved, so denied paths are never inspected.
        let protected = profile_readonly
            .difference(&writable)
            .cloned()
            .collect::<BTreeSet<_>>();
        pending_carveouts = Some((writable.clone(), protected));
        deny.extend(job_paths(
            "job.filesystem.deny",
            &job.deny,
            backend,
            v1::valid_backend_deny,
        )?);
    }
    if !root_access && writable.contains(Path::new("/")) {
        return Err(invalid(
            "filesystem.read_write must not grant the host root",
        ));
    }
    if let Some(path) = readonly
        .intersection(&writable)
        .chain(optional.intersection(&writable))
        .next()
    {
        return Err(invalid(format!(
            "filesystem lists grant conflicting access to {}",
            path.display()
        )));
    }
    let (deny_globs, deny) = deny.into_iter().partition(|path| {
        backend == "windows.mxc"
            && path.components().any(|part| {
                matches!(part, Component::Normal(name)
                    if name.as_encoded_bytes().iter().any(|byte| matches!(byte, b'*' | b'?')))
            })
    });
    // Narrowing a job's writes must keep the profile's file denies and
    // missing-target checks even when the job no longer mounts the root.
    let deny_scope = if root_access {
        DenyScope::WritableRoot
    } else if default_read_root {
        DenyScope::ReadonlyRoot
    } else {
        DenyScope::Directories
    };
    let (mut deny, mut missing_denies) = resolve_denies(deny, &bindings.scratch, deny_scope)?;
    let explicit_missing_denies = missing_denies.len();
    if default_read_root {
        let (automatic, missing) = resolve_denies(
            host.sensitive.clone(),
            &bindings.scratch,
            DenyScope::Automatic,
        )?;
        deny.extend(automatic);
        missing_denies.extend(missing);
    }
    let denied = |grant: &Path| {
        deny.iter()
            .any(|rule| grant.starts_with(&rule.declared) || grant.starts_with(&rule.resolved))
    };
    if let Some((grants, protected)) = pending_carveouts {
        let protected = protected
            .into_iter()
            .filter(|path| !denied(path))
            .collect::<BTreeSet<_>>();
        if !protected.is_empty() {
            let grants = grants.into_iter().filter(|grant| !denied(grant)).collect();
            add_carveouts(&grants, &protected, &mut readonly, &optional)?;
        }
    }
    if job.is_some() && windows {
        let readonly_boundaries = readonly
            .union(&optional)
            .filter(|path| !denied(path))
            .cloned()
            .collect::<BTreeSet<_>>();
        for grant in writable.iter().filter(|grant| !denied(grant)) {
            let target = physical_location(grant)?;
            for path in &readonly_boundaries {
                let protected_target = physical_location(path)?;
                if target.starts_with(&protected_target) {
                    if added
                        .iter()
                        .any(|entry| entry.mode == AccessMode::ReadWrite && entry.path == *grant)
                    {
                        return Err(invalid(format!(
                            "job.filesystem.add_read_write: {} lies under profile read-only path {}",
                            grant.display(),
                            path.display()
                        )));
                    }
                    return Err(invalid(format!(
                        "job.filesystem.read_write conflicts with profile read-only path {}",
                        path.display()
                    )));
                }
            }
        }
    }
    let verify = |grants: BTreeSet<PathBuf>| -> Result<Vec<PathBuf>, PolicyError> {
        let mut verified = Vec::new();
        for grant in grants {
            if denied(&grant) {
                continue;
            }
            // Strict descendants stay in the normalized policy. The selected
            // backend has to enforce them inside the mounted view or refuse
            // preparation. Only a grant wholly covered by a deny is removed.
            if grant != bindings.scratch {
                fs::metadata(&grant).map_err(|source| PolicyError::Io {
                    path: grant.clone(),
                    source,
                })?;
            }
            verified.push(grant);
        }
        Ok(verified)
    };
    let mut active_readonly_if_exists = Vec::new();
    let mut missing_readonly_if_exists = Vec::new();
    for grant in optional.difference(&readonly).filter(|path| !denied(path)) {
        if optional_grant_exists(grant)? {
            active_readonly_if_exists.push(grant.clone());
        } else {
            missing_readonly_if_exists.push(grant.clone());
        }
    }
    let mut readonly = verify(readonly)?;
    readonly.extend(active_readonly_if_exists.iter().cloned());
    readonly.sort_unstable();
    let added = added
        .into_iter()
        .filter(|entry| !denied(&entry.path))
        .collect();
    let writable = verify(writable)?;
    // Use the launcher identity, never HOME supplied by the job. Check the
    // final grants so profile paths and per-job additions have the same bound.
    let home = host.home.clone();
    #[cfg(unix)]
    #[allow(deprecated)]
    let home = home.or_else(std::env::home_dir);
    let home = home
        .filter(|path| path.is_absolute())
        .map(|path| physical_location(&path))
        .transpose()?;
    for grant in &writable {
        // Only the literal Linux profile entry can grant the deployment root.
        // Keep the normal scope check for aliases, home and all job additions.
        if root_access && grant == Path::new("/") {
            continue;
        }
        let resolved = physical_location(grant)?;
        check_write_scope(&resolved, home.as_deref())?;
    }
    let optional_writable_files = writable
        .iter()
        .filter(|path| optional_writable.contains(*path))
        .cloned()
        .collect();
    Ok(FsPolicy {
        readonly,
        writable,
        optional_writable_files,
        deny,
        deny_globs: deny_globs.into_iter().collect(),
        devices_default,
        devices_allow,
        active_readonly_if_exists,
        missing_readonly_if_exists,
        missing_denies,
        explicit_missing_denies,
        default_read_root,
        added,
        tmp: TmpMode::Host,
        backend: FsBackend::Plain,
    })
}

fn narrow_grants(
    field: &str,
    paths: &[String],
    required: &BTreeSet<PathBuf>,
    writable: &BTreeSet<PathBuf>,
    optional: &BTreeSet<PathBuf>,
    backend: &str,
) -> Result<(BTreeSet<PathBuf>, BTreeSet<PathBuf>), PolicyError> {
    let mut narrowed_required = BTreeSet::new();
    let mut narrowed_optional = BTreeSet::new();
    for path in job_paths(field, paths, backend, v1::valid_backend_path)? {
        if optional.contains(&path) && !required.contains(&path) {
            // Keeping an optional path explicitly must not make it required.
            narrowed_optional.insert(path);
            continue;
        }
        let source = physical_location(&path)?;
        // The real root never grants the host kernel or device trees.
        let ordinary = |grant: &&PathBuf| {
            !(backend == "linux.process"
                && grant.as_path() == Path::new("/")
                && ["/proc", "/sys", "/dev"]
                    .iter()
                    .any(|p| path.starts_with(p) || source.starts_with(p)))
        };
        if covered_by(&path, &source, required.iter().filter(ordinary))?
            || covered_by(&path, &source, writable.iter().filter(ordinary))?
        {
            narrowed_required.insert(path);
        } else if covered_by(&path, &source, optional)? {
            narrowed_optional.insert(path);
        } else {
            return Err(invalid(format!(
                "job.filesystem cannot grant access to {}",
                path.display()
            )));
        }
    }
    Ok((narrowed_required, narrowed_optional))
}

/// A grant covers `path` by components and by its resolved physical location,
/// so a symlink beneath a covered spelling cannot reach outside the grant.
fn covered_by<'p>(
    path: &Path,
    source: &Path,
    grants: impl IntoIterator<Item = &'p PathBuf>,
) -> Result<bool, PolicyError> {
    for grant in grants {
        if path.starts_with(grant) && source.starts_with(physical_location(grant)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// An added path must exist (following links), even when a grant covers it.
fn require_existing(path: &Path) -> Result<(), PolicyError> {
    fs::metadata(path)
        .map(drop)
        .map_err(|source| PolicyError::Io {
            path: path.to_owned(),
            source,
        })
}

/// Component depth of the deepest grant covering `path`, if any.
fn deepest_cover<'p>(
    path: &Path,
    source: &Path,
    grants: impl IntoIterator<Item = &'p PathBuf>,
) -> Result<Option<usize>, PolicyError> {
    let mut deepest = None;
    for grant in grants {
        if path.starts_with(grant) && source.starts_with(physical_location(grant)?) {
            deepest = deepest.max(Some(grant.components().count()));
        }
    }
    Ok(deepest)
}

/// Keep each existing protected path read-only inside the writable trees.
fn path_has_symlink_component(path: &Path) -> bool {
    path.ancestors().any(|candidate| {
        fs::symlink_metadata(candidate).is_ok_and(|metadata| metadata.file_type().is_symlink())
    })
}

fn add_carveouts(
    writable: &BTreeSet<PathBuf>,
    protected: &BTreeSet<PathBuf>,
    readonly: &mut BTreeSet<PathBuf>,
    optional: &BTreeSet<PathBuf>,
) -> Result<(), PolicyError> {
    if writable.is_empty() || protected.is_empty() {
        return Ok(());
    }
    for grant in writable {
        let Ok(target) = physical_location(grant) else {
            continue;
        };
        for path in protected {
            if readonly.contains(path) || optional.contains(path) {
                continue;
            }
            // Job narrowing can leave unrelated profile read-only paths behind;
            // only paths that can lie under this writable grant (directly or
            // through a symlink alias) may be checked.
            if !path.starts_with(grant) && !path_has_symlink_component(path) {
                continue;
            }
            let Ok(location) = physical_location(path) else {
                continue;
            };
            if location.starts_with(&target) && optional_grant_exists(path).unwrap_or(false) {
                readonly.insert(path.clone());
            }
        }
    }
    Ok(())
}

fn optional_grant_exists(path: &Path) -> Result<bool, PolicyError> {
    let lookup_error = |source| PolicyError::Io {
        path: path.to_owned(),
        source,
    };
    for candidate in path.ancestors() {
        match fs::symlink_metadata(candidate) {
            Ok(metadata) => {
                // Even when the requested leaf is missing, a dangling link
                // in an existing ancestor is an invalid grant.
                if metadata.file_type().is_symlink() {
                    fs::metadata(candidate).map_err(lookup_error)?;
                }
                return Ok(candidate == path);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(lookup_error(error)),
        }
    }
    Ok(false)
}

const PRIVATE_CACHE_DEFAULTS: [(&str, &str); 4] = [
    ("CARGO_HOME", "${SANDBOX_TMP}/cargo"),
    ("npm_config_cache", "${SANDBOX_TMP}/npm-cache"),
    ("npm_config_store_dir", "${SANDBOX_TMP}/pnpm-store"),
    ("PIP_CACHE_DIR", "${SANDBOX_TMP}/pip-cache"),
];

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DeveloperPaths {
    deny_home: Vec<PathBuf>,
    deny_absolute: Vec<PathBuf>,
    optional_readonly_absolute: Vec<PathBuf>,
    cache: BTreeMap<String, PathBuf>,
    cargo_home: Option<PathBuf>,
    #[cfg(any(unix, test))]
    rustup_home: Option<PathBuf>,
    #[cfg(any(windows, test))]
    install_roots: Vec<PathBuf>,
    #[cfg(any(windows, test))]
    command_dirs: Vec<PathBuf>,
    #[cfg(any(windows, test))]
    search_roots: Vec<PathBuf>,
    #[cfg(any(windows, test))]
    system_roots: Vec<String>,
}

impl DeveloperPaths {
    fn load(backend: &str) -> Result<Option<Self>, PolicyError> {
        let source = match backend {
            #[cfg(any(target_os = "linux", test))]
            "linux.process" => include_str!("../../../../profiles/developer.paths.toml"),
            #[cfg(any(target_os = "macos", test))]
            "macos.seatbelt" => include_str!("../../../../profiles/macos/developer.paths.toml"),
            #[cfg(any(windows, test))]
            "windows.mxc" => include_str!("../../../../profiles/windows/developer.paths.toml"),
            _ => return Ok(None),
        };
        Self::parse(source).map(Some)
    }

    fn parse(source: &str) -> Result<Self, PolicyError> {
        toml::from_str(source)
            .map_err(|error| invalid(format!("invalid embedded developer paths: {error}")))
    }
}

#[derive(Default)]
struct HostGrants {
    home: Option<PathBuf>,
    trusted_home: Option<PathBuf>,
    read_root: bool,
    readonly: BTreeSet<PathBuf>,
    optional_readonly: BTreeSet<PathBuf>,
    sensitive: BTreeSet<PathBuf>,
    caches: BTreeMap<OsString, PathBuf>,
    cargo: Option<CargoCache>,
    #[cfg(unix)]
    rustup_home: Option<PathBuf>,
}

fn compile_host_grants(
    paths: Option<&DeveloperPaths>,
    backend: &str,
    home: Option<&Path>,
    environment: &BTreeMap<OsString, OsString>,
) -> HostGrants {
    let mut policy = HostGrants {
        home: home.map(Path::to_owned),
        ..HostGrants::default()
    };
    let Some(paths) = paths else {
        return policy;
    };
    let trusted = home
        .filter(|home| home.is_absolute() && home.parent().is_some())
        .and_then(|home| Some((home, home.canonicalize().ok()?)))
        .filter(|(_, real)| real.parent().is_some() && real.is_dir());
    let Some((home, real)) = trusted else {
        // Keep the built-in filesystem grants without enabling host extensions.
        return policy;
    };
    policy.trusted_home = Some(real.clone());
    policy.read_root = matches!(backend, "linux.process" | "macos.seatbelt");
    policy
        .optional_readonly
        .extend(paths.optional_readonly_absolute.iter().cloned());
    policy.sensitive = paths
        .deny_home
        .iter()
        .map(|path| real.join(path))
        .chain(paths.deny_absolute.iter().cloned())
        .collect();
    policy.caches = paths
        .cache
        .iter()
        .filter_map(|(variable, relative)| {
            let directory = verified_host_path(home, &real, relative)?
                .is_dir()
                .then(|| home.join(relative))?;
            Some((OsString::from(variable), directory))
        })
        .collect();
    policy.cargo = paths
        .cargo_home
        .as_deref()
        .and_then(|relative| cargo_cache(home, &real, relative, environment));
    #[cfg(windows)]
    policy
        .readonly
        .extend(windows_host_readonly(paths, home, &real, environment));
    #[cfg(unix)]
    policy.rustup_home.clone_from(&paths.rustup_home);
    policy
}

#[cfg(windows)]
fn windows_host_readonly(
    paths: &DeveloperPaths,
    home: &Path,
    real: &Path,
    environment: &BTreeMap<OsString, OsString>,
) -> BTreeSet<PathBuf> {
    let existing_dirs = |paths: &[PathBuf]| {
        paths
            .iter()
            .filter_map(|path| verified_host_path(home, real, path))
            .filter(|path| path.is_dir())
            .collect::<BTreeSet<_>>()
    };
    let mut granted = existing_dirs(&paths.install_roots);
    let command_dirs = existing_dirs(&paths.command_dirs);
    let search: Vec<_> = existing_dirs(&paths.search_roots)
        .into_iter()
        .chain(paths.system_roots.iter().filter_map(|name| {
            // Some known folders are unavailable on particular architectures.
            super::windows::known_directory(name).ok().flatten()
        }))
        .filter_map(|path| {
            let physical = command_directory(&path)?;
            Some((path, physical))
        })
        .collect();
    for path in host_value(environment, "PATH")
        .into_iter()
        .flat_map(std::env::split_paths)
    {
        let Some(physical) = command_directory(&path) else {
            continue;
        };
        if command_dirs.iter().any(|directory| {
            paths_equivalent(&path, directory)
                && directory
                    .strip_prefix(home)
                    .is_ok_and(|relative| paths_equivalent(&physical, &real.join(relative)))
        }) || search.iter().any(|(root, resolved)| {
            path_within(&path, root)
                && !paths_equivalent(&path, root)
                && path_within(&physical, resolved)
                && !paths_equivalent(&physical, resolved)
        }) {
            granted.insert(path);
        }
    }
    granted
}

fn verified_host_path(home: &Path, real: &Path, relative: &Path) -> Option<PathBuf> {
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return None;
    }
    let path = home.join(relative);
    (path.canonicalize().ok()? == real.join(relative)).then_some(path)
}

struct CargoCache {
    home: PathBuf,
    files: Vec<PathBuf>,
}

impl CargoCache {
    fn registry(&self) -> PathBuf {
        self.home.join("registry")
    }
}

fn cargo_cache(
    home: &Path,
    real: &Path,
    relative: &Path,
    environment: &BTreeMap<OsString, OsString>,
) -> Option<CargoCache> {
    let cargo = home.join(relative);
    if host_value(environment, "CARGO_HOME").is_some_and(|value| Path::new(value) != cargo)
        || (cfg!(windows) && !absent_cargo_config(&cargo))
        || !verified_host_path(home, real, &relative.join("registry"))?.is_dir()
    {
        return None;
    }
    let files = [".package-cache", ".package-cache-mutate"];
    let mut files = files
        .into_iter()
        .map(|name| {
            verified_host_path(home, real, &relative.join(name))
                .filter(|path| singly_linked_file(path))
        })
        .collect::<Option<Vec<_>>>()?;
    if cfg!(windows) {
        let database = relative.join(".global-cache");
        if !missing(&home.join(&database)) {
            files.push(
                verified_host_path(home, real, &database)
                    .filter(|path| singly_linked_file(path))?,
            );
        }
    }
    Some(CargoCache { home: cargo, files })
}

fn apply_host_environment(
    grants: HostGrants,
    environment: &BTreeMap<OsString, OsString>,
    task: &mut TaskPolicy,
    fs: &FsPolicy,
    scratch: &Path,
) -> Result<(), PolicyError> {
    let (Some(home), Some(physical_home)) =
        (grants.home.as_deref(), grants.trusted_home.as_deref())
    else {
        return Ok(());
    };
    let mut paths = Vec::new();
    let roots: BTreeSet<_> = fs
        .readonly()
        .iter()
        .chain(fs.writable())
        .flat_map(|root| [Some(root.clone()), root.canonicalize().ok()])
        .flatten()
        .collect();
    let allows_read = |path: &Path, physical: &Path| {
        roots.iter().any(|root| path_within(path, root))
            && roots.iter().any(|root| path_within(physical, root))
            && !fs.deny().iter().any(|rule| {
                path_within(path, &rule.declared) || path_within(physical, &rule.resolved)
            })
    };
    for path in host_value(environment, "PATH")
        .into_iter()
        .chain(
            task.environment
                .get(OsStr::new("PATH"))
                .map(OsString::as_os_str),
        )
        .flat_map(std::env::split_paths)
    {
        if paths.contains(&path) {
            continue;
        }
        let Some(physical) = command_directory(&path) else {
            continue;
        };
        if paths_equivalent(&path, home)
            || paths_equivalent(&physical, physical_home)
            || !allows_read(&path, &physical)
        {
            continue;
        }
        paths.push(path);
    }
    if !paths.is_empty() || task.environment.contains_key(OsStr::new("PATH")) {
        let value = std::env::join_paths(&paths)
            .map_err(|error| invalid(format!("cannot assemble default PATH: {error}")))?;
        task.environment.insert("PATH".into(), value);
    }
    for (name, path) in grants.caches {
        if fs.writable().contains(&path) {
            task.environment.insert(name, path.into_os_string());
        }
    }
    if let Some(cargo) = grants.cargo.filter(|cargo| {
        fs.writable().contains(&cargo.registry())
            && cargo.files.iter().all(|path| fs.writable().contains(path))
            && fs.writable().iter().any(|path| path == scratch)
    }) {
        if cfg!(target_os = "linux") {
            // The private Cargo home keeps configuration and the Git cache private.
            task.cargo_cache_source = Some(cargo.home);
            task.environment
                .insert("CARGO_CACHE_AUTO_CLEAN_FREQUENCY".into(), "never".into());
        } else {
            task.environment
                .insert("CARGO_HOME".into(), cargo.home.into_os_string());
        }
    }
    #[cfg(unix)]
    if let Some(rustup) = grants
        .rustup_home
        .as_deref()
        .and_then(|relative| rustup_home(relative, home, environment, allows_read))
    {
        task.environment
            .entry("RUSTUP_HOME".into())
            .or_insert_with(|| rustup.into_os_string());
    }
    #[cfg(windows)]
    if let Some(path) = super::windows::local_app_data(home) {
        // AppContainer setup uses this value; it is not a filesystem grant.
        task.environment
            .insert("LOCALAPPDATA".into(), path.into_os_string());
    }
    Ok(())
}

fn paths_equivalent(left: &Path, right: &Path) -> bool {
    path_within(left, right) && left.components().count() == right.components().count()
}

#[cfg(windows)]
fn path_within(path: &Path, root: &Path) -> bool {
    let mut path = path.components();
    root.components().all(|root| {
        path.next()
            .is_some_and(|part| part.as_os_str().eq_ignore_ascii_case(root.as_os_str()))
    })
}

#[cfg(not(windows))]
fn path_within(path: &Path, root: &Path) -> bool {
    path.starts_with(root)
}

#[cfg(unix)]
fn rustup_home(
    relative: &Path,
    home: &Path,
    environment: &BTreeMap<OsString, OsString>,
    allows_read: impl Fn(&Path, &Path) -> bool,
) -> Option<PathBuf> {
    let root = home.join(relative);
    let real = home.canonicalize().ok()?;
    if host_value(environment, "RUSTUP_HOME")
        .is_some_and(|value| Path::new(value) != root && Path::new(value) != real.join(relative))
    {
        return None;
    }
    let settings = verified_host_path(home, &real, &relative.join("settings.toml"))?;
    if !singly_linked_file(&settings) {
        return None;
    }
    let dirs = ["toolchains", "update-hashes"];
    (allows_read(&settings, &real.join(relative).join("settings.toml"))
        && dirs.into_iter().all(|name| {
            verified_host_path(home, &real, &relative.join(name)).is_some_and(|path| {
                path.is_dir() && allows_read(&path, &real.join(relative).join(name))
            })
        }))
    .then_some(root)
}

fn host_value<'a>(
    host: &'a BTreeMap<OsString, OsString>,
    name: impl AsRef<OsStr>,
) -> Option<&'a OsStr> {
    let name = name.as_ref();
    let value = host.get(name);
    #[cfg(windows)]
    let value = value.or_else(|| {
        host.iter()
            .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value))
    });
    value.map(OsString::as_os_str)
}

fn command_directory(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute()
        || path.parent().is_none()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return None;
    }
    let physical = path.canonicalize().ok()?;
    (physical.is_dir() && physical.parent().is_some()).then_some(physical)
}

fn absent_cargo_config(home: &Path) -> bool {
    ["config", "config.toml"]
        .iter()
        .all(|name| missing(&home.join(name)))
}

fn missing(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

#[cfg(unix)]
fn singly_linked_file(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file() && metadata.nlink() == 1)
}

#[cfg(not(any(unix, windows)))]
fn singly_linked_file(_path: &Path) -> bool {
    false
}

#[cfg(windows)]
use super::windows::singly_linked_file;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DenyScope {
    Directories,
    WritableRoot,
    ReadonlyRoot,
    Automatic,
}

fn resolve_denies(
    paths: BTreeSet<PathBuf>,
    scratch: &Path,
    scope: DenyScope,
) -> Result<(Vec<DirectoryDeny>, Vec<PathBuf>), PolicyError> {
    let root_access = scope == DenyScope::WritableRoot;
    let files = scope != DenyScope::Directories;
    let mut deny = Vec::new();
    let mut missing = Vec::new();
    for declared in paths {
        if files && declared == Path::new("/") {
            return Err(invalid("filesystem.deny conflicts with the root grant"));
        }
        let resolved = if !root_access && declared == scratch {
            // The trusted backend creates this exact managed directory before
            // installing the task's filesystem view.
            declared.clone()
        } else {
            let lookup = fs::canonicalize(&declared)
                .and_then(|path| fs::metadata(&path).map(|metadata| (path, metadata)));
            match lookup {
                Ok((path, metadata)) if metadata.is_dir() || (files && metadata.is_file()) => {
                    if files && path == Path::new("/") {
                        return Err(invalid("filesystem.deny resolves to the root grant"));
                    }
                    path
                }
                Ok(_) if files => {
                    return Err(unsupported(format!(
                        "filesystem.deny expects a regular file or directory: {declared:?}"
                    )));
                }
                Ok(_) => {
                    return Err(unsupported(format!(
                        "filesystem.deny supports directory targets only: {:?}",
                        declared
                    )));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    if root_access {
                        return Err(invalid(format!(
                            "filesystem.deny target missing under writable root: {declared:?}"
                        )));
                    }
                    if files {
                        if let Ok(physical) = physical_location(&declared) {
                            if physical != declared {
                                missing.push(physical);
                            }
                        }
                    }
                    missing.push(declared);
                    continue;
                }
                Err(error)
                    if scope == DenyScope::Automatic
                        && error.kind() == io::ErrorKind::PermissionDenied =>
                {
                    // The caller cannot traverse this path. Keep its name in
                    // the policy without trying to open inaccessible ancestors.
                    missing.push(declared);
                    continue;
                }
                Err(source) => {
                    return Err(PolicyError::Io {
                        path: declared,
                        source,
                    });
                }
            }
        };
        deny.push(DirectoryDeny { declared, resolved });
    }
    Ok((deny, missing))
}

fn check_regular_filesystem_path(field: &str, path: &Path, linux: bool) -> Result<(), PolicyError> {
    // Preparation may need to handle missing paths, including a managed
    // scratch root. A successful resolution additionally catches aliases to /dev.
    let readonly = matches!(
        field,
        "filesystem.read_only" | "filesystem.read_only_if_exists" | "job.filesystem.read_only"
    );
    if linux
        && (path.starts_with("/dev")
            || physical_location(path).is_ok_and(|target| target.starts_with("/dev")))
        && (!readonly
            || fs::metadata(path).is_ok_and(|metadata| !metadata.is_file() && !metadata.is_dir()))
    {
        return Err(invalid(format!(
            "{field}: {} is in the reserved /dev tree",
            path.display()
        )));
    }
    Ok(())
}

fn job_paths(
    field: &str,
    input: &[String],
    backend: &str,
    validate: fn(&str, &str) -> bool,
) -> Result<BTreeSet<PathBuf>, PolicyError> {
    let linux = backend == "linux.process" || (backend == "auto" && cfg!(target_os = "linux"));
    checked_set(field, input, |text| {
        !text.starts_with("${") && validate(text, backend)
    })?
    .into_iter()
    .map(|path| {
        let path = PathBuf::from(path);
        check_regular_filesystem_path(field, &path, linux)?;
        Ok(path)
    })
    .collect()
}

struct Bindings<'a> {
    context: &'a CompileContext,
    scratch: PathBuf,
}

enum TaskDirectory<'a> {
    Literal(&'a Path),
    Expression(&'a str),
}

impl<'a> Bindings<'a> {
    fn for_task(
        document: &PolicyDocumentV1,
        context: &'a CompileContext,
        cwd: &TaskDirectory<'_>,
    ) -> Result<Self, PolicyError> {
        let uses_tmp = binding_names(document).contains(&"SANDBOX_TMP")
            || matches!(cwd, TaskDirectory::Expression(text) if variable_path(text).is_some_and(|(name, _)| name == "SANDBOX_TMP"));
        let scratch = if uses_tmp {
            let directory = if context.job_scratch.as_os_str().is_empty() {
                std::env::temp_dir()
            } else {
                context.job_scratch.clone()
            };
            let directory = canonical(&directory)?;
            directory.join(format!("hypershell-{}", random_id()))
        } else {
            PathBuf::new()
        };
        Ok(Self { context, scratch })
    }

    fn binding(&self, name: &str) -> Result<&Path, PolicyError> {
        let path = match name {
            "WORKSPACE" => &self.context.workspace,
            "AGENT_ROOT" => &self.context.agent_root,
            "SANDBOX_TMP" => &self.scratch,
            _ => return Err(invalid(format!("unknown trusted binding {name}"))),
        };
        if path.as_os_str().is_empty() {
            return Err(invalid(format!(
                "task context is missing trusted binding ${{{name}}}"
            )));
        }
        if !path.is_absolute()
            || !path.components().all(|part| {
                matches!(
                    part,
                    Component::RootDir | Component::Prefix(_) | Component::Normal(_)
                )
            })
        {
            return Err(invalid(format!(
                "trusted binding {name} must be an absolute normalized directory"
            )));
        }
        if name != "SANDBOX_TMP" && !path.is_dir() {
            return Err(invalid(format!(
                "trusted binding {name} must name an existing directory"
            )));
        }
        Ok(path)
    }

    fn path(&self, text: &str) -> Result<PathBuf, PolicyError> {
        if let Some((name, tail)) = variable_path(text) {
            let base = self.binding(name)?;
            if tail.is_empty() {
                Ok(base.to_owned())
            } else {
                Ok(base.join(tail.trim_start_matches('/')))
            }
        } else {
            Ok(PathBuf::from(text))
        }
    }

    fn environment(&self, text: &str) -> Result<OsString, PolicyError> {
        let mut rendered = OsString::new();
        for part in environment_tokens(text) {
            match part {
                EnvPart::Text(text) => rendered.push(text),
                EnvPart::Variable(name) => rendered.push(self.binding(name)?),
            }
        }
        Ok(rendered)
    }
}

pub(super) fn active_bindings(document: &PolicyDocumentV1) -> Vec<&'static str> {
    let mut bindings = binding_names(document);
    if let Some((name, _)) = variable_path(&document.identity.working_directory) {
        bindings.insert(name);
    }
    v1::PATH_VARIABLES
        .iter()
        .copied()
        .filter(|name| bindings.contains(name))
        .collect()
}

fn binding_names(document: &PolicyDocumentV1) -> BTreeSet<&str> {
    let paths = document
        .filesystem
        .read_only
        .iter()
        .chain(&document.filesystem.read_only_if_exists)
        .chain(&document.filesystem.read_write)
        .chain(&document.filesystem.read_write_files_if_exists)
        .chain(&document.filesystem.deny);
    let mut bindings: BTreeSet<&str> = paths
        .filter_map(|text| variable_path(text).map(|(name, _)| name))
        .collect();
    for part in document
        .identity
        .environment
        .values()
        .flat_map(|text| environment_tokens(text))
    {
        if let EnvPart::Variable(name) = part {
            bindings.insert(name);
        }
    }
    bindings
}

fn variable_path(text: &str) -> Option<(&str, &str)> {
    text.strip_prefix("${")?.split_once('}')
}

enum EnvPart<'a> {
    Text(&'a str),
    Variable(&'a str),
}

fn environment_tokens(mut input: &str) -> impl Iterator<Item = EnvPart<'_>> {
    std::iter::from_fn(move || {
        if input.is_empty() {
            return None;
        }
        if let Some(rest) = input.strip_prefix("$${") {
            if let Some((name, _)) = rest.split_once('}') {
                if v1::PATH_VARIABLES.contains(&name) {
                    let len = name.len() + 4;
                    let text = &input[1..len];
                    input = &input[len..];
                    return Some(EnvPart::Text(text));
                }
            }
        }
        if let Some((name, rest)) = variable_path(input) {
            if v1::PATH_VARIABLES.contains(&name) {
                input = rest;
                return Some(EnvPart::Variable(name));
            }
        }
        let next = input.as_bytes()[1..]
            .iter()
            .position(|byte| *byte == b'$')
            .map_or(input.len(), |index| index + 1);
        let text = &input[..next];
        input = &input[next..];
        Some(EnvPart::Text(text))
    })
}

/// A process-local label for registration and exclusive resource names.
pub(crate) fn random_id() -> String {
    let left = RandomState::new().hash_one(0_u8);
    let right = RandomState::new().hash_one(1_u8);
    format!("{left:016x}{right:016x}")
}

fn canonical(path: &Path) -> Result<PathBuf, PolicyError> {
    fs::canonicalize(path).map_err(|source| PolicyError::Io {
        path: path.to_owned(),
        source,
    })
}

impl FsPolicy {
    /// Check both the names and the backing locations, including missing
    /// leaves such as a job scratch directory that will be created later.
    pub fn overlaps_writable(&self, path: &Path) -> Result<bool, PolicyError> {
        let real = physical_location(path)?;
        let overlaps = |a: &Path, b: &Path| a.starts_with(b) || b.starts_with(a);
        for grant in self.writable.iter().chain(&self.optional_writable_files) {
            if overlaps(path, grant) || overlaps(&real, &physical_location(grant)?) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Resolve an existing ancestor when checking that a Job narrows a grant.
fn physical_location(path: &Path) -> Result<PathBuf, PolicyError> {
    match fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            if let (Some(parent), Some(leaf)) = (path.parent(), path.file_name()) {
                Ok(physical_location(parent)?.join(leaf))
            } else {
                Err(PolicyError::Io {
                    path: path.to_owned(),
                    source,
                })
            }
        }
        Err(source) => Err(PolicyError::Io {
            path: path.to_owned(),
            source,
        }),
    }
}

// A launcher can override HOME for config discovery. Protect the actual
// account directory even when the job uses a separate configuration tree.
#[cfg(unix)]
pub(super) fn account_home() -> Result<Option<PathBuf>, PolicyError> {
    use std::{ffi::CStr, mem::MaybeUninit, os::unix::ffi::OsStrExt, ptr};
    let mut entry = MaybeUninit::<libc::passwd>::uninit();
    let mut result = ptr::null_mut();
    let mut buf = vec![0u8; 16384];
    loop {
        // SAFETY: getpwuid_r fills the caller-owned entry and buffer. The
        // returned strings are copied before either storage location expires.
        let rc = unsafe {
            libc::getpwuid_r(
                libc::geteuid(),
                entry.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1024 * 1024 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 {
            return Err(invalid(format!(
                "cannot resolve account home: {}",
                io::Error::from_raw_os_error(rc)
            )));
        }
        if result.is_null() {
            return Ok(None);
        }
        // SAFETY: result is a successful lookup in entry backed by buf.
        let dir = unsafe { (*result).pw_dir };
        if dir.is_null() {
            return Ok(None);
        }
        // SAFETY: pw_dir is a NUL-terminated string in the live buffer.
        let bytes = unsafe { CStr::from_ptr(dir) }.to_bytes();
        return Ok(Some(PathBuf::from(std::ffi::OsStr::from_bytes(bytes))));
    }
}

#[cfg(windows)]
use super::windows::account_home;

#[cfg(not(any(unix, windows)))]
pub(super) fn account_home() -> Result<Option<PathBuf>, PolicyError> {
    Ok(std::env::home_dir())
}

fn check_write_scope(grant: &Path, home: Option<&Path>) -> Result<(), PolicyError> {
    if grant.parent().is_none() {
        return Err(invalid(
            "filesystem.read_write must not grant the host root",
        ));
    }
    if home.is_some_and(|path| path.starts_with(grant)) {
        return Err(invalid(
            "filesystem.read_write must not grant the user home directory or its ancestors",
        ));
    }
    Ok(())
}

fn unsupported(message: impl Into<String>) -> PolicyError {
    PolicyError::Unsupported(message.into())
}

#[cfg(all(test, unix))]
mod host_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_copies_of_developer_never_activate_host_extensions() {
        let dir =
            std::env::temp_dir().join(format!("hypershell-policy-copy-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let mut compiler = PolicyCompiler::new(Some(dir.clone()));
        compiler
            .register_builtin(DEVELOPER_PROFILE, DEFAULT_PROFILE_SOURCE)
            .unwrap();
        let builtin = compiler.load(DEVELOPER_PROFILE).unwrap();
        assert!(builtin.developer);
        fs::write(
            dir.join(format!("{DEVELOPER_PROFILE}.toml")),
            DEFAULT_PROFILE_SOURCE,
        )
        .unwrap();
        let user = compiler.load(DEVELOPER_PROFILE).unwrap();
        fs::remove_dir_all(dir).unwrap();
        assert!(!user.developer);
        assert_eq!(user.document_hash(), builtin.document_hash());
    }

    #[test]
    fn only_the_embedded_developer_source_activates_host_extensions() {
        for (name, source) in BUILTIN_PROFILES {
            assert_eq!(
                PolicyDeclaration::parse_builtin(name, source)
                    .unwrap()
                    .developer,
                *name == DEVELOPER_PROFILE,
            );
        }
        assert!(
            !PolicyDeclaration::parse(DEFAULT_PROFILE_SOURCE)
                .unwrap()
                .developer
        );
        let modified = format!("{DEFAULT_PROFILE_SOURCE}\n# user copy");
        assert!(
            !PolicyDeclaration::parse_builtin(DEVELOPER_PROFILE, &modified)
                .unwrap()
                .developer
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn developer_task_defaults_allow_overrides_without_changing_narrow_templates() {
        let workspace = std::env::current_dir().unwrap();
        let context = CompileContext {
            job_scratch: workspace.clone(),
            workspace,
            agent_root: PathBuf::new(),
            uid: 0,
        };
        let compiler = PolicyCompiler::new(None);
        for (name, source) in [
            (
                DEVELOPER_PROFILE,
                PolicyDeclaration::parse_builtin(DEVELOPER_PROFILE, DEFAULT_PROFILE_SOURCE)
                    .unwrap(),
            ),
            (
                DEFAULT_PROFILE,
                PolicyDeclaration::parse_builtin(DEFAULT_PROFILE, DEFAULT_PROFILE_SOURCE).unwrap(),
            ),
            (
                "default",
                PolicyDeclaration::parse_builtin("default", DEFAULT_SELECTOR_SOURCE).unwrap(),
            ),
            (
                DEVELOPER_PROFILE,
                PolicyDeclaration::parse(DEFAULT_PROFILE_SOURCE).unwrap(),
            ),
        ] {
            let task = compiler
                .prepare(name, &source, &context, 0, &JobRestrictions::default())
                .unwrap();
            let task = task.task_policy().unwrap();
            for name in [
                "HOME",
                "TMPDIR",
                "CARGO_HOME",
                "npm_config_cache",
                "npm_config_store_dir",
                "PIP_CACHE_DIR",
            ] {
                let key = OsStr::new(name);
                assert_eq!(
                    task.environment.contains_key(key),
                    source.developer
                        || name == "TMPDIR"
                        || cfg!(target_os = "macos") && name == "HOME",
                    "{name}"
                );
                assert_eq!(
                    task.fixed_environment_value(key).is_some(),
                    !source.developer
                        && (name == "TMPDIR" || cfg!(target_os = "macos") && name == "HOME"),
                    "{name}"
                );
            }
            assert!(task.fixed_environment_value(OsStr::new("PATH")).is_some());
            assert_eq!(
                task.interpret_scripts,
                cfg!(target_os = "linux") && source.developer
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn broad_read_is_limited_to_embedded_developer_and_preserves_denies() {
        let root =
            std::env::temp_dir().join(format!("hypershell-default-read-{}", std::process::id()));
        let workspace = root.join("workspace");
        let denied_file = workspace.join("explicitly-denied");
        let project_config = workspace.join(".env");
        fs::create_dir_all(&workspace).unwrap();
        fs::write(&denied_file, "synthetic secret").unwrap();
        fs::write(&project_config, "synthetic project config").unwrap();
        let context = CompileContext {
            workspace: workspace.clone(),
            job_scratch: root.clone(),
            agent_root: PathBuf::new(),
            uid: 0,
        };
        let compiler = PolicyCompiler::new(None);
        {
            let name = DEVELOPER_PROFILE;
            let embedded = PolicyDeclaration::parse_builtin(name, DEFAULT_PROFILE_SOURCE).unwrap();
            let job = JobRestrictions {
                filesystem: Some(JobFilesystemRestrictions {
                    read_write: Some(vec![workspace.to_string_lossy().into_owned()]),
                    deny: vec![denied_file.to_string_lossy().into_owned()],
                    add_read_only: vec![denied_file.to_string_lossy().into_owned()],
                    ..JobFilesystemRestrictions::default()
                }),
                ..JobRestrictions::default()
            };
            let snapshot = compiler
                .prepare(name, &embedded, &context, 0, &job)
                .unwrap();
            assert!(snapshot.fs().has_protected_default_read_root());
            assert!(snapshot.fs().readonly().contains(&PathBuf::from("/")));
            assert!(!snapshot.fs().readonly().contains(&denied_file));
            assert!(snapshot
                .fs()
                .writable()
                .iter()
                .any(|path| path == snapshot.workspace_root()));
            assert!(snapshot
                .fs()
                .deny()
                .iter()
                .any(|path| path.declared == denied_file));
            assert!(!snapshot
                .fs()
                .deny()
                .iter()
                .any(|path| project_config.starts_with(&path.declared)));
            assert!(snapshot.fs().missing_deny_warnings().next().is_none());

            for (name, narrow) in [
                (
                    "default",
                    PolicyDeclaration::parse_builtin("default", DEFAULT_SELECTOR_SOURCE).unwrap(),
                ),
                (
                    DEFAULT_PROFILE,
                    PolicyDeclaration::parse_builtin(DEFAULT_PROFILE, DEFAULT_PROFILE_SOURCE)
                        .unwrap(),
                ),
                (
                    DEVELOPER_PROFILE,
                    PolicyDeclaration::parse(DEFAULT_PROFILE_SOURCE).unwrap(),
                ),
            ] {
                let custom = compiler
                    .prepare(name, &narrow, &context, 0, &JobRestrictions::default())
                    .unwrap();
                assert!(!custom.fs().has_protected_default_read_root());
                assert!(!custom.fs().readonly().contains(&PathBuf::from("/")));
            }
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn host_sensitive_files_directories_and_future_paths_are_selected_by_location() {
        use std::os::unix::fs::symlink;

        let root =
            std::env::temp_dir().join(format!("hypershell-sensitive-{}", std::process::id()));
        let home = root.join("account");
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir(home.join(".ssh")).unwrap();
        fs::write(home.join(".codex/auth.json"), "synthetic").unwrap();
        fs::write(home.join("fixture-auth"), "synthetic").unwrap();
        symlink(home.join("fixture-auth"), home.join(".npmrc")).unwrap();
        let host = DeveloperPaths::load("linux.process").unwrap().unwrap();
        let (rules, missing) = resolve_denies(
            host.deny_home.iter().map(|path| home.join(path)).collect(),
            &root.join("scratch"),
            DenyScope::Automatic,
        )
        .unwrap();
        assert!(rules
            .iter()
            .any(|path| path.declared == home.join(".codex/auth.json")));
        assert!(rules.iter().any(|path| path.declared == home.join(".ssh")));
        assert!(rules.iter().any(|path| {
            path.declared == home.join(".npmrc")
                && path.resolved == home.join("fixture-auth").canonicalize().unwrap()
        }));
        assert!(missing.contains(&home.join(".config/git/credentials")));
        assert!(!rules
            .iter()
            .any(|path| home.join("project/.npmrc").starts_with(&path.declared)));
        fs::remove_dir_all(root).unwrap();
    }

    const MXC: &str = include_str!("../../../../profiles/windows/tool-execution.toml");

    #[test]
    fn writable_scope_excludes_volume_root_home_and_ancestors() {
        let root = std::env::temp_dir().ancestors().last().unwrap().to_owned();
        let users = root.join("users");
        let home = users.join("caller");
        for path in [&root, &users, &home] {
            assert!(check_write_scope(path, Some(&home)).is_err());
        }
        assert!(check_write_scope(&home.join("project"), Some(&home)).is_ok());
        assert!(check_write_scope(&users.join("caller-data"), Some(&home)).is_ok());
    }

    fn mxc_context() -> CompileContext {
        let temp = std::env::temp_dir();
        CompileContext {
            workspace: temp.clone(),
            job_scratch: temp,
            agent_root: PathBuf::new(),
            uid: 0,
        }
    }

    fn job_with_deny(path: &str) -> JobRestrictions {
        JobRestrictions {
            filesystem: Some(JobFilesystemRestrictions {
                read_only: None,
                read_write: None,
                deny: vec![path.into()],
                ..JobFilesystemRestrictions::default()
            }),
            ..JobRestrictions::default()
        }
    }

    #[test]
    fn mxc_validates_job_deny_paths() {
        let compiler = PolicyCompiler::new(None);
        let declaration = PolicyDeclaration::parse(MXC).unwrap();
        let context = mxc_context();
        let prepare =
            |path: &str| compiler.prepare("test", &declaration, &context, 0, &job_with_deny(path));
        let glob = "C:/work/**/*.pem";
        let snapshot = prepare(glob).unwrap();
        assert_eq!(snapshot.fs().deny_globs(), &[PathBuf::from(glob)]);

        for path in ["C:/work/prefix**/*.pem", "C:/work/../*.pem", "C:/"] {
            let error = prepare(path).unwrap_err();
            assert!(
                matches!(&error, PolicyError::Invalid(msg) if msg.contains("job.filesystem.deny[0]")),
                "{path}: {error:?}"
            );
        }
    }

    #[test]
    fn mxc_separates_profile_and_job_globs_from_directory_denies() {
        let context = mxc_context();
        let profile = MXC.replace(
            "deny = []",
            r#"deny = ["${WORKSPACE}", "${WORKSPACE}/**/*.pem"]"#,
        );
        let job = job_with_deny("C:/work/job?.key");
        let snapshot = PolicyCompiler::new(None)
            .prepare(
                "test",
                &PolicyDeclaration::parse(&profile).unwrap(),
                &context,
                0,
                &job,
            )
            .unwrap();
        let fs = snapshot.fs();
        assert_eq!(fs.deny().len(), 1);
        assert_eq!(fs.deny()[0].declared, context.workspace);
        assert!(fs.missing_denies().is_empty());
        assert_eq!(fs.deny_globs().len(), 2);
        assert!(fs
            .deny_globs()
            .contains(&context.workspace.join("**/*.pem")));
        assert!(fs.deny_globs().contains(&PathBuf::from("C:/work/job?.key")));
    }

    #[test]
    fn mxc_hash_uses_final_grants_and_expanded_denies() {
        let profile = MXC.replace("deny = []", r#"deny = ["${WORKSPACE}/blocked-*"]"#);
        let mut snapshot = PolicyCompiler::new(None)
            .compile_source("test", &profile, &mxc_context(), None)
            .unwrap();
        let blocked = snapshot.workspace_root().join("blocked-dir");
        let native = json!({"filesystem": {
            "read_only": snapshot.fs().readonly(),
            "read_write": snapshot.fs().writable(),
            "deny": [blocked]
        }});
        let hash = snapshot.effective_hash("windows.mxc", &native);
        let legacy = snapshot.effective_hash(v1::WINDOWS_LEGACY_BACKEND, &native);
        // Extra explicit grants inside the denied directory are filtered by MXC preparation.
        snapshot.fs.readonly.push(blocked.join("input"));
        snapshot.fs.writable.push(blocked.join("output"));
        assert_eq!(hash, snapshot.effective_hash("windows.mxc", &native));
        assert_ne!(
            legacy,
            snapshot.effective_hash(v1::WINDOWS_LEGACY_BACKEND, &native)
        );
        for field in ["read_only", "read_write", "deny"] {
            let mut changed = native.clone();
            changed["filesystem"][field] = json!(["C:/work/other"]);
            assert_ne!(hash, snapshot.effective_hash("windows.mxc", &changed));
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_profile_supplies_mxc_startup_environment() {
        use std::ffi::OsStr;

        let compiler = PolicyCompiler {
            environment: BTreeMap::from([
                ("SYSTEMROOT".into(), r"C:\Windows".into()),
                ("LOCALAPPDATA".into(), r"C:\HostLocalAppData".into()),
            ]),
            ..PolicyCompiler::new(None)
        };
        let context = mxc_context();
        let declaration = PolicyDeclaration::parse(MXC).unwrap();
        let snapshot = compiler
            .prepare(
                DEFAULT_PROFILE,
                &declaration,
                &context,
                0,
                &JobRestrictions::default(),
            )
            .unwrap();
        let task = snapshot.task_policy().unwrap();

        assert_eq!(
            task.inherited_environment,
            BTreeMap::from([("SystemRoot".into(), r"C:\Windows".into())])
        );
        let scratch = snapshot.job_scratch_root().as_os_str();
        for name in ["LOCALAPPDATA", "TEMP", "TMP"] {
            assert_eq!(
                task.environment
                    .get(OsStr::new(name))
                    .map(OsString::as_os_str),
                Some(scratch)
            );
        }
    }
}
