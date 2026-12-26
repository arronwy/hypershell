use super::*;

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn host_cache_grants_and_search_path_follow_the_final_job_scope() {
    use std::os::unix::fs::symlink;

    let root = std::env::temp_dir().join(format!("hypershell-host-path-{}", std::process::id()));
    let home = root.join("account");
    let bin = home.join(".local/bin");
    let cache = home.join(".cache/pip");
    let workspace = root.join("workspace");
    for path in [&bin, &cache, &workspace] {
        fs::create_dir_all(path).unwrap();
    }
    symlink(&workspace, home.join(".npm")).unwrap();
    let profile = DeveloperPaths {
        cache: BTreeMap::from([
            ("PIP_CACHE_DIR".into(), PathBuf::from(".cache/pip")),
            ("npm_config_cache".into(), PathBuf::from(".npm")),
        ]),
        ..DeveloperPaths::default()
    };
    let environment = BTreeMap::from([(
        "PATH".into(),
        std::env::join_paths([&home, &bin, &workspace, &bin]).unwrap(),
    )]);
    let document = PolicyDocumentV1::parse(DEFAULT_PROFILE_SOURCE).unwrap();
    let context = CompileContext {
        workspace: workspace.clone(),
        job_scratch: root.clone(),
        agent_root: PathBuf::new(),
        uid: 0,
    };
    let cwd = TaskDirectory::Expression(&document.identity.working_directory);
    let bindings = Bindings::for_task(&document, &context, &cwd).unwrap();
    let compiler = PolicyCompiler::new(None);
    let scope = |job: Option<&JobFilesystemRestrictions>| {
        let grants = compile_host_grants(
            Some(&profile),
            &document.runtime.backend,
            Some(&home),
            &environment,
        );
        assert_eq!(grants.caches.len(), 1);
        let fs = compile_filesystem(&document, &bindings, job, &grants).unwrap();
        let mut task = compiler
            .compile_task(&document, &bindings, workspace.clone(), true)
            .unwrap();
        apply_host_environment(grants, &environment, &mut task, &fs, &bindings.scratch).unwrap();
        task
    };
    let full = scope(None);
    assert_eq!(full.environment[OsStr::new("PIP_CACHE_DIR")], cache);
    let paths = std::env::split_paths(&full.environment[OsStr::new("PATH")]).collect::<Vec<_>>();
    assert_eq!(&paths[..2], &[bin.clone(), workspace.clone()]);
    assert_eq!(paths.iter().filter(|path| **path == bin).count(), 1);

    let narrowed = scope(Some(&JobFilesystemRestrictions {
        read_only: Some(Vec::new()),
        read_write: Some(vec![workspace.to_string_lossy().into_owned()]),
        ..JobFilesystemRestrictions::default()
    }));
    assert_ne!(narrowed.environment[OsStr::new("PIP_CACHE_DIR")], cache);
    assert_eq!(
        std::env::split_paths(&narrowed.environment[OsStr::new("PATH")]).collect::<Vec<_>>(),
        [workspace],
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn cargo_uses_verified_registry_locks_and_rejects_linked_files() {
    use std::os::unix::fs::symlink;

    let root = std::env::temp_dir().join(format!("hypershell-cargo-cache-{}", std::process::id()));
    let cargo = root.join(".cargo");
    let git = cargo.join("git/db/private-repository");
    fs::create_dir_all(cargo.join("registry")).unwrap();
    fs::create_dir_all(&git).unwrap();
    fs::write(git.join("config"), "synthetic remote").unwrap();
    let lock = cargo.join(".package-cache");
    let mutate = cargo.join(".package-cache-mutate");
    fs::write(&lock, "").unwrap();
    fs::write(&mutate, "").unwrap();
    let real = root.canonicalize().unwrap();
    let available = || cargo_cache(&root, &real, Path::new(".cargo"), &BTreeMap::new());
    let cache = available().unwrap();
    assert_eq!(cache.registry(), cargo.join("registry"));
    assert_eq!(cache.files, [lock.clone(), mutate]);
    assert!(absent_cargo_config(&cargo));
    fs::write(cargo.join("config.toml"), "synthetic config").unwrap();
    assert!(!absent_cargo_config(&cargo));
    fs::remove_file(cargo.join("config.toml")).unwrap();
    symlink(cargo.join("missing"), cargo.join("config")).unwrap();
    assert!(!absent_cargo_config(&cargo));
    fs::hard_link(&lock, root.join("other-lock-name")).unwrap();
    assert!(available().is_none());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn rustup_requires_readable_installed_state_and_preserves_host_override() {
    let root = std::env::temp_dir().join(format!("hypershell-rustup-{}", std::process::id()));
    let rustup = root.join(".rustup");
    fs::create_dir_all(rustup.join("toolchains")).unwrap();
    fs::create_dir(rustup.join("update-hashes")).unwrap();
    fs::write(rustup.join("settings.toml"), "synthetic settings").unwrap();
    let relative = Path::new(".rustup");
    let empty = BTreeMap::new();
    assert_eq!(
        rustup_home(relative, &root, &empty, |_, _| true),
        Some(rustup.clone())
    );
    assert_eq!(
        rustup_home(relative, &root, &empty, |path, _| path
            != rustup.join("settings.toml")),
        None
    );
    let explicit = BTreeMap::from([("RUSTUP_HOME".into(), root.join("other").into_os_string())]);
    assert_eq!(rustup_home(relative, &root, &explicit, |_, _| true), None);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn untrusted_account_home_keeps_builtin_policy_narrow() {
    use std::os::unix::fs::symlink;

    let root =
        std::env::temp_dir().join(format!("hypershell-no-account-home-{}", std::process::id()));
    let workspace = root.join("workspace");
    let scratch = root.join("scratch");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&scratch).unwrap();
    let root_alias = root.join("root-alias");
    symlink("/", &root_alias).unwrap();
    let missing = root.join("missing");
    let not_directory = root.join("file");
    fs::write(&not_directory, "").unwrap();

    let environment = BTreeMap::from([
        ("HOME".into(), workspace.clone().into_os_string()),
        ("PATH".into(), workspace.clone().into_os_string()),
    ]);
    let context = CompileContext {
        workspace: workspace.clone(),
        job_scratch: scratch,
        agent_root: PathBuf::new(),
        uid: 0,
    };
    let compiler = PolicyCompiler::new(None);
    for source in [DEFAULT_SELECTOR_SOURCE, DEFAULT_PROFILE_SOURCE] {
        let document = PolicyDocumentV1::parse(source).unwrap();
        let profile = DeveloperPaths::load(&document.runtime.backend)
            .unwrap()
            .unwrap();
        let cwd = TaskDirectory::Expression(&document.identity.working_directory);
        let bindings = Bindings::for_task(&document, &context, &cwd).unwrap();
        let base = compile_filesystem(&document, &bindings, None, &HostGrants::default()).unwrap();
        for home in [
            None,
            Some(root_alias.as_path()),
            Some(&missing),
            Some(&not_directory),
        ] {
            let grants = compile_host_grants(
                Some(&profile),
                &document.runtime.backend,
                home,
                &environment,
            );
            let fs = compile_filesystem(&document, &bindings, None, &grants).unwrap();
            assert!(!fs.has_protected_default_read_root());
            assert_eq!(fs.readonly(), base.readonly());
            assert_eq!(fs.writable(), base.writable());
            assert!(grants.caches.is_empty() && grants.cargo.is_none());
            let mut task = compiler
                .compile_task(&document, &bindings, workspace.clone(), true)
                .unwrap();
            let defaults = task.environment.clone();
            apply_host_environment(grants, &environment, &mut task, &fs, &bindings.scratch)
                .unwrap();
            assert_eq!(task.environment, defaults);
        }
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_developer_candidates_use_only_their_platform_paths() {
    for backend in ["linux.process", "macos.seatbelt", "windows.mxc"] {
        let paths = DeveloperPaths::load(backend).unwrap().unwrap();
        let unix = backend != "windows.mxc";
        assert_eq!(paths.deny_home.len(), if unix { 61 } else { 0 });
        assert_eq!(paths.deny_absolute.len(), if unix { 9 } else { 0 });
        assert_eq!(paths.cache.len(), 3);
        assert_eq!(paths.cargo_home.is_some(), backend != "macos.seatbelt");
        assert_eq!(paths.rustup_home.is_some(), unix);
        assert_eq!(
            paths.optional_readonly_absolute.len(),
            if backend == "macos.seatbelt" { 3 } else { 0 }
        );
        if unix {
            assert!(paths.system_roots.is_empty());
        } else {
            assert_eq!(
                paths.system_roots,
                [
                    "HOST_WINDOWS",
                    "HOST_PROGRAM_FILES",
                    "HOST_PROGRAM_FILES_X64",
                    "HOST_PROGRAM_FILES_X86"
                ],
            );
        }
        for path in paths
            .cache
            .values()
            .chain(&paths.deny_home)
            .chain(&paths.install_roots)
            .chain(&paths.command_dirs)
            .chain(&paths.search_roots)
            .chain(&paths.cargo_home)
            .chain(&paths.rustup_home)
        {
            let path = path.to_str().unwrap();
            assert!(
                !path.is_empty()
                    && !path.contains(['\\', ':', '$'])
                    && v1::valid_path_expression(&format!("/{path}")),
                "{backend}: {path}"
            );
        }
        assert!(paths
            .deny_absolute
            .iter()
            .chain(&paths.optional_readonly_absolute)
            .all(|path| {
                path.to_str().is_some_and(|path| {
                    path.starts_with('/') && path != "/" && v1::valid_path_expression(path)
                })
            }));
        assert!(paths.cache.keys().all(|name| PRIVATE_CACHE_DEFAULTS[1..]
            .iter()
            .any(|(key, _)| key == name)));
    }
    assert!(DeveloperPaths::load("windows.legacy").unwrap().is_none());
    for invalid in [r#"runtime = "windows.mxc""#, r#"read_host_root = true"#] {
        assert!(DeveloperPaths::parse(invalid).is_err(), "{invalid}");
    }
    for source in [
        include_str!("../../../../../profiles/developer.paths.toml"),
        include_str!("../../../../../profiles/macos/developer.paths.toml"),
        include_str!("../../../../../profiles/windows/developer.paths.toml"),
    ] {
        assert!(PolicyDocumentV1::parse(source).is_err());
    }
}
