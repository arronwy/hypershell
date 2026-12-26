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
    let profile = HostProfile {
        read_host_root: true,
        cargo_home: None,
        deny_home: Vec::new(),
        deny_absolute: Vec::new(),
        optional_readonly_absolute: Vec::new(),
        cache: BTreeMap::from([
            ("PIP_CACHE_DIR".into(), PathBuf::from(".cache/pip")),
            ("npm_config_cache".into(), PathBuf::from(".npm")),
        ]),
        ..HostProfile::for_backend(if cfg!(target_os = "linux") {
            "linux.process"
        } else {
            "macos.seatbelt"
        })
        .unwrap()
        .unwrap()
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
        let grants = compile_host_grants(Some(&profile), Some(&home), &environment).unwrap();
        assert_eq!(grants.caches.len(), 1);
        let fs = compile_filesystem(&document, &bindings, job, &grants).unwrap();
        let mut task = compiler
            .compile_task(&document, &bindings, workspace.clone(), Some(&profile))
            .unwrap();
        apply_host_environment(
            &profile,
            grants,
            &environment,
            &mut task,
            &fs,
            &bindings.scratch,
        )
        .unwrap();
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
    let profile = HostProfile {
        rustup_home: Some(PathBuf::from(".rustup")),
        ..HostProfile::default()
    };
    let empty = BTreeMap::new();
    assert_eq!(
        rustup_home(&profile, &root, &empty, |_, _| true),
        Some(rustup.clone())
    );
    assert_eq!(
        rustup_home(&profile, &root, &empty, |path, _| path
            != rustup.join("settings.toml")),
        None
    );
    let explicit = BTreeMap::from([("RUSTUP_HOME".into(), root.join("other").into_os_string())]);
    assert_eq!(rustup_home(&profile, &root, &explicit, |_, _| true), None);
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
        let profile = HostProfile::for_backend(&document.runtime.backend)
            .unwrap()
            .unwrap();
        assert!(profile.read_host_root);
        let cwd = TaskDirectory::Expression(&document.identity.working_directory);
        let bindings = Bindings::for_task(&document, &context, &cwd).unwrap();
        let base = compile_filesystem(&document, &bindings, None, &HostGrants::default()).unwrap();
        for home in [
            None,
            Some(root_alias.as_path()),
            Some(&missing),
            Some(&not_directory),
        ] {
            let grants = compile_host_grants(Some(&profile), home, &environment).unwrap();
            let fs = compile_filesystem(&document, &bindings, None, &grants).unwrap();
            assert!(!fs.has_protected_default_read_root());
            assert_eq!(fs.readonly(), base.readonly());
            assert_eq!(fs.writable(), base.writable());
            assert!(grants.caches.is_empty() && grants.cargo.is_none());
            let mut task = compiler
                .compile_task(&document, &bindings, workspace.clone(), Some(&profile))
                .unwrap();
            let defaults = task.environment.clone();
            apply_host_environment(
                &profile,
                grants,
                &environment,
                &mut task,
                &fs,
                &bindings.scratch,
            )
            .unwrap();
            assert_eq!(task.environment, defaults);
        }
    }
    fs::remove_dir_all(root).unwrap();
}
