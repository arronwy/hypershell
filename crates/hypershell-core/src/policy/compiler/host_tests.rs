use super::*;
use std::os::unix::fs::symlink;

struct TestRoot(PathBuf);

impl TestRoot {
    fn new() -> Self {
        let path = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("hypershell-policy-test-{}", random_id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn directory(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn context(&self) -> CompileContext {
        CompileContext {
            workspace: self.directory("workspace"),
            job_scratch: self.0.clone(),
            agent_root: PathBuf::new(),
            uid: 0,
        }
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn profile_sources_share_final_grants_and_job_filtered_path() {
    let root = TestRoot::new();
    let context = root.context();
    let registry = root.directory("profiles");
    let tools = root.directory("tools");
    let kept = root.directory("tools/kept");
    let removed = root.directory("tools/removed");
    let denied = root.directory("tools/kept/denied");
    let alternate = root.directory("tools/kept/second");
    let venv = root.directory("workspace/.venv/bin");
    let outside = root.directory("outside");
    let alias = kept.join("alias");
    symlink(&outside, &alias).unwrap();
    let inherited = std::env::join_paths([
        removed.as_path(),
        alternate.as_path(),
        kept.as_path(),
        denied.as_path(),
        alias.as_path(),
        Path::new("relative"),
        Path::new(""),
        kept.as_path(),
    ])
    .unwrap();
    let source = BUILTIN_PROFILES
        .iter()
        .find_map(|&(name, source)| (name == DEFAULT_PROFILE).then_some(source))
        .unwrap();
    let mut table: toml::Table = source.parse().unwrap();
    table["identity"]["inherit_environment"] = toml::Value::Array(vec!["PATH".into()]);
    table["identity"]["environment"]
        .as_table_mut()
        .unwrap()
        .remove("PATH");
    table["filesystem"]["read_only"] = toml::Value::Array(vec![tools.to_str().unwrap().into()]);
    table["filesystem"]["read_only_if_exists"] = toml::Value::Array(vec![]);
    table["filesystem"]["read_write"] = toml::Value::Array(vec!["${WORKSPACE}".into()]);
    table["filesystem"]["deny"] = toml::Value::Array(vec![denied.to_str().unwrap().into()]);
    let source = toml::to_string(&table).unwrap();
    let mut compiler = PolicyCompiler::new(Some(registry.clone()));
    compiler.environment.insert("PATH".into(), inherited);
    compiler.register_builtin("default", &source).unwrap();
    let job = JobRestrictions {
        filesystem: Some(JobFilesystemRestrictions {
            read_only: Some(vec![kept.to_str().unwrap().into()]),
            ..JobFilesystemRestrictions::default()
        }),
        ..JobRestrictions::default()
    };

    let builtin = compiler.load("default").unwrap();
    fs::write(registry.join("default.toml"), &source).unwrap();
    let registered = compiler.load("default").unwrap();
    let file = PolicyDeclaration::parse(&source).unwrap();

    let path_key = OsStr::new("PATH");
    let inherited_path = std::env::join_paths([&alternate, &kept]).unwrap();
    for declaration in [&builtin, &registered, &file] {
        let snapshot = compiler
            .prepare("default", declaration, &context, 0, &job)
            .unwrap();
        assert_eq!(snapshot.fs().readonly(), std::slice::from_ref(&kept));
        assert_eq!(
            snapshot.task.inherited_environment.get(path_key),
            Some(&inherited_path)
        );
        assert!(!snapshot.task.environment.contains_key(path_key));
    }

    // When also declared as fixed, PATH is filtered in place and the
    // inherited path must not displace the workspace virtual environment.
    let fixed_path = std::env::join_paths([&venv, &outside]).unwrap();
    table["identity"]["environment"]
        .as_table_mut()
        .unwrap()
        .insert("PATH".into(), fixed_path.to_str().unwrap().into());
    let fixed = PolicyDeclaration::parse(&toml::to_string(&table).unwrap()).unwrap();
    let fixed = compiler.prepare("default", &fixed, &context, 0, &job).unwrap();
    assert_eq!(
        fixed.task.environment.get(path_key),
        Some(&venv.into_os_string())
    );
    assert!(!fixed.task.inherited_environment.contains_key(path_key));

    // Fixed-only policies retain their existing behavior.
    table["identity"]["inherit_environment"] = toml::Value::Array(vec![]);
    let fixed_only = PolicyDeclaration::parse(&toml::to_string(&table).unwrap()).unwrap();
    let fixed_only = compiler.prepare("default", &fixed_only, &context, 0, &job).unwrap();
    assert_eq!(fixed_only.task.environment.get(path_key), Some(&fixed_path));

    fs::write(registry.join("default.toml"), "invalid profile").unwrap();
    assert!(compiler.load("default").is_err());
}

#[test]
fn host_home_paths_use_trusted_binding_and_cannot_escape() {
    let root = TestRoot::new();
    let home = root.directory("home");
    let context = root.context();
    let bindings = Bindings {
        context: &context,
        scratch: root.directory("scratch"),
        host_home: trusted_host_home(Some(home.clone())).unwrap(),
    };
    let tools = root.directory("home/.nvm/versions/node/v22/bin");
    assert_eq!(
        bindings
            .path("${HOST_HOME}/.nvm/versions/node/v22/bin")
            .unwrap(),
        tools
    );
    assert_eq!(
        bindings.environment("${HOST_HOME}/.rustup").unwrap(),
        home.join(".rustup").into_os_string()
    );
    symlink(root.directory("outside"), home.join("link")).unwrap();
    assert!(bindings.path("${HOST_HOME}/link").is_err());
    assert!(trusted_host_home(Some(PathBuf::from("/"))).is_err());
}

#[test]
fn windows_legacy_has_no_trusted_caller_home_binding() {
    let source = include_str!("../../../../../profiles/windows/legacy-tool-execution.toml");
    let mut table: toml::Table = source.parse().unwrap();
    table["identity"].as_table_mut().unwrap().insert(
        "environment".into(),
        toml::Value::Table(toml::Table::from_iter([(
            "TOOL_HOME".into(),
            "${HOST_HOME}/tools".into(),
        )])),
    );
    let declaration = PolicyDeclaration::parse(&toml::to_string(&table).unwrap()).unwrap();
    let root = TestRoot::new();
    let result = PolicyCompiler::new(None).prepare(
        "legacy",
        &declaration,
        &root.context(),
        0,
        &JobRestrictions::default(),
    );
    assert!(
        matches!(result, Err(PolicyError::Unsupported(message)) if message.contains("verified caller"))
    );
}

#[test]
fn unavailable_host_home_skips_only_matching_optional_environment() {
    let root = TestRoot::new();
    let context = root.context();
    let compiler = PolicyCompiler::new(None);
    let source = include_str!("../../../../../profiles/default.toml");
    let mut document = PolicyDeclaration::parse(source).unwrap().document;
    let optional = "${HOST_HOME}/tool".to_owned();
    document.filesystem.read_only_if_exists.push(optional.clone());
    document
        .identity
        .environment
        .insert("TOOL_HOME".into(), optional);

    let compile = |document: &PolicyDocumentV1, account_home| {
        let bindings = Bindings {
            context: &context,
            scratch: root.0.join("task-scratch"),
            host_home: trusted_host_home(account_home)?,
        };
        let fs = compile_filesystem(document, &bindings, None)?;
        compiler.compile_task(document, &bindings, context.workspace.clone(), &fs)
    };
    for account_home in [None, Some(root.0.join("missing-home"))] {
        let task = compile(&document, account_home.clone()).unwrap();
        assert!(!task.environment.contains_key(OsStr::new("TOOL_HOME")));
        assert!(!task.environment.contains_key(OsStr::new("RUSTUP_HOME")));

        let mut required = document.clone();
        required
            .identity
            .environment
            .insert("REQUIRED_HOME".into(), "${HOST_HOME}/required".into());
        assert!(matches!(
            compile(&required, account_home),
            Err(PolicyError::Invalid(message)) if message.contains("account home is unavailable")
        ));
    }

    let home = root.directory("home");
    let tool = root.directory("home/tool");
    let rustup = root.directory("home/.rustup");
    let task = compile(&document, Some(home)).unwrap();
    assert_eq!(
        task.environment.get(OsStr::new("RUSTUP_HOME")),
        Some(&rustup.into_os_string())
    );
    assert_eq!(
        task.environment.get(OsStr::new("TOOL_HOME")),
        Some(&tool.into_os_string())
    );
}
