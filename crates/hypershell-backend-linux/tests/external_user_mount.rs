#![cfg(target_os = "linux")]

use hypershell_backend_linux::{
    capabilities,
    enforcement::{LaunchPlan, LaunchSpec},
    LinuxBackend,
};
use hypershell_core::{
    backend::{Backend, BackendRegistry, ControlSupport, EXPANSION_CONTROL},
    execution::{ExecutionBackend, JobSpec, Runtime},
    policy::{
        CompileContext, JobFilesystemRestrictions, JobRestrictions, PolicyCompiler,
        PolicyDeclaration,
    },
};
use std::{fs, path::PathBuf, sync::Arc};

fn fixture(name: &str) -> Option<(capabilities::ProbeReport, CompileContext, String)> {
    let probe = capabilities::probe().unwrap();
    if !(probe.nnp_ok && probe.seccomp_ok && probe.landlock_ok && probe.abi >= Some(3)) {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
            "{probe:?}"
        );
        eprintln!("SKIP: no_new_privs, seccomp or Landlock ABI 3 unavailable");
        return None;
    }
    let root = std::env::temp_dir().join(format!("hs-external-{name}-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let workspace = root.join("workspace");
    fs::create_dir(&workspace).unwrap();
    let readonly = root.join("readonly");
    fs::write(&readonly, "unchanged").unwrap();
    let context = CompileContext {
        workspace,
        job_scratch: root.clone(),
        agent_root: PathBuf::new(),
        uid: unsafe { libc::geteuid() },
    };
    let base = include_str!("../../../profiles/agent-base.toml");
    let source = format!(
        r#"{}
[filesystem]
read_only = ["/usr", "/etc", "/proc", "{readonly}"]
read_write = ["${{WORKSPACE}}"]
deny = []
devices_default = "all"
devices_allow = []

[isolation]
user_mount_mode = "external"
process_view = "inherit"
ipc_scope = "inherit"
hostname_scope = "inherit"

[capabilities.linux]
drop = ["ALL"]
add = []

[syscalls]
preset = "agent-default"
additional_deny = []
allow_from_default = ["setsid"]
action = "errno"
notify = []

[resources]
mode = "external"
wall_time = "unlimited"
stdout_max = "1KiB"
stderr_max = "1KiB"
{}
"#,
        base.split_once("[filesystem]")
            .unwrap()
            .0
            .replace("\"isolation\", ", "")
            .replace("\"unprivileged\"", "\"inherit\"")
            .replace("TMPDIR = \"${SANDBOX_TMP}\"", ""),
        &base[base.find("[execution]").unwrap()..],
        readonly = readonly.display()
    );
    Some((probe, context, source))
}

/// No unshare or cgroup delegation is needed for this test. Exercise a
/// restricted path set even when running directly in the caller's namespaces.
#[test]
fn inherits_views_without_losing_file_or_process_controls() {
    let Some((_, context, source)) = fixture("views") else {
        return;
    };
    let root = &context.job_scratch;
    let readonly = root.join("readonly");
    let snapshot = Arc::new(
        PolicyCompiler::new(None)
            .compile_source("external", &source, &context, None)
            .unwrap(),
    );
    let runtime =
        Runtime::new(BackendRegistry::new(vec![Arc::new(LinuxBackend::new().unwrap())]).unwrap())
            .unwrap();
    let payload = r#"import os, pathlib, sys
status = pathlib.Path('/proc/self/status').read_text()
assert 'NoNewPrivs:\t1' in status and 'Seccomp:\t2' in status
assert 'CapEff:\t0000000000000000' in status
assert os.readlink('/proc/self/ns/user') == sys.argv[1]
assert os.readlink('/proc/self/ns/mnt') == sys.argv[2]
pathlib.Path('/dev/null').write_text('ok')
pathlib.Path('allowed').write_text('ok')
assert pathlib.Path('../readonly').read_text() == 'unchanged'
for name in ('../readonly', '../outside'):
    try:
        pathlib.Path(name).write_text('wrong')
    except PermissionError:
        continue
    raise AssertionError(name)
if os.fork() == 0:
    os.setsid()
    import time
    time.sleep(30)
    os._exit(1)
"#;
    let user = fs::read_link("/proc/self/ns/user").unwrap();
    let mount = fs::read_link("/proc/self/ns/mnt").unwrap();
    let result = runtime
        .run(JobSpec::new(
            snapshot,
            [
                "/usr/bin/python3",
                "-I",
                "-S",
                "-c",
                payload,
                user.to_str().unwrap(),
                mount.to_str().unwrap(),
            ],
        ))
        .unwrap();
    assert_eq!(
        result.exit_code,
        0,
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.enforcement_installed && result.workload_executed && result.reaped);
    let details = &result.enforcement.details;
    assert_eq!(details["namespace_views"]["user"], false);
    assert_eq!(details["namespace_views"]["mount"], false);
    assert_eq!(
        details["user_mount_setup"]["outer_namespaces_verified"],
        false
    );
    assert_eq!(details["filesystem_isolation"], "landlock");
    assert_eq!(details["landlock_enabled"], true);
    assert_eq!(details["procfs_mode"], "external");
    assert_eq!(fs::read_to_string(readonly).unwrap(), "unchanged");
    assert_eq!(
        fs::read_to_string(context.workspace.join("allowed")).unwrap(),
        "ok"
    );
    assert!(!root.join("outside").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn external_job_grants_are_rejected_at_each_entry_point() {
    let Some((probe, context, source)) = fixture("expansion") else {
        return;
    };
    let extra = context.job_scratch.join("extra");
    fs::create_dir(&extra).unwrap();
    let path = extra.display().to_string();
    let declaration = PolicyDeclaration::parse(&source).unwrap();
    let backend = Arc::new(LinuxBackend::new().unwrap());
    let runtime = Runtime::new(BackendRegistry::new(vec![backend.clone()]).unwrap()).unwrap();
    for filesystem in [
        JobFilesystemRestrictions {
            add_read_only: vec![path.clone()],
            ..Default::default()
        },
        JobFilesystemRestrictions {
            add_read_write: vec![path],
            ..Default::default()
        },
    ] {
        let restrictions = JobRestrictions {
            filesystem: Some(filesystem),
            ..Default::default()
        };
        let snapshot = Arc::new(
            PolicyCompiler::new(None)
                .prepare("external", &declaration, &context, 1, &restrictions)
                .unwrap(),
        );
        assert!(snapshot.expansion().is_some());
        let argv = ["/usr/bin/python3"];
        let job = JobSpec::new(snapshot.clone(), argv);
        let Err(error) = runtime.prepare(&job) else {
            panic!("Runtime accepted additions");
        };
        assert!(error.to_string().contains(EXPANSION_CONTROL), "{error}");
        let Err(error) = LaunchPlan::prepare(snapshot, LaunchSpec::new(argv))
            .and_then(|plan| plan.compile_enforcement(&probe))
        else {
            panic!("launch plan accepted additions");
        };
        assert!(error.to_string().contains(EXPANSION_CONTROL), "{error}");
        assert!(backend.prepare(&job).is_err());
    }
    fs::remove_dir_all(context.job_scratch).unwrap();
}

#[test]
fn offline_uses_the_outer_identity_not_the_private_user_namespace_probe() {
    let Some((mut probe, context, source)) = fixture("net") else {
        return;
    };
    let root = &context.job_scratch;
    let source = source
        + r#"
[network]
ingress_default = "deny"
dns = "deny"
allow_private_destinations = false
block_cloud_metadata = true
[network.egress]
default = "deny"
allow = []
[network.tls]
mode = "passthrough"
[network.http]
rules = []
"#;
    let snapshot = Arc::new(
        PolicyCompiler::new(None)
            .compile_source("external-net", &source, &context, None)
            .unwrap(),
    );
    let net = fs::read_link("/proc/self/ns/net").unwrap();
    let backend = LinuxBackend::new().unwrap();
    let report = backend.probe_for_policy(&snapshot).unwrap();
    let available = report.controls["network"] == ControlSupport::Native;
    assert_eq!(report.details["external_network_namespace"], available);
    assert_eq!(report.blockers.is_empty(), available);
    assert_eq!(report.details["proxy_backends"], serde_json::json!([]));
    if available {
        assert_eq!(
            report.details["network_modes"],
            serde_json::json!(["offline"])
        );
    }
    // The raw probe tests NEWUSER followed by NEWNET. Neither a positive
    // nor a negative result is authoritative for NEWNET in the outer view.
    for private_probe in [true, false] {
        probe.namespaces.network = private_probe;
        let spec = LaunchSpec::new(["/usr/bin/python3"]);
        let plan = LaunchPlan::prepare(snapshot.clone(), spec).unwrap();
        match plan.compile_enforcement(&probe) {
            Ok(_) => assert!(available),
            Err(error) => {
                assert!(!available, "{error}");
                assert!(error.to_string().contains("network namespace"), "{error}");
            }
        }
    }
    assert_eq!(fs::read_link("/proc/self/ns/net").unwrap(), net);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn external_proxy_checks_the_listener_before_execution() {
    let Some((_, context, source)) = fixture("proxy") else {
        return;
    };
    let source = source
        + r#"
[network]
ingress_default = "deny"
dns = "deny"
allow_private_destinations = true
block_cloud_metadata = true
[network.egress]
default = "allowlist"
[[network.egress.allow]]
id = "local"
hosts = []
cidrs = ["127.0.0.1/32"]
ports = [19080]
protocols = ["tcp"]
inspection = "l4"
enforcement = "host"
[network.tls]
mode = "passthrough"
[network.http]
rules = []
"#;
    let snapshot = Arc::new(
        PolicyCompiler::new(None)
            .compile_source("external-proxy", &source, &context, None)
            .unwrap(),
    );
    let net = fs::read_link("/proc/self/ns/net").unwrap();
    let backend = Arc::new(LinuxBackend::new().unwrap());
    let report = backend.probe_for_policy(&snapshot).unwrap();
    let job = JobSpec::new(snapshot, ["/usr/bin/python3", "-I", "-S", "-c", "pass"]);
    // With CAP_SYS_ADMIN but without CAP_NET_ADMIN, NEWNET succeeds
    // while bringing up loopback fails. Reject even on direct preparation.
    if report.controls["network"] == ControlSupport::Native {
        assert!(report.blockers.is_empty());
        assert_eq!(
            report.details["proxy_backends"],
            serde_json::json!(["rust"])
        );
        let runtime = Runtime::new(BackendRegistry::new(vec![backend]).unwrap()).unwrap();
        let result = runtime.run(job).unwrap();
        assert_eq!(result.exit_code, 0, "{:?}", result.reason);
        assert!(result.workload_executed && result.reaped);
    } else {
        assert!(report
            .blockers
            .iter()
            .any(|s| s.contains("network namespace")));
        assert_eq!(report.details["proxy_backends"], serde_json::json!([]));
        let Err(error) = backend.prepare(&job) else {
            panic!("unavailable external proxy passed direct preparation");
        };
        assert!(error.to_string().contains("network namespace"), "{error}");
    }
    assert_eq!(fs::read_link("/proc/self/ns/net").unwrap(), net);
    fs::remove_dir_all(context.job_scratch).unwrap();
}

#[test]
fn external_proxy_rejects_runtime_ca_before_setup() {
    let Some((_, context, source)) = fixture("runtime-ca") else {
        return;
    };
    let (_, network) = include_str!("../../../tests/linux-network-proxy-local.toml")
        .split_once("[network]")
        .unwrap();
    let network = network.split_once("[resources]").unwrap().0;
    let backend = LinuxBackend::new().unwrap();
    for engine in ["rust", "mitmdump"] {
        let profile = format!("{source}\n[network]\nproxy_backend = '{engine}'\n{network}");
        let snapshot = PolicyCompiler::new(None)
            .compile_source("external", &profile, &context, None)
            .unwrap();
        let job = JobSpec::new(Arc::new(snapshot), ["/usr/bin/python3"]);
        let Err(error) =
            LaunchPlan::prepare(job.snapshot.clone(), LaunchSpec::new(job.argv.clone()))
        else {
            panic!("launch plan accepted a policy requiring a runtime CA");
        };
        assert!(error.to_string().contains("runtime CA"), "{error}");
        let Err(error) = backend.prepare(&job) else {
            panic!("runtime CA accepted");
        };
        assert!(error.to_string().contains("runtime CA"), "{error}");
        let report = backend.probe_for_policy(&job.snapshot).unwrap();
        assert_eq!(report.controls["network"], ControlSupport::Unsupported);
        assert_eq!(report.details["proxy_backends"], serde_json::json!([]));
        assert!(report.blockers.iter().any(|s| s.contains("runtime CA")));
    }
    fs::remove_dir_all(context.job_scratch).unwrap();
}
