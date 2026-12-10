#![cfg(target_os = "linux")]

use hypershell_backend_linux::{capabilities, LinuxBackend};
use hypershell_core::{
    backend::BackendRegistry,
    execution::{JobSpec, Runtime, TerminationReason},
    policy::{CompileContext, PolicyCompiler},
};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

#[test]
fn external_resources_preserve_isolation_and_independent_budgets() {
    let probe = capabilities::probe().unwrap();
    if !(probe.namespace_ok && probe.nnp_ok && probe.seccomp_ok) {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
            "{probe:?}"
        );
        eprintln!("SKIP: namespace, no_new_privs or seccomp unavailable");
        return;
    }
    let root = std::env::temp_dir().join(format!("hs-resource-modes-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let context = CompileContext {
        workspace: root.clone(),
        job_scratch: root.clone(),
        agent_root: PathBuf::new(),
        uid: unsafe { libc::geteuid() },
    };
    let runtime =
        Runtime::new(BackendRegistry::new(vec![Arc::new(LinuxBackend::new().unwrap())]).unwrap())
            .unwrap();
    let base = include_str!("../../../profiles/agent-base.toml");
    let start = base.find("[resources]").unwrap();
    let end = start + base[start..].find("[execution]").unwrap();
    let source = format!(
        "{}[resources]\nmode=\"external\"\nwall_time=\"0s\"\nstdout_max=\"0B\"\nstderr_max=\"1KiB\"\nopen_files_max=256\n{}\n",
        &base[..start], &base[end..]
    );
    let snapshot = Arc::new(
        PolicyCompiler::new(None)
            .compile_source("modes", &source, &context, None)
            .unwrap(),
    );
    let payload = "import os,resource,pathlib; s=pathlib.Path('/proc/self/status').read_text(); assert 'NoNewPrivs:\\t1' in s; assert resource.getrlimit(resource.RLIMIT_NOFILE)[0]==256; print('ONCE')";
    let job = || {
        JobSpec::new(
            Arc::clone(&snapshot),
            ["/usr/bin/python3", "-I", "-S", "-c", payload],
        )
    };
    let result = runtime.run(job()).unwrap();
    assert_eq!(result.stdout, b"ONCE\n");
    assert!(result.enforcement_installed && result.workload_executed && result.reaped);
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        result.enforcement.details["open_files_max"].as_u64(),
        Some(256)
    );
    assert_eq!(
        result.enforcement.details["resource_setup"]["installed_limits"],
        serde_json::json!({})
    );
    assert_eq!(result.execution["resource_limits_installed"], false);
    let setup = &result.execution["resource_setup"];
    assert_eq!(setup["effective_owner"], "external");
    assert_eq!(setup["outer_limits_verified"], false);
    assert_eq!(setup["installed_limits"]["open_files_max"], 256);

    let mut timed = JobSpec::new(
        Arc::clone(&snapshot),
        ["/usr/bin/python3", "-c", "import time; time.sleep(30)"],
    );
    timed.timeout = Some(Duration::from_millis(200));
    assert_eq!(
        runtime.run(timed).unwrap().reason,
        TerminationReason::Timeout
    );
    let output = JobSpec::new(
        snapshot,
        ["/usr/bin/python3", "-c", "import os; os.write(2,b'x'*4096)"],
    );
    assert_eq!(
        runtime.run(output).unwrap().reason,
        TerminationReason::OutputLimit
    );

    let source = source.replace("open_files_max=256\n", "");
    let snapshot = PolicyCompiler::new(None)
        .compile_source("without-fd-limit", &source, &context, None)
        .unwrap();
    let result = runtime
        .run(JobSpec::new(Arc::new(snapshot), ["/usr/bin/true"]))
        .unwrap();
    assert!(result.enforcement_installed && result.workload_executed && result.reaped);
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        result.enforcement.details.get("open_files_max"),
        Some(&serde_json::Value::Null)
    );
    let setup = &result.execution["resource_setup"];
    for field in ["cgroup_version", "fallback_reason", "fallback_stage"] {
        assert_eq!(setup.get(field), Some(&serde_json::Value::Null), "{field}");
    }
    assert!(setup["installed_limits"].get("open_files_max").is_none());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    fs::remove_dir(root).unwrap();
}
