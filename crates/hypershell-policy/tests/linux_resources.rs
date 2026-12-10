use hypershell_policy::v1::PolicyDocumentV1;

const BASE: &str = include_str!("../../../profiles/agent-base.toml");

fn external(extra: &str) -> String {
    let (before, rest) = BASE.split_once("[resources]").unwrap();
    let (_, after) = rest.split_once("[execution]").unwrap();
    format!(
        "{before}[resources]\nmode = \"external\"\nwall_time = \"0s\"\nstdout_max = \"0B\"\nstderr_max = \"1MiB\"\n{extra}\n[execution]{after}\n"
    )
}

#[test]
fn external_budgets_are_explicit_and_cgroup_quotas_are_absent() {
    let text = external("open_files_max = 256");
    let profile = PolicyDocumentV1::parse(&text).unwrap();
    let resources = serde_json::to_value(&profile.resources).unwrap();
    assert_eq!(resources["wall_time"], 0);
    assert_eq!(resources["stdout_max"], 0);
    assert_eq!(resources["stderr_max"], 1 << 20);
    assert_eq!(resources["open_files_max"], 256);
    for key in ["cpu_max", "memory_max", "swap_max", "pids_max", "disk_max"] {
        assert!(resources.get(key).is_none(), "{resources}");
    }
    for line in [
        "wall_time = \"0s\"",
        "stdout_max = \"0B\"",
        "stderr_max = \"1MiB\"",
    ] {
        assert!(PolicyDocumentV1::parse(&text.replace(line, "")).is_err());
    }
    for extra in [
        "cpu_max = \"100%\"",
        "memory_max = \"1MiB\"",
        "swap_max = \"0B\"",
        "pids_max = 16",
        "disk_max = \"1MiB\"",
        "open_files_max = 0",
    ] {
        assert!(
            PolicyDocumentV1::parse(&external(extra)).is_err(),
            "{extra}"
        );
    }
}

#[test]
fn removed_resource_modes_are_rejected_and_required_keeps_original_contract() {
    let required = BASE.replace("[resources]", "[resources]\nmode = \"required\"");
    let default = PolicyDocumentV1::parse(BASE).unwrap();
    let explicit = PolicyDocumentV1::parse(&required).unwrap();
    assert_eq!(
        serde_json::to_value(default.resources).unwrap(),
        serde_json::to_value(explicit.resources).unwrap()
    );
    assert!(PolicyDocumentV1::parse(&required.replace("memory_max = \"2GiB\"\n", "")).is_err());
    assert!(
        PolicyDocumentV1::parse(&required.replace("wall_time = \"5m\"", "wall_time = \"0s\""))
            .is_err()
    );
    assert!(PolicyDocumentV1::parse(
        &required.replace("mode = \"required\"", "mode = \"best-effort\"")
    )
    .is_err());
    assert!(PolicyDocumentV1::parse(&format!("{required}[backend.linux.resources.delegation]\nversion = \"v2\"\nroot = \"/sys/fs/cgroup/jobs\"\n")).is_err());
}
