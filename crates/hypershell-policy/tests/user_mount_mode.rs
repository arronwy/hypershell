use hypershell_policy::{
    document_hash,
    v1::{ResourceMode, UserMountMode},
    PolicyDocumentV1,
};

const BASE: &str = include_str!("../../../profiles/agent-base.toml");

fn external() -> String {
    BASE.replace("[isolation]", "[isolation]\nuser_mount_mode = 'external'")
        .replace("\"isolation\", ", "")
        .replace("\"private\"", "\"inherit\"")
        .replace("devices_default = \"allow\"", "devices_default = \"all\"")
}

fn assert_invalid(source: &str, field: &str) {
    let errors = PolicyDocumentV1::parse(source).unwrap_err();
    assert!(
        errors.issues.iter().any(|issue| issue.path == field),
        "{errors}"
    );
}

#[test]
fn required_is_the_default_and_keeps_the_existing_projection() {
    let explicit = BASE.replace("[isolation]", "[isolation]\nuser_mount_mode = 'required'");
    let default = PolicyDocumentV1::parse(BASE).unwrap();
    let required = PolicyDocumentV1::parse(&explicit).unwrap();
    assert_eq!(default.isolation.user_mount_mode, UserMountMode::Required);
    assert_eq!(default, required);
    assert!(serde_json::to_value(&required).unwrap()["isolation"]
        .get("user_mount_mode")
        .is_none());
    assert_eq!(
        document_hash(&default).unwrap(),
        document_hash(&required).unwrap()
    );
}

#[test]
fn external_is_independent_of_resource_management_and_affects_the_hash() {
    let text = external();
    let required = PolicyDocumentV1::parse(&text.replace("'external'", "'required'")).unwrap();
    let policy = PolicyDocumentV1::parse(&text).unwrap();
    assert_eq!(policy.isolation.user_mount_mode, UserMountMode::External);
    assert_eq!(policy.resources.mode, ResourceMode::Required);
    assert_eq!(
        serde_json::to_value(&policy).unwrap()["isolation"]["user_mount_mode"],
        "external"
    );
    assert_ne!(
        document_hash(&policy).unwrap(),
        document_hash(&required).unwrap()
    );

    let (before, rest) = text.split_once("[resources]").unwrap();
    let (_, after) = rest.split_once("[execution]").unwrap();
    let source = format!(
        "{before}[resources]\nmode='external'\nwall_time='unlimited'\n\
         stdout_max='0B'\nstderr_max='0B'\n[execution]{after}"
    );
    let both = PolicyDocumentV1::parse(&source).unwrap();
    assert_eq!(both.isolation, policy.isolation);
    assert_eq!(both.resources.mode, ResourceMode::External);

    let resources_only =
        PolicyDocumentV1::parse(&source.replace("user_mount_mode = 'external'", "")).unwrap();
    assert_eq!(resources_only.isolation, required.isolation);
    assert_eq!(resources_only.resources, both.resources);
}

#[test]
fn explicit_user_mount_mode_requires_linux_and_registered_values() {
    for mode in ["private", "inherit", "auto", "External"] {
        assert_invalid(
            &external().replace("'external'", &format!("'{mode}'")),
            "isolation.user_mount_mode",
        );
    }
    for mode in ["required", "external"] {
        let source = external().replace("'external'", &format!("'{mode}'"));
        for backend in ["auto", "macos.seatbelt", "microvm.libkrun"] {
            assert_invalid(
                &source.replace("linux.process", backend),
                "isolation.user_mount_mode",
            );
        }
    }
}

#[test]
fn external_rejects_private_views_and_mount_only_controls() {
    let text = external();
    for field in ["process_view", "ipc_scope", "hostname_scope"] {
        let private = text.replace(
            &format!("{field} = \"inherit\""),
            &format!("{field} = \"private\""),
        );
        assert_invalid(&private, &format!("isolation.{field}"));
    }
    for mode in ["deny", "allow"] {
        assert_invalid(
            &text.replace("\"all\"", &format!("\"{mode}\"")),
            "filesystem.devices_default",
        );
    }
    assert_invalid(
        &text.replace("devices_allow = []", "devices_allow = ['/dev/null']"),
        "filesystem.devices_allow",
    );
    assert_invalid(
        &text.replace("\ndeny = []", "\ndeny = ['/hidden']"),
        "filesystem.deny",
    );
    assert_invalid(
        &text.replace(
            "required_controls = [",
            "required_controls = ['isolation', ",
        ),
        "runtime.required_controls",
    );
}

#[test]
fn external_rejects_read_only_carveouts_beneath_a_writable_root() {
    let mut table: toml::Table = external().parse().unwrap();
    table["filesystem"]["read_write"] = vec!["/"].into();
    for field in ["read_only", "read_only_if_exists"] {
        assert_invalid(&toml::to_string(&table).unwrap(), "filesystem.read_write");
        table["filesystem"][field] = toml::Value::Array(Vec::new());
    }
    PolicyDocumentV1::parse(&toml::to_string(&table).unwrap()).unwrap();
}
