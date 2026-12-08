use hypershell_exec_rules::{Action, Decision, ExecRules, RuleSource};
use std::ffi::OsString;

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).into()).collect()
}

fn arguments(values: &[&str]) -> Vec<OsString> {
    values.iter().map(|value| (*value).into()).collect()
}

#[test]
fn deny_precedes_allow_and_reports_the_first_rule_in_its_list() {
    let policy = ExecRules::new(
        Action::Deny,
        vec![strings(&["git", "*"])],
        vec![strings(&["git", "push", "*"]), strings(&["git", "push"])],
    )
    .unwrap();

    assert_eq!(
        policy.evaluate(&arguments(&["git", "push"])),
        Decision {
            action: Action::Deny,
            source: RuleSource::Deny(0)
        }
    );
    assert_eq!(
        policy.evaluate(&arguments(&["git", "status", "--short"])),
        Decision {
            action: Action::Allow,
            source: RuleSource::Allow(0)
        }
    );
    assert_eq!(
        policy.evaluate(&arguments(&["git-status"])),
        Decision {
            action: Action::Deny,
            source: RuleSource::Default
        }
    );
}

#[test]
fn wildcard_matches_whole_arguments_and_preserves_literal_argument_boundaries() {
    let policy = ExecRules::new(
        Action::Deny,
        vec![
            strings(&["git", "*", "main", "*", "a b", ""]),
            strings(&["echo", "standalone"]),
        ],
        vec![],
    )
    .unwrap();

    for argv in [
        &["git", "main", "a b", ""][..],
        &["git", "switch", "main", "note", "a b", ""],
        &["git", "main", "main", "a b", ""],
        &["echo", "standalone"],
    ] {
        assert_eq!(policy.evaluate(&arguments(argv)).action, Action::Allow);
    }
    for argv in [
        &["git", "main", "a", "b", ""][..],
        &["git", "main", "a b"],
        &["git", "main", "a b", "", "extra"],
        &["echo", "standalone", "extra"],
    ] {
        assert_eq!(policy.evaluate(&arguments(argv)).action, Action::Deny);
    }
}

#[test]
fn deny_only_policy_continues_unmatched_requests() {
    let policy =
        ExecRules::new(Action::Allow, vec![], vec![strings(&["git", "push", "*"])]).unwrap();

    assert_eq!(
        policy.evaluate(&arguments(&["git", "status"])),
        Decision {
            action: Action::Allow,
            source: RuleSource::Default
        }
    );
    assert_eq!(
        policy.evaluate(&arguments(&["git", "push", "main"])).action,
        Action::Deny
    );
}

#[test]
fn program_paths_and_embedded_asterisks_are_literal() {
    let program = r"C:\Program Files\Git\cmd\git.exe";
    let policy = ExecRules::new(
        Action::Deny,
        vec![strings(&[program, "--include=*.txt"])],
        vec![],
    )
    .unwrap();

    assert_eq!(
        policy
            .evaluate(&arguments(&[program, "--include=*.txt"]))
            .action,
        Action::Allow
    );
    for argv in [
        ["git.exe", "--include=*.txt"],
        [program, "--include=note.txt"],
    ] {
        assert_eq!(policy.evaluate(&arguments(&argv)).action, Action::Deny);
    }
}

#[test]
fn constructor_rejects_empty_rules_and_nul_arguments() {
    assert!(ExecRules::new(Action::Allow, vec![vec![]], vec![]).is_err());
    assert!(ExecRules::new(Action::Allow, vec![], vec![strings(&["a\0b"])]).is_err());
}

#[cfg(unix)]
#[test]
fn unix_arguments_keep_non_utf8_bytes() {
    use std::os::unix::ffi::OsStringExt;

    let policy = ExecRules::new(
        Action::Deny,
        vec![strings(&["echo", "*"])],
        vec![strings(&["echo", "�"])],
    )
    .unwrap();

    assert_eq!(
        policy
            .evaluate(&["echo".into(), OsString::from_vec(vec![0xff])])
            .action,
        Action::Allow
    );
    assert_eq!(
        policy.evaluate(&arguments(&["echo", "�"])).action,
        Action::Deny
    );
}
