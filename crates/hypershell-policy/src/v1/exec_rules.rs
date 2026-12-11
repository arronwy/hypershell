use super::{Scope, Validator};
use hypershell_exec_rules::{Action, ExecRules};

pub(super) fn read(root: &Scope<'_>, validator: &mut Validator) -> Option<ExecRules> {
    if !root.has("exec_rules") {
        return None;
    }
    let table = root.child(
        validator,
        "exec_rules",
        &["default", "allowlist", "denylist"],
    );
    let default = table.choice(validator, "default", &["allow", "deny"], "deny");
    let allow = read_rules(&table, validator, "allowlist");
    let deny = read_rules(&table, validator, "denylist");
    let default = match default.as_str() {
        "allow" => Action::Allow,
        "deny" => Action::Deny,
        _ => return None,
    };
    match ExecRules::new(default, allow?, deny?) {
        Ok(exec_rules) => Some(exec_rules),
        Err(error) => {
            let list = match error.list {
                Action::Allow => "allowlist",
                Action::Deny => "denylist",
            };
            let mut path = format!("{}[{}]", table.field(list), error.rule_index);
            if let Some(index) = error.argument_index {
                path.push_str(&format!("[{index}]"));
            }
            validator.error(path, error.to_string());
            None
        }
    }
}

fn read_rules(
    table: &Scope<'_>,
    validator: &mut Validator,
    list: &str,
) -> Option<Vec<Vec<String>>> {
    if !table.has(list) {
        return Some(Vec::new());
    }
    let source = table.array(validator, list)?;
    let issue_count = validator.issues.len();
    let mut rules = Vec::with_capacity(source.len());
    for (index, rule) in source.iter().enumerate() {
        let path = format!("{}[{index}]", table.field(list));
        let Some(arguments) = rule.as_array() else {
            validator.error(path, "expected an array of command arguments");
            continue;
        };
        let mut tokens = Vec::with_capacity(arguments.len());
        for (index, argument) in arguments.iter().enumerate() {
            match argument.as_str() {
                Some(token) => tokens.push(token.to_owned()),
                None => {
                    validator.error(format!("{path}[{index}]"), "expected a TOML string");
                }
            }
        }
        rules.push(tokens);
    }
    (validator.issues.len() == issue_count).then_some(rules)
}
