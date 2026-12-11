//! Rules over a submitted command's native argument vector.

use serde::Serialize;
use std::ffi::{OsStr, OsString};
use std::fmt;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum RuleSource {
    Allow(usize),
    Deny(usize),
    Default,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    pub source: RuleSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExecRules {
    default: Action,
    #[serde(rename = "allowlist")]
    allow: Vec<Vec<String>>,
    #[serde(rename = "denylist")]
    deny: Vec<Vec<String>>,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct RuleError {
    pub list: Action,
    pub rule_index: usize,
    pub argument_index: Option<usize>,
}

impl fmt::Display for RuleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.argument_index.is_some() {
            formatter.write_str("command rule arguments cannot contain NUL")
        } else {
            formatter.write_str("command rules must contain at least one argument")
        }
    }
}

impl std::error::Error for RuleError {}

impl ExecRules {
    pub fn new(
        default: Action,
        allow: Vec<Vec<String>>,
        deny: Vec<Vec<String>>,
    ) -> Result<Self, RuleError> {
        for (list, rules) in [(Action::Allow, &allow), (Action::Deny, &deny)] {
            for (rule_index, rule) in rules.iter().enumerate() {
                let argument_index = rule.iter().position(|argument| argument.contains('\0'));
                if rule.is_empty() || argument_index.is_some() {
                    return Err(RuleError {
                        list,
                        rule_index,
                        argument_index,
                    });
                }
            }
        }
        Ok(Self {
            default,
            allow,
            deny,
        })
    }

    pub fn evaluate(&self, argv: &[OsString]) -> Decision {
        self.evaluate_with_deny_program_case(argv, cfg!(windows))
    }

    fn evaluate_with_deny_program_case(
        &self,
        argv: &[OsString],
        ignore_deny_program_case: bool,
    ) -> Decision {
        if let Some(index) = self
            .deny
            .iter()
            .position(|rule| rule_matches(rule, argv, ignore_deny_program_case))
        {
            return Decision {
                action: Action::Deny,
                source: RuleSource::Deny(index),
            };
        }
        if let Some(index) = self
            .allow
            .iter()
            .position(|rule| rule_matches(rule, argv, false))
        {
            return Decision {
                action: Action::Allow,
                source: RuleSource::Allow(index),
            };
        }
        Decision {
            action: self.default,
            source: RuleSource::Default,
        }
    }
}

fn rule_matches(rule: &[String], argv: &[OsString], ignore_program_case: bool) -> bool {
    let mut rule_index = 0;
    let mut argument_index = 0;
    let mut wildcard = None;
    while argument_index < argv.len() {
        match rule.get(rule_index) {
            Some(token) if token == "*" => {
                rule_index += 1;
                wildcard = Some((rule_index, argument_index));
            }
            Some(token)
                if argv[argument_index].as_os_str() == OsStr::new(token)
                    || (ignore_program_case
                        && argument_index == 0
                        && argv[0].eq_ignore_ascii_case(OsStr::new(token))) =>
            {
                rule_index += 1;
                argument_index += 1;
            }
            _ => {
                let Some((suffix_start, consumed)) = wildcard.as_mut() else {
                    return false;
                };
                // Retry the suffix after extending the latest wildcard by one argument.
                *consumed += 1;
                argument_index = *consumed;
                rule_index = *suffix_start;
            }
        }
    }
    rule[rule_index..].iter().all(|token| token == "*")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_deny_only_folds_ascii_case_of_the_program_argument() {
        let program = r"C:\Tools\Tool.exe";
        let other_case = r"c:\TOOLS\TOOL.EXE";
        let permissions = ExecRules::new(
            Action::Deny,
            vec![
                vec![other_case.into(), "read".into()],
                vec!["other.exe".into()],
            ],
            vec![
                vec!["*".into(), program.into(), "read".into()],
                vec!["Ä.exe".into()],
            ],
        )
        .unwrap();
        for (argv, windows, expected) in [
            (&[other_case, "read"][..], true, RuleSource::Deny(0)),
            (&[other_case, "read"], false, RuleSource::Allow(0)),
            (&[other_case, "READ"], true, RuleSource::Default),
            (
                &["launcher.exe", other_case, "read"],
                true,
                RuleSource::Default,
            ),
            (&[r"C:\Other\Tool.exe", "read"], true, RuleSource::Default),
            (&["Tool.exe", "read"], true, RuleSource::Default),
            (&["OTHER.EXE"], true, RuleSource::Default),
            (&["other.exe"], true, RuleSource::Allow(1)),
            (&["ä.exe"], true, RuleSource::Default),
        ] {
            let argv: Vec<OsString> = argv.iter().map(|arg| (*arg).into()).collect();
            assert_eq!(
                permissions
                    .evaluate_with_deny_program_case(&argv, windows)
                    .source,
                expected,
                "{argv:?}, Windows matching: {windows}"
            );
        }
    }
}
