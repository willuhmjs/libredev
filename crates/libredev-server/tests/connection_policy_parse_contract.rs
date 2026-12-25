//! Source-only contracts for the connection-policy parse repair.
//!
//! These checks deliberately inspect source text rather than replacing the
//! compiler, formatter, or the browser-only/owner-role integration suites.

const POLICY: &str = include_str!("../src/connection_policy.rs");
const TERMINAL: &str = include_str!("../src/terminal.rs");
const DIAL_AUTHORIZER: &str = include_str!("../src/terminal_auth/authorizer.rs");
const RESOLVE: &str = include_str!("../src/authorization/resolve.rs");
const ENGINE: &str = include_str!("../src/authorization/engine.rs");

#[derive(Clone, Copy, Debug)]
enum ScanState {
    Code,
    LineComment,
    BlockComment(usize),
    String,
    Char,
}

/// Check the delimiter structure of the policy module while ignoring its
/// comments and quoted literals. This is a static source check, not a Rust
/// parser or a substitute for `cargo check`.
fn assert_balanced_policy_delimiters(source: &str) {
    let mut chars = source.chars().peekable();
    let mut state = ScanState::Code;
    let mut delimiters = Vec::new();

    while let Some(character) = chars.next() {
        match state {
            ScanState::Code => match character {
                '/' if chars.peek() == Some(&'/') => {
                    let _ = chars.next();
                    state = ScanState::LineComment;
                }
                '/' if chars.peek() == Some(&'*') => {
                    let _ = chars.next();
                    state = ScanState::BlockComment(1);
                }
                '"' => state = ScanState::String,
                '\'' => state = ScanState::Char,
                '(' | '[' | '{' => delimiters.push(character),
                ')' | ']' | '}' => {
                    let expected = match character {
                        ')' => '(',
                        ']' => '[',
                        '}' => '{',
                        _ => unreachable!(),
                    };
                    assert_eq!(
                        delimiters.pop(),
                        Some(expected),
                        "mismatched closing delimiter {character:?}"
                    );
                }
                _ => {}
            },
            ScanState::LineComment => {
                if character == '\n' {
                    state = ScanState::Code;
                }
            }
            ScanState::BlockComment(depth) => match character {
                '/' if chars.peek() == Some(&'*') => {
                    let _ = chars.next();
                    state = ScanState::BlockComment(depth + 1);
                }
                '*' if chars.peek() == Some(&'/') => {
                    let _ = chars.next();
                    state = if depth == 1 {
                        ScanState::Code
                    } else {
                        ScanState::BlockComment(depth - 1)
                    };
                }
                _ => {}
            },
            ScanState::String => match character {
                '\\' => {
                    let _ = chars.next();
                }
                '"' => state = ScanState::Code,
                _ => {}
            },
            ScanState::Char => match character {
                '\\' => {
                    let _ = chars.next();
                }
                '\'' => state = ScanState::Code,
                _ => {}
            },
        }
    }

    assert!(
        matches!(state, ScanState::Code | ScanState::LineComment),
        "unterminated comment or quoted literal: {state:?}"
    );
    assert!(
        delimiters.is_empty(),
        "unclosed delimiters: {delimiters:?}"
    );
}

#[test]
fn connection_policy_has_balanced_delimiters() {
    assert_balanced_policy_delimiters(POLICY);
}

#[test]
fn browser_only_policy_branches_and_error_contract_remain_present() {
    for marker in [
        "if auth.is_browser_session()",
        "if deployment_refuses_non_browser(state)",
        "if agent_connections_are_browser_only(state, agent_id).await?",
        "context.template_browser_only",
        "Non-browser connections are disabled for this template.",
        "Non-browser connections are disabled for this deployment.",
        r#".with_validation("browser_only", "deployment setting")));"#,
        r#".with_validation("browser_only", "template setting")));"#,
    ] {
        assert!(POLICY.contains(marker), "missing policy marker: {marker}");
    }

    assert!(TERMINAL.contains("crate::connection_policy::refuse_non_browser"));
}

#[test]
fn owner_role_connect_filter_and_owner_floor_markers_remain_present() {
    assert!(TERMINAL.contains(
        "(!owner_role_exec_disabled && user.role == Role::Owner) || workspace.owner_id == user.id"
    ));
    assert!(DIAL_AUTHORIZER.contains(
        "!(owner_role_exec_disabled && action == DialAction::Connect)"
    ));
    assert!(DIAL_AUTHORIZER.contains("user_id != facts.owner_id"));
    assert!(RESOLVE.contains(".filter(|action| **action != Action::Connect)"));
    assert!(RESOLVE.contains("Effect::Allow"));
    assert!(ENGINE.contains("Effect::Deny => deny = true"));
    assert!(ENGINE.contains("if deny"));
}
