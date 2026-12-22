//! Wildcard-host grammar and app-URL port extraction (spec 22 §3.7,
//! spec 26 U1). Pure unit coverage for `libredev_server::apps` parsing;
//! no database and no sockets.

use libredev_server::apps::{AppTarget, app_url_port, parse_app_host, parse_app_target};

#[test]
fn slug_shape_parses_workspace_and_owner() {
    let parsed = parse_app_host("devtool--dev-gpu--alice.example.com").expect("parses");
    assert_eq!(
        parsed.target,
        AppTarget::SubdomainApp {
            slug: "devtool".to_owned()
        }
    );
    assert_eq!(parsed.workspace, "dev-gpu");
    assert_eq!(parsed.owner, "alice");
    assert!(!parsed.https_upstream);
    assert_eq!(parsed.target.port(), None);
}

#[test]
fn slug_shape_preserves_case() {
    // Usernames and workspace names may contain uppercase (spec 01); the
    // parser preserves labels and the database compares case-insensitively.
    let parsed = parse_app_host("VSCoDe--DevGpu--Alice.example.com").expect("parses");
    assert_eq!(
        parsed.target,
        AppTarget::SubdomainApp {
            slug: "VSCoDe".to_owned()
        }
    );
    assert_eq!(parsed.workspace, "DevGpu");
    assert_eq!(parsed.owner, "Alice");
}

#[test]
fn port_shape_parses_port_and_agent() {
    let parsed = parse_app_host("8080--main--dev-gpu--alice.example.com").expect("parses");
    assert_eq!(
        parsed.target,
        AppTarget::Port {
            port: 8080,
            agent_name: "main".to_owned()
        }
    );
    assert_eq!(parsed.target.port(), Some(8080));
    assert_eq!(parsed.workspace, "dev-gpu");
    assert_eq!(parsed.owner, "alice");
    assert!(!parsed.https_upstream);
}

#[test]
fn https_suffix_marks_tls_upstream_without_entering_the_port() {
    let parsed = parse_app_host("443s--main--dev--alice.example.com").expect("parses");
    assert_eq!(parsed.target.port(), Some(443));
    assert!(parsed.https_upstream);
}

#[test]
fn parse_app_target_projects_only_the_target() {
    assert_eq!(
        parse_app_target("jupyter--lab--bob.example.com"),
        Some(AppTarget::SubdomainApp {
            slug: "jupyter".to_owned()
        })
    );
    assert_eq!(
        parse_app_target("3000--agent1--lab--bob.example.com"),
        Some(AppTarget::Port {
            port: 3000,
            agent_name: "agent1".to_owned()
        })
    );
    assert_eq!(parse_app_target("nonsense.example.com"), None);
}

#[test]
fn boundary_ports_and_rejects() {
    assert_eq!(
        parse_app_host("1--main--dev--alice.example.com")
            .expect("port 1")
            .target
            .port(),
        Some(1)
    );
    assert_eq!(
        parse_app_host("65535--main--dev--alice.example.com")
            .expect("max port")
            .target
            .port(),
        Some(65_535)
    );
    // Out of range, zero, and a bare `s` label are not ports.
    assert!(parse_app_host("65536--main--dev--alice.example.com").is_none());
    assert!(parse_app_host("0--main--dev--alice.example.com").is_none());
    assert!(parse_app_host("s--main--dev--alice.example.com").is_none());
    // Port zero with the suffix still is not a port.
    assert!(parse_app_host("0s--main--dev--alice.example.com").is_none());
}

#[test]
fn malformed_labels_are_rejected() {
    // Separator-only or empty labels (with a wildcard suffix so the host
    // reaches the label rules, not just the missing-dot rule).
    assert!(parse_app_host("--dev--alice.example.com").is_none());
    assert!(parse_app_host("tool----alice.example.com").is_none());
    assert!(parse_app_host("tool--dev--.example.com").is_none());
    assert!(parse_app_host("------.example.com").is_none());
    // Invalid characters inside labels.
    assert!(parse_app_host("dev_tool--dev--alice.example.com").is_none());
    assert!(parse_app_host("dev tool--dev--alice.example.com").is_none());
    // A dot ends the leftmost label: only the part before it is parsed,
    // and a lone label can never resolve.
    assert!(parse_app_host("dev.tool--dev--alice").is_none());
}

#[test]
fn structural_shapes_are_rejected() {
    // No wildcard suffix at all, or an empty one.
    assert!(parse_app_host("devtool--dev--alice").is_none());
    assert!(parse_app_host("devtool--dev--alice.").is_none());
    // Two parts is ambiguous; four parts with a non-numeric lead is not a
    // port host; five is the reserved preview grammar; six is noise.
    assert!(parse_app_host("tool--dev.example.com").is_none());
    assert!(parse_app_host("tool--main--dev--alice.example.com").is_none());
    assert!(parse_app_host("tool--8080--main--dev--alice.example.com").is_none());
    assert!(parse_app_host("a--b--c--d--e--f.example.com").is_none());
    // Three parts with a numeric lead is a malformed port host, never a
    // slug (slugs cannot start with a digit).
    assert!(parse_app_host("8080--dev--alice.example.com").is_none());
}

#[test]
fn hyphens_inside_labels_survive_double_hyphen_splitting() {
    // Single hyphens inside labels are legal; only doubles separate parts.
    let parsed = parse_app_host("my-tool--my-ws--o-1.example.com").expect("parses");
    assert_eq!(
        parsed.target,
        AppTarget::SubdomainApp {
            slug: "my-tool".to_owned()
        }
    );
    assert_eq!(parsed.workspace, "my-ws");
    assert_eq!(parsed.owner, "o-1");
}

#[test]
fn suffix_labels_tolerate_multi_label_wildcards() {
    // The parser only consumes the leftmost label; everything from the
    // first dot rightward is the (opaque) wildcard suffix.
    let parsed = parse_app_host("tool--dev--alice.wild.example.com").expect("parses");
    assert_eq!(parsed.owner, "alice");
    assert_eq!(parsed.workspace, "dev");
}

#[test]
fn app_url_port_extracts_explicit_ports() {
    assert_eq!(app_url_port("http://localhost:8080/"), Some(8080));
    assert_eq!(app_url_port("https://127.0.0.1:8443/path"), Some(8_443));
    // Documented `port_or_known_default` semantics: a bare http URL dials 80.
    assert_eq!(app_url_port("http://localhost"), Some(80));
    assert_eq!(app_url_port("http://localhost:8080?x=1"), Some(8080));
    assert_eq!(app_url_port("http://localhost:8080#frag"), Some(8080));
    // Userinfo must not be mistaken for the host:port.
    assert_eq!(app_url_port("http://user:pass@host:9000/"), Some(9000));
    // Out-of-range, zero, and garbage ports never resolve.
    assert_eq!(app_url_port("http://host:70000/"), None);
    assert_eq!(app_url_port("http://host:0/"), None);
    assert_eq!(app_url_port("http://host:abc/"), None);
    // Missing scheme or trailing junk is not a URL the lane can dial.
    assert_eq!(app_url_port("localhost:8080"), None);
    assert_eq!(app_url_port(""), None);
    assert_eq!(app_url_port("http://"), None);
    assert_eq!(app_url_port("http://host:"), None);
}
