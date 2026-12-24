use libredev_client::{Client, Error, types};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn token_config_uses_the_mounted_route_and_decodes_both_lifetimes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/tokens/config"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "default_token_lifetime_ms": 604800000,
            "max_token_lifetime_ms": 31536000000i64
        })))
        .expect(1)
        .mount(&server)
        .await;

    let config = Client::new(server.uri(), "t")
        .token_config()
        .await
        .expect("token config");
    assert_eq!(config.default_token_lifetime_ms, 604_800_000);
    assert_eq!(config.max_token_lifetime_ms, 31_536_000_000);

    let error = Client::new(server.uri(), "t")
        .set_token_policy(&types::TokenConfig {
            default_token_lifetime_ms: 1,
            max_token_lifetime_ms: 2,
        })
        .await
        .expect_err("token policy writes are not mounted");
    assert!(matches!(
        error,
        Error::Unsupported {
            endpoint: "PUT /tokens/config",
            ..
        }
    ));
}

#[tokio::test]
async fn deployment_stats_and_ssh_routes_decode_the_wire_contract() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/deployment/stats"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "aggregated_from": "2026-12-23T10:00:00Z",
            "collected_at": "2026-12-23T10:15:00Z",
            "next_update_at": "2026-12-23T10:15:00Z",
            "workspaces": {
                "pending": 1,
                "building": 2,
                "running": 3,
                "failed": 0,
                "stopped": 4,
                "status_counts": {"pending": 1, "running": 3, "stopped": 4},
                "connection_latency_ms": {"p50": null, "p95": 12.5},
                "rx_bytes": null,
                "tx_bytes": 42,
                "traffic_partial": true
            },
            "session_count": {
                "apps": {
                    "localhost:8080": {
                        "count": 2,
                        "display_name": "localhost:8080",
                        "family": null,
                        "icon": null
                    }
                },
                "ssh": 5,
                "reconnecting_pty": 1,
                "workspace_app": 2,
                "port_forwarding": 3,
                "tunnel": 0,
                "total": 11
            },
            "degraded": true,
            "warnings": ["TRAFFIC_PARTIAL"]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/deployment/ssh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "hostname_prefix": "libredev-",
            "hostname_suffix": "workspaces.example",
            "ssh_config_options": {"ConnectTimeout": "5", "ForwardAgent": "no"}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let stats = client.deployment_stats().await.expect("deployment stats");
    assert_eq!(stats.workspaces.running, 3);
    assert_eq!(stats.workspaces.rx_bytes, None);
    assert_eq!(stats.workspaces.connection_latency_ms.p95, Some(12.5));
    assert!(stats.workspaces.traffic_partial);
    assert!(stats.degraded);
    assert_eq!(stats.session_count.apps["localhost:8080"].count, 2);

    let ssh = client.ssh_configuration().await.expect("SSH config");
    assert_eq!(ssh.hostname_suffix, "workspaces.example");
    assert_eq!(ssh.ssh_config_options["ForwardAgent"], "no");
    libredev_types::deployment::validate_ssh_config(&ssh).expect("safe SSH response");
}
