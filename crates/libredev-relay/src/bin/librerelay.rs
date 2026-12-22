//! Standalone relay edge daemon, spec 08's `librerelay` binary: the relay
//! WebSocket listener plus the ops listener, and optionally the coordination
//! bridge and STUN. Configuration is environment-driven (spec 22 §3.4
//! naming); `libredev edge run` in the CLI wires the same assembly from
//! config files.
//!
//! Environment:
//! - `LIBREDEV_RELAY_TRUST_FILE` (required): JSON array of
//!   `{"kid","pub"}` ed25519 relay-token trust keys (spec 08).
//! - `LIBREDEV_RELAY_ADDRESS` (default `127.0.0.1:3001`).
//! - `LIBREDEV_EDGE_HEALTHCHECK_ADDRESS` (default `127.0.0.1:9121`,
//!   matching the `edge.healthcheck_address` config key, spec 22 §3.9).
//! - `LIBREDEV_EDGE_OPS_TOKEN`: bearer token for `/metrics` and status;
//!   required when the ops listener binds beyond loopback.
//! - `LIBREDEV_EDGE_COORDINATE_ADDRESS`: enable the coordination bridge on
//!   an in-process coordinator (development default policy).
//! - `LIBREDEV_RELAY_ADVERTISE_HOST`, `LIBREDEV_RELAY_REGION_ID`,
//!   `LIBREDEV_RELAY_REGION_NAME`: advertise this relay in the coordinator
//!   relay map (requires the coordinate listener to reach agents).
//! - `LIBREDEV_RELAY_STUN_ADDRESS`: enable the STUN listener.
//! - `LIBREDEV_EDGE_DRAIN_GRACE_SECS` (default `5`), `RUST_LOG`,
//!   `LIBREDEV_LOG_FORMAT=json`.

use std::env;
use std::net::SocketAddr;
use std::time::Duration;

use libredev_relay::edge::{Edge, EdgeConfig, RelayAdvertise, parse_token_trust};
use libredev_relay::{Relay, RelayConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if env::var("LIBREDEV_LOG_FORMAT").is_ok_and(|format| format == "json") {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }

    let trust_file = required("LIBREDEV_RELAY_TRUST_FILE")?;
    let trust_json =
        std::fs::read_to_string(&trust_file).map_err(|error| format!("{trust_file}: {error}"))?;
    let trust = parse_token_trust(&trust_json)?;

    let stun_listen = optional_addr("LIBREDEV_RELAY_STUN_ADDRESS")?;
    let advertise_host = env::var("LIBREDEV_RELAY_ADVERTISE_HOST").ok();
    let advertise = advertise_host.map(|host| RelayAdvertise {
        region_id: env::var("LIBREDEV_RELAY_REGION_ID")
            .ok()
            .and_then(|value| value.trim().parse::<i32>().ok())
            .unwrap_or(1),
        region_name: env::var("LIBREDEV_RELAY_REGION_NAME").unwrap_or_else(|_| "edge".to_owned()),
        endpoint_host: host,
        stun_port: stun_listen.map_or(0, |addr| addr.port()),
    });
    let drain_grace = env::var("LIBREDEV_EDGE_DRAIN_GRACE_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map_or(Duration::from_secs(5), Duration::from_secs);

    let config = EdgeConfig {
        relay: Relay::new(trust, RelayConfig::default()),
        listen: optional_addr("LIBREDEV_RELAY_ADDRESS")?
            .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 3001))),
        ops_listen: optional_addr("LIBREDEV_EDGE_HEALTHCHECK_ADDRESS")?
            .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 9121))),
        ops_token: env::var("LIBREDEV_EDGE_OPS_TOKEN")
            .ok()
            .filter(|t| !t.is_empty()),
        coordinate_listen: optional_addr("LIBREDEV_EDGE_COORDINATE_ADDRESS")?,
        coordinator: None,
        advertise,
        stun_listen,
        drain_grace,
    };
    let ops_listen = config.ops_listen;
    let listen = config.listen;
    Edge::new(config).serve().await?;
    tracing::info!(%listen, %ops_listen, "edge stopped");
    Ok(())
}

fn required(name: &str) -> Result<String, String> {
    env::var(name).map_err(|_| format!("{name} is required"))
}

fn optional_addr(name: &str) -> Result<Option<SocketAddr>, String> {
    env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map(|value| {
            value
                .trim()
                .parse::<SocketAddr>()
                .map_err(|error| format!("{name}: {error}"))
        })
        .transpose()
}
