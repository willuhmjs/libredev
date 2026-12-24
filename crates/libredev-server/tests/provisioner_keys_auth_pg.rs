//! End-to-end proof that the server-hosted daemon plane authenticates
//! scoped provisioner keys through [`ScopedKeyAuth`] and enforces the key's
//! scope: organization and fixed-tag restrictions come from the key row,
//! never from the daemon's declaration, and row deletion revokes the key
//! for new handshakes immediately.
//!
//! The plane runs the production auth chain — `PskHostAuth` first tier,
//! `ScopedKeyAuth` fallback over the migrated `provisioner_keys` table —
//! and real gRPC handshakes (the acquire stream opens identity resolution)
//! hit it. What is pinned here is the binding matrix:
//!
//! - valid key, declared organization = key org, declared tags ⊇ fixed tags
//!   → registers under the key's organization with the key's id;
//! - declared organization ≠ key organization → PermissionDenied;
//! - declared tags missing a fixed tag → PermissionDenied;
//! - same token id, wrong secret → PermissionDenied (secret verifies or
//!   nothing, no partial credit);
//! - unknown token id → PermissionDenied;
//! - deleting the row → the same token is now unknown-or-revoked;
//! - the PSK tier keeps working through the fallback, and a daemon can
//!   never forge the reserved `scope`/`owner` tags in its declaration.

use std::sync::Arc;
use std::time::Duration;

use chrono::TimeDelta;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_proto::provisioner::v1::provisioner_daemon_client::ProvisionerDaemonClient;
use libredev_provisionerd::{PgStore, ServiceConfig};
use libredev_server::authn::tokens::{TokenHasher, mint};
use libredev_server::provisionerd_host::{
    DaemonPlane, PskHostAuth, ScopedKeyAuth, spawn_daemon_plane,
};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row as _};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use uuid::Uuid;

/// Golden PSK (same constant as the other host suites): proves the
/// first tier still authenticates once a fallback is wired.
const PSK: &str = "ldv_pr_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";

struct Ctx {
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    plane: DaemonPlane,
    hasher: TokenHasher,
    organization_id: Uuid,
    other_organization_id: Uuid,
}

fn service_config(organization_id: Uuid) -> ServiceConfig {
    ServiceConfig {
        heartbeat_interval: Duration::from_millis(50),
        stale_after: TimeDelta::seconds(30),
        backup_poll: Duration::from_millis(50),
        lease_ttl: TimeDelta::seconds(90),
        reaper_interval: Duration::from_millis(50),
        default_organization: Some(organization_id.to_string()),
    }
}

async fn start(tag: &str) -> Option<Ctx> {
    let Some(pg) = TestPg::start_or_skip().await.expect("classify postgres") else {
        eprintln!("SKIP {tag}: Postgres is unavailable");
        return None;
    };
    let fresh = pg.fresh_db(tag).await.expect("fresh db");
    let pool = PgPoolOptions::new()
        .max_connections(12)
        .connect(&fresh.url)
        .await
        .expect("connect");
    let migrations = bundled_migrations().expect("migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("migrate");
    let organization_id = Uuid::now_v7();
    let other_organization_id = Uuid::now_v7();
    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'scoped-home'), ($2, 'foreign')")
        .bind(organization_id)
        .bind(other_organization_id)
        .execute(&pool)
        .await
        .expect("organizations");
    let store = Arc::new(PgStore::new(pool.clone()).await.expect("PgStore"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let hasher = TokenHasher::test_default();
    let auth = Arc::new(
        PskHostAuth::new(PSK)
            .expect("psk parses")
            .with_fallback(ScopedKeyAuth::new(pool.clone(), Arc::new(hasher.clone()))),
    );
    let plane = spawn_daemon_plane(listener, store, auth, service_config(organization_id))
        .await
        .expect("spawn plane");
    Some(Ctx {
        _pg: pg,
        fresh,
        pool,
        plane,
        hasher,
        organization_id,
        other_organization_id,
    })
}

impl Ctx {
    async fn finish(self) {
        // Open acquire streams are held by the test's keepalive senders;
        // the plane's grace window ends in an abort, which shutdown
        // reports as a normal outcome.
        self.plane
            .shutdown(Duration::from_secs(5))
            .await
            .expect("plane drains or aborts");
        self.pool.close().await;
        self.fresh.destroy().await.expect("drop db");
    }

    async fn client(&self) -> ProvisionerDaemonClient<Channel> {
        ProvisionerDaemonClient::connect(format!("http://{}", self.plane.local_addr()))
            .await
            .expect("connect")
    }

    /// Seeds a key row exactly the way `POST /provisioners/keys` does:
    /// minted id12, HMAC-only secret, fixed tag restrictions. Returns
    /// (key id, full token).
    async fn seed_key(&self, organization: Uuid, tags: serde_json::Value) -> (Uuid, String) {
        let (token_id, secret, token) = mint("pr").expect("mint");
        let hashed = self.hasher.hash_secret_bytes(&secret).expect("hash");
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_keys (id, organization_id, name, hashed_secret, tags, token_id)
             VALUES ($1, $2, 'seeded', $3, $4::jsonb, $5)",
        )
        .bind(id)
        .bind(organization)
        .bind(&hashed)
        .bind(tags.to_string())
        .bind(&token_id)
        .execute(&self.pool)
        .await
        .expect("seed key");
        (id, token)
    }
}

/// Opens the acquire stream with a full handshake. The keep-alive control
/// sender is returned because dropping it closes the stream.
async fn open(
    client: &mut ProvisionerDaemonClient<Channel>,
    token: &str,
    organization: Option<Uuid>,
    tags: Option<&str>,
    name: &str,
) -> Result<mpsc::Sender<pb::AcquireControl>, tonic::Status> {
    let (tx, rx) = mpsc::channel(1);
    let mut request = tonic::Request::new(ReceiverStream::new(rx));
    {
        let md = request.metadata_mut();
        md.insert(
            "authorization",
            format!("Bearer {token}").parse().expect("ascii"),
        );
        md.insert("x-libredev-daemon-name", name.parse().expect("ascii"));
        md.insert("x-libredev-provisioners", "echo".parse().expect("ascii"));
        md.insert("x-libredev-proto-major", "1".parse().expect("ascii"));
        md.insert("x-libredev-proto-minor", "0".parse().expect("ascii"));
        if let Some(organization) = organization {
            md.insert(
                "x-libredev-organization",
                organization.to_string().parse().expect("ascii"),
            );
        }
        if let Some(tags) = tags {
            md.insert("x-libredev-tags", tags.parse().expect("ascii"));
        }
    }
    client.acquire_jobs(request).await?;
    Ok(tx)
}

/// A scoped key authenticates only its own organization, its fixed tags
/// must be a subset of the daemon's declaration, the key's row owns the
/// registry identity (org + `key_id`), and the PSK tier survives the
/// fallback wiring. Every misbinding denies before any registration.
#[tokio::test]
async fn scoped_key_handshakes_enforce_org_and_fixed_tags() {
    let Some(ctx) = start("keys_auth").await else {
        return;
    };
    let (key_id, token) = ctx
        .seed_key(ctx.organization_id, serde_json::json!({"env": "prod"}))
        .await;
    let mut client = ctx.client().await;

    // Wrong organization: the key pins the org, the daemon cannot move it.
    let error = open(
        &mut client,
        &token,
        Some(ctx.other_organization_id),
        Some("env=prod"),
        "wrong-org",
    )
    .await
    .expect_err("foreign organization must be denied");
    assert_eq!(error.code(), tonic::Code::PermissionDenied);
    assert!(
        error.message().contains("organization"),
        "{}",
        error.message()
    );

    // Missing (or contradicting) fixed tag: declarations may narrow work,
    // never widen past the key.
    let error = open(
        &mut client,
        &token,
        Some(ctx.organization_id),
        None,
        "no-tags",
    )
    .await
    .expect_err("missing fixed tag must be denied");
    assert_eq!(error.code(), tonic::Code::PermissionDenied);
    assert!(
        error.message().contains("fixed tags"),
        "{}",
        error.message()
    );
    let error = open(
        &mut client,
        &token,
        Some(ctx.organization_id),
        Some("env=dev"),
        "wrong-tag",
    )
    .await
    .expect_err("contradicting fixed tag value must be denied");
    assert_eq!(error.code(), tonic::Code::PermissionDenied);

    // Same id, different secret: the row is found, the HMAC is not — the
    // whole credential fails, nothing leaks about which half broke.
    let (_, foreign_secret, _) = mint("pr").expect("mint");
    let forged_token = format!(
        "ldv_pr_{}_{foreign_secret}",
        &token["ldv_pr_".len()..7 + 12]
    );
    let error = open(
        &mut client,
        &forged_token,
        Some(ctx.organization_id),
        Some("env=prod"),
        "wrong-secret",
    )
    .await
    .expect_err("a mismatched secret must not authenticate the row");
    assert_eq!(error.code(), tonic::Code::PermissionDenied);

    // Unknown id: nothing to bind against at all.
    let (_, _, unknown_token) = mint("pr").expect("mint");
    let error = open(
        &mut client,
        &unknown_token,
        Some(ctx.organization_id),
        Some("env=prod"),
        "unknown",
    )
    .await
    .expect_err("an unminted token must be denied");
    assert_eq!(error.code(), tonic::Code::PermissionDenied);
    assert!(error.message().contains("unknown or revoked"));

    // Owner identity is enforced from the credential, never the
    // declaration: malformed, non-UUID, and cross-user (real UUID) owners
    // all deny the handshake outright, as does a borrowed user scope.
    let victim = uuid::Uuid::now_v7();
    for raw in [
        "env=prod,owner=anyone".to_owned(),
        format!("env=prod,owner={victim}"),
        format!("env=prod,scope=user,owner={victim}"),
    ] {
        let error = open(
            &mut client,
            &token,
            Some(ctx.organization_id),
            Some(raw.as_str()),
            "owner-spoof",
        )
        .await
        .expect_err(&format!("declared owner must be denied: {raw}"));
        assert_eq!(error.code(), tonic::Code::PermissionDenied, "{raw}");
    }

    // Happy path: superset tags plus the enforced empty owner, correct org
    // → registers with the key's organization and key id, and the registry
    // row carries the normalized reserved pair.
    let _keepalive = open(
        &mut client,
        &token,
        Some(ctx.organization_id),
        Some("env=prod,team=core,owner="),
        "scoped-daemon",
    )
    .await
    .expect("valid scoped key registers");
    let row = {
        let mut found = None;
        for _ in 0..250 {
            found = sqlx::query(
                "SELECT organization_id, key_id, tags FROM provisioners WHERE name = 'scoped-daemon'",
            )
            .fetch_optional(&ctx.pool)
            .await
            .expect("read registry");
            if found.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        found.expect("daemon registered through the scoped key")
    };
    assert_eq!(
        row.try_get::<Uuid, _>("organization_id").expect("org"),
        ctx.organization_id,
        "the key row owns the organization"
    );
    assert_eq!(
        row.try_get::<String, _>("key_id").expect("key_id"),
        key_id.to_string(),
        "the registry attributes the daemon to the key row"
    );
    let tags: serde_json::Value = row.try_get("tags").expect("tags");
    assert_eq!(tags["env"], "prod");
    assert_eq!(tags["team"], "core");
    assert_eq!(
        tags["owner"], "",
        "a declared owner is overwritten: the credential's scope owns ownership"
    );
    assert_eq!(tags["scope"], "organization");

    // Revocation is deletion: the very same token is now unknown-or-revoked
    // for any new handshake.
    sqlx::query("DELETE FROM provisioner_keys WHERE id = $1")
        .bind(key_id)
        .execute(&ctx.pool)
        .await
        .expect("revoke");
    let error = open(
        &mut client,
        &token,
        Some(ctx.organization_id),
        Some("env=prod"),
        "revoked",
    )
    .await
    .expect_err("deleted key row must not authenticate");
    assert_eq!(error.code(), tonic::Code::PermissionDenied);
    assert!(error.message().contains("unknown or revoked"));

    // The PSK tier is untouched by the fallback: exact match still works.
    let _psk = open(
        &mut client,
        PSK,
        Some(ctx.organization_id),
        None,
        "psk-daemon",
    )
    .await
    .expect("psk still authenticates through the fallback chain");

    ctx.finish().await;
}

/// A scoped key cannot claim work outside its organization even when the
/// default organization matches: claims resolve through the same store the
/// handshake registered with, and the row's scope is what binds. (The
/// claim-side revocation half is pinned in the provisionerd `pg_e2e`
/// suite; this pins that a key minted for org B cannot even register a
/// daemon visible to org A's queue.)
#[tokio::test]
async fn scoped_key_from_foreign_organization_cannot_register_into_home_queue() {
    let Some(ctx) = start("keys_auth_org").await else {
        return;
    };
    let (_key_id, foreign_token) = ctx
        .seed_key(ctx.other_organization_id, serde_json::json!({}))
        .await;
    let mut client = ctx.client().await;

    // No organization header: the key's own org applies, NOT the service
    // default — registration lands in the foreign organization only.
    let _keepalive = open(
        &mut client,
        &foreign_token,
        None,
        None,
        "foreign-key-daemon",
    )
    .await
    .expect("key registers under its own organization");
    let mut row = None;
    for _ in 0..250 {
        row = sqlx::query(
            "SELECT organization_id FROM provisioners WHERE name = 'foreign-key-daemon'",
        )
        .fetch_optional(&ctx.pool)
        .await
        .expect("read registry");
        if row.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let row = row.expect("registered");
    assert_eq!(
        row.try_get::<Uuid, _>("organization_id").expect("org"),
        ctx.other_organization_id,
        "the key's organization wins over the plane's default"
    );
    ctx.finish().await;
}
