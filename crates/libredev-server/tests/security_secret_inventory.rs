//! Machine-checked secret inventory gate (spec 18 item 12, GAP-S).
//!
//! Every column whose name reads as secret material (`%token%`, `%secret%`,
//! `%key%`, `%credential%`, `%hash%`) must appear in the classified
//! allowlist below with a one-line rationale mined from the shipped DDL. A
//! new column with a
//! secret-semantic name fails the gate until a human classifies it
//! (envelope-encrypted / hashed / public) here; a dropped column fails until
//! its stale entry is removed. CI pins this test to a real database through
//! `LIBREDEV_TEST_PG` or Docker, the same policy as the other `*_pg` suites.
//! The `%hash%` family covers the one-way storage idiom (`refresh_hash`,
//! `state_hash`, `hashed_code`, ...) that the original four patterns missed.
//!
//! The second half of item 12 is the key-version column mirror (migration
//! `0013_secret_key_version.sql`): the envelope version inside each stored
//! blob must also be queryable from `vault_secrets.key_version` /
//! `workspace_secrets.key_version`, and the read path refuses rows where the
//! mirror and the blob disagree.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use sqlx::{PgPool, Row};
use uuid::Uuid;

use libredev_crypto::{
    envelope::Keyring,
    ring::{self, FEATURE_TOKEN_HASH},
};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    audit::{
        AuditAction, AuditEvent, AuditRecorder, AuditResource, AuditResourceType, SqlAuditStore,
    },
    authn::{
        pg_store::PgAuthStore,
        rotation::{RotationService, load_into_shared},
    },
    secrets::{
        CreateVaultSecret, DeliveryPolicy, PutWorkspaceSecret, SecretAccess, SecretText,
        SecretsBudgets, SecretsError, SecretsService, UpdateVaultSecret, VaultScope,
        WorkspaceSecretSource,
    },
};

const KEY_V1: [u8; 32] = [0x33; 32];

fn keyring_v1() -> Keyring {
    Keyring::new(1, KEY_V1)
}

fn inventory_keyring_event(action: AuditAction, sequence: u32) -> AuditEvent {
    AuditEvent::background(
        action,
        AuditResource::new(
            AuditResourceType::from("encryption_key"),
            format!("token_hash/{sequence}"),
        ),
    )
}

/// Read the exact persisted secret text; `None` is the retired/cleared state,
/// while a missing row remains a harness error through `fetch_one`.
async fn encryption_key_secret(pool: &PgPool, sequence: i32) -> Option<String> {
    sqlx::query(
        "SELECT secret FROM encryption_keys WHERE feature = 'token_hash' AND sequence = $1",
    )
    .bind(sequence)
    .fetch_one(pool)
    .await
    .expect("read encryption_keys.secret")
    .try_get("secret")
    .expect("secret column")
}

/// How at-rest storage protects a secret-semantic column.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Classification {
    /// Value is an envelope-encryption artifact: the ciphertext blob itself,
    /// wrapped key material, or the keyring version mirroring one.
    EnvelopeEncrypted,
    /// Value is one-way (peppered HMAC or hash); the presented preimage is
    /// verified, the stored form can never be read back.
    Hashed,
    /// Value is not secret material: identifiers, lookup segments, client-
    /// readable by-design values, keyring *names*, and non-crypto keys.
    PublicIdentifier,
}

/// One row of the classified inventory. Rationales cite the shipped DDL or
/// the store code that writes the column; nothing here is speculative.
#[derive(Clone, Copy, Debug)]
struct InventoryEntry {
    table: &'static str,
    column: &'static str,
    classification: Classification,
    rationale: &'static str,
}

/// The complete classified inventory for the shipped schema
/// (`crates/libredev-db/migrations/*.sql`, all migrations applied).
const ALLOWLIST: &[InventoryEntry] = &[
    // -- api_keys: sessions, PATs, provisioner and oauth_app credentials ---
    InventoryEntry {
        table: "api_keys",
        column: "token_id",
        classification: Classification::PublicIdentifier,
        rationale: "id12 segment of the ldv_ layout; 'not a uuid and never derived from the secret' (0001 comment)",
    },
    InventoryEntry {
        table: "api_keys",
        column: "hashed_secret",
        classification: Classification::Hashed,
        rationale: "seq-prefixed peppered HMAC per spec 35 s3.1; the secret itself is never stored (0001, 0008 durable-auth cutover)",
    },
    InventoryEntry {
        table: "api_keys",
        column: "csrf_token",
        classification: Classification::PublicIdentifier,
        rationale: "readable libredev_csrf cookie value, client-visible by design; 'Never an authentication secret' (0010 comment) - it defends cross-site forgery, not DB confidentiality",
    },
    // -- one_time_keys: password-reset passcodes and login codes -----------
    InventoryEntry {
        table: "one_time_keys",
        column: "hashed_secret",
        classification: Classification::Hashed,
        rationale: "argon2id hash of a 6-digit passcode or login code; low-entropy material hashes, never encrypts (0001 comment)",
    },
    InventoryEntry {
        table: "one_time_keys",
        column: "token_id",
        classification: Classification::PublicIdentifier,
        rationale: "id12 segment of an ldv_ot_ login code for indexed redemption, same construction as api_keys.token_id (0010 comment)",
    },
    // -- user_identities / user_security / user_passkeys --------------------
    InventoryEntry {
        table: "user_identities",
        column: "oauth_access_token",
        classification: Classification::EnvelopeEncrypted,
        rationale: "envelope-encrypted via the deployment keyring; oidc/store.rs seals with purpose oauth_token and row-id AAD in ldv1 self-describing text, while SecretRewrapper CAS-rewraps retired versions (user_identities has no 0013 mirror column)",
    },
    InventoryEntry {
        table: "user_identities",
        column: "oauth_refresh_token",
        classification: Classification::EnvelopeEncrypted,
        rationale: "same envelope contract, active-version writes, and retired-version CAS rewrap as oauth_access_token; legacy plaintext rows retain their distinct re-seal-on-read path (oidc/store.rs)",
    },
    InventoryEntry {
        table: "user_security",
        column: "totp_secret",
        classification: Classification::EnvelopeEncrypted,
        rationale: "envelope-encrypted TOTP seed via the encryption_keys keyring, purpose totp_seed (0001 comment; mfa::SecretBox production wiring)",
    },
    InventoryEntry {
        table: "user_security",
        column: "totp_key_version",
        classification: Classification::EnvelopeEncrypted,
        rationale: "0015 keyring-version mirror for totp_secret (spec 18 item 12); NULL marks pre-sealing plaintext; PgMfaStore fails closed on mirror/blob disagreement",
    },
    InventoryEntry {
        table: "user_recovery_codes",
        column: "hashed_code",
        classification: Classification::Hashed,
        rationale: "'argon2id hash of a single-use recovery code issued alongside TOTP enrollment (spec 10)' (0001 comment); low-entropy material hashes, never encrypts",
    },
    InventoryEntry {
        table: "user_passkeys",
        column: "credential_id",
        classification: Classification::PublicIdentifier,
        rationale: "WebAuthn credential identifier minted by the authenticator and replayed by the browser; a lookup index, not material (0001)",
    },
    InventoryEntry {
        table: "user_passkeys",
        column: "public_key",
        classification: Classification::PublicIdentifier,
        rationale: "WebAuthn COSE public key; public by construction, verification material only (0001)",
    },
    // -- encryption_keys: the envelope keyring itself ------------------------
    InventoryEntry {
        table: "encryption_keys",
        column: "secret",
        classification: Classification::EnvelopeEncrypted,
        rationale: "RotationService persists env1.<envelope-version>.<base64url> bytes, re-wraps legacy rows on rotation, and clears secret on retirement; the runtime-byte inventory test authenticates those bytes through load_into_shared (the root key lives outside the DB)",
    },
    // -- provisioning ---------------------------------------------------------
    InventoryEntry {
        table: "provisioner_jobs",
        column: "lease_owner_token",
        classification: Classification::PublicIdentifier,
        rationale: "claim-time lease token; proves only that the holder may complete/fail the job row it was issued on (0001 comment), never an identity credential",
    },
    InventoryEntry {
        table: "provisioner_keys",
        column: "hashed_secret",
        classification: Classification::Hashed,
        rationale: "'HMAC of the ldv_pr_ daemon token secret (decision F2)' with 60s heartbeat revocation (0001 comment)",
    },
    InventoryEntry {
        table: "provisioner_keys",
        column: "token_id",
        classification: Classification::PublicIdentifier,
        rationale: "public id12 segment of the key's ldv_pr_ token (0026 comment); selects the row, proves nothing -- the secret lives only in hashed_secret",
    },
    InventoryEntry {
        table: "provisioners",
        column: "key_id",
        classification: Classification::PublicIdentifier,
        rationale: "identifier of the provisioner key a daemon registered with (0003); a join/audit label, empty default, no key material",
    },
    // -- template/workspace bookkeeping keys (names, not material) -----------
    InventoryEntry {
        table: "workspace_resource_metadata",
        column: "key",
        classification: Classification::PublicIdentifier,
        rationale: "Terraform resource-metadata key name addressing one display attribute; values are the payload and never carry credentials",
    },
    InventoryEntry {
        table: "workspace_modules",
        column: "key",
        classification: Classification::PublicIdentifier,
        rationale: "Terraform module address key identifying the module row; not secret material (0001)",
    },
    InventoryEntry {
        table: "workspace_agent_metadata",
        column: "key",
        classification: Classification::PublicIdentifier,
        rationale: "agent metadata entry name (the `sensitive` flag marks value secrecy, not the key); key/value pairs re-pushed by agents on connect (0001 UNLOGGED table)",
    },
    // Collector display_name is a configuration label, not a secret-named
    // column. script is executable configuration and may contain credentials;
    // it is intentionally delivered to the agent manifest for execution, not
    // exposed as dashboard metadata or treated as public identifier material.
    InventoryEntry {
        table: "workspace_agent_metadata_collectors",
        column: "key",
        classification: Classification::PublicIdentifier,
        rationale: "stable collector identifier/configuration key, not secret material; display_name is a label and script is potentially sensitive executable configuration (0025)",
    },
    InventoryEntry {
        table: "settings",
        column: "key",
        classification: Classification::PublicIdentifier,
        rationale: "deployment settings key names in the site KV table; values are the payload, keys are names (0001)",
    },
    // -- per-user schedule configuration --------------------------------------
    // user_configs.value is intentionally not an allowlist entry: the gate only
    // scans secret-semantic names, and the current value is non-secret schedule
    // JSON (cron, TTL, and workspace exclusions). If a future setting contains
    // sensitive material, encrypt it with an appropriate key-version mirror and
    // classify it separately, or move it to a dedicated secret store. Do not
    // mark this generic value column public merely to silence the inventory.
    // The classification is limited to the current schedule setting names;
    // future sensitive keys or values need separate review and classification.
    InventoryEntry {
        table: "user_configs",
        column: "key",
        classification: Classification::PublicIdentifier,
        rationale: "stable setting identifier such as default_workspace_schedule, not cryptographic key material; its current value is non-secret schedule JSON (0023)",
    },
    // -- HA control-plane coordination and peer registry (0039) --------------
    InventoryEntry {
        table: "coordination_state",
        column: "key",
        classification: Classification::PublicIdentifier,
        rationale: "0039 fixed internal labels ('role_cache', 'dial_keys') select epoch rows; these names are not key material, and signing seeds derive only from the deployment root key plus epoch (ha/dial_keys.rs)",
    },
    InventoryEntry {
        table: "coordination_leaders",
        column: "fencing_token",
        classification: Classification::PublicIdentifier,
        rationale: "0039 monotonic bigint term/fencer value, not authentication material; ha/leader.rs allocates it under the advisory lock and exposes only the numeric value",
    },
    InventoryEntry {
        table: "mesh_peer_state",
        column: "public_key",
        classification: Classification::PublicIdentifier,
        rationale: "0039 stores the 32-byte public half of a mesh peer identity; ha/peers.rs writes/reads only that public key and mesh/store.rs projects it as node_pub, never a private key",
    },
    // -- agent tokens and mesh credentials ------------------------------------
    InventoryEntry {
        table: "workspace_agents",
        column: "auth_token_hash",
        classification: Classification::Hashed,
        rationale: "agent token stored as seq-prefixed peppered HMAC; auth resolves rows by hash (agents/auth.rs; 0008 comment)",
    },
    InventoryEntry {
        table: "workspace_devcontainers",
        column: "bootstrap_token_hash",
        classification: Classification::Hashed,
        rationale: "single-use 60s child bootstrap credential stored as a hash; consumed atomically in store::consume_bootstrap_for_agent (0016; spec 38 section 4)",
    },
    InventoryEntry {
        table: "workspace_devcontainers",
        column: "config_hash",
        classification: Classification::PublicIdentifier,
        rationale: "sha256: integrity digest of the resolved devcontainer.json written by the controller; a content checksum, never secret material (devcontainers/config.rs; 0016)",
    },
    InventoryEntry {
        table: "workspace_agent_port_share_requests",
        column: "token_hash",
        classification: Classification::Hashed,
        rationale: "'optionally time-limited and token-protected' share requests; the gate verifies the presented preimage against this hash (0002)",
    },
    InventoryEntry {
        table: "workspace_app_tokens",
        column: "hashed_secret",
        classification: Classification::Hashed,
        rationale: "'Hashed auto-login tokens' for app access; the bearer presents the preimage (0002 comment)",
    },
    InventoryEntry {
        table: "workspace_proxies",
        column: "token_id",
        classification: Classification::PublicIdentifier,
        rationale: "0044 public id12 segment of the ldv_px_ token; plane.rs uses it only to select the row, management projections exclude it, and audits name it as public_id",
    },
    InventoryEntry {
        table: "workspace_proxies",
        column: "hashed_secret",
        classification: Classification::Hashed,
        rationale: "0044 canonical peppered-HMAC of the ldv_px_ secret; mod.rs hashes at mint and plane.rs verifies the presented preimage, while APIs/audits record presence only, never bytes",
    },
    InventoryEntry {
        table: "mesh_wireguard_keys",
        column: "wireguard_public_key",
        classification: Classification::PublicIdentifier,
        rationale: "WireGuard public key, published to peers for the handshake (0002 unique index); the private half never enters this table",
    },
    InventoryEntry {
        table: "edges",
        column: "token_hashed_secret",
        classification: Classification::Hashed,
        rationale: "edge/relay install credential kept as a hash (0004); the daemon authenticates with the preimage",
    },
    // -- ssh_keys: spec-01 git keypair, no server writer yet ------------------
    InventoryEntry {
        table: "ssh_keys",
        column: "private_key",
        classification: Classification::EnvelopeEncrypted,
        rationale: "'Envelope-encrypted private key material' (0004 table comment); no server read/write path exists today, so this classification blocks any future plaintext writer",
    },
    InventoryEntry {
        table: "ssh_keys",
        column: "public_key",
        classification: Classification::PublicIdentifier,
        rationale: "public half of the git keypair; publishable by definition (0004)",
    },
    // -- oauth2 provider -------------------------------------------------------
    InventoryEntry {
        table: "oauth2_client_secrets",
        column: "hashed_secret",
        classification: Classification::Hashed,
        rationale: "'Seq-prefixed peppered HMAC per spec 35 section 3.1' (0009 comment); rows resolve via secret_prefix without reversible storage",
    },
    InventoryEntry {
        table: "oauth2_client_secrets",
        column: "secret_prefix",
        classification: Classification::PublicIdentifier,
        rationale: "client_secret lookup segment only; authentication runs against hashed_secret, the prefix alone authenticates nothing (0009 comment)",
    },
    InventoryEntry {
        table: "oauth2_client_secrets",
        column: "display_secret",
        classification: Classification::PublicIdentifier,
        rationale: "'Tail end of the original secret so secrets can be differentiated in listings' (0004 comment); display-only by contract",
    },
    InventoryEntry {
        table: "oauth2_authorization_codes",
        column: "hashed_secret",
        classification: Classification::Hashed,
        rationale: "hash of the code's secret segment; exchange verifies against it (0004 DDL; 0009 comment)",
    },
    InventoryEntry {
        table: "oauth2_authorization_codes",
        column: "secret_prefix",
        classification: Classification::PublicIdentifier,
        rationale: "'Lookup segment of the presented code (<prefix>_<secret>)' (0009 comment); never the verification material",
    },
    InventoryEntry {
        table: "oauth2_tokens",
        column: "app_secret_id",
        classification: Classification::PublicIdentifier,
        rationale: "row id of the client secret that minted the grant; NULL for public clients, a denormalized join id (0004 comment)",
    },
    InventoryEntry {
        table: "oauth2_tokens",
        column: "api_key_id",
        classification: Classification::PublicIdentifier,
        rationale: "reference to the api_keys row mirroring the access token; 'api_keys stays the single credential store' (0004 comment)",
    },
    InventoryEntry {
        table: "oauth2_tokens",
        column: "secret_prefix",
        classification: Classification::PublicIdentifier,
        rationale: "access-token lookup segment; authentication resolves through the paired api_keys row (0004 DDL; 0009 comment)",
    },
    InventoryEntry {
        table: "oauth2_tokens",
        column: "hashed_secret",
        classification: Classification::Hashed,
        rationale: "'hash of the access-token secret segment (the same secret the api_keys row hashes)' (0009 comment)",
    },
    // -- notification bookkeeping ----------------------------------------------
    InventoryEntry {
        table: "notification_messages",
        column: "dedupe_key",
        classification: Classification::PublicIdentifier,
        rationale: "delivery de-duplication key for the queue (0004 unique column); a routing label, not material",
    },
    // -- %hash% family: one-way digests and content addressing ------------------
    InventoryEntry {
        table: "users",
        column: "hashed_password",
        classification: Classification::Hashed,
        rationale: "argon2id password hash verified against the presented password; NULL for identity-only accounts (0001 column; oidc/store.rs provision_user inserts NULL)",
    },
    InventoryEntry {
        table: "oauth2_authorization_codes",
        column: "state_hash",
        classification: Classification::Hashed,
        rationale: "'Forensic binding of the resource-owner state parameter; the redirect echoes the caller value, this column is never the echo source' (0009 comment); one-way binding with no server-side writer yet, so the classification blocks any future reversible writer",
    },
    InventoryEntry {
        table: "oauth2_tokens",
        column: "refresh_hash",
        classification: Classification::Hashed,
        rationale: "seq-prefixed peppered HMAC of the refresh-token secret segment; redemption verifies the presented preimage against it (0004 DDL; oauth2/store.rs hash_secret_bytes/verify_bytes)",
    },
    InventoryEntry {
        table: "files",
        column: "hash",
        classification: Classification::PublicIdentifier,
        rationale: "'Lowercase sha256 hex of data; the natural key' (0001 blobs.hash comment; table renamed to files in 0006); a content-address digest for dedupe and lookup, not credential material",
    },
    // -- the two envelope-encrypted secret tables (0013 mirrors) ----------------
    InventoryEntry {
        table: "vault_secrets",
        column: "key_version",
        classification: Classification::EnvelopeEncrypted,
        rationale: "spec 18 item 12 column mirror of the envelope version sealing encrypted_value (0013); a keyring sequence number, safe for metadata-only queries",
    },
    InventoryEntry {
        table: "workspace_secrets",
        column: "key_version",
        classification: Classification::EnvelopeEncrypted,
        rationale: "spec 18 item 12 column mirror of the envelope version sealing value (0013); a keyring sequence number, safe for metadata-only queries",
    },
    InventoryEntry {
        table: "workspace_build_parameters",
        column: "key_version",
        classification: Classification::EnvelopeEncrypted,
        rationale: "0019 column mirror of the envelope version sealing sensitive rich-parameter value ciphertext; zero marks an ordinary value and mismatches fail closed",
    },
    InventoryEntry {
        table: "workspace_build_variables",
        column: "key_version",
        classification: Classification::EnvelopeEncrypted,
        rationale: "0019 column mirror of the envelope version sealing sensitive classic-variable value ciphertext; zero marks an ordinary value and mismatches fail closed",
    },
    InventoryEntry {
        table: "external_auth_device_flows",
        column: "device_code_hash",
        classification: Classification::Hashed,
        rationale: "0027 SHA-256 digest of the high-entropy RFC 8628 device_code used only as a unique lookup key; device.rs hashes on write/read, excludes it from returned records, and redacts flow Debug",
    },
    InventoryEntry {
        table: "external_auth_links",
        column: "oauth_access_token",
        classification: Classification::EnvelopeEncrypted,
        rationale: "0020 DDL: AES-256-GCM envelope bound to external_auth_links_access, row id, purpose, and key version; metadata projections exclude it",
    },
    InventoryEntry {
        table: "external_auth_links",
        column: "access_key_version",
        classification: Classification::EnvelopeEncrypted,
        rationale: "0020 column mirror of the envelope version sealing oauth_access_token; CHECK demands a positive version and mismatches fail closed",
    },
    InventoryEntry {
        table: "external_auth_links",
        column: "oauth_refresh_token",
        classification: Classification::EnvelopeEncrypted,
        rationale: "0020 DDL: AES-256-GCM envelope bound to external_auth_links_refresh, row id, purpose, and key version; nullable alongside its mirror",
    },
    InventoryEntry {
        table: "external_auth_links",
        column: "refresh_key_version",
        classification: Classification::EnvelopeEncrypted,
        rationale: "0020 column mirror of the envelope version sealing oauth_refresh_token; NULL exactly when the ciphertext is NULL",
    },
    InventoryEntry {
        table: "external_auth_oauth_states",
        column: "state_hash",
        classification: Classification::Hashed,
        rationale: "SHA-256 digest of the OAuth state token (service.rs); the presented state is looked up by digest and the stored form is never read back",
    },
    InventoryEntry {
        table: "external_auth_oauth_states",
        column: "pkce_key_version",
        classification: Classification::EnvelopeEncrypted,
        rationale: "0020 column mirror of the envelope version sealing pkce_verifier; NULL exactly when the verifier ciphertext is NULL",
    },
    // -- Coder Agents provider credentials: verified envelope broker (0050) ---
    InventoryEntry {
        table: "ai_provider_credentials",
        column: "ciphertext",
        classification: Classification::EnvelopeEncrypted,
        rationale: "crypto_broker.rs seals provider keys with HKDF/AES-GCM, table/row/purpose AAD and version prefix/mirror checks; SealedCredential redacts bytes and summaries exclude them",
    },
    InventoryEntry {
        table: "ai_provider_credentials",
        column: "key_version",
        classification: Classification::PublicIdentifier,
        rationale: "0050 positive integer mirror checked against the sealed prefix by crypto_broker.rs; the numeric version is intentionally present in AiProviderCredentialSummary and contains no secret",
    },
    InventoryEntry {
        table: "user_ai_provider_credentials",
        column: "ciphertext",
        classification: Classification::EnvelopeEncrypted,
        rationale: "crypto_broker.rs seals personal keys with table/row/purpose AAD and version prefix/mirror checks; personal runtime selection redacts plaintext and summaries exclude ciphertext",
    },
    InventoryEntry {
        table: "user_ai_provider_credentials",
        column: "key_version",
        classification: Classification::PublicIdentifier,
        rationale: "0050 positive integer mirror checked against the sealed prefix by crypto_broker.rs; the numeric version is intentionally present in UserAiProviderCredentialSummary and contains no secret",
    },
    // -- Coder Agents non-secret identifiers and key-version metadata ---------
    InventoryEntry {
        table: "coder_attachments",
        column: "key_version",
        classification: Classification::PublicIdentifier,
        rationale: "0050 positive integer key-version metadata reserved for the attachment broker; the numeric value contains no secret and ChatAttachment excludes it",
    },
    InventoryEntry {
        table: "coder_chat_runs",
        column: "idempotency_key",
        classification: Classification::PublicIdentifier,
        rationale: "per-chat idempotency/uniqueness key used by create_run and its partial unique index; ChatRun excludes it and it is not a lease credential",
    },
    InventoryEntry {
        table: "coder_chat_runs",
        column: "lease_key_version",
        classification: Classification::PublicIdentifier,
        rationale: "nullable positive integer key-version metadata paired with lease ciphertext by DDL/store checks; the numeric value is excluded from ChatRun",
    },
    InventoryEntry {
        table: "mcp_credentials",
        column: "key_version",
        classification: Classification::PublicIdentifier,
        rationale: "0050 positive integer key-version metadata returned only in opaque McpCredentialSummary/CredentialRecord; no static header or ciphertext value is projected",
    },
    InventoryEntry {
        table: "mcp_oauth_states",
        column: "pkce_key_version",
        classification: Classification::PublicIdentifier,
        rationale: "0050 positive integer PKCE envelope-version metadata; OAuthStateRecord and the public MCP OAuth status exclude it",
    },
    InventoryEntry {
        table: "mcp_oauth_tokens",
        column: "access_key_version",
        classification: Classification::PublicIdentifier,
        rationale: "0050 positive integer access-token envelope-version metadata; OAuthTokenRecord and McpOAuthStatus exclude it and expose no token",
    },
    InventoryEntry {
        table: "mcp_oauth_tokens",
        column: "refresh_key_version",
        classification: Classification::PublicIdentifier,
        rationale: "0050 nullable positive integer refresh-token envelope-version metadata, paired with refresh ciphertext; OAuthTokenRecord and McpOAuthStatus exclude it",
    },
];

fn allowlist_keys() -> BTreeSet<String> {
    ALLOWLIST
        .iter()
        .map(|entry| format!("{}.{}", entry.table, entry.column))
        .collect()
}

/// Every secret-semantic column the live schema actually exposes.
async fn secret_named_columns(pool: &PgPool) -> BTreeSet<String> {
    let rows = sqlx::query(
        "SELECT table_name, column_name FROM information_schema.columns \
         WHERE table_schema = 'public' \
           AND (column_name ILIKE '%token%' OR column_name ILIKE '%secret%' \
                OR column_name ILIKE '%key%' OR column_name ILIKE '%credential%' \
                OR column_name ILIKE '%hash%')",
    )
    .fetch_all(pool)
    .await
    .expect("query information_schema");
    rows.iter()
        .map(|row| {
            let table: String = row.try_get("table_name").expect("table_name");
            let column: String = row.try_get("column_name").expect("column_name");
            format!("{table}.{column}")
        })
        .collect()
}

async fn migrated_db(pg: &TestPg, tag: &str) -> (FreshDb, PgPool) {
    let db = pg.fresh_db(tag).await.expect("create fresh database");
    let pool = db.single_pool().expect("create single-connection pool");
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    (db, pool)
}

/// Starts Postgres and hands back the handle together with the migrated
/// database: `TestPg` reaps its container on drop, so the test must keep it
/// alive for as long as the pool is used.
async fn test_pg(tag: &str) -> Option<(TestPg, FreshDb, PgPool)> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("[{tag}] postgres dependency failed: {error}"),
    };
    let (db, pool) = migrated_db(&pg, tag).await;
    Some((pg, db, pool))
}

#[tokio::test]
async fn every_secret_named_column_is_classified_in_the_inventory() {
    // The inventory is only honest if every entry explains itself; a row
    // without a mined rationale is not evidence.
    for entry in ALLOWLIST {
        assert!(
            !entry.rationale.trim().is_empty(),
            "{}.{} is listed without a rationale",
            entry.table,
            entry.column
        );
    }

    let Some((_pg, _db, pool)) = test_pg("secinv_gate").await else {
        return;
    };
    let actual = secret_named_columns(&pool).await;
    let allowed = allowlist_keys();

    let unclassified: Vec<&String> = actual.difference(&allowed).collect();
    assert!(
        unclassified.is_empty(),
        "spec 18 item 12: unclassified secret-semantic column(s) reached the schema: \
         {unclassified:?}. Every %token%/%secret%/%key%/%credential%/%hash% column must be \
         envelope-encrypted, hashed, or public, and must be added to ALLOWLIST in this file \
         with a one-line rationale mined from the DDL or its store code."
    );

    let stale: Vec<&String> = allowed.difference(&actual).collect();
    assert!(
        stale.is_empty(),
        "the secret inventory drifted: allowlist entr(ies) {stale:?} no longer exist in the \
         schema; remove the entry (or restore the column) so the table stays honest",
    );

    // The inventory is not vacuously one-class: the gate's own claim is that
    // all three classifications exist in a real deployment.
    let mut envelope = 0;
    let mut hashed = 0;
    let mut public = 0;
    for entry in ALLOWLIST {
        match entry.classification {
            Classification::EnvelopeEncrypted => envelope += 1,
            Classification::Hashed => hashed += 1,
            Classification::PublicIdentifier => public += 1,
        }
    }
    assert!(
        envelope > 0 && hashed > 0 && public > 0,
        "the classified inventory must exercise all three classes, found {envelope}/{hashed}/{public}"
    );
}

/// Bind the `encryption_keys.secret` classification to observed runtime bytes,
/// not its DDL comment. Rotation must change the legacy row's persisted text,
/// the authenticated loader must decrypt both rows, and retirement must clear
/// the old row while the active row remains readable.
#[tokio::test]
async fn encryption_key_inventory_matches_rotation_runtime_bytes() {
    let entry = ALLOWLIST
        .iter()
        .find(|entry| entry.table == "encryption_keys" && entry.column == "secret")
        .expect("encryption_keys.secret inventory entry");
    assert_eq!(entry.classification, Classification::EnvelopeEncrypted);

    let Some((_pg, _db, pool)) = test_pg("secinv_rotation_runtime_bytes").await else {
        return;
    };
    PgAuthStore::seed_token_hash_ring(&pool, &KEY_V1)
        .await
        .expect("seed token-hash ring");
    let legacy = encryption_key_secret(&pool, 1)
        .await
        .expect("legacy seed material");
    assert!(!legacy.starts_with("env1."));

    let keyring = Arc::new(keyring_v1());
    let recorder = Arc::new(
        AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone()))).without_exporters(),
    );
    let service = RotationService::new(pool.clone(), None)
        .with_envelope_keyring(Arc::clone(&keyring))
        .with_audit(recorder);
    let outcome = service
        .rotate(Duration::from_secs(3600), |context| {
            inventory_keyring_event(AuditAction::Create, context.signing_sequence)
        })
        .await
        .expect("rotate through the published service");
    assert_eq!(outcome.signing_sequence, 2);
    assert_eq!(outcome.rewrapped, vec![1]);

    let wrapped_old = encryption_key_secret(&pool, 1)
        .await
        .expect("re-wrapped old row");
    let wrapped_active = encryption_key_secret(&pool, 2)
        .await
        .expect("new active row");
    assert_ne!(wrapped_old, legacy, "re-wrap changes persisted bytes");
    assert!(wrapped_old.starts_with("env1.1."));
    assert!(wrapped_active.starts_with("env1.1."));

    // This is an authenticated decryption check, not a prefix/string-only
    // assertion: sequence 1 must still open to the exact boot-seed key and the
    // newly generated sequence 2 must also be present.
    let seed_key = *ring::first_boot_secret(&KEY_V1);
    let reloaded = load_into_shared(&pool, Some(keyring.as_ref()))
        .await
        .expect("decrypt rotated runtime bytes");
    let snapshot = reloaded.snapshot();
    assert_eq!(
        snapshot
            .entry(FEATURE_TOKEN_HASH, 1)
            .expect("retained sequence 1")
            .secret(),
        &seed_key
    );
    assert!(snapshot.entry(FEATURE_TOKEN_HASH, 2).is_some());

    service
        .retire(1, |_| inventory_keyring_event(AuditAction::Delete, 1))
        .await
        .expect("retire the re-wrapped old sequence");
    assert_eq!(
        encryption_key_secret(&pool, 1).await,
        None,
        "retirement clears the actual persisted column"
    );
    assert!(
        encryption_key_secret(&pool, 2)
            .await
            .is_some(),
        "retiring the old sequence leaves active key material intact"
    );
    let after_retire = load_into_shared(&pool, Some(keyring.as_ref()))
        .await
        .expect("decrypt post-retirement runtime bytes");
    let snapshot = after_retire.snapshot();
    assert!(snapshot.entry(FEATURE_TOKEN_HASH, 1).is_none());
    assert!(snapshot.entry(FEATURE_TOKEN_HASH, 2).is_some());
}

#[tokio::test]
async fn envelope_blob_columns_carry_key_version_mirrors() {
    let Some((_pg, _db, pool)) = test_pg("secinv_mirror_shape").await else {
        return;
    };
    let rows = sqlx::query(
        "SELECT table_name, column_name, data_type, is_nullable, column_default \
         FROM information_schema.columns \
         WHERE table_schema = 'public' \
           AND ((table_name = 'vault_secrets' AND column_name IN ('encrypted_value', 'key_version')) \
             OR (table_name = 'workspace_secrets' AND column_name IN ('value', 'key_version')))",
    )
    .fetch_all(&pool)
    .await
    .expect("query mirror columns");
    assert_eq!(
        rows.len(),
        4,
        "both envelope tables keep their value column"
    );

    let mut mirrors = 0;
    for row in &rows {
        let table: String = row.try_get("table_name").expect("table_name");
        let column: String = row.try_get("column_name").expect("column_name");
        if column != "key_version" {
            continue;
        }
        mirrors += 1;
        let data_type: String = row.try_get("data_type").expect("data_type");
        let is_nullable: String = row.try_get("is_nullable").expect("is_nullable");
        let column_default: Option<String> = row.try_get("column_default").expect("column_default");
        assert_eq!(
            data_type, "integer",
            "{table}.key_version is a version integer"
        );
        assert_eq!(
            is_nullable, "NO",
            "{table}.key_version is NOT NULL: every row carries a mirror"
        );
        assert_eq!(
            column_default.as_deref(),
            Some("0"),
            "{table}.key_version defaults to 0, the version no keyring can hold (fail-closed)"
        );
    }
    assert_eq!(
        mirrors, 2,
        "both encrypted secrets tables gained the 0013 mirror"
    );
}

#[tokio::test]
async fn service_writes_mirrors_and_mismatches_fail_closed() {
    let Some((_pg, _db, pool)) = test_pg("secinv_mirror_round_trip").await else {
        return;
    };
    let (organization, user) = (Uuid::now_v7(), Uuid::now_v7());
    seed_org_user(&pool, organization, user).await;
    let (workspace, build) = (Uuid::now_v7(), Uuid::now_v7());
    seed_workspace(&pool, workspace, organization, user).await;
    seed_build(&pool, build, workspace, user).await;

    let svc = SecretsService::new(
        pool.clone(),
        keyring_v1(),
        SecretsBudgets::default(),
        DeliveryPolicy::default(),
    );
    let actor = SecretAccess::for_organizations(user, [organization].into_iter().collect());

    // Vault writes fill the mirror with the same version the blob carries.
    svc.create_vault_secret(
        &actor,
        CreateVaultSecret {
            organization_id: organization,
            name: "API_KEY".to_owned(),
            description: String::new(),
            scope: VaultScope::Owner,
            owner_id: Some(user),
            workspace_id: None,
            env_name: "API_KEY".to_owned(),
            file_path: String::new(),
            enabled: true,
            value: SecretText::new("hunter2"),
            expires_at: None,
        },
    )
    .await
    .expect("create vault secret");
    let row = sqlx::query(
        "SELECT key_version, encrypted_value FROM vault_secrets WHERE name = 'API_KEY'",
    )
    .fetch_one(&pool)
    .await
    .expect("read vault row");
    let column: i32 = row.try_get("key_version").expect("key_version");
    let blob: Vec<u8> = row.try_get("encrypted_value").expect("encrypted_value");
    let blob_version = i32::try_from(u32::from_be_bytes(
        blob[..4].try_into().expect("version prefix"),
    ))
    .expect("in-range keyring version");
    assert_eq!(
        column, blob_version,
        "the mirror column matches the blob prefix"
    );
    assert_eq!(column, 1, "the active keyring version rode into the column");

    // Re-sealed updates rewrite both copies together.
    svc.update_vault_secret(
        &actor,
        organization,
        "API_KEY",
        UpdateVaultSecret {
            value: Some(SecretText::new("hunter3")),
            ..Default::default()
        },
    )
    .await
    .expect("update value");
    let row = sqlx::query(
        "SELECT key_version, encrypted_value FROM vault_secrets WHERE name = 'API_KEY'",
    )
    .fetch_one(&pool)
    .await
    .expect("re-read vault row");
    let column: i32 = row.try_get("key_version").expect("key_version");
    let blob: Vec<u8> = row.try_get("encrypted_value").expect("encrypted_value");
    let blob_version = i32::try_from(u32::from_be_bytes(
        blob[..4].try_into().expect("version prefix"),
    ))
    .expect("in-range keyring version");
    assert_eq!(
        column, blob_version,
        "the update kept mirror and blob in lockstep"
    );

    // A column rewritten behind the store's back fails the open path closed.
    sqlx::query("UPDATE vault_secrets SET key_version = 4242 WHERE name = 'API_KEY'")
        .execute(&pool)
        .await
        .expect("tamper with the mirror");
    let error = svc
        .vault_secret_value(&actor, organization, "API_KEY")
        .await
        .expect_err("a disagreeing mirror must refuse decryption");
    assert!(
        matches!(error, SecretsError::Crypto(_)),
        "expected a crypto refusal, got {error:?}"
    );

    // Workspace build secrets mirror through the ldv1 text encoding.
    svc.put_workspace_secret(
        &actor,
        workspace,
        build,
        PutWorkspaceSecret {
            name: "GITHUB_TOKEN".to_owned(),
            value: SecretText::new("gh-s3cret"),
            env_name: "GITHUB_TOKEN".to_owned(),
            file_path: String::new(),
            ephemeral: false,
            source: WorkspaceSecretSource::Request,
        },
    )
    .await
    .expect("put workspace secret");
    let row =
        sqlx::query("SELECT key_version, value FROM workspace_secrets WHERE name = 'GITHUB_TOKEN'")
            .fetch_one(&pool)
            .await
            .expect("read workspace row");
    let column: i32 = row.try_get("key_version").expect("key_version");
    let stored: String = row.try_get("value").expect("value");
    assert_eq!(
        stored.split('.').nth(1).and_then(|v| v.parse::<i32>().ok()),
        Some(column),
        "the ldv1 text version segment mirrors the column"
    );

    let error = {
        sqlx::query("UPDATE workspace_secrets SET key_version = key_version + 1 WHERE name = 'GITHUB_TOKEN'")
            .execute(&pool)
            .await
            .expect("tamper with the workspace mirror");
        svc.workspace_secret_values(&actor, build)
            .await
            .expect_err("a disagreeing workspace mirror must refuse decryption")
    };
    assert!(
        matches!(error, SecretsError::Crypto(_)),
        "expected a crypto refusal, got {error:?}"
    );
}

#[tokio::test]
async fn migration_backfills_key_version_from_legacy_blobs() {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let db = pg
        .fresh_db("secinv_backfill")
        .await
        .expect("fresh database");
    let pool = db.single_pool().expect("pool");

    // Apply everything before 0013, store legacy rows the old code would
    // have written, then run 0013 and read the versions out of the blobs.
    let all = bundled_migrations().expect("bundled migrations");
    let pre: Vec<_> = all
        .iter()
        .filter(|migration| !migration.version.starts_with("0013"))
        .cloned()
        .collect();
    assert!(
        all.len() > pre.len(),
        "0013 must be present for the backfill to be testable"
    );
    migrate(&pool, &pre, MigrateDirection::Up)
        .await
        .expect("apply pre-0013 migrations");

    // vault blob shape: big-endian u32 version prefix + envelope bytes.
    let mut legacy_blob: Vec<u8> = vec![0x00, 0x00, 0x02, 0x01];
    legacy_blob.resize(128, 0x5a);
    sqlx::query(
        "INSERT INTO vault_secrets (organization_id, owner_id, name, scope, encrypted_value, \
            enabled) VALUES ($1, $2, 'legacy-vault', 'owner', $3, false)",
    )
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .bind(legacy_blob.clone())
    .execute(&pool)
    .await
    .expect("insert legacy vault row");

    // workspace value shape: ldv1.<version>.<base64>.
    sqlx::query(
        "INSERT INTO workspace_secrets (workspace_id, workspace_build_id, name, value, \
            env_name, ephemeral, source) \
         VALUES ($1, $2, 'legacy-ws', 'ldv1.7.4pyT', 'LEGACY', false, 'request'::workspace_secret_source)",
    )
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .execute(&pool)
    .await
    .expect("insert legacy workspace row");

    migrate(&pool, &all, MigrateDirection::Up)
        .await
        .expect("apply 0013 over legacy rows");

    let row = sqlx::query("SELECT key_version FROM vault_secrets WHERE name = 'legacy-vault'")
        .fetch_one(&pool)
        .await
        .expect("read backfilled vault row");
    let column: i32 = row.try_get("key_version").expect("key_version");
    assert_eq!(
        column, 513,
        "the big-endian blob prefix was parsed into the column"
    );

    let row = sqlx::query("SELECT key_version FROM workspace_secrets WHERE name = 'legacy-ws'")
        .fetch_one(&pool)
        .await
        .expect("read backfilled workspace row");
    let column: i32 = row.try_get("key_version").expect("key_version");
    assert_eq!(
        column, 7,
        "the ldv1 text version segment was parsed into the column"
    );
}

// Fixtures mirror tests/secrets.rs; test binaries do not share helpers.

async fn seed_org_user(pool: &PgPool, organization: Uuid, user: Uuid) {
    sqlx::query(
        "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active') \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(user)
    .bind(format!("user-{user}"))
    .bind(format!("user-{user}@example.com"))
    .execute(pool)
    .await
    .expect("seed user");
    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, $2)")
        .bind(organization)
        .bind(format!("org-{organization}"))
        .execute(pool)
        .await
        .expect("seed organization");
}

async fn seed_workspace(pool: &PgPool, workspace: Uuid, organization: Uuid, owner: Uuid) {
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(workspace)
    .bind(organization)
    .bind(owner)
    .bind(Uuid::now_v7())
    .bind(format!("ws-{workspace}"))
    .execute(pool)
    .await
    .expect("seed workspace");
}

async fn seed_build(pool: &PgPool, build: Uuid, workspace: Uuid, initiator: Uuid) {
    sqlx::query(
        "INSERT INTO workspace_builds \
            (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id) \
         VALUES ($1, $2, $3, 1, 'start', $4, $5)",
    )
    .bind(build)
    .bind(workspace)
    .bind(Uuid::now_v7())
    .bind(initiator)
    .bind(Uuid::now_v7())
    .execute(pool)
    .await
    .expect("seed build");
}
