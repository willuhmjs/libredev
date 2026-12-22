//! WebAuthn ceremonies: passkey registration and usernameless discoverable
//! login.
//!
//! The library surface is isolated here on purpose. [`WebauthnBackend`] is
//! the seam the rest of the module talks through, [`WebauthnRs`] is the
//! production adapter over `webauthn-rs` 0.6 (discoverable/conditional-ui
//! flows), and the tests drive a deterministic mock through the same trait,
//! so no browser or live FIDO server is involved.
//!
//! Ceremonies follow the library's two-step contract: `begin` produces the
//! `PublicKeyCredentialCreationOptions`/`...RequestOptions` JSON for the user
//! agent plus the server-side state, and `finish` consumes exactly one
//! submission for that state. The state is single-use and short lived, kept
//! in [`CeremonyStore`]; reusing or guessing an id yields `410 Gone` (built
//! by [`super::stepup::gone_response`], since `libredev-common` has no 410
//! error code yet).
//!
//! # Credential storage
//!
//! The serialized library credential (the `Passkey` struct as JSON, which
//! embeds the COSE key) is stored by the handlers in
//! `user_passkeys.public_key` (see the flag in [`crate::mfa::store`]), and
//! [`RegisteredCredential::metadata`] carries the display fields projected
//! into `transports`.
//!
//! # User handles
//!
//! The credential's user handle is the account's user id. During usernameless
//! login the browser surfaces the stored credential, the library extracts the
//! handle from the assertion, and the account is looked up by that id before
//! the signature is verified.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::mfa::MfaSettings;

/// The credential id (raw `rId` bytes), unique deployment-wide.
pub type CredentialId = Vec<u8>;

/// A newly registered credential, ready to persist.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisteredCredential {
    /// The credential id, also the storage lookup key.
    pub credential_id: CredentialId,
    /// The serialized library credential including key material. This is
    /// what [`StoredCredential::credential`] must echo back unchanged.
    pub credential: Value,
    /// Display metadata for the user-facing passkey list.
    pub metadata: Value,
    /// The authenticator's signature counter at registration time.
    pub counter: u32,
}

/// A stored credential in the shape the backend needs to verify an assertion.
#[derive(Debug, Clone)]
pub struct StoredCredential {
    /// The account this credential belongs to.
    pub user_id: Uuid,
    /// The credential id.
    pub credential_id: CredentialId,
    /// The serialized library credential, as persisted at registration.
    pub credential: Value,
    /// The last seen signature counter, for the clone-detection check.
    pub counter: u32,
}

/// The outcome of a verified assertion.
#[derive(Debug, Clone)]
pub struct AuthenticatedAssertion {
    /// The credential that was used.
    pub credential_id: CredentialId,
    /// The fresh signature counter to persist for the credential.
    pub counter: u32,
}

/// Why a WebAuthn ceremony failed.
#[derive(Debug, Clone)]
pub enum WebauthnFailure {
    /// The user agent's response did not satisfy the challenge. The message
    /// is safe to return to the client.
    Invalid(String),
    /// The ceremony state is unknown, expired, or already consumed.
    CeremonyGone,
    /// The challenge was bound to a different session or operation.
    Forbidden(String),
    /// The relying party could not be configured or state did not
    /// round-trip.
    Configuration(String),
}

impl WebauthnFailure {
    /// Converts into the public error for all cases except an expired
    /// ceremony. Handlers intercept [`Self::CeremonyGone`] and answer 410
    /// with [`super::stepup::gone_response`]; this fallback keeps the
    /// conversion total for callers that collapse everything to `Error`.
    #[must_use]
    pub fn into_error(self) -> libredev_common::Error {
        match self {
            Self::Invalid(message) => libredev_common::Error::validation(message),
            Self::CeremonyGone => libredev_common::Error::validation(
                "this verification step has expired; begin again",
            ),
            Self::Forbidden(message) => libredev_common::Error::forbidden(message),
            Self::Configuration(message) => {
                libredev_common::Error::internal(format!("webauthn configuration: {message}"))
            }
        }
    }
}

/// What a ceremony state represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyKind {
    /// A passkey registration challenge for a known account.
    Register,
    /// A usernameless login challenge.
    Login,
}

/// How long an unclosed ceremony stays valid. Matches the pending-MFA
/// window so a challenge can never outlive the session that minted it.
pub const CEREMONY_TTL_SECS: i64 = 300;

/// Server-side state for in-flight ceremonies.
///
/// Mirrors the library's requirement that the registration/authentication
/// state stays server side and is paired one-to-one with the challenge sent
/// to the user agent. Entries are removed on first consumption so a captured
/// challenge cannot be replayed, and expire after the configured TTL.
#[derive(Clone)]
pub struct CeremonyStore {
    inner: Arc<Mutex<HashMap<String, StoredCeremony>>>,
    ttl: Duration,
}

#[derive(Debug)]
struct StoredCeremony {
    kind: CeremonyKind,
    /// The account the ceremony is bound to, for registrations.
    user_id: Option<Uuid>,
    /// Whether the challenge was issued off a pending-MFA session with a
    /// freshly verified first factor. Login challenges are never bound.
    bound_to_pending: bool,
    state: Value,
    expires_at: DateTime<Utc>,
}

impl Default for CeremonyStore {
    fn default() -> Self {
        Self::new(Duration::seconds(CEREMONY_TTL_SECS))
    }
}

impl CeremonyStore {
    /// Creates a store whose ceremonies live for `ttl`.
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            ttl,
        }
    }

    /// Records a new ceremony state and returns its opaque id.
    ///
    /// # Errors
    ///
    /// Returns [`Error::internal`] when the store lock is poisoned.
    ///
    /// [`Error::internal`]: libredev_common::Error::internal
    // Async to match the durable (sqlx) ceremony store; the in-memory map
    // needs no await points.
    #[allow(clippy::unused_async_trait_impl, clippy::unused_async)]
    pub async fn put(
        &self,
        kind: CeremonyKind,
        user_id: Option<Uuid>,
        bound_to_pending: bool,
        state: Value,
        now: DateTime<Utc>,
    ) -> Result<String, libredev_common::Error> {
        let id = Uuid::now_v7().to_string();
        let ceremony = StoredCeremony {
            kind,
            user_id,
            bound_to_pending,
            state,
            expires_at: now + self.ttl,
        };
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| libredev_common::Error::internal("ceremony store poisoned"))?;
        inner.insert(id.clone(), ceremony);
        Ok(id)
    }

    /// Consumes the state for `id`, enforcing kind, account binding, the
    /// pending-session binding, and expiry. The entry is removed even when
    /// validation fails: a ceremony gets exactly one submission.
    ///
    /// # Errors
    ///
    /// Returns [`WebauthnFailure::CeremonyGone`] for unknown, expired, or
    /// consumed ids, and `Forbidden` for binding violations.
    // Async to match the durable (sqlx) ceremony store; the in-memory map
    // needs no await points.
    #[allow(clippy::unused_async_trait_impl, clippy::unused_async)]
    pub async fn take(
        &self,
        id: &str,
        expect_kind: CeremonyKind,
        user_id: Option<Uuid>,
        pending_fresh: bool,
        now: DateTime<Utc>,
    ) -> Result<Value, WebauthnFailure> {
        let ceremony = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|e| WebauthnFailure::Configuration(e.to_string()))?;
            // Sweep expired entries opportunistically so abandoned
            // ceremonies do not accumulate between cleanups.
            inner.retain(|_, ceremony| ceremony.expires_at > now);
            let Some(ceremony) = inner.remove(id) else {
                return Err(WebauthnFailure::CeremonyGone);
            };
            ceremony
        };
        if ceremony.kind != expect_kind {
            return Err(WebauthnFailure::Forbidden(
                "this challenge is for a different operation".to_string(),
            ));
        }
        if let Some(expected) = user_id
            && let Some(bound) = ceremony.user_id
            && bound != expected
        {
            return Err(WebauthnFailure::Forbidden(
                "this challenge belongs to a different account".to_string(),
            ));
        }
        if ceremony.bound_to_pending && !pending_fresh {
            return Err(WebauthnFailure::Forbidden(
                "a freshly verified first factor is required for this challenge".to_string(),
            ));
        }
        Ok(ceremony.state)
    }
}

/// A successful ceremony start, ready for the ceremony store.
#[derive(Debug, Clone)]
pub struct BegunCeremony {
    /// The `PublicKeyCredentialCreationOptions` or
    /// `...RequestOptions` JSON for the browser.
    pub challenge: Value,
    /// The server-side state paired to the challenge, for persistence in
    /// [`CeremonyStore`].
    pub state: Value,
}

/// The WebAuthn verifier behind the ceremonies.
#[async_trait]
pub trait WebauthnBackend: Send + Sync + 'static {
    /// Begins a passkey registration for `user_id`, excluding the account's
    /// already-registered credentials.
    async fn begin_registration(
        &self,
        user_id: Uuid,
        user_name: &str,
        display_name: &str,
        existing: &[StoredCredential],
    ) -> Result<BegunCeremony, WebauthnFailure>;

    /// Completes a registration.
    async fn finish_registration(
        &self,
        state: Value,
        input: Value,
    ) -> Result<RegisteredCredential, WebauthnFailure>;

    /// Begins a usernameless login challenge (discoverable credentials,
    /// empty `allowCredentials`).
    async fn begin_login(&self) -> Result<BegunCeremony, WebauthnFailure>;

    /// Extracts `(user_id, credential_id)` from an authentication response
    /// so the account can be looked up before verification. Returns `None`
    /// when the response carries no discoverable credential reference.
    async fn identify_login(
        &self,
        input: &Value,
    ) -> Result<Option<(Uuid, CredentialId)>, WebauthnFailure>;

    /// Verifies the assertion against the account's stored credential.
    /// Counter regression (possible cloned credential) is rejected by the
    /// caller after this returns.
    async fn finish_login(
        &self,
        state: Value,
        input: Value,
        credential: &StoredCredential,
    ) -> Result<AuthenticatedAssertion, WebauthnFailure>;
}

/// The production backend over `webauthn-rs` 0.6 discoverable/passkey flows.
///
/// The whole library surface stays in this `impl` and [`build_webauthn`]:
/// registration enrolls passkeys keyed by the account's user id, login uses
/// the conditional-ui discoverable API, and both persist the library state
/// struct as JSON. `Passkey`, `PasskeyRegistration` and
/// `DiscoverableAuthentication` are serde types designed to be stored by the
/// calling application.
///
/// HANDOFF(verify against the pinned `webauthn-rs` minor):
/// - `WebauthnBuilder::new(rp_id, rp_origin)` returning `Option`;
/// - `Passkey::get_counter` versus a trait accessor with another name;
/// - `&Passkey` satisfying `CredentialRef` for
///   `finish_discoverable_authentication_v2`;
/// - the `conditional-ui` feature name for the discoverable methods.
pub struct WebauthnRs {
    rp_id: String,
    rp_origin: url::Url,
}

impl WebauthnRs {
    /// Builds the backend from the relying-party settings.
    ///
    /// # Errors
    ///
    /// Returns [`Error::validation`] when the origin is not a valid URL or
    /// the library rejects the configuration, so misconfiguration fails at
    /// startup rather than at the first ceremony.
    ///
    /// [`Error::validation`]: libredev_common::Error::validation
    pub fn new(settings: &MfaSettings) -> Result<Self, libredev_common::Error> {
        let rp_origin = url::Url::parse(&settings.rp_origin).map_err(|e| {
            libredev_common::Error::validation(format!("invalid passkey rp_origin: {e}"))
        })?;
        if settings.rp_id.is_empty() {
            return Err(libredev_common::Error::validation(
                "passkey rp_id is required",
            ));
        }
        let rp_id = settings.rp_id.clone();
        build_webauthn(&rp_id, &rp_origin)
            .map_err(|e| libredev_common::Error::internal(format!("webauthn builder: {e:?}")))?;
        Ok(Self { rp_id, rp_origin })
    }
}

/// Single construction point for the library instance, so the pinned-API
/// details live in exactly one function.
fn build_webauthn(
    rp_id: &str,
    rp_origin: &url::Url,
) -> Result<webauthn_rs::Webauthn, WebauthnFailure> {
    use webauthn_rs::WebauthnBuilder;
    let builder = WebauthnBuilder::new(rp_id, rp_origin).map_err(|e| {
        WebauthnFailure::Configuration(format!("relying party id or origin rejected: {e}"))
    })?;
    builder
        .build()
        .map_err(|e| WebauthnFailure::Configuration(e.to_string()))
}

#[async_trait]
impl WebauthnBackend for WebauthnRs {
    async fn begin_registration(
        &self,
        user_id: Uuid,
        user_name: &str,
        display_name: &str,
        existing: &[StoredCredential],
    ) -> Result<BegunCeremony, WebauthnFailure> {
        let webauthn = build_webauthn(&self.rp_id, &self.rp_origin)?;
        let exclude: Vec<webauthn_rs::prelude::CredentialID> =
            existing.iter().map(|c| c.credential_id.clone()).collect();
        let (ccr, state) = webauthn
            .start_passkey_registration(user_id, user_name, display_name, Some(exclude))
            .map_err(|e| WebauthnFailure::Invalid(e.to_string()))?;
        // webauthn-rs 0.6.3's passkey helper hard-codes resident keys to
        // false/discouraged. Usernameless login and the persisted
        // `discoverable` flag require the authenticator to create a resident
        // credential, so make both standard selection fields explicit.
        let mut challenge = to_state(&ccr.public_key)?;
        let selection = challenge
            .get_mut("authenticatorSelection")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| {
                WebauthnFailure::Configuration(
                    "passkey registration omitted authenticator selection".to_string(),
                )
            })?;
        selection.insert("residentKey".to_string(), json!("required"));
        selection.insert("requireResidentKey".to_string(), json!(true));
        // Ask the client to report what it actually created
        // (`credProps.rk`). The finish-time residency policy below reads it
        // back from the submission, so a client that does not affirm a
        // resident credential can never have one stored as a passkey.
        let extensions = challenge
            .as_object_mut()
            .map(|options| match options.entry("extensions") {
                serde_json::map::Entry::Occupied(entry) => entry.into_mut(),
                serde_json::map::Entry::Vacant(entry) => entry.insert(json!({})),
            })
            .and_then(Value::as_object_mut)
            .ok_or_else(|| {
                WebauthnFailure::Configuration(
                    "passkey registration options carried non-object extensions".to_string(),
                )
            })?;
        extensions.insert("credProps".to_string(), json!(true));
        Ok(BegunCeremony {
            // The library wrapper nests the options under `publicKey`;
            // the API contract (and both first-party clients) is the
            // flat WebAuthn options object itself.
            challenge,
            state: to_state(&state)?,
        })
    }

    async fn finish_registration(
        &self,
        state: Value,
        input: Value,
    ) -> Result<RegisteredCredential, WebauthnFailure> {
        let webauthn = build_webauthn(&self.rp_id, &self.rp_origin)?;
        let state: webauthn_rs::prelude::PasskeyRegistration =
            serde_json::from_value(state).map_err(|e| WebauthnFailure::Invalid(e.to_string()))?;
        let metadata = registration_metadata(&input);
        let reg: webauthn_rs::prelude::RegisterPublicKeyCredential =
            serde_json::from_value(input).map_err(|e| WebauthnFailure::Invalid(e.to_string()))?;
        // Finish-time residency policy. The handlers store every accepted
        // registration with `discoverable: true`, which claims the browser
        // can discover the credential without an allow list; that claim is
        // only honest when the client affirms it. `begin_registration`
        // demanded `residentKey: "required"` and requested the `credProps`
        // extension, so a conforming client answers with `rk: true` — and a
        // client that reports `rk: false`, or reports nothing at all, is
        // refused here instead of being persisted as a usernameless passkey.
        // (The hint is unsigned, so this is a policy floor, not cryptographic
        // proof: it stops non-conforming clients from buying a silent
        // downgrade, and the assertion ceremony remains the live check that
        // a login-time discovery actually works.)
        let resident = reg
            .extensions
            .cred_props
            .as_ref()
            .and_then(|props| props.rk)
            == Some(true);
        if !resident {
            return Err(WebauthnFailure::Invalid(
                "passkey registration did not confirm a resident credential".to_string(),
            ));
        }
        let passkey = webauthn
            .finish_passkey_registration(&reg, &state)
            .map_err(|e| WebauthnFailure::Invalid(e.to_string()))?;
        Ok(RegisteredCredential {
            credential_id: passkey.cred_id().clone(),
            credential: to_state(&passkey)?,
            metadata,
            // `webauthn-rs` 0.6.3 does not surface the registration-time
            // counter on `Passkey`; assertions carry the live counter and
            // the monotonicity check applies from the first login.
            counter: 0,
        })
    }

    async fn begin_login(&self) -> Result<BegunCeremony, WebauthnFailure> {
        let webauthn = build_webauthn(&self.rp_id, &self.rp_origin)?;
        let (rcr, state) = webauthn
            .start_discoverable_authentication()
            .map_err(|e| WebauthnFailure::Invalid(e.to_string()))?;
        Ok(BegunCeremony {
            // Same flat contract as registration (see
            // `begin_registration`).
            challenge: to_state(&rcr.public_key)?,
            state: to_state(&state)?,
        })
    }

    async fn identify_login(
        &self,
        input: &Value,
    ) -> Result<Option<(Uuid, CredentialId)>, WebauthnFailure> {
        let webauthn = build_webauthn(&self.rp_id, &self.rp_origin)?;
        let Ok(cred) =
            serde_json::from_value::<webauthn_rs::prelude::PublicKeyCredential>(input.clone())
        else {
            // Not a parseable credential; let finish_login report it.
            return Ok(None);
        };
        let Ok((user_id, cred_id)) = webauthn.identify_discoverable_authentication(&cred) else {
            return Ok(None);
        };
        Ok(Some((user_id, cred_id.to_vec())))
    }

    async fn finish_login(
        &self,
        state: Value,
        input: Value,
        credential: &StoredCredential,
    ) -> Result<AuthenticatedAssertion, WebauthnFailure> {
        let webauthn = build_webauthn(&self.rp_id, &self.rp_origin)?;
        let state: webauthn_rs::prelude::DiscoverableAuthentication =
            serde_json::from_value(state).map_err(|e| WebauthnFailure::Invalid(e.to_string()))?;
        let cred: webauthn_rs::prelude::PublicKeyCredential =
            serde_json::from_value(input).map_err(|e| WebauthnFailure::Invalid(e.to_string()))?;
        let passkey: webauthn_rs::prelude::Passkey =
            serde_json::from_value(credential.credential.clone())
                .map_err(|e| WebauthnFailure::Configuration(e.to_string()))?;
        let result = webauthn
            .finish_discoverable_authentication_v2(&cred, state, &passkey)
            .map_err(|e| WebauthnFailure::Invalid(e.to_string()))?;
        // Defense in depth: discoverable login is only ever a full second
        // factor when the authenticator verified the user.
        if !result.user_verified() {
            return Err(WebauthnFailure::Invalid(
                "passkey assertion did not verify the user".to_string(),
            ));
        }
        Ok(AuthenticatedAssertion {
            credential_id: credential.credential_id.clone(),
            counter: result.counter(),
        })
    }
}

fn to_state<T: Serialize>(value: &T) -> Result<Value, WebauthnFailure> {
    serde_json::to_value(value).map_err(|e| WebauthnFailure::Configuration(e.to_string()))
}

/// Extracts display metadata from a registration response for the passkey
/// list: the credential transports the authenticator reported, when present.
fn registration_metadata(reg: &Value) -> Value {
    let transports = reg
        .get("response")
        .and_then(|r| r.get("transports"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    json!({ "transports": transports })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-19T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[tokio::test]
    async fn begin_ceremonies_issue_flat_webauthn_options() {
        let backend = WebauthnRs::new(&MfaSettings::default()).expect("rp settings");
        let user = Uuid::now_v7();
        // Both first-party clients (site/src/lib/webauthn/adapter.ts and
        // the e2e fixture) read the options flat. The library wrapper
        // nests them under `publicKey`; that nesting must not leak into
        // the wire shape, or every ceremony signs an empty challenge and
        // finish answers MismatchedChallenge.
        let begun = backend
            .begin_registration(user, "owner", "owner", &[])
            .await
            .expect("registration options");
        assert!(begun.challenge["challenge"].is_string());
        assert!(begun.challenge["rp"]["id"].is_string());
        assert!(begun.challenge["user"]["id"].is_string());
        assert!(begun.challenge.get("publicKey").is_none());
        assert_eq!(
            begun.challenge["authenticatorSelection"]["residentKey"],
            json!("required"),
            "usernameless login requires a resident credential"
        );
        assert_eq!(
            begun.challenge["authenticatorSelection"]["requireResidentKey"],
            json!(true)
        );
        assert_eq!(
            begun.challenge["authenticatorSelection"]["userVerification"],
            json!("required")
        );
        assert_eq!(
            begun.challenge["extensions"]["credProps"],
            json!(true),
            "the client must be asked to report credential properties (rk)"
        );
        let login = backend.begin_login().await.expect("login options");
        assert!(login.challenge["challenge"].is_string());
        assert!(login.challenge.get("publicKey").is_none());
        assert_eq!(login.challenge["rpId"], json!(backend.rp_id.as_str()));
        assert_eq!(login.challenge["allowCredentials"], json!([]));
        assert_eq!(login.challenge["userVerification"], json!("required"));
    }

    #[tokio::test]
    async fn finish_registration_requires_a_client_confirmed_resident_credential() {
        let backend = WebauthnRs::new(&MfaSettings::default()).expect("rp settings");
        let begun = backend
            .begin_registration(Uuid::now_v7(), "owner", "owner", &[])
            .await
            .expect("registration options");
        // A parseable-but-forged registration submission; the residency
        // policy runs before the library verification, so the client hint
        // decides which rejection comes back.
        let forged = |cred_props: Option<Value>| {
            json!({
                "id": "cred",
                "rawId": "cred",
                "type": "public-key",
                "response": { "clientDataJSON": "e30", "attestationObject": "" },
                "clientExtensionResults": match cred_props {
                    Some(props) => json!({ "credProps": props }),
                    None => json!({}),
                },
            })
        };
        // An explicit non-resident report is refused as a non-resident
        // credential, not as a bad attestation.
        let err = backend
            .finish_registration(begun.state.clone(), forged(Some(json!({ "rk": false }))))
            .await
            .expect_err("rk:false must not register");
        assert!(
            matches!(&err, WebauthnFailure::Invalid(message) if message.contains("resident")),
            "{err:?}"
        );
        // Silence about residency fails closed the same way: the server
        // stores `discoverable: true`, so it never accepts an unconfirmed
        // credential.
        let err = backend
            .finish_registration(begun.state.clone(), forged(None))
            .await
            .expect_err("a credential without credProps must not register");
        assert!(
            matches!(&err, WebauthnFailure::Invalid(message) if message.contains("resident")),
            "{err:?}"
        );
        // With residency confirmed the policy passes and the library's own
        // verification rejects the forged credential — a different failure.
        let err = backend
            .finish_registration(begun.state.clone(), forged(Some(json!({ "rk": true }))))
            .await
            .expect_err("a forged attestation must not register");
        assert!(
            matches!(&err, WebauthnFailure::Invalid(message) if !message.contains("resident")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn ceremony_states_are_single_use_and_expire() {
        let store = CeremonyStore::new(Duration::minutes(5));
        let id = store
            .put(CeremonyKind::Login, None, false, json!({"state": 1}), now())
            .await
            .unwrap();

        let state = store
            .take(&id, CeremonyKind::Login, None, false, now())
            .await
            .unwrap();
        assert_eq!(state, json!({"state": 1}));

        // Reuse of the same ceremony is rejected like an unknown id.
        assert!(matches!(
            store
                .take(&id, CeremonyKind::Login, None, false, now())
                .await,
            Err(WebauthnFailure::CeremonyGone)
        ));

        // A ceremony older than its TTL is gone.
        let id2 = store
            .put(CeremonyKind::Login, None, false, json!({}), now())
            .await
            .unwrap();
        assert!(matches!(
            store
                .take(
                    &id2,
                    CeremonyKind::Login,
                    None,
                    false,
                    now() + Duration::minutes(6)
                )
                .await,
            Err(WebauthnFailure::CeremonyGone)
        ));
    }

    #[tokio::test]
    async fn ceremony_bindings_are_enforced() {
        let store = CeremonyStore::new(Duration::minutes(5));
        let owner = Uuid::now_v7();
        let other = Uuid::now_v7();

        let id = store
            .put(CeremonyKind::Register, Some(owner), true, json!({}), now())
            .await
            .unwrap();
        // A login finish must not consume a registration challenge.
        assert!(matches!(
            store
                .take(&id, CeremonyKind::Login, Some(owner), true, now())
                .await,
            Err(WebauthnFailure::Forbidden(_))
        ));

        let id = store
            .put(CeremonyKind::Register, Some(owner), true, json!({}), now())
            .await
            .unwrap();
        // A different account cannot consume it.
        assert!(matches!(
            store
                .take(&id, CeremonyKind::Register, Some(other), true, now())
                .await,
            Err(WebauthnFailure::Forbidden(_))
        ));

        let id = store
            .put(CeremonyKind::Register, Some(owner), true, json!({}), now())
            .await
            .unwrap();
        // A stale session cannot consume a pending-bound challenge.
        assert!(matches!(
            store
                .take(&id, CeremonyKind::Register, Some(owner), false, now())
                .await,
            Err(WebauthnFailure::Forbidden(_))
        ));

        // Login challenges are never pending-bound and carry no account.
        let id = store
            .put(CeremonyKind::Login, None, false, json!({}), now())
            .await
            .unwrap();
        assert!(
            store
                .take(&id, CeremonyKind::Login, Some(owner), false, now())
                .await
                .is_ok()
        );
    }
}
