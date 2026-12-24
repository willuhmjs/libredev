//! Web Push payload encryption and VAPID signing (RFC 8291 and RFC 8292).
//!
//! The implementation deliberately keeps the wire format small: one
//! `aes128gcm` record, a fresh P-256 ECDH key and salt per message, and an
//! ES256 JWT for the push service. No key material is included in errors or
//! debug output.

use base64::{Engine as _, engine::general_purpose};
use p256::{
    PublicKey, SecretKey,
    ecdsa::{Signature, SigningKey, signature::Signer},
    elliptic_curve::{Generate as _, sec1::ToSec1Point as _},
};
use serde_json::json;
use sha2::Sha256;
use thiserror::Error;

use aes_gcm::{
    Aes128Gcm,
    aead::{Aead as _, KeyInit as _, Payload, array::Array},
};
use hkdf::Hkdf;

/// Largest plaintext accepted by the single-record Web Push profile. The
/// RFC reserves 86 header octets, one delimiter, and a 16-octet AEAD tag in
/// a 4096-octet body.
pub const MAX_PLAINTEXT_LEN: usize = 3993;
const RECORD_SIZE: u32 = 4096;
const SENDER_KEY_LEN: usize = 65;
const AUTH_SECRET_LEN: usize = 16;
const VAPID_TOKEN_TTL_SECONDS: i64 = 12 * 60 * 60;

/// Cryptographic failures never contain private keys, subscription keys, or
/// endpoint credentials.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid Web Push key material: {0}")]
    InvalidKey(&'static str),
    #[error("operating system entropy is unavailable for Web Push")]
    Random,
    #[error("Web Push payload encryption failed")]
    Encryption,
    #[error("VAPID token signing failed")]
    Signing,
}

/// A VAPID signing identity. The private scalar is zeroized by the underlying
/// key type; [`Debug`](std::fmt::Debug) never exposes it.
#[derive(Clone)]
pub struct VapidKeyPair {
    secret: SecretKey,
    public_key: String,
}

impl std::fmt::Debug for VapidKeyPair {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VapidKeyPair")
            .field("public_key", &self.public_key)
            .field("private_key", &"***")
            .finish_non_exhaustive()
    }
}

impl VapidKeyPair {
    /// Generate a new P-256 identity using the operating system CSPRNG.
    ///
    /// # Errors
    /// Returns [`CryptoError::Random`] when the OS entropy source fails.
    pub fn generate() -> Result<Self, CryptoError> {
        let secret = SecretKey::try_generate().map_err(|_| CryptoError::Random)?;
        Self::from_secret(secret)
    }

    /// Decode an operator-supplied base64url keypair and verify that the two
    /// halves belong to the same P-256 key.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidKey`] for malformed or mismatched keys.
    pub fn from_encoded(private_key: &str, public_key: &str) -> Result<Self, CryptoError> {
        let private = decode_base64(private_key)
            .map_err(|_| CryptoError::InvalidKey("VAPID private key is not base64url"))?;
        if private.len() != 32 {
            return Err(CryptoError::InvalidKey(
                "VAPID private key must contain 32 bytes",
            ));
        }
        let secret = SecretKey::from_slice(&private)
            .map_err(|_| CryptoError::InvalidKey("VAPID private scalar is invalid"))?;
        let pair = Self::from_secret(secret)?;
        let expected = decode_base64(public_key)
            .map_err(|_| CryptoError::InvalidKey("VAPID public key is not base64url"))?;
        let actual = decode_base64(&pair.public_key)
            .map_err(|_| CryptoError::InvalidKey("VAPID public key is malformed"))?;
        PublicKey::from_sec1_bytes(&expected)
            .map_err(|_| CryptoError::InvalidKey("VAPID public point is not on P-256"))?;
        if actual != expected {
            return Err(CryptoError::InvalidKey(
                "VAPID public and private keys do not match",
            ));
        }
        Ok(pair)
    }

    fn from_secret(secret: SecretKey) -> Result<Self, CryptoError> {
        let point = secret.public_key().to_sec1_point(false);
        let public_key = general_purpose::URL_SAFE_NO_PAD.encode(point.as_bytes());
        Ok(Self { secret, public_key })
    }

    /// The public half shared with browsers and included in VAPID requests.
    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.public_key
    }

    /// Encode the private scalar for envelope encryption at rest. Callers must
    /// not log or serialize the returned value.
    #[must_use]
    pub fn private_key_encoded(&self) -> String {
        general_purpose::URL_SAFE_NO_PAD.encode(self.secret.to_bytes().as_slice())
    }

    /// Build the `Authorization` value for one push-service request.
    ///
    /// # Errors
    /// Returns an error if the endpoint is not an absolute HTTPS URL or the
    /// platform cannot sign the JWT.
    pub fn authorization(
        &self,
        endpoint: &url::Url,
        now: chrono::DateTime<chrono::Utc>,
        subject: Option<&str>,
    ) -> Result<String, CryptoError> {
        if endpoint.scheme() != "https" || endpoint.host_str().is_none() {
            return Err(CryptoError::InvalidKey("VAPID endpoint must be HTTPS"));
        }
        let audience = endpoint.origin().ascii_serialization();
        let header = general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({ "typ": "JWT", "alg": "ES256" }))
                .map_err(|_| CryptoError::Signing)?,
        );
        let mut claims = json!({
            "aud": audience,
            "exp": now.timestamp() + VAPID_TOKEN_TTL_SECONDS,
        });
        if let Some(subject) = subject {
            claims["sub"] = json!(subject);
        }
        let claims = general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&claims).map_err(|_| CryptoError::Signing)?);
        let signing_input = format!("{header}.{claims}");
        let signing_key = SigningKey::from(&self.secret);
        let signature: Signature = signing_key.sign(signing_input.as_bytes());
        let signature = general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes().as_slice());
        Ok(format!(
            "vapid t={signing_input}.{signature}, k={}",
            self.public_key
        ))
    }
}

/// Validate and decode the browser-provided subscription keys.
///
/// # Errors
/// Returns [`CryptoError::InvalidKey`] when the authentication secret is not
/// 16 bytes or the P-256 public point is malformed.
pub fn decode_subscription_keys(
    auth_key: &str,
    p256dh_key: &str,
) -> Result<(Vec<u8>, PublicKey, Vec<u8>), CryptoError> {
    let auth = decode_base64(auth_key)
        .map_err(|_| CryptoError::InvalidKey("subscription auth key is not base64"))?;
    if auth.len() != AUTH_SECRET_LEN {
        return Err(CryptoError::InvalidKey(
            "subscription auth key must contain 16 bytes",
        ));
    }
    let point = decode_base64(p256dh_key)
        .map_err(|_| CryptoError::InvalidKey("subscription p256dh key is not base64"))?;
    if point.len() != SENDER_KEY_LEN || point.first() != Some(&4) {
        return Err(CryptoError::InvalidKey(
            "subscription p256dh key must be an uncompressed P-256 point",
        ));
    }
    let public = PublicKey::from_sec1_bytes(&point)
        .map_err(|_| CryptoError::InvalidKey("subscription p256dh point is not on P-256"))?;
    Ok((auth, public, point))
}

/// Encrypt a JSON payload for one browser subscription.
///
/// # Errors
/// Returns an error for invalid subscription keys, an oversized payload, or
/// an operating-system/cryptographic failure.
pub fn encrypt_payload(
    payload: &[u8],
    auth_key: &str,
    p256dh_key: &str,
) -> Result<Vec<u8>, CryptoError> {
    if payload.len() > MAX_PLAINTEXT_LEN {
        return Err(CryptoError::InvalidKey("Web Push payload is too large"));
    }
    let (auth, receiver, receiver_point) = decode_subscription_keys(auth_key, p256dh_key)?;
    let sender = SecretKey::try_generate().map_err(|_| CryptoError::Random)?;
    let salt = libredev_crypto::rng::random::<16>().map_err(|_| CryptoError::Random)?;
    encrypt_payload_with_sender(payload, &auth, &receiver, &receiver_point, &sender, salt)
}

/// Deterministic form used by the RFC vector test and by callers that need to
/// supply their own ephemeral key for a protocol test.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_payload_with_sender(
    payload: &[u8],
    auth: &[u8],
    receiver: &PublicKey,
    receiver_point: &[u8],
    sender: &SecretKey,
    salt: [u8; 16],
) -> Result<Vec<u8>, CryptoError> {
    if payload.len() > MAX_PLAINTEXT_LEN || auth.len() != AUTH_SECRET_LEN {
        return Err(CryptoError::InvalidKey("invalid Web Push encryption input"));
    }
    let sender_point = sender.public_key().to_sec1_point(false);
    let sender_point = sender_point.as_bytes();
    let shared = sender.diffie_hellman(receiver);

    let mut key_info = b"WebPush: info\0".to_vec();
    key_info.extend_from_slice(receiver_point);
    key_info.extend_from_slice(sender_point);
    let hkdf = Hkdf::<Sha256>::new(Some(auth), shared.raw_secret_bytes());
    let mut ikm = [0_u8; 32];
    hkdf.expand(&key_info, &mut ikm)
        .map_err(|_| CryptoError::Encryption)?;
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut cek = [0_u8; 16];
    // `Hkdf::expand` appends the RFC 5869 block counter itself.
    hkdf.expand(b"Content-Encoding: aes128gcm\0", &mut cek)
        .map_err(|_| CryptoError::Encryption)?;
    let mut nonce = [0_u8; 12];
    hkdf.expand(b"Content-Encoding: nonce\0", &mut nonce)
        .map_err(|_| CryptoError::Encryption)?;

    let mut plaintext = payload.to_vec();
    // aes128gcm's final-record padding delimiter (RFC 8188 §2).
    plaintext.push(2);
    let cipher = Aes128Gcm::new(&Array(cek));
    let ciphertext = cipher
        .encrypt(
            &Array(nonce),
            Payload {
                msg: &plaintext,
                aad: &[],
            },
        )
        .map_err(|_| CryptoError::Encryption)?;

    let mut body = Vec::with_capacity(16 + 4 + 1 + SENDER_KEY_LEN + ciphertext.len());
    body.extend_from_slice(&salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(SENDER_KEY_LEN as u8);
    body.extend_from_slice(sender_point);
    body.extend_from_slice(&ciphertext);
    Ok(body)
}

/// Decode either browser-style base64url or the padded base64 spelling emitted
/// by a few Push API implementations.
pub fn decode_base64(value: &str) -> Result<Vec<u8>, base64::DecodeError> {
    for engine in [
        &general_purpose::URL_SAFE_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::STANDARD,
    ] {
        if let Ok(decoded) = engine.decode(value) {
            return Ok(decoded);
        }
    }
    // Return the URL-safe error as a stable, non-sensitive failure shape.
    general_purpose::URL_SAFE_NO_PAD.decode(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(value: &str) -> Vec<u8> {
        general_purpose::URL_SAFE_NO_PAD
            .decode(value)
            .expect("base64url")
    }

    #[test]
    fn rfc8291_vector_matches_byte_for_byte() {
        let receiver_private =
            SecretKey::from_slice(&b64("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"))
                .expect("receiver private key");
        let receiver_point = receiver_private
            .public_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let receiver = receiver_private.public_key();
        let sender = SecretKey::from_slice(&b64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
            .expect("sender private key");
        let salt = b64("DGv6ra1nlYgDCS1FRnbzlw");
        let salt: [u8; 16] = salt.try_into().expect("16-byte salt");
        let body = encrypt_payload_with_sender(
            b"When I grow up, I want to be a watermelon",
            &b64("BTBZMqHH6r4Tts7J_aSIgg"),
            &receiver,
            &receiver_point,
            &sender,
            salt,
        )
        .expect("encrypt RFC vector");
        let expected = b64(concat!(
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml",
            "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT",
            "pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        ));
        assert_eq!(body, expected);
    }

    #[test]
    fn vapid_token_has_origin_expiry_and_raw_es256_signature() {
        let pair = VapidKeyPair::generate().expect("generate VAPID identity");
        let endpoint = url::Url::parse("https://push.example.net/subscription/abc").expect("URL");
        let now = chrono::Utc::now();
        let authorization = pair
            .authorization(&endpoint, now, Some("mailto:push@example.com"))
            .expect("authorization");
        assert!(authorization.starts_with("vapid t="));
        assert!(authorization.contains(", k="));
        let token = authorization
            .split("vapid t=")
            .nth(1)
            .and_then(|value| value.split(", k=").next())
            .expect("token");
        let segments: Vec<_> = token.split('.').collect();
        assert_eq!(segments.len(), 3);
        let claims: serde_json::Value = serde_json::from_slice(
            &general_purpose::URL_SAFE_NO_PAD
                .decode(segments[1])
                .expect("claims"),
        )
        .expect("JSON claims");
        assert_eq!(claims["aud"], "https://push.example.net");
        assert_eq!(claims["sub"], "mailto:push@example.com");
        assert!(
            claims["exp"]
                .as_i64()
                .is_some_and(|exp| exp > now.timestamp())
        );
        assert_eq!(
            general_purpose::URL_SAFE_NO_PAD
                .decode(segments[2])
                .expect("signature")
                .len(),
            64
        );
        assert!(!format!("{pair:?}").contains(&pair.private_key_encoded()));
    }

    #[test]
    fn malformed_subscription_keys_are_rejected_without_reflection() {
        let error = decode_subscription_keys("not-a-key", "also-not-a-key").unwrap_err();
        assert!(!error.to_string().contains("not-a-key"));
        assert!(decode_subscription_keys("AA==", "AA==").is_err());
    }
}
