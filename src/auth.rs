use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::HeaderValue;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use rustls_pki_types::{PrivatePkcs8KeyDer, pem::PemObject};
use serde_json::json;
use thiserror::Error;

const REFRESH_SECONDS: u64 = 50 * 60;

/// A failure parsing provider credentials or generating an APNs authorization header.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AuthError {
    /// Apple assigns ten alphanumeric characters to each team and key identifier.
    #[error("team ID and key ID must each contain 10 ASCII letters or digits")]
    InvalidIdentifier,
    /// The supplied bytes did not contain a PKCS#8 PEM block.
    #[error("expected a PEM-encoded PRIVATE KEY block")]
    InvalidPem,
    /// The DER bytes did not describe a usable P-256 key pair.
    #[error("invalid APNs P-256 PKCS#8 signing key")]
    InvalidKey,
    /// The clock predates the Unix epoch or the cached token.
    #[error("system clock is behind the provider token timestamp or Unix epoch")]
    Clock,
    /// ES256 signing or header encoding failed.
    #[error("could not sign the APNs provider token")]
    Signing,
}

/// A provider signing key and its shared ES256 token cache.
///
/// Create one per credential and clone it across tasks. The first request
/// signs a JWT and subsequent requests reuse it for 50 minutes, within
/// [Apple's 20–60 minute refresh window](https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns).
#[derive(Clone)]
pub struct TokenAuth(Arc<Mutex<Signer>>);

struct Signer {
    team_id: String,
    encoded_header: String,
    key: EcdsaKeyPair,
    token: Option<CachedToken>,
}

struct CachedToken {
    issued_at: u64,
    authorization: HeaderValue,
}

impl fmt::Debug for TokenAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenAuth").finish_non_exhaustive()
    }
}

impl TokenAuth {
    /// Load the PEM-encoded, unencrypted `.p8` key from Apple.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed PEM, invalid IDs, or a key unsuitable for ES256.
    pub fn new(team_id: &str, key_id: &str, p8_pem: &[u8]) -> Result<Self, AuthError> {
        let key = PrivatePkcs8KeyDer::from_pem_slice(p8_pem).map_err(|_| AuthError::InvalidPem)?;
        Self::from_der(team_id, key_id, key.secret_pkcs8_der())
    }

    /// Load an unencrypted P-256 key in binary PKCS#8 format.
    ///
    /// # Errors
    ///
    /// Returns an error if either ID is invalid or the key cannot be loaded.
    pub fn from_der(team_id: &str, key_id: &str, der: &[u8]) -> Result<Self, AuthError> {
        if [team_id, key_id]
            .iter()
            .any(|id| id.len() != 10 || !id.bytes().all(|byte| byte.is_ascii_alphanumeric()))
        {
            return Err(AuthError::InvalidIdentifier);
        }
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der, &SystemRandom::new())
                .map_err(|_| AuthError::InvalidKey)?;
        let header = json!({"alg": "ES256", "kid": key_id});
        Ok(Self(Arc::new(Mutex::new(Signer {
            team_id: team_id.to_owned(),
            encoded_header: URL_SAFE_NO_PAD.encode(header.to_string()),
            key,
            token: None,
        }))))
    }

    /// Return a sensitive `Authorization` header, including the `bearer ` prefix.
    ///
    /// # Errors
    ///
    /// Returns an error if the system clock regresses past issuance or signing fails.
    pub fn bearer(&self) -> Result<HeaderValue, AuthError> {
        self.bearer_with_clock(SystemTime::now)
    }

    fn bearer_with_clock(
        &self,
        now: impl FnOnce() -> SystemTime,
    ) -> Result<HeaderValue, AuthError> {
        // Read the time and sign under a single lock so concurrent refreshes
        // cannot mint multiple tokens for the same HTTP/2 connection.
        let mut signer = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthError::Clock)?
            .as_secs();
        if let Some(token) = &signer.token {
            let age = now.checked_sub(token.issued_at).ok_or(AuthError::Clock)?;
            if age < REFRESH_SECONDS {
                return Ok(token.authorization.clone());
            }
        }
        let claims = json!({"iss": signer.team_id, "iat": now});
        let encoded_claims = URL_SAFE_NO_PAD.encode(claims.to_string());
        let input = format!("{}.{encoded_claims}", signer.encoded_header);
        let signature = signer
            .key
            .sign(&SystemRandom::new(), input.as_bytes())
            .map_err(|_| AuthError::Signing)?;
        let encoded_signature = URL_SAFE_NO_PAD.encode(signature.as_ref());
        let mut authorization =
            HeaderValue::from_str(&format!("bearer {input}.{encoded_signature}"))
                .map_err(|_| AuthError::Signing)?;
        authorization.set_sensitive(true);
        signer.token = Some(CachedToken {
            issued_at: now,
            authorization: authorization.clone(),
        });
        Ok(authorization)
    }

    /// A delayed response for an expired token must preserve any newer token.
    pub(crate) fn invalidate_if_matches(&self, rejected: &HeaderValue) {
        let mut signer = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if signer
            .token
            .as_ref()
            .is_some_and(|token| token.authorization == rejected)
        {
            signer.token = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::thread;
    use std::time::Duration;

    use base64::engine::general_purpose::STANDARD;
    use ring::signature::{ECDSA_P256_SHA256_FIXED, KeyPair, UnparsedPublicKey};

    use super::*;

    const TEAM: &str = "ABCD123456";
    const KEY: &str = "KEY1234567";

    fn key_der() -> Vec<u8> {
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .unwrap()
            .as_ref()
            .to_vec()
    }

    fn token_at(auth: &TokenAuth, timestamp: u64) -> HeaderValue {
        auth.bearer_with_clock(|| UNIX_EPOCH + Duration::from_secs(timestamp))
            .unwrap()
    }

    #[test]
    fn jwt_is_unpadded_url_safe_and_signs_the_encoded_segments() {
        let der = key_der();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(&der)
        );
        let auth = TokenAuth::new(TEAM, KEY, pem.as_bytes()).unwrap();
        let header = token_at(&auth, 1_700_000_000);
        assert!(header.is_sensitive());
        let token = header.to_str().unwrap().strip_prefix("bearer ").unwrap();
        let (input, signature) = token.rsplit_once('.').unwrap();
        let (metadata, claims) = input.split_once('.').unwrap();
        let decode_json = |part: &str| {
            serde_json::from_slice::<serde_json::Value>(&URL_SAFE_NO_PAD.decode(part).unwrap())
                .unwrap()
        };
        assert_eq!(decode_json(metadata), json!({"alg":"ES256","kid":KEY}));
        assert_eq!(decode_json(claims), json!({"iss":TEAM,"iat":1_700_000_000}));
        let sig = URL_SAFE_NO_PAD.decode(signature).unwrap();
        assert_eq!(sig.len(), 64);
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &SystemRandom::new())
                .unwrap();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key.public_key())
            .verify(input.as_bytes(), &sig)
            .unwrap();
        assert!(!format!("{header:?}").contains(token));
        let debug = format!("{auth:?}");
        assert!(!debug.contains(TEAM) && !debug.contains(KEY) && !debug.contains(token));
    }

    #[test]
    fn rejects_invalid_credentials_before_sending() {
        assert!(matches!(
            TokenAuth::new(TEAM, KEY, b"invalid"),
            Err(AuthError::InvalidPem)
        ));
        assert!(matches!(
            TokenAuth::from_der(TEAM, KEY, b"invalid"),
            Err(AuthError::InvalidKey)
        ));
        for (team, key) in [
            ("", KEY),
            (TEAM, "TOO-LONG123"),
            ("ABCD\n23456", KEY),
            (TEAM, "KEY123456!"),
        ] {
            assert!(matches!(
                TokenAuth::from_der(team, key, &key_der()),
                Err(AuthError::InvalidIdentifier)
            ));
        }
    }

    #[test]
    fn cached_header_refreshes_at_boundary_and_handles_backwards_time() {
        let auth = TokenAuth::from_der(TEAM, KEY, &key_der()).unwrap();
        let first = token_at(&auth, 100);
        assert_eq!(first, token_at(&auth, 100 + 50 * 60 - 1));
        assert!(matches!(
            auth.bearer_with_clock(|| UNIX_EPOCH),
            Err(AuthError::Clock)
        ));
        assert!(matches!(
            auth.bearer_with_clock(|| UNIX_EPOCH - Duration::from_secs(1)),
            Err(AuthError::Clock)
        ));
        assert_eq!(first, token_at(&auth, 101));
        assert_ne!(first, token_at(&auth, 100 + 50 * 60));
    }

    #[test]
    fn concurrent_rejections_of_same_token_cause_one_refresh() {
        let auth = TokenAuth::from_der(TEAM, KEY, &key_der()).unwrap();
        let rejected = auth.bearer().unwrap();
        let barrier = Barrier::new(8);
        thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let auth = auth.clone();
                    let barrier = &barrier;
                    let rejected = &rejected;
                    scope.spawn(move || {
                        barrier.wait();
                        auth.invalidate_if_matches(rejected);
                        auth.bearer().unwrap()
                    })
                })
                .collect();
            let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            assert_ne!(results[0], rejected);
            assert!(results.iter().all(|value| *value == results[0]));
            auth.invalidate_if_matches(&rejected);
            assert_eq!(auth.bearer().unwrap(), results[0]);
        });
    }
}
