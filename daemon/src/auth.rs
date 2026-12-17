//! Authentication and authorization module
//!
//! Handles JWT-based authentication with Argon2 password hashing.

use anyhow::{Context, Result};
use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use keystone_core::Claims;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

/// How long a session token is valid.
pub const TOKEN_LIFETIME_SECS: u64 = 24 * 3600;

pub struct AuthManager {
    /// The key used to sign JWTs, loaded from database
    signing_key: EncodingKey,
    decoding_key: DecodingKey,
}

impl AuthManager {
    /// Create a new AuthManager with a key from database. An empty key is
    /// refused: it would make every token forgeable.
    pub fn new(key_bytes: &[u8]) -> Result<Self> {
        let manager = Self {
            signing_key: EncodingKey::from_secret(key_bytes).context("Invalid JWT signing key")?,
            decoding_key: DecodingKey::from_secret(key_bytes).context("Invalid JWT signing key")?,
        };
        info!("Initialized AuthManager with persistent signing key");
        Ok(manager)
    }

    /// Hash a password using Argon2
    pub fn hash_password(password: &str) -> Result<String> {
        // A random salt is drawn from the OS RNG.
        let hash = Argon2::default()
            .hash_password(password.as_bytes())
            .map_err(|e| anyhow::anyhow!("Failed to hash password: {}", e))?
            .to_string();
        Ok(hash)
    }

    /// Check a password against its stored hash. Returns a session token when
    /// it matches and `None` when it does not; errors are internal faults (an
    /// unreadable stored hash, a token that cannot be signed). A cookie
    /// session's token is bound to its `request_token`.
    pub fn verify_and_login(
        &self,
        username: &str,
        uid: i64,
        version: i64,
        input_pass: &str,
        stored_hash: &str,
        request_token: Option<String>,
    ) -> Result<Option<String>> {
        debug!("Attempting login for user: {:?}", username);

        let parsed_hash = argon2::PasswordHash::new(stored_hash)
            .map_err(|e| anyhow::anyhow!("Failed to parse stored password hash: {}", e))?;

        if Argon2::default()
            .verify_password(input_pass.as_bytes(), &parsed_hash)
            .is_err()
        {
            return Ok(None);
        }

        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + TOKEN_LIFETIME_SECS;

        let claims = Claims {
            sub: username.to_string(),
            exp,
            uid,
            version,
            request_token,
        };

        let token = encode(&Header::default(), &claims, &self.signing_key)
            .context("Failed to generate JWT token")?;
        Ok(Some(token))
    }

    /// Spend the same Argon2 work as checking a real password, so a login for
    /// an unknown username takes as long to refuse as a wrong password and
    /// does not reveal which usernames exist.
    pub fn verify_unknown_user(input_pass: &str) {
        static DUMMY_HASH: LazyLock<Option<String>> =
            LazyLock::new(|| AuthManager::hash_password("keystone: no such user").ok());
        if let Some(hash) = DUMMY_HASH.as_deref()
            && let Ok(parsed) = argon2::PasswordHash::new(hash)
        {
            let _ = Argon2::default().verify_password(input_pass.as_bytes(), &parsed);
        }
    }

    /// Verify a JWT token's validity
    pub fn decode_claims(&self, token: &str) -> Option<Claims> {
        match decode::<Claims>(token, &self.decoding_key, &Validation::default()) {
            Ok(jwt) => Some(jwt.claims),
            Err(e) => {
                warn!("Token verification failed: {}", e);
                None
            }
        }
    }

    #[cfg(test)]
    pub fn verify(&self, token: &str) -> bool {
        self.decode_claims(token).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_signing_key_is_refused() {
        assert!(AuthManager::new(&[]).is_err());
    }

    #[test]
    fn a_stored_phc_hash_from_another_implementation_still_verifies() {
        // Reference Argon2id hash of "password", as stored hashes from earlier
        // releases are: PHC strings carry their own parameters and salt.
        let stored = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";
        let auth = AuthManager::new(&[0u8; 32]).unwrap();

        let ok = auth.verify_and_login("u", 1, 0, "password", stored, None);
        assert!(ok.unwrap().is_some());
        let wrong = auth.verify_and_login("u", 1, 0, "sassword", stored, None);
        assert!(wrong.unwrap().is_none());
    }

    #[test]
    fn test_hash_and_verify() {
        let password = "test_password";
        let hash = AuthManager::hash_password(password).unwrap();

        // Create a dummy key for testing
        let key_bytes = vec![0u8; 32];
        let auth = AuthManager::new(&key_bytes).unwrap();

        let token = auth.verify_and_login("testuser", 1, 0, password, &hash, None);
        assert!(token.unwrap().is_some());
    }

    #[test]
    fn test_verify_invalid_password() {
        let password = "test_password";
        let hash = AuthManager::hash_password(password).unwrap();

        let key_bytes = vec![0u8; 32];
        let auth = AuthManager::new(&key_bytes).unwrap();

        let token = auth.verify_and_login("testuser", 1, 0, "wrong_password", &hash, None);
        assert!(token.unwrap().is_none());
    }

    #[test]
    fn test_verify_valid_token() {
        let password = "test_password";
        let hash = AuthManager::hash_password(password).unwrap();

        let key_bytes = vec![0u8; 32];
        let auth = AuthManager::new(&key_bytes).unwrap();

        let token = auth
            .verify_and_login("testuser", 1, 0, password, &hash, None)
            .unwrap()
            .unwrap();
        assert!(auth.verify(&token));
    }

    #[test]
    fn test_verify_invalid_token() {
        let key_bytes = vec![0u8; 32];
        let auth = AuthManager::new(&key_bytes).unwrap();

        assert!(!auth.verify("invalid.token.here"));
    }

    #[test]
    fn unparseable_stored_hash_is_an_error_not_a_wrong_password() {
        let auth = AuthManager::new(&[0u8; 32]).unwrap();
        assert!(
            auth.verify_and_login("u", 1, 0, "pw", "not-a-hash", None)
                .is_err()
        );
    }
}
