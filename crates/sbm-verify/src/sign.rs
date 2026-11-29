//! Host-side dev key generation and manifest signing (§9.4). Enabled by the `sign`
//! feature in `sbm-manager-cli` and release tooling only; never linked into a verifier.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use sbm_protocol::{ComponentManifest, TrustKey, TrustKeySet, component_signing_preimage};
use sbm_types::{ComponentId, KeyScope, SCHEMA_VERSION_V1, SbmErrorCode};

use crate::{
    VerifyError, hex_decode, hex_encode, key_id_for_public_key, parse_strict_json, sha256_hex,
};

/// Host signing key files are tiny; anything larger is not ours.
pub const SIGNING_KEY_FILE_MAX_BYTES: usize = 4 * 1024;

/// `~/…/SBM-Manager/signing-keys/<label>.ed25519.json` (mode `0600`).
///
/// The seed is zeroized on drop and redacted from `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevSigningKeyFile {
    pub schema_version: String,
    pub label: String,
    pub key_id: String,
    pub public_key_ed25519_hex: String,
    pub secret_seed_ed25519_hex: String,
    pub created_at_unix: i64,
}

impl Drop for DevSigningKeyFile {
    fn drop(&mut self) {
        self.secret_seed_ed25519_hex.zeroize();
    }
}

impl fmt::Debug for DevSigningKeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevSigningKeyFile")
            .field("label", &self.label)
            .field("key_id", &self.key_id)
            .field("created_at_unix", &self.created_at_unix)
            .finish_non_exhaustive()
    }
}

fn bad_key(reason: &'static str) -> VerifyError {
    VerifyError::new(SbmErrorCode::InvalidSchema, reason)
}

impl DevSigningKeyFile {
    /// Build a key file from a known seed (tests and published vectors).
    pub fn from_seed(label: &str, seed: &[u8; 32], created_at_unix: i64) -> Self {
        let signing = SigningKey::from_bytes(seed);
        let public = signing.verifying_key().to_bytes();
        Self {
            schema_version: SCHEMA_VERSION_V1.into(),
            label: label.into(),
            key_id: key_id_for_public_key(&public),
            public_key_ed25519_hex: hex_encode(&public),
            secret_seed_ed25519_hex: hex_encode(seed),
            created_at_unix,
        }
    }

    /// Generate a fresh key from the OS CSPRNG.
    pub fn generate(label: &str, created_at_unix: i64) -> Result<Self, VerifyError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut())
            .map_err(|_| VerifyError::new(SbmErrorCode::InternalError, "os rng unavailable"))?;
        Ok(Self::from_seed(label, &seed, created_at_unix))
    }

    /// Parse a key file strictly and check that seed, public key and key id agree.
    pub fn parse(bytes: &[u8]) -> Result<Self, VerifyError> {
        let file: Self = parse_strict_json(bytes, SIGNING_KEY_FILE_MAX_BYTES)?;
        if file.schema_version != SCHEMA_VERSION_V1 || file.label.is_empty() {
            return Err(bad_key("signing key file schema mismatch"));
        }
        file.signing_key()?;
        Ok(file)
    }

    /// Pretty JSON for writing with mode `0600`. The returned buffer zeroizes on drop.
    pub fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, VerifyError> {
        serde_json::to_vec_pretty(self)
            .map(Zeroizing::new)
            .map_err(|_| VerifyError::new(SbmErrorCode::InternalError, "json encode failed"))
    }

    /// The Ed25519 signing key (zeroized on drop by `ed25519-dalek`).
    pub fn signing_key(&self) -> Result<SigningKey, VerifyError> {
        let seed = Zeroizing::new(
            hex_decode::<32>(&self.secret_seed_ed25519_hex)
                .ok_or(bad_key("secret seed is not 32-byte hex"))?,
        );
        let signing = SigningKey::from_bytes(&seed);
        let public = signing.verifying_key().to_bytes();
        if hex_encode(&public) != self.public_key_ed25519_hex
            || key_id_for_public_key(&public) != self.key_id
        {
            return Err(VerifyError::new(
                SbmErrorCode::SignatureInvalid,
                "signing key file public key or key_id mismatch",
            ));
        }
        Ok(signing)
    }

    /// Public trust entry for `dev-keys.json` (`trust-export`).
    pub fn trust_key(
        &self,
        allowed_components: &[ComponentId],
        expires_at_unix: Option<i64>,
    ) -> TrustKey {
        TrustKey {
            key_id: self.key_id.clone(),
            label: self.label.clone(),
            public_key_ed25519_hex: self.public_key_ed25519_hex.clone(),
            allowed_components: allowed_components.to_vec(),
            created_at_unix: self.created_at_unix,
            expires_at_unix,
        }
    }
}

/// A trust key set containing `keys` (no revocations).
pub fn trust_key_set(scope: KeyScope, keys: Vec<TrustKey>) -> TrustKeySet {
    TrustKeySet {
        keys,
        ..TrustKeySet::empty(scope)
    }
}

/// Fill `key_id` from `key` and sign every other field of `manifest`.
pub fn sign_manifest(
    manifest: &mut ComponentManifest,
    key: &SigningKey,
) -> Result<(), VerifyError> {
    manifest.key_id = key_id_for_public_key(&key.verifying_key().to_bytes());
    let preimage = component_signing_preimage(manifest)?;
    manifest.signature_ed25519_hex = hex_encode(&key.sign(&preimage).to_bytes());
    Ok(())
}

/// Describe `payload` in `manifest` (size, digest, format), then sign it.
pub fn sign_component(
    manifest: &mut ComponentManifest,
    payload: &[u8],
    key: &SigningKey,
) -> Result<(), VerifyError> {
    manifest.payload_format = manifest.component.expected_format();
    manifest.payload_size = payload.len() as u64;
    manifest.payload_sha256 = sha256_hex(payload);
    sign_manifest(manifest, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{TEST_SEED, sample_manifest};
    use alloc::format;

    #[test]
    fn key_file_roundtrips_and_detects_mismatch() {
        let file = DevSigningKeyFile::from_seed("default", &TEST_SEED, 1_795_000_000);
        let json = file.to_json().unwrap();
        let parsed = DevSigningKeyFile::parse(&json).unwrap();
        assert_eq!(parsed, file);
        assert!(!format!("{parsed:?}").contains(&file.secret_seed_ed25519_hex));

        let mut wrong = file.clone();
        wrong.key_id = format!("sha256:{}", "0".repeat(64));
        assert!(DevSigningKeyFile::parse(&wrong.to_json().unwrap()).is_err());
    }

    #[test]
    fn generated_keys_differ_and_sign() {
        let a = DevSigningKeyFile::generate("a", 1).unwrap();
        let b = DevSigningKeyFile::generate("b", 1).unwrap();
        assert_ne!(a.key_id, b.key_id);
        let mut manifest = sample_manifest(ComponentId::Ctl);
        sign_component(&mut manifest, b"payload", &a.signing_key().unwrap()).unwrap();
        assert_eq!(manifest.key_id, a.key_id);
        assert_eq!(manifest.payload_size, 7);
    }
}
