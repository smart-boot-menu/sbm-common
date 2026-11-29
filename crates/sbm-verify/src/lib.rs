//! Verification of Smart Boot Menu signed components
//! (docs/proposals/modular-signed-components-design.md §4).
//!
//! Every verifier — `sbm-uefi`, `sbm-component-boot`, `sbm-cored`, `sbm-live`, and
//! `sbm-manager-cli` — calls [`verify_manifest`] before it reads or allocates payload
//! bytes, then [`verify_payload`] on the exact bytes it will execute or store.
//! [`verify_component`] runs both.
//!
//! The crate is `#![no_std]` + `alloc` so the same code runs in UEFI and on Linux.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use sbm_protocol::{
    BaseOsRelease, ComponentManifest, MANIFEST_MAX_BYTES, TrustKey, TrustKeySet,
    component_signing_preimage,
};
use sbm_types::{ComponentArch, ComponentId, KeyScope, SbmErrorCode, is_valid_asset_name};

pub mod format;
pub mod json;
pub mod ledger;
#[cfg(feature = "sign")]
pub mod sign;

pub use format::{pe_has_authenticode_sig, validate_payload};
pub use json::{parse_strict_json, scan_strict_json};

/// Clock plausibility tolerance below the base build time (§4.3.5 step 6).
pub const CLOCK_SKEW_TOLERANCE_SECS: i64 = 86_400;

// ============================================================================
// Errors
// ============================================================================

/// A verification failure: a wire error code plus a short static reason for logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyError {
    pub code: SbmErrorCode,
    pub reason: &'static str,
}

impl VerifyError {
    pub const fn new(code: SbmErrorCode, reason: &'static str) -> Self {
        Self { code, reason }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.reason)
    }
}

impl core::error::Error for VerifyError {}

impl From<SbmErrorCode> for VerifyError {
    fn from(code: SbmErrorCode) -> Self {
        Self::new(code, "protocol error")
    }
}

fn fail(code: SbmErrorCode, reason: &'static str) -> VerifyError {
    VerifyError::new(code, reason)
}

// ============================================================================
// Hex & hashing helpers
// ============================================================================

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Lowercase hex encoding.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

/// Decode exactly `N` bytes from lowercase hex.
pub fn hex_decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    if !sbm_types::is_lower_hex(text, N * 2) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let nib = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
        out[i] = (nib(pair[0]) << 4) | nib(pair[1]);
    }
    Some(out)
}

/// SHA-256 as 64 lowercase hex characters.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

/// Incremental SHA-256 for streaming copies (TOCTOU-free copy-while-hashing).
#[derive(Clone, Default)]
pub struct Sha256Stream {
    inner: Sha256,
    len: u64,
}

impl Sha256Stream {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.inner.update(bytes);
        self.len += bytes.len() as u64;
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `(length, lowercase hex digest)`.
    pub fn finish(self) -> (u64, String) {
        (self.len, hex_encode(&self.inner.finalize()))
    }
}

/// `"sha256:" + hex(SHA-256(raw 32-byte Ed25519 public key))`.
pub fn key_id_for_public_key(public_key: &[u8; 32]) -> String {
    let mut out = String::from("sha256:");
    out.push_str(&sha256_hex(public_key));
    out
}

// ============================================================================
// Trust & policy inputs
// ============================================================================

/// Trust anchors available to a verifier.
#[derive(Debug, Clone, Copy)]
pub struct TrustStore<'a> {
    /// Embedded release keys (`release-keys.json` in dm-verity, or compiled into UEFI).
    pub release: &'a TrustKeySet,
    /// ESP `dev-keys.json`; callers pass `None` when absent. Ignored under production trust.
    pub dev: Option<&'a TrustKeySet>,
    /// `SBM_PRODUCTION_TRUST=1` / Cargo feature `production-trust`.
    pub production_trust: bool,
}

impl TrustStore<'_> {
    fn is_revoked(&self, key_id: &str) -> bool {
        self.release.revoked_key_ids.iter().any(|k| k == key_id)
            || (!self.production_trust
                && self
                    .dev
                    .is_some_and(|dev| dev.revoked_key_ids.iter().any(|k| k == key_id)))
    }
}

/// Immutable base OS floors that gate every component (§3.2.6, §6.3.A.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseFloor {
    pub base_abi: u32,
    pub base_build_unix: i64,
    /// `security_epoch` floor per component, indexed like [`ComponentId::ALL`].
    pub epochs: [u32; 8],
}

impl BaseFloor {
    pub fn uniform(base_abi: u32, base_build_unix: i64, epoch: u32) -> Self {
        Self {
            base_abi,
            base_build_unix,
            epochs: [epoch; 8],
        }
    }

    pub fn from_release(release: &BaseOsRelease) -> Self {
        let mut epochs = [1u32; 8];
        for (i, component) in ComponentId::ALL.into_iter().enumerate() {
            epochs[i] = release.base_epoch(component);
        }
        Self {
            base_abi: release.base_abi,
            base_build_unix: release.build_unix,
            epochs,
        }
    }

    pub fn base_epoch(&self, component: ComponentId) -> u32 {
        let index = ComponentId::ALL
            .iter()
            .position(|c| *c == component)
            .unwrap_or(0);
        self.epochs[index]
    }

    pub fn set_epoch(&mut self, component: ComponentId, epoch: u32) {
        if let Some(index) = ComponentId::ALL.iter().position(|c| *c == component) {
            self.epochs[index] = epoch;
        }
    }

    /// Lowest wall-clock time considered plausible for expiry checks.
    pub fn min_plausible_unix(&self) -> i64 {
        self.base_build_unix
            .saturating_sub(CLOCK_SKEW_TOLERANCE_SECS)
    }
}

/// What the caller is about to load: never taken from the manifest itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expected<'a> {
    pub component: ComponentId,
    pub arch: ComponentArch,
    pub asset_name: Option<&'a str>,
}

impl<'a> Expected<'a> {
    /// Expectation for a component on a concrete machine arch (`any` for data assets).
    pub fn on(component: ComponentId, machine: ComponentArch, asset_name: Option<&'a str>) -> Self {
        let arch = if component.allows_arch(ComponentArch::Any) {
            ComponentArch::Any
        } else {
            machine
        };
        Self {
            component,
            arch,
            asset_name,
        }
    }
}

/// Result of a successful manifest verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedKey {
    pub scope: KeyScope,
    pub label: String,
}

// ============================================================================
// Verification (§4.3.5)
// ============================================================================

/// Parse a `*.sig.json` / `SBMC` manifest section strictly (16 KiB cap, no duplicate keys).
pub fn parse_manifest(bytes: &[u8]) -> Result<ComponentManifest, VerifyError> {
    parse_strict_json(bytes, MANIFEST_MAX_BYTES)
}

/// Parse a trust key set and check it is for `scope`.
pub fn parse_trust_keys(bytes: &[u8], scope: KeyScope) -> Result<TrustKeySet, VerifyError> {
    let set: TrustKeySet = parse_strict_json(bytes, sbm_protocol::TRUST_KEYS_MAX_BYTES)?;
    if set.schema_version != sbm_types::SCHEMA_VERSION_V1 || set.scope != scope {
        return Err(fail(
            SbmErrorCode::InvalidSchema,
            "trust key set scope mismatch",
        ));
    }
    for key in &set.keys {
        check_trust_key(key)?;
    }
    Ok(set)
}

fn check_trust_key(key: &TrustKey) -> Result<VerifyingKey, VerifyError> {
    let raw: [u8; 32] = hex_decode(&key.public_key_ed25519_hex).ok_or(fail(
        SbmErrorCode::InvalidSchema,
        "trust key is not 32-byte hex",
    ))?;
    if key_id_for_public_key(&raw) != key.key_id {
        return Err(fail(
            SbmErrorCode::SignatureInvalid,
            "key_id does not match public key",
        ));
    }
    VerifyingKey::from_bytes(&raw)
        .map_err(|_| fail(SbmErrorCode::SignatureInvalid, "invalid ed25519 public key"))
}

/// Steps 1–7: everything except payload bytes. Run BEFORE reading the payload.
pub fn verify_manifest(
    manifest: &ComponentManifest,
    expected: &Expected<'_>,
    trust: &TrustStore<'_>,
    floor: &BaseFloor,
    now_unix: i64,
) -> Result<VerifiedKey, VerifyError> {
    use SbmErrorCode::*;

    // 1. Schema and identity.
    if manifest.schema_version != sbm_types::SCHEMA_VERSION_V1 {
        return Err(fail(InvalidSchema, "schema_version must be 1.0"));
    }
    if manifest.component != expected.component {
        return Err(fail(InvalidSchema, "component mismatch"));
    }
    if manifest.arch != expected.arch || !manifest.component.allows_arch(manifest.arch) {
        return Err(fail(InvalidSchema, "arch mismatch"));
    }
    if manifest.payload_format != manifest.component.expected_format() {
        return Err(fail(InvalidSchema, "payload_format mismatch"));
    }

    // 2. Asset name (iff uefi-logo).
    match (manifest.component, manifest.asset_name.as_deref()) {
        (ComponentId::UefiLogo, Some(name)) if is_valid_asset_name(name) => {
            if expected.asset_name != Some(name) {
                return Err(fail(InvalidSchema, "asset_name mismatch"));
            }
        }
        (ComponentId::UefiLogo, _) => return Err(fail(InvalidSchema, "invalid asset_name")),
        (_, Some(_)) => return Err(fail(InvalidSchema, "asset_name forbidden")),
        (_, None) => {
            if expected.asset_name.is_some() {
                return Err(fail(InvalidSchema, "asset_name mismatch"));
            }
        }
    }

    // 3. Field shapes.
    if !sbm_protocol::manifest_fields_well_formed(manifest) {
        if manifest.payload_size > manifest.component.max_bytes() {
            return Err(fail(PayloadTooLarge, "payload_size exceeds component cap"));
        }
        return Err(fail(InvalidSchema, "malformed manifest field"));
    }

    // 4. Base OS floors.
    if manifest.security_epoch < floor.base_epoch(manifest.component) {
        return Err(fail(ReplayOrDowngrade, "security_epoch below base floor"));
    }
    if manifest.min_base_abi > floor.base_abi
        || manifest
            .max_base_abi
            .is_some_and(|max| floor.base_abi > max)
    {
        return Err(fail(IncompatibleProtocolVersion, "base abi out of range"));
    }

    // 5. Trust lookup.
    if manifest.key_scope == KeyScope::Dev && trust.production_trust {
        return Err(fail(
            ProductionBuildRejectsDevKey,
            "production trust rejects dev keys",
        ));
    }
    if trust.is_revoked(&manifest.key_id) {
        return Err(fail(KeyRevoked, "key revoked"));
    }
    let set = match manifest.key_scope {
        KeyScope::Release => Some(trust.release),
        KeyScope::Dev => trust.dev,
    }
    .filter(|set| set.scope == manifest.key_scope);
    let key = match set.and_then(|set| set.find(&manifest.key_id)) {
        Some(key) => key,
        None if manifest.key_scope == KeyScope::Dev => {
            return Err(fail(DevKeyNotEnrolled, "dev key not enrolled"));
        }
        None => return Err(fail(SignatureInvalid, "release key not found")),
    };
    let verifying_key = check_trust_key(key)?;
    if !key.allowed_components.contains(&manifest.component) {
        return Err(fail(UnauthorizedScope, "key not allowed for component"));
    }

    // 6. Expiry with clock plausibility.
    let expiries = [key.expires_at_unix, manifest.expires_at_unix];
    if expiries.iter().any(Option::is_some) {
        if now_unix < floor.min_plausible_unix() {
            return Err(fail(CommandExpired, "clock implausible for expiring key"));
        }
        if expiries.iter().flatten().any(|&exp| now_unix > exp) {
            return Err(fail(CommandExpired, "manifest or key expired"));
        }
    }

    // 7. Strict Ed25519.
    let sig_bytes: [u8; 64] = hex_decode(&manifest.signature_ed25519_hex)
        .ok_or(fail(SignatureInvalid, "signature is not 64-byte hex"))?;
    let signature = Signature::from_bytes(&sig_bytes);
    let preimage = component_signing_preimage(manifest)?;
    verifying_key
        .verify_strict(&preimage, &signature)
        .map_err(|_| fail(SignatureInvalid, "ed25519 signature invalid"))?;

    Ok(VerifiedKey {
        scope: manifest.key_scope,
        label: key.label.clone(),
    })
}

/// Step 8 for streamed payloads: length and digest computed while copying.
pub fn verify_payload_digest(
    manifest: &ComponentManifest,
    actual_len: u64,
    actual_sha256_hex: &str,
) -> Result<(), VerifyError> {
    if actual_len != manifest.payload_size {
        return Err(fail(
            SbmErrorCode::SignatureInvalid,
            "payload length mismatch",
        ));
    }
    if actual_sha256_hex != manifest.payload_sha256 {
        return Err(fail(
            SbmErrorCode::SignatureInvalid,
            "payload sha256 mismatch",
        ));
    }
    Ok(())
}

/// Step 8: length, SHA-256 and structural validation of the exact in-RAM bytes.
pub fn verify_payload(manifest: &ComponentManifest, payload: &[u8]) -> Result<(), VerifyError> {
    verify_payload_digest(manifest, payload.len() as u64, &sha256_hex(payload))?;
    validate_payload(manifest.payload_format, manifest.arch, payload)
}

/// The single mandatory entry point: steps 1–8.
pub fn verify_component(
    manifest: &ComponentManifest,
    payload: &[u8],
    expected: &Expected<'_>,
    trust: &TrustStore<'_>,
    floor: &BaseFloor,
    now_unix: i64,
) -> Result<VerifiedKey, VerifyError> {
    let key = verify_manifest(manifest, expected, trust, floor, now_unix)?;
    verify_payload(manifest, payload)?;
    Ok(key)
}

/// Linux `efivarfs` read of `SecureBoot`: 4-byte attribute header then one byte.
pub fn efivarfs_secure_boot_enabled(bytes: &[u8]) -> bool {
    bytes.len() >= 5 && bytes[4] == 1
}

/// Parse a volatile `Sbm{,Ui}TrialConfirmed` read from `efivarfs` (§6.3.C.4).
/// Requires attributes exactly `BOOTSERVICE_ACCESS | RUNTIME_ACCESS` (non-volatile rejected).
pub fn parse_volatile_trial_var(bytes: &[u8]) -> Result<sbm_protocol::UefiTrialMeta, VerifyError> {
    if bytes.len() <= 4 || bytes[..4] != sbm_protocol::EFIVARFS_VOLATILE_ATTRS {
        return Err(fail(
            SbmErrorCode::TrialNotYetBooted,
            "trial confirmation missing or not volatile",
        ));
    }
    let meta: sbm_protocol::UefiTrialMeta =
        parse_strict_json(&bytes[4..], sbm_protocol::SMALL_STATE_MAX_BYTES)?;
    if !meta.is_well_formed() {
        return Err(fail(
            SbmErrorCode::InvalidSchema,
            "malformed trial confirmation",
        ));
    }
    Ok(meta)
}

/// Encode compact JSON and enforce a byte cap (ledgers, quarantine, state).
pub fn encode_capped<T: serde::Serialize>(value: &T, cap: usize) -> Result<Vec<u8>, VerifyError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|_| fail(SbmErrorCode::InternalError, "json encode failed"))?;
    if bytes.len() > cap {
        return Err(fail(
            SbmErrorCode::InsufficientEspSpace,
            "serialized document exceeds cap",
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
