//! End-to-end verifier tests and the `component-signing.v1.json` golden vectors.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};

use sbm_protocol::{
    ComponentLedger, ComponentManifest, PROTOCOL_V1, TrustKey, TrustKeySet,
    component_canonical_json, component_signing_preimage, encode_sbmc, split_sbmc,
};
use sbm_types::{ComponentArch, ComponentId, KeyScope, PayloadFormat, SbmErrorCode};

use crate::format::{EM_X86_64, PE_MACHINE_AARCH64, PE_MACHINE_X86_64, fixtures};
use crate::*;

/// Published test seed for component signing vectors. NOT a production or dev key.
pub(crate) const TEST_SEED: [u8; 32] = [0x22; 32];
const BUILD_UNIX: i64 = 1_795_000_000;
const NOW: i64 = 1_795_900_200;
const VECTORS: &str = include_str!("../../../test-vectors/component-signing.v1.json");

/// A well-formed unsigned manifest for `component` (placeholder digest/key/signature).
pub(crate) fn sample_manifest(component: ComponentId) -> ComponentManifest {
    ComponentManifest {
        schema_version: "1.0".into(),
        component,
        arch: if component.allows_arch(ComponentArch::Any) {
            ComponentArch::Any
        } else {
            ComponentArch::X86_64
        },
        version: "26.11.28-dev.1".into(),
        build_id: "dev-a1b2c3d4-1795900123".into(),
        security_epoch: 1,
        sequence: 1,
        payload_format: component.expected_format(),
        payload_size: 1,
        payload_sha256: "0".repeat(64),
        min_base_abi: 1,
        max_base_abi: None,
        ipc_protocol_min: PROTOCOL_V1,
        ipc_protocol_max: PROTOCOL_V1,
        asset_name: (component == ComponentId::UefiLogo).then(|| "hp".to_string()),
        key_scope: KeyScope::Dev,
        key_id: format!("sha256:{}", "0".repeat(64)),
        issued_at_unix: 1_795_900_123,
        expires_at_unix: None,
        signature_ed25519_hex: "0".repeat(128),
    }
}

fn payload_for(component: ComponentId, arch: ComponentArch) -> Vec<u8> {
    match component.expected_format() {
        PayloadFormat::PeEfi => fixtures::pe(
            if arch == ComponentArch::Aarch64 {
                PE_MACHINE_AARCH64
            } else {
                PE_MACHINE_X86_64
            },
            false,
        ),
        PayloadFormat::ElfStaticMusl => fixtures::elf(EM_X86_64, &[]),
        PayloadFormat::QoiImage => fixtures::qoi(2, 2),
        PayloadFormat::JsonBundle => {
            br#"{"schema_version":"1.1","ui":"default","tools":["memtest"],"hardware_logos":["hp"],"default_theme":"dark"}"#
                .to_vec()
        }
    }
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&TEST_SEED)
}

fn key_id_of(key: &SigningKey) -> String {
    key_id_for_public_key(&key.verifying_key().to_bytes())
}

fn trust_key(key: &SigningKey, expires_at_unix: Option<i64>) -> TrustKey {
    TrustKey {
        key_id: key_id_of(key),
        label: "test".into(),
        public_key_ed25519_hex: hex_encode(&key.verifying_key().to_bytes()),
        allowed_components: ComponentId::ALL.to_vec(),
        created_at_unix: BUILD_UNIX,
        expires_at_unix,
    }
}

fn set(scope: KeyScope, keys: Vec<TrustKey>) -> TrustKeySet {
    TrustKeySet {
        keys,
        ..TrustKeySet::empty(scope)
    }
}

fn sign(manifest: &mut ComponentManifest, key: &SigningKey) {
    manifest.key_id = key_id_of(key);
    let preimage = component_signing_preimage(manifest).unwrap();
    manifest.signature_ed25519_hex = hex_encode(&key.sign(&preimage).to_bytes());
}

fn signed(component: ComponentId, scope: KeyScope) -> (ComponentManifest, Vec<u8>) {
    let mut manifest = sample_manifest(component);
    manifest.key_scope = scope;
    let payload = payload_for(component, manifest.arch);
    manifest.payload_size = payload.len() as u64;
    manifest.payload_sha256 = sha256_hex(&payload);
    sign(&mut manifest, &key());
    (manifest, payload)
}

fn floor() -> BaseFloor {
    BaseFloor::uniform(1, BUILD_UNIX, 1)
}

fn expected(manifest: &ComponentManifest) -> Expected<'_> {
    Expected {
        component: manifest.component,
        arch: manifest.arch,
        asset_name: manifest.asset_name.as_deref(),
    }
}

struct Trust {
    release: TrustKeySet,
    dev: TrustKeySet,
}

impl Trust {
    fn standard() -> Self {
        Self {
            release: set(KeyScope::Release, vec![trust_key(&key(), None)]),
            dev: set(KeyScope::Dev, vec![trust_key(&key(), None)]),
        }
    }

    fn store(&self, production_trust: bool) -> TrustStore<'_> {
        TrustStore {
            release: &self.release,
            dev: Some(&self.dev),
            production_trust,
        }
    }
}

fn verify(
    trust: &Trust,
    production: bool,
    manifest: &ComponentManifest,
    now: i64,
) -> Result<VerifiedKey, VerifyError> {
    verify_manifest(
        manifest,
        &expected(manifest),
        &trust.store(production),
        &floor(),
        now,
    )
}

fn code(result: Result<impl core::fmt::Debug, VerifyError>) -> SbmErrorCode {
    result.unwrap_err().code
}

#[test]
fn every_component_verifies_end_to_end() {
    let trust = Trust::standard();
    for component in ComponentId::ALL {
        for scope in [KeyScope::Dev, KeyScope::Release] {
            let (manifest, payload) = signed(component, scope);
            let verified = verify_component(
                &manifest,
                &payload,
                &expected(&manifest),
                &trust.store(false),
                &floor(),
                NOW,
            )
            .unwrap_or_else(|e| panic!("{component:?}/{scope:?}: {e}"));
            assert_eq!(verified.scope, scope);
        }
    }
}

#[test]
fn tampering_any_signed_field_breaks_the_signature() {
    let trust = Trust::standard();
    let (base, payload) = signed(ComponentId::RecoveryUi, KeyScope::Dev);
    let mutations: [fn(&mut ComponentManifest); 7] = [
        |m| m.sequence += 1,
        |m| m.build_id.push('x'),
        |m| m.version.push('x'),
        |m| m.issued_at_unix += 1,
        |m| m.ipc_protocol_max.minor += 1,
        |m| m.max_base_abi = Some(9),
        |m| m.expires_at_unix = Some(NOW + 60),
    ];
    for mutate in mutations {
        let mut m = base.clone();
        mutate(&mut m);
        assert_eq!(
            code(verify(&trust, false, &m, NOW)),
            SbmErrorCode::SignatureInvalid
        );
    }

    // Payload swap: manifest still verifies, payload does not.
    let mut other = payload.clone();
    other[0x200] ^= 1;
    assert!(verify(&trust, false, &base, NOW).is_ok());
    assert_eq!(
        code(verify_payload(&base, &other)),
        SbmErrorCode::SignatureInvalid
    );
    assert_eq!(
        code(verify_payload(&base, &payload[..payload.len() - 1])),
        SbmErrorCode::SignatureInvalid
    );
}

#[test]
fn caller_expectations_are_enforced() {
    let trust = Trust::standard();
    let (m, _) = signed(ComponentId::UefiLogo, KeyScope::Dev);
    let store = trust.store(false);
    let check = |e: Expected<'_>| verify_manifest(&m, &e, &store, &floor(), NOW).map(|_| ());
    assert!(
        check(Expected::on(
            ComponentId::UefiLogo,
            ComponentArch::X86_64,
            Some("hp")
        ))
        .is_ok()
    );
    assert!(
        check(Expected::on(
            ComponentId::UefiLogo,
            ComponentArch::Aarch64,
            Some("dell")
        ))
        .is_err()
    );
    assert!(
        check(Expected::on(
            ComponentId::UefiLogo,
            ComponentArch::X86_64,
            None
        ))
        .is_err()
    );
    assert!(
        check(Expected::on(
            ComponentId::UefiBundle,
            ComponentArch::X86_64,
            None
        ))
        .is_err()
    );

    let (ui, _) = signed(ComponentId::UefiUi, KeyScope::Dev);
    let wrong_arch = Expected::on(ComponentId::UefiUi, ComponentArch::Aarch64, None);
    assert_eq!(
        code(verify_manifest(&ui, &wrong_arch, &store, &floor(), NOW)),
        SbmErrorCode::InvalidSchema
    );
}

#[test]
fn trust_policy_codes() {
    let trust = Trust::standard();
    let (dev, _) = signed(ComponentId::Cored, KeyScope::Dev);
    let (release, _) = signed(ComponentId::Cored, KeyScope::Release);

    // Production trust rejects dev keys unconditionally, but accepts release keys.
    assert_eq!(
        code(verify(&trust, true, &dev, NOW)),
        SbmErrorCode::ProductionBuildRejectsDevKey
    );
    assert!(verify(&trust, true, &release, NOW).is_ok());

    // Scope confusion: a key enrolled only as dev cannot sign release manifests.
    let dev_only = Trust {
        release: set(KeyScope::Release, vec![]),
        dev: Trust::standard().dev,
    };
    assert_eq!(
        code(verify(&dev_only, false, &release, NOW)),
        SbmErrorCode::SignatureInvalid
    );
    let release_only = Trust {
        release: Trust::standard().release,
        dev: set(KeyScope::Dev, vec![]),
    };
    assert_eq!(
        code(verify(&release_only, false, &dev, NOW)),
        SbmErrorCode::DevKeyNotEnrolled
    );

    // A mislabelled set (dev-keys.json claiming release scope) is ignored.
    let mislabelled = Trust {
        release: set(KeyScope::Release, vec![]),
        dev: set(KeyScope::Release, vec![trust_key(&key(), None)]),
    };
    assert_eq!(
        code(verify(&mislabelled, false, &dev, NOW)),
        SbmErrorCode::DevKeyNotEnrolled
    );

    // Revocation in the release set applies to every scope.
    let mut revoked = Trust::standard();
    revoked.release.revoked_key_ids.push(key_id_of(&key()));
    assert_eq!(
        code(verify(&revoked, false, &dev, NOW)),
        SbmErrorCode::KeyRevoked
    );
    assert_eq!(
        code(verify(&revoked, false, &release, NOW)),
        SbmErrorCode::KeyRevoked
    );

    // Per-key component allowlist.
    let mut narrow = Trust::standard();
    narrow.dev.keys[0].allowed_components = vec![ComponentId::RecoveryUi];
    assert_eq!(
        code(verify(&narrow, false, &dev, NOW)),
        SbmErrorCode::UnauthorizedScope
    );

    // A trust entry whose key_id does not hash its public key is rejected.
    let mut forged = Trust::standard();
    forged.dev.keys[0].public_key_ed25519_hex =
        hex_encode(&SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes());
    assert_eq!(
        code(verify(&forged, false, &dev, NOW)),
        SbmErrorCode::SignatureInvalid
    );
}

#[test]
fn expiry_fails_closed_on_implausible_clock() {
    let mut trust = Trust::standard();
    let (m, _) = signed(ComponentId::Ctl, KeyScope::Dev);
    assert!(verify(&trust, false, &m, 0).is_ok(), "no expiry, any clock");

    trust.dev.keys[0].expires_at_unix = Some(NOW + 3600);
    assert!(verify(&trust, false, &m, NOW).is_ok());
    assert!(verify(&trust, false, &m, BUILD_UNIX - CLOCK_SKEW_TOLERANCE_SECS).is_ok());
    assert_eq!(
        code(verify(&trust, false, &m, 0)),
        SbmErrorCode::CommandExpired
    );
    assert_eq!(
        code(verify(
            &trust,
            false,
            &m,
            BUILD_UNIX - CLOCK_SKEW_TOLERANCE_SECS - 1
        )),
        SbmErrorCode::CommandExpired
    );
    assert_eq!(
        code(verify(&trust, false, &m, NOW + 3601)),
        SbmErrorCode::CommandExpired
    );

    let trust = Trust::standard();
    let mut expiring = sample_manifest(ComponentId::Ctl);
    expiring.payload_sha256 = m.payload_sha256.clone();
    expiring.payload_size = m.payload_size;
    expiring.expires_at_unix = Some(NOW);
    sign(&mut expiring, &key());
    assert!(verify(&trust, false, &expiring, NOW).is_ok());
    assert_eq!(
        code(verify(&trust, false, &expiring, NOW + 1)),
        SbmErrorCode::CommandExpired
    );
}

#[test]
fn base_floors_and_size_caps() {
    let trust = Trust::standard();
    let (m, _) = signed(ComponentId::RecoveryUi, KeyScope::Dev);
    let store = trust.store(false);

    let mut high_epoch = floor();
    high_epoch.set_epoch(ComponentId::RecoveryUi, 2);
    assert_eq!(
        code(verify_manifest(&m, &expected(&m), &store, &high_epoch, NOW)),
        SbmErrorCode::ReplayOrDowngrade
    );
    // Other components' floors are independent.
    high_epoch = floor();
    high_epoch.set_epoch(ComponentId::Cored, 9);
    assert!(verify_manifest(&m, &expected(&m), &store, &high_epoch, NOW).is_ok());

    let mut abi = floor();
    abi.base_abi = 0;
    assert_eq!(
        code(verify_manifest(&m, &expected(&m), &store, &abi, NOW)),
        SbmErrorCode::IncompatibleProtocolVersion
    );
    let mut capped = m.clone();
    capped.max_base_abi = Some(1);
    sign(&mut capped, &key());
    abi.base_abi = 2;
    assert_eq!(
        code(verify_manifest(
            &capped,
            &expected(&capped),
            &store,
            &abi,
            NOW
        )),
        SbmErrorCode::IncompatibleProtocolVersion
    );

    let mut huge = m.clone();
    huge.payload_size = ComponentId::RecoveryUi.max_bytes() + 1;
    sign(&mut huge, &key());
    assert_eq!(
        code(verify(&trust, false, &huge, NOW)),
        SbmErrorCode::PayloadTooLarge
    );
}

/// `S' = S + ℓ` verifies under a non-strict check but is non-canonical.
fn malleate(signature_hex: &str) -> String {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut sig: [u8; 64] = hex_decode(signature_hex).unwrap();
    let mut carry = 0u16;
    for (byte, l) in sig[32..].iter_mut().zip(L) {
        let sum = u16::from(*byte) + u16::from(l) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    hex_encode(&sig)
}

#[test]
fn malleable_signature_is_rejected() {
    let trust = Trust::standard();
    let (mut m, _) = signed(ComponentId::UefiBoot, KeyScope::Dev);
    m.signature_ed25519_hex = malleate(&m.signature_ed25519_hex);
    assert_eq!(
        code(verify(&trust, false, &m, NOW)),
        SbmErrorCode::SignatureInvalid
    );
}

#[test]
fn strict_parsing_of_security_documents() {
    let (m, payload) = signed(ComponentId::RecoveryUi, KeyScope::Dev);
    let json = serde_json::to_string(&m).unwrap();
    assert_eq!(parse_manifest(json.as_bytes()).unwrap(), m);

    let duplicate = json.replacen("{", r#"{"sequence":999,"#, 1);
    assert_eq!(
        code(parse_manifest(duplicate.as_bytes())),
        SbmErrorCode::InvalidSchema
    );

    let unknown = json.replacen("{", r#"{"extra":1,"#, 1);
    assert_eq!(
        code(parse_manifest(unknown.as_bytes())),
        SbmErrorCode::InvalidSchema
    );

    let ledger = br#"{"schema_version":"1.0","entries":{"cored:dev":{"highest_sequence":9},"cored:dev":{"highest_sequence":1}},"slots":{}}"#;
    // serde_json keeps the last duplicate inside maps; the pre-scanner does not.
    let lenient: ComponentLedger = serde_json::from_slice(ledger).unwrap();
    assert_eq!(lenient.highest_sequence("cored:dev"), 1);
    assert!(parse_strict_json::<ComponentLedger>(ledger, 64 * 1024).is_err());

    // SBMC frames carry the manifest verbatim.
    let frame = encode_sbmc(json.as_bytes(), &payload).unwrap();
    let (manifest_bytes, body) = split_sbmc(&frame).unwrap();
    assert_eq!(parse_manifest(manifest_bytes).unwrap(), m);
    assert_eq!(body, payload.as_slice());

    // Trust key sets must match their declared scope and carry honest key ids.
    let dev = serde_json::to_vec(&Trust::standard().dev).unwrap();
    assert!(parse_trust_keys(&dev, KeyScope::Dev).is_ok());
    assert!(parse_trust_keys(&dev, KeyScope::Release).is_err());
}

#[test]
fn efivarfs_helpers() {
    assert!(efivarfs_secure_boot_enabled(&[6, 0, 0, 0, 1]));
    assert!(!efivarfs_secure_boot_enabled(&[6, 0, 0, 0, 0]));
    assert!(!efivarfs_secure_boot_enabled(&[6, 0, 0, 0]));

    let meta = format!(
        r#"{{"schema_version":"1.0","trial_sha256":"{}","build_id":"b1","trial_nonce":"{}"}}"#,
        "a".repeat(64),
        "b".repeat(64)
    );
    let mut volatile = vec![6, 0, 0, 0];
    volatile.extend_from_slice(meta.as_bytes());
    assert_eq!(parse_volatile_trial_var(&volatile).unwrap().build_id, "b1");
    let mut persistent = vec![7, 0, 0, 0];
    persistent.extend_from_slice(meta.as_bytes());
    assert_eq!(
        code(parse_volatile_trial_var(&persistent)),
        SbmErrorCode::TrialNotYetBooted
    );
}

#[test]
fn encode_capped_enforces_cap() {
    let ledger = ComponentLedger::default();
    assert!(encode_capped(&ledger, 1024).is_ok());
    assert_eq!(
        code(encode_capped(&ledger, 4)),
        SbmErrorCode::InsufficientEspSpace
    );
}

// ============================================================================
// Golden vectors: test-vectors/component-signing.v1.json
// ============================================================================

fn vector_manifests() -> Vec<(&'static str, ComponentManifest)> {
    let mut recovery = sample_manifest(ComponentId::RecoveryUi);
    recovery.payload_size = 1_652_696;
    recovery.payload_sha256 = sha256_hex(b"sbm-comp-v1 vector payload: recovery-ui");

    let mut logo = sample_manifest(ComponentId::UefiLogo);
    logo.version = "26.11.28".into();
    logo.build_id = "logo-hp-1795900123".into();
    logo.sequence = 1_795_900_123;
    logo.payload_size = 4_096;
    logo.payload_sha256 = sha256_hex(b"sbm-comp-v1 vector payload: uefi-logo/hp");
    logo.max_base_abi = Some(3);
    logo.expires_at_unix = Some(1_798_492_123);

    let mut boot = sample_manifest(ComponentId::UefiBoot);
    boot.arch = ComponentArch::Aarch64;
    boot.version = "0.4.0".into();
    boot.build_id = "rel-0.4.0-aarch64".into();
    boot.security_epoch = 2;
    boot.sequence = 40;
    boot.payload_size = 1_048_576;
    boot.payload_sha256 = sha256_hex(b"sbm-comp-v1 vector payload: uefi-boot");
    boot.min_base_abi = 2;
    boot.ipc_protocol_max.minor = 1;
    boot.key_scope = KeyScope::Release;

    let mut out = vec![
        ("recovery_ui_dev", recovery),
        ("uefi_logo_dev_optional_fields", logo),
        ("uefi_boot_release_aarch64", boot),
    ];
    for (_, m) in &mut out {
        sign(m, &key());
    }
    out
}

fn reject_cases(valid: &ComponentManifest) -> Vec<(&'static str, String, SbmErrorCode)> {
    let json = serde_json::to_string(valid).unwrap();
    let mut tampered = valid.clone();
    tampered.sequence += 1;
    let mut malleable = valid.clone();
    malleable.signature_ed25519_hex = malleate(&valid.signature_ed25519_hex);
    vec![
        (
            "tampered_sequence",
            serde_json::to_string(&tampered).unwrap(),
            SbmErrorCode::SignatureInvalid,
        ),
        (
            "malleable_signature_s_plus_l",
            serde_json::to_string(&malleable).unwrap(),
            SbmErrorCode::SignatureInvalid,
        ),
        (
            "duplicate_key_sequence",
            json.replacen("{", r#"{"sequence":999,"#, 1),
            SbmErrorCode::InvalidSchema,
        ),
        (
            "unknown_field",
            json.replacen("{", r#"{"custom_ui_efi":"x.efi","#, 1),
            SbmErrorCode::InvalidSchema,
        ),
    ]
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorFile {
    profile: String,
    note: String,
    seed_hex: String,
    public_key_hex: String,
    key_id: String,
    domain_hex: String,
    verify_context: VerifyContext,
    cases: Vec<VectorCase>,
    reject_cases: Vec<RejectCase>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyContext {
    base_abi: u32,
    base_build_unix: i64,
    security_epoch_floor: u32,
    now_unix: i64,
    trust: String,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorCase {
    name: String,
    manifest: ComponentManifest,
    canonical_json: String,
    signature_ed25519_hex: String,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RejectCase {
    name: String,
    manifest_json: String,
    expected_error: String,
}

const VECTOR_BASE_ABI: u32 = 2;

fn build_vectors() -> VectorFile {
    let k = key();
    let manifests = vector_manifests();
    let reject_cases = reject_cases(&manifests[0].1)
        .into_iter()
        .map(|(name, manifest_json, code)| RejectCase {
            name: name.into(),
            manifest_json,
            expected_error: code.as_str().into(),
        })
        .collect();
    VectorFile {
        profile: "component-signing-v1".into(),
        note: "The seed is a published test key. It is not a release or dev signing key.".into(),
        seed_hex: hex_encode(&TEST_SEED),
        public_key_hex: hex_encode(&k.verifying_key().to_bytes()),
        key_id: key_id_of(&k),
        domain_hex: hex_encode(sbm_protocol::COMPONENT_SIGNING_DOMAIN_V1),
        verify_context: VerifyContext {
            base_abi: VECTOR_BASE_ABI,
            base_build_unix: BUILD_UNIX,
            security_epoch_floor: 1,
            now_unix: NOW,
            trust: "test key enrolled in both release and dev sets for all components".into(),
        },
        cases: manifests
            .into_iter()
            .map(|(name, m)| VectorCase {
                name: name.into(),
                canonical_json: String::from_utf8(component_canonical_json(&m).unwrap()).unwrap(),
                signature_ed25519_hex: m.signature_ed25519_hex.clone(),
                manifest: m,
            })
            .collect(),
        reject_cases,
    }
}

#[test]
fn golden_vectors_match_and_verify() {
    let file: VectorFile = serde_json::from_str(VECTORS).expect("vector file matches schema");
    assert_eq!(
        file,
        build_vectors(),
        "test-vectors/component-signing.v1.json is stale; run \
         `cargo test -p sbm-verify -- --ignored regenerate_component_signing_vectors`"
    );

    let trust = Trust::standard();
    let mut floor = floor();
    floor.base_abi = file.verify_context.base_abi;
    let now = file.verify_context.now_unix;
    let seed: [u8; 32] = hex_decode(&file.seed_hex).unwrap();
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    assert_eq!(hex_encode(&public), file.public_key_hex);
    assert_eq!(key_id_for_public_key(&public), file.key_id);

    for case in &file.cases {
        let manifest_json = serde_json::to_vec(&case.manifest).unwrap();
        let m = parse_manifest(&manifest_json).unwrap();
        assert_eq!(
            component_canonical_json(&m).unwrap(),
            case.canonical_json.as_bytes()
        );
        let mut preimage = hex_decode::<12>(&file.domain_hex).unwrap().to_vec();
        preimage.extend_from_slice(case.canonical_json.as_bytes());
        assert_eq!(component_signing_preimage(&m).unwrap(), preimage);
        assert_eq!(m.signature_ed25519_hex, case.signature_ed25519_hex);
        verify_manifest(&m, &expected(&m), &trust.store(false), &floor, now)
            .unwrap_or_else(|e| panic!("{}: {e}", case.name));
    }
    for case in &file.reject_cases {
        let got = parse_manifest(case.manifest_json.as_bytes())
            .and_then(|m| {
                verify_manifest(&m, &expected(&m), &trust.store(false), &floor, now).map(|_| ())
            })
            .unwrap_err();
        assert_eq!(got.code.as_str(), case.expected_error, "{}", case.name);
    }
}

#[test]
#[ignore = "writes test-vectors/component-signing.v1.json"]
fn regenerate_component_signing_vectors() {
    extern crate std;
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/component-signing.v1.json"
    );
    let mut text = serde_json::to_string_pretty(&build_vectors()).unwrap();
    text.push('\n');
    std::fs::write(path, text.as_bytes()).unwrap();
}

#[test]
fn hex_helpers() {
    assert_eq!(hex_encode(&[0x00, 0xab, 0xff]), "00abff");
    assert_eq!(hex_decode::<3>("00abff"), Some([0x00, 0xab, 0xff]));
    assert_eq!(hex_decode::<3>("00ABFF"), None);
    assert_eq!(hex_decode::<3>("00abf"), None);
    let mut stream = Sha256Stream::new();
    stream.update(b"ab");
    stream.update(b"c");
    assert_eq!(stream.finish(), (3, sha256_hex(b"abc")));
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
