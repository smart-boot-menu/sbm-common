# Smart Boot Menu — Shared Libraries & Schemas (`sbm-common`)

Canonical Rust crates, JSON Schemas, and golden protocol test vectors implementing the normative specifications in [`smart-boot-menu/docs/specifications/`](https://github.com/smart-boot-menu/docs/tree/main/specifications).

## Crates

| Crate | `no_std` + `alloc`? | Purpose |
|---|---|---|
| `sbm-types` | **Yes** (`--no-default-features`) | Identifiers, `PlatformCapabilities`, `BootTarget`, `DiskIdentity`, `StorageOperationPlan`, `OsInstallPlan`, `OsCatalogEntry`, `ReleaseManifest`, `SbmError` |
| `sbm-protocol` | **Yes** (`--no-default-features`) | `ProtocolVersion` negotiation, `BootPolicy`, `BootCommand`, `BootAttemptRecord`, `LocalBootRequest`, `EfiHandoffPayload`, `RecoveryManifest`, `EnrollmentRequest/Response`, `AuthScope`, `CommandEnvelope`, `command_signing_preimage`, signed component schemas (`ComponentManifest`, `TrustKeySet`, `ComponentLedger`, `ComponentQuarantine`, `UiBundleConfig`, …), `component_signing_preimage`, `SBMC` framing |
| `sbm-verify` | **Yes** (`--no-default-features`) | Signed component verification: strict duplicate-key-rejecting JSON, Ed25519 `verify_strict`, payload format validators (PE32+, static ELF, QOI, `bundle.json`), anti-rollback ledger rules. The `sign` feature (host tools only) adds dev key generation and manifest signing |
| `sbm-schema` | `std` only | Exports 40 canonical JSON Schemas to `schemas/` and validates golden `test-vectors/` |

`command_signing_preimage` is Command Signing Profile v1: `COMMAND_SIGNING_DOMAIN_V1` followed by the compact JSON of every envelope field except `signature_ed25519_hex`. A UEFI verifier and `sbm-server` both call it. `test-vectors/command-signing.v1.json` locks a published test seed (not a production key) and the signatures for boot, recovery, and revoke. `test-vectors/command-envelope.v1.json` is the envelope shape.

`component_signing_preimage` is Component Signing Profile v1 (`docs/proposals/modular-signed-components-design.md` §4.3): `COMPONENT_SIGNING_DOMAIN_V1` (`sbm-comp-v1\0`) followed by the compact JSON of every `ComponentManifest` field except `signature_ed25519_hex`, with absent optional fields omitted. Verifiers call `sbm_verify::verify_component`, which uses `verify_strict`. `test-vectors/component-signing.v1.json` locks a published test seed, signatures for three manifests, and reject cases: tampering, `S + ℓ` malleability, duplicate keys, and unknown fields. Regenerate it with `cargo test -p sbm-verify -- --ignored regenerate_component_signing_vectors`. The golden test fails if the file is stale.

## Release manifest migration

`ReleaseManifest.media` defaults to an empty vector when reading existing 1.0 JSON. Follow Spec 07 and use `RELEASE_MANIFEST_SCHEMA_VERSION_V1_1` when producing media entries. Update Rust struct literals to include the new field. Consumers that distribute combined media must explicitly accept 1.1 and validate the media metadata. The schema file retains its v1 family name. Recovery, handoff, and command-envelope wire versions stay at 1.0.

## Verification Commands

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p sbm-types -p sbm-protocol -p sbm-verify --no-default-features --target x86_64-unknown-uefi
cargo check -p sbm-types -p sbm-protocol -p sbm-verify --no-default-features --target aarch64-unknown-uefi
cargo run -p sbm-schema -- schemas
```

## License

Dual-licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE).
