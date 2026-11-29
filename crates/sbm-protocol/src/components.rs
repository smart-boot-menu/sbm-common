//! Modular signed components: manifests, trust sets, ledgers, runtime state, and the
//! `SBMC` upload frame (docs/proposals/modular-signed-components-design.md §4, §9, App. A).
//!
//! Every on-disk document here is `#[serde(deny_unknown_fields)]` and carries
//! `schema_version: "1.0"`. Security-relevant files MUST be parsed through
//! `sbm_verify::parse_strict_json`, which also rejects duplicate object keys.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use sbm_types::{
    ComponentArch, ComponentId, KeyScope, PayloadFormat, SbmErrorCode, is_lower_hex,
    is_valid_asset_name, is_valid_build_id,
};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

use crate::ProtocolVersion;

/// Signing domain separator for component manifests (§4.3).
pub const COMPONENT_SIGNING_DOMAIN_V1: &[u8] = b"sbm-comp-v1\0";

/// Maximum size of a `*.sig.json` manifest (and the `SBMC` manifest section).
pub const MANIFEST_MAX_BYTES: usize = 16 * 1024;
/// Maximum size of `dev-keys.json` / `release-keys.json`.
pub const TRUST_KEYS_MAX_BYTES: usize = 16 * 1024;
/// Maximum size of `components/<arch>/ledger.json`.
pub const ARCH_LEDGER_MAX_BYTES: usize = 16 * 1024;
/// Maximum size of `components/common/ledger.json`.
pub const COMMON_LEDGER_MAX_BYTES: usize = 64 * 1024;
/// Maximum size of `quarantine.json` / `quarantine-ram.json`.
pub const QUARANTINE_MAX_BYTES: usize = 16 * 1024;
/// Maximum number of quarantine entries (FIFO eviction).
pub const QUARANTINE_MAX_ENTRIES: usize = 64;
/// Maximum size of small state files (`appearance.json`, `boot-state.json`, trial meta, identity).
pub const SMALL_STATE_MAX_BYTES: usize = 4 * 1024;
/// Maximum size of `/run/sbm/components/state.json`.
pub const RUNTIME_STATE_MAX_BYTES: usize = 32 * 1024;
/// Maximum number of distinct `uefi-logo` assets on one ESP.
pub const MAX_LOGO_ASSETS: usize = 32;

// ============================================================================
// Component manifest (§4.2)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ComponentManifest {
    /// MUST be `"1.0"`.
    pub schema_version: String,
    pub component: ComponentId,
    pub arch: ComponentArch,
    /// 1..=64 printable ASCII.
    pub version: String,
    /// 1..=64 ASCII `[A-Za-z0-9._-]`.
    pub build_id: String,
    /// MUST be `>=` the base OS epoch for this component.
    pub security_epoch: u32,
    /// `>= 1`; monotonic per ledger entry.
    pub sequence: u64,
    pub payload_format: PayloadFormat,
    pub payload_size: u64,
    /// 64 lowercase hex characters.
    pub payload_sha256: String,
    pub min_base_abi: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_base_abi: Option<u32>,
    pub ipc_protocol_min: ProtocolVersion,
    pub ipc_protocol_max: ProtocolVersion,
    /// Required iff `component == uefi-logo`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_name: Option<String>,
    pub key_scope: KeyScope,
    /// `"sha256:"` + 64 lowercase hex of `SHA-256(raw 32-byte Ed25519 public key)`.
    pub key_id: String,
    pub issued_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    /// 128 lowercase hex characters (64-byte Ed25519 signature).
    pub signature_ed25519_hex: String,
}

impl ComponentManifest {
    /// Ledger slot key: `"<component>"` or `"uefi-logo/<asset_name>"`.
    pub fn slot_key(&self) -> String {
        slot_key(self.component, self.asset_name.as_deref())
    }

    /// Ledger entry key: `"<slot_key>:<key_scope>"`.
    pub fn entry_key(&self) -> String {
        entry_key(&self.slot_key(), self.key_scope)
    }
}

/// Ledger slot key for a component (and logo asset name).
pub fn slot_key(component: ComponentId, asset_name: Option<&str>) -> String {
    match (component, asset_name) {
        (ComponentId::UefiLogo, Some(asset)) => format!("uefi-logo/{asset}"),
        (component, _) => component.as_str().to_string(),
    }
}

/// Ledger entry key for a slot and scope.
pub fn entry_key(slot_key: &str, scope: KeyScope) -> String {
    format!("{slot_key}:{}", scope.as_str())
}

// ============================================================================
// Trust anchors (§4.1, App. A.1)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TrustKey {
    pub key_id: String,
    pub label: String,
    pub public_key_ed25519_hex: String,
    pub allowed_components: Vec<ComponentId>,
    pub created_at_unix: i64,
    #[serde(default)]
    pub expires_at_unix: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TrustKeySet {
    pub schema_version: String,
    pub scope: KeyScope,
    pub keys: Vec<TrustKey>,
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
}

impl TrustKeySet {
    pub fn empty(scope: KeyScope) -> Self {
        Self {
            schema_version: sbm_types::SCHEMA_VERSION_V1.to_string(),
            scope,
            keys: Vec::new(),
            revoked_key_ids: Vec::new(),
        }
    }

    pub fn find(&self, key_id: &str) -> Option<&TrustKey> {
        self.keys.iter().find(|k| k.key_id == key_id)
    }
}

// ============================================================================
// Anti-rollback ledger (§4.5, App. A.2)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PinnedOverride {
    pub build_id: String,
    pub payload_sha256: String,
    pub sequence: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LedgerEntry {
    pub highest_sequence: u64,
    #[serde(default)]
    pub pinned_override: Option<PinnedOverride>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PrevRef {
    pub key_scope: KeyScope,
    pub build_id: String,
    pub payload_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LedgerSlot {
    pub active_key_scope: KeyScope,
    pub active_build_id: String,
    #[serde(default)]
    pub prev_ref: Option<PrevRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ComponentLedger {
    pub schema_version: String,
    /// Keyed by `"<slot_key>:<key_scope>"`.
    #[serde(default)]
    pub entries: BTreeMap<String, LedgerEntry>,
    /// Keyed by `"<slot_key>"`.
    #[serde(default)]
    pub slots: BTreeMap<String, LedgerSlot>,
}

impl Default for ComponentLedger {
    fn default() -> Self {
        Self {
            schema_version: sbm_types::SCHEMA_VERSION_V1.to_string(),
            entries: BTreeMap::new(),
            slots: BTreeMap::new(),
        }
    }
}

impl ComponentLedger {
    pub fn entry(&self, entry_key: &str) -> Option<&LedgerEntry> {
        self.entries.get(entry_key)
    }

    pub fn highest_sequence(&self, entry_key: &str) -> u64 {
        self.entries
            .get(entry_key)
            .map_or(0, |e| e.highest_sequence)
    }

    pub fn slot(&self, slot_key: &str) -> Option<&LedgerSlot> {
        self.slots.get(slot_key)
    }

    /// Number of distinct `uefi-logo/<asset>` slots recorded.
    pub fn logo_slot_count(&self) -> usize {
        self.slots
            .keys()
            .filter(|k| k.starts_with("uefi-logo/"))
            .count()
    }
}

// ============================================================================
// Quarantine (§7.1, App. A.3)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct QuarantineEntry {
    pub component: ComponentId,
    #[serde(default)]
    pub asset_name: Option<String>,
    pub build_id: String,
    pub sha256: String,
    pub reason: String,
    pub recorded_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ComponentQuarantine {
    pub schema_version: String,
    #[serde(default)]
    pub entries: Vec<QuarantineEntry>,
}

impl Default for ComponentQuarantine {
    fn default() -> Self {
        Self {
            schema_version: sbm_types::SCHEMA_VERSION_V1.to_string(),
            entries: Vec::new(),
        }
    }
}

impl ComponentQuarantine {
    /// Whether this exact build of a component is quarantined.
    pub fn contains(
        &self,
        component: ComponentId,
        asset_name: Option<&str>,
        build_id: &str,
        sha256: &str,
    ) -> bool {
        self.entries.iter().any(|e| {
            e.component == component
                && e.asset_name.as_deref() == asset_name
                && (e.build_id == build_id || e.sha256 == sha256)
        })
    }

    /// Append with FIFO eviction to at most [`QUARANTINE_MAX_ENTRIES`].
    pub fn push(&mut self, entry: QuarantineEntry) {
        if self.contains(
            entry.component,
            entry.asset_name.as_deref(),
            &entry.build_id,
            &entry.sha256,
        ) {
            return;
        }
        self.entries.push(entry);
        while self.entries.len() > QUARANTINE_MAX_ENTRIES {
            self.entries.remove(0);
        }
    }

    /// Drop every quarantine record for a component slot.
    pub fn clear_component(&mut self, component: ComponentId, asset_name: Option<&str>) {
        self.entries
            .retain(|e| !(e.component == component && e.asset_name.as_deref() == asset_name));
    }
}

// ============================================================================
// Shared appearance (§3.3, App. A.4)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AppearanceConfig {
    pub schema_version: String,
    pub dark: bool,
    pub high_contrast: bool,
    pub tinted: bool,
}

impl Default for AppearanceConfig {
    fn default() -> Self {
        Self::new(true, false, false)
    }
}

impl AppearanceConfig {
    pub fn new(dark: bool, high_contrast: bool, tinted: bool) -> Self {
        Self {
            schema_version: sbm_types::SCHEMA_VERSION_V1.to_string(),
            dark,
            high_contrast,
            tinted,
        }
    }
}

/// Signed `\EFI\sbm\bundle.json` (`uefi-bundle`). `custom_ui_efi` is intentionally absent,
/// so `deny_unknown_fields` rejects it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UiBundleConfig {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub hardware_logos: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qoi_logos_cached: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_theme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_tint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_timeout_seconds: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_timeout_seconds: Option<u16>,
}

impl UiBundleConfig {
    /// Appearance defaults implied by `default_theme` / `color_tint`.
    pub fn appearance(&self) -> AppearanceConfig {
        let mut out = AppearanceConfig::default();
        if let Some(theme) = self.default_theme.as_deref() {
            match theme {
                "light" => (out.dark, out.high_contrast) = (false, false),
                "dark" => (out.dark, out.high_contrast) = (true, false),
                "high-contrast-light" | "hc-light" => (out.dark, out.high_contrast) = (false, true),
                "high-contrast-dark" | "hc-dark" => (out.dark, out.high_contrast) = (true, true),
                _ => {}
            }
        }
        if let Some(tinted) = self.color_tint {
            out.tinted = tinted;
        }
        out
    }
}

// ============================================================================
// UEFI trial / crash-loop state (§6.3, App. A.5–A.6)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum UefiUiSlot {
    Active,
    Prev,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UefiUiBootState {
    pub schema_version: String,
    pub slot: UefiUiSlot,
    pub sha256: String,
    pub unconfirmed_boots: u32,
}

/// `uefi-{boot,ui}.trial.meta.json` and the volatile `Sbm{,Ui}TrialConfirmed` EFI variables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UefiTrialMeta {
    pub schema_version: String,
    pub trial_sha256: String,
    pub build_id: String,
    pub trial_nonce: String,
}

impl UefiTrialMeta {
    pub fn is_well_formed(&self) -> bool {
        self.schema_version == sbm_types::SCHEMA_VERSION_V1
            && is_lower_hex(&self.trial_sha256, 64)
            && is_lower_hex(&self.trial_nonce, 64)
            && is_valid_build_id(&self.build_id)
    }
}

/// SBM vendor GUID for `SbmTrialConfirmed` / `SbmUiTrialConfirmed`.
pub const SBM_VENDOR_GUID: &str = "d8f4a21c-7b6e-4c91-9e32-8a5c1f0e3b40";
/// `efivarfs` attribute prefix for `BOOTSERVICE_ACCESS | RUNTIME_ACCESS` (volatile).
pub const EFIVARFS_VOLATILE_ATTRS: [u8; 4] = [0x06, 0x00, 0x00, 0x00];

// ============================================================================
// Backing disk identity & runtime state (App. A.7–A.8)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BackingDiskIdentity {
    pub schema_version: String,
    pub gpt_disk_guid: String,
    pub root_partuuid: String,
    pub verity_partuuid: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ComponentSource {
    Base,
    Ram,
    Storage,
    Prev,
    Trial,
    BuiltIn,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ComponentStatus {
    pub component: ComponentId,
    #[serde(default)]
    pub asset_name: Option<String>,
    pub source: ComponentSource,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub build_id: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub security_epoch: Option<u32>,
    #[serde(default)]
    pub sequence: Option<u64>,
    #[serde(default)]
    pub ipc_protocol_min: Option<ProtocolVersion>,
    #[serde(default)]
    pub ipc_protocol_max: Option<ProtocolVersion>,
    #[serde(default)]
    pub key_scope: Option<KeyScope>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub rollback_available: bool,
    #[serde(default)]
    pub quarantined_fallback: bool,
    #[serde(default)]
    pub note: Option<String>,
}

impl ComponentStatus {
    /// Status of an immutable base (or built-in UEFI) component.
    pub fn base(component: ComponentId, note: Option<&str>) -> Self {
        Self {
            component,
            asset_name: None,
            source: if component.is_linux() {
                ComponentSource::Base
            } else {
                ComponentSource::BuiltIn
            },
            version: None,
            build_id: None,
            sha256: None,
            security_epoch: None,
            sequence: None,
            ipc_protocol_min: None,
            ipc_protocol_max: None,
            key_scope: None,
            key_id: None,
            rollback_available: false,
            quarantined_fallback: false,
            note: note.map(ToString::to_string),
        }
    }

    /// Status of a verified override described by `manifest`.
    pub fn from_manifest(manifest: &ComponentManifest, source: ComponentSource) -> Self {
        Self {
            component: manifest.component,
            asset_name: manifest.asset_name.clone(),
            source,
            version: Some(manifest.version.clone()),
            build_id: Some(manifest.build_id.clone()),
            sha256: Some(manifest.payload_sha256.clone()),
            security_epoch: Some(manifest.security_epoch),
            sequence: Some(manifest.sequence),
            ipc_protocol_min: Some(manifest.ipc_protocol_min),
            ipc_protocol_max: Some(manifest.ipc_protocol_max),
            key_scope: Some(manifest.key_scope),
            key_id: Some(manifest.key_id.clone()),
            rollback_available: false,
            quarantined_fallback: false,
            note: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RuntimeComponentState {
    pub schema_version: String,
    pub base_abi: u32,
    pub production_trust: bool,
    pub boot_esp_resolved: bool,
    #[serde(default)]
    pub components: Vec<ComponentStatus>,
}

impl RuntimeComponentState {
    pub fn status(&self, component: ComponentId) -> Option<&ComponentStatus> {
        self.components.iter().find(|c| c.component == component)
    }

    pub fn dev_signed_active(&self) -> bool {
        self.components
            .iter()
            .any(|c| c.key_scope == Some(KeyScope::Dev) && c.source != ComponentSource::Base)
    }
}

/// Readiness marker written atomically by a supervised service (§7.1):
/// `/run/sbm/cored.ready` and `/run/sbm/ui/ready`. The supervisor requires
/// `pid == <supervised child pid>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ServiceReady {
    pub pid: u32,
    pub build_id: String,
}

/// Cap for readiness / reload markers.
pub const MARKER_MAX_BYTES: usize = 512;

/// Persistence of a staged `cored` self-reload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum StagedReloadMode {
    Ram,
    Storage,
}

/// `/run/sbm/components/reload-cored.pending` (§7.2): `{"mode":"ram"|"storage"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CoredReloadPending {
    pub mode: StagedReloadMode,
}

// ============================================================================
// Base OS release metadata (`/usr/lib/sbm/release`, §3.2.6)
// ============================================================================

/// Parsed immutable base OS release metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseOsRelease {
    pub version: String,
    pub base_abi: u32,
    pub build_unix: i64,
    pub production_trust: bool,
    pub ipc_min: ProtocolVersion,
    pub ipc_max: ProtocolVersion,
    /// Per-component `SBM_BASE_EPOCH_*` floors (missing keys default to `1`).
    pub epochs: BTreeMap<ComponentId, u32>,
}

impl BaseOsRelease {
    /// Floor `security_epoch` for a component.
    pub fn base_epoch(&self, component: ComponentId) -> u32 {
        self.epochs.get(&component).copied().unwrap_or(1)
    }

    /// Parse `KEY=VALUE` lines. Unknown keys are ignored; malformed known keys fail closed.
    /// A missing `SBM_PRODUCTION_TRUST` is treated as production (`1`).
    pub fn parse(text: &str) -> Result<Self, SbmErrorCode> {
        let mut out = Self {
            version: String::new(),
            base_abi: 1,
            build_unix: 0,
            production_trust: true,
            ipc_min: crate::PROTOCOL_V1,
            ipc_max: crate::PROTOCOL_V1,
            epochs: BTreeMap::new(),
        };
        let bad = || SbmErrorCode::InvalidSchema;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim().trim_matches('"');
            match key.trim() {
                "SBM_VERSION" => out.version = value.to_string(),
                "SBM_BASE_ABI" => out.base_abi = value.parse().map_err(|_| bad())?,
                "SBM_BASE_BUILD_UNIX" => out.build_unix = value.parse().map_err(|_| bad())?,
                "SBM_PRODUCTION_TRUST" => {
                    out.production_trust = match value {
                        "0" => false,
                        "1" => true,
                        _ => return Err(bad()),
                    }
                }
                "SBM_BASE_IPC_MIN" => out.ipc_min = parse_protocol(value).ok_or_else(bad)?,
                "SBM_BASE_IPC_MAX" => out.ipc_max = parse_protocol(value).ok_or_else(bad)?,
                other => {
                    if let Some(suffix) = other.strip_prefix("SBM_BASE_EPOCH_")
                        && let Some(component) = ComponentId::ALL
                            .into_iter()
                            .find(|c| c.epoch_key() == suffix)
                    {
                        out.epochs
                            .insert(component, value.parse().map_err(|_| bad())?);
                    }
                }
            }
        }
        if out.base_abi == 0 || out.ipc_min > out.ipc_max {
            return Err(bad());
        }
        Ok(out)
    }
}

/// Parse `"<major>.<minor>"`.
pub fn parse_protocol(text: &str) -> Option<ProtocolVersion> {
    let (major, minor) = text.split_once('.')?;
    Some(ProtocolVersion {
        major: major.parse().ok()?,
        minor: minor.parse().ok()?,
    })
}

// ============================================================================
// `SBMC` framed upload (§9.1)
// ============================================================================

pub const SBMC_MAGIC: &[u8; 4] = b"SBMC";
pub const SBMC_FORMAT_VERSION: u16 = 1;
/// `magic(4) + format_version(2) + manifest_len(4)`.
pub const SBMC_HEADER_LEN: usize = 10;
pub const SBMC_CONTENT_TYPE: &str = "application/vnd.sbm.component+v1";

/// Parse the fixed 10-byte `SBMC` header and return `manifest_len`.
pub fn parse_sbmc_header(header: &[u8]) -> Result<u32, SbmErrorCode> {
    if header.len() < SBMC_HEADER_LEN || &header[..4] != SBMC_MAGIC {
        return Err(SbmErrorCode::InvalidComponentFrame);
    }
    let version = u16::from_be_bytes([header[4], header[5]]);
    if version != SBMC_FORMAT_VERSION {
        return Err(SbmErrorCode::InvalidComponentFrame);
    }
    let len = u32::from_be_bytes([header[6], header[7], header[8], header[9]]);
    if len == 0 || len as usize > MANIFEST_MAX_BYTES {
        return Err(SbmErrorCode::InvalidComponentFrame);
    }
    Ok(len)
}

/// Total `SBMC` length for a manifest section and payload, or `None` on overflow.
pub fn sbmc_expected_total(manifest_len: u32, payload_size: u64) -> Option<u64> {
    (SBMC_HEADER_LEN as u64)
        .checked_add(u64::from(manifest_len))?
        .checked_add(payload_size)
}

/// Encode an `SBMC` frame from manifest JSON bytes and the payload.
pub fn encode_sbmc(manifest_json: &[u8], payload: &[u8]) -> Result<Vec<u8>, SbmErrorCode> {
    if manifest_json.is_empty() || manifest_json.len() > MANIFEST_MAX_BYTES {
        return Err(SbmErrorCode::InvalidComponentFrame);
    }
    let mut out = Vec::with_capacity(SBMC_HEADER_LEN + manifest_json.len() + payload.len());
    out.extend_from_slice(SBMC_MAGIC);
    out.extend_from_slice(&SBMC_FORMAT_VERSION.to_be_bytes());
    out.extend_from_slice(&(manifest_json.len() as u32).to_be_bytes());
    out.extend_from_slice(manifest_json);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Split a complete in-memory `SBMC` frame into `(manifest_json, payload)`.
pub fn split_sbmc(frame: &[u8]) -> Result<(&[u8], &[u8]), SbmErrorCode> {
    let len = parse_sbmc_header(frame)? as usize;
    let end = SBMC_HEADER_LEN
        .checked_add(len)
        .ok_or(SbmErrorCode::InvalidComponentFrame)?;
    if frame.len() < end {
        return Err(SbmErrorCode::InvalidComponentFrame);
    }
    Ok((&frame[SBMC_HEADER_LEN..end], &frame[end..]))
}

// ============================================================================
// `uefi-ui` LoadOptions launch contract (§6.3.B.1)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiLaunchRole {
    Trial,
    Active,
    Prev,
}

impl UiLaunchRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trial => "trial",
            Self::Active => "active",
            Self::Prev => "prev",
        }
    }
}

/// `sbm-ui-role=<trial|active|prev>;sha256=<64hex>;build_id=<str>[;nonce=<64hex>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiLaunchOptions {
    pub role: UiLaunchRole,
    pub sha256: String,
    pub build_id: String,
    pub nonce: Option<String>,
}

impl UiLaunchOptions {
    pub fn encode(&self) -> Result<String, SbmErrorCode> {
        if !is_lower_hex(&self.sha256, 64)
            || !is_valid_build_id(&self.build_id)
            || (self.role == UiLaunchRole::Trial) != self.nonce.is_some()
            || self.nonce.as_deref().is_some_and(|n| !is_lower_hex(n, 64))
        {
            return Err(SbmErrorCode::InvalidSchema);
        }
        let mut out = format!(
            "sbm-ui-role={};sha256={};build_id={}",
            self.role.as_str(),
            self.sha256,
            self.build_id
        );
        if let Some(nonce) = &self.nonce {
            out.push_str(";nonce=");
            out.push_str(nonce);
        }
        Ok(out)
    }

    /// Parse load options. Returns `Ok(None)` when no `sbm-ui-role=` is present.
    /// Any malformed SBM role string is an error.
    pub fn parse(text: &str) -> Result<Option<Self>, SbmErrorCode> {
        let text = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());
        let Some(start) = text.find("sbm-ui-role=") else {
            return Ok(None);
        };
        let bad = SbmErrorCode::InvalidSchema;
        let mut role = None;
        let mut sha256 = None;
        let mut build_id = None;
        let mut nonce = None;
        for field in text[start..].split(';') {
            let (key, value) = field.split_once('=').ok_or(bad)?;
            let slot = match key {
                "sbm-ui-role" => {
                    let parsed = match value {
                        "trial" => UiLaunchRole::Trial,
                        "active" => UiLaunchRole::Active,
                        "prev" => UiLaunchRole::Prev,
                        _ => return Err(bad),
                    };
                    if role.replace(parsed).is_some() {
                        return Err(bad);
                    }
                    continue;
                }
                "sha256" => &mut sha256,
                "build_id" => &mut build_id,
                "nonce" => &mut nonce,
                _ => return Err(bad),
            };
            if slot.replace(value.to_string()).is_some() {
                return Err(bad);
            }
        }
        let options = Self {
            role: role.ok_or(bad)?,
            sha256: sha256.ok_or(bad)?,
            build_id: build_id.ok_or(bad)?,
            nonce,
        };
        options.encode()?;
        Ok(Some(options))
    }
}

// ============================================================================
// Signing preimage helpers (§4.3)
// ============================================================================

/// Structural checks on manifest fields that do not need trust material (§4.3 steps 1–3,
/// excluding expected component/arch, which the verifier supplies).
pub fn manifest_fields_well_formed(manifest: &ComponentManifest) -> bool {
    manifest.schema_version == sbm_types::SCHEMA_VERSION_V1
        && manifest.payload_format == manifest.component.expected_format()
        && manifest.component.allows_arch(manifest.arch)
        && sbm_types::is_valid_component_version(&manifest.version)
        && is_valid_build_id(&manifest.build_id)
        && manifest.sequence >= 1
        && (1..=manifest.component.max_bytes()).contains(&manifest.payload_size)
        && is_lower_hex(&manifest.payload_sha256, 64)
        && manifest.min_base_abi >= 1
        && manifest
            .max_base_abi
            .is_none_or(|max| max >= manifest.min_base_abi)
        && manifest.ipc_protocol_min <= manifest.ipc_protocol_max
        && match (manifest.component, manifest.asset_name.as_deref()) {
            (ComponentId::UefiLogo, Some(name)) => is_valid_asset_name(name),
            (ComponentId::UefiLogo, None) => false,
            (_, other) => other.is_none(),
        }
        && manifest
            .key_id
            .strip_prefix("sha256:")
            .is_some_and(|hex| is_lower_hex(hex, 64))
        && manifest.issued_at_unix > 0
        && manifest
            .expires_at_unix
            .is_none_or(|exp| exp > manifest.issued_at_unix)
        && is_lower_hex(&manifest.signature_ed25519_hex, 128)
}

// ============================================================================
// LAN component API (`:7483 /v1/components/*`, §9.2)
// ============================================================================

/// `POST /v1/components/deploy?mode=…`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DeployMode {
    Ram,
    Storage,
    Trial,
}

impl DeployMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ram => "ram",
            Self::Storage => "storage",
            Self::Trial => "trial",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Self::Ram, Self::Storage, Self::Trial]
            .into_iter()
            .find(|m| m.as_str() == text)
    }

    /// Whether `component` may be deployed in this mode (§6.1): `ram` is Linux-only,
    /// `trial` is `uefi-boot`/`uefi-ui` only, `storage` accepts every component.
    pub fn allows(self, component: ComponentId) -> bool {
        match self {
            Self::Ram => component.is_linux(),
            Self::Trial => component.is_uefi_executable(),
            Self::Storage => true,
        }
    }
}

/// `POST /v1/components/reset` scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ResetScope {
    Ram,
    Trial,
    Storage,
    All,
}

impl ResetScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ram => "ram",
            Self::Trial => "trial",
            Self::Storage => "storage",
            Self::All => "all",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Self::Ram, Self::Trial, Self::Storage, Self::All]
            .into_iter()
            .find(|s| s.as_str() == text)
    }
}

/// `POST /v1/components/rollback` destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RollbackTarget {
    Prev,
    Base,
}

/// `GET /v1/components`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ComponentsReport {
    pub schema_version: String,
    pub base_abi: u32,
    pub production_trust: bool,
    pub dev_keys_enrolled: u32,
    /// Highest accepted `sequence` per `"<slot_key>:<scope>"` ledger entry, so clients can
    /// pick a fresh default `--sequence` (§9.4).
    #[serde(default)]
    pub highest_sequences: BTreeMap<String, u64>,
    #[serde(default)]
    pub components: Vec<ComponentStatus>,
}

/// `POST /v1/components/deploy` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DeployResponse {
    pub ok: bool,
    pub component: ComponentId,
    #[serde(default)]
    pub asset_name: Option<String>,
    pub mode: DeployMode,
    pub version: String,
    pub build_id: String,
    pub sha256: String,
    pub key_scope: KeyScope,
    #[serde(default)]
    pub reloading: bool,
    #[serde(default)]
    pub rebooting: bool,
}

/// `POST /v1/components/promote` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PromoteRequest {
    pub component: ComponentId,
    #[serde(default)]
    pub bitlocker_ack: bool,
    #[serde(default)]
    pub allow_downgrade: bool,
    #[serde(default)]
    pub reboot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PromoteResponse {
    pub ok: bool,
    pub component: ComponentId,
    pub promoted_from: ComponentSource,
    pub sha256: String,
}

/// `POST /v1/components/rollback` body. `asset_name` is required iff `uefi-logo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RollbackRequest {
    pub component: ComponentId,
    #[serde(default)]
    pub asset_name: Option<String>,
    pub to: RollbackTarget,
    #[serde(default)]
    pub bitlocker_ack: bool,
    #[serde(default)]
    pub reboot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RollbackResponse {
    pub ok: bool,
    pub component: ComponentId,
    #[serde(default)]
    pub asset_name: Option<String>,
    pub active_source: ComponentSource,
    #[serde(default)]
    pub sha256: Option<String>,
}

/// `POST /v1/components/reset` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ResetRequest {
    pub scope: ResetScope,
    #[serde(default)]
    pub bitlocker_ack: bool,
    #[serde(default)]
    pub reboot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ResetResponse {
    pub ok: bool,
    pub scope: ResetScope,
    #[serde(default)]
    pub reset_components: Vec<ComponentId>,
}

/// Error body for every non-2xx component API response: `{"code","error"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ApiError {
    pub code: SbmErrorCode,
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PROTOCOL_V1, component_canonical_json, component_signing_preimage};
    use alloc::vec;

    fn manifest() -> ComponentManifest {
        ComponentManifest {
            schema_version: "1.0".into(),
            component: ComponentId::RecoveryUi,
            arch: ComponentArch::X86_64,
            version: "26.11.28-dev.1".into(),
            build_id: "dev-a1b2c3d4-1795900123".into(),
            security_epoch: 1,
            sequence: 1,
            payload_format: PayloadFormat::ElfStaticMusl,
            payload_size: 1_652_696,
            payload_sha256: "c".repeat(64),
            min_base_abi: 1,
            max_base_abi: None,
            ipc_protocol_min: PROTOCOL_V1,
            ipc_protocol_max: PROTOCOL_V1,
            asset_name: None,
            key_scope: KeyScope::Dev,
            key_id: format!("sha256:{}", "9".repeat(64)),
            issued_at_unix: 1_795_900_123,
            expires_at_unix: None,
            signature_ed25519_hex: "0".repeat(128),
        }
    }

    #[test]
    fn canonical_json_follows_field_order_and_omits_none() {
        let m = manifest();
        let json = String::from_utf8(component_canonical_json(&m).unwrap()).unwrap();
        assert!(json.starts_with(
            r#"{"schema_version":"1.0","component":"recovery-ui","arch":"x86_64","version":"26.11.28-dev.1""#
        ));
        assert!(json.ends_with(r#""key_scope":"dev","key_id":"sha256:9999999999999999999999999999999999999999999999999999999999999999","issued_at_unix":1795900123}"#));
        for absent in ["max_base_abi", "asset_name", "expires_at_unix", "signature"] {
            assert!(!json.contains(absent), "{absent} must be omitted");
        }
        let preimage = component_signing_preimage(&m).unwrap();
        assert_eq!(
            &preimage[..COMPONENT_SIGNING_DOMAIN_V1.len()],
            COMPONENT_SIGNING_DOMAIN_V1
        );
        assert_eq!(
            &preimage[COMPONENT_SIGNING_DOMAIN_V1.len()..],
            json.as_bytes()
        );

        // The signature never contributes to its own preimage.
        let mut resigned = m.clone();
        resigned.signature_ed25519_hex = "f".repeat(128);
        assert_eq!(component_signing_preimage(&resigned).unwrap(), preimage);

        let mut logo = m;
        logo.component = ComponentId::UefiLogo;
        logo.asset_name = Some("hp".into());
        logo.expires_at_unix = Some(1_795_999_999);
        let json = String::from_utf8(component_canonical_json(&logo).unwrap()).unwrap();
        assert!(
            json.contains(
                r#""ipc_protocol_max":{"major":1,"minor":0},"asset_name":"hp","key_scope""#
            )
        );
        assert!(json.contains(r#""issued_at_unix":1795900123,"expires_at_unix":1795999999}"#));
    }

    #[test]
    fn manifest_field_validation() {
        assert!(manifest_fields_well_formed(&manifest()));
        let cases: [fn(&mut ComponentManifest); 10] = [
            |m| m.schema_version = "1.1".into(),
            |m| m.payload_format = PayloadFormat::PeEfi,
            |m| m.arch = ComponentArch::Any,
            |m| m.build_id = "has space".into(),
            |m| m.sequence = 0,
            |m| m.payload_size = 0,
            |m| m.payload_sha256 = "C".repeat(64),
            |m| m.asset_name = Some("hp".into()),
            |m| m.key_id = "9".repeat(64),
            |m| m.expires_at_unix = Some(m.issued_at_unix),
        ];
        for mutate in cases {
            let mut m = manifest();
            mutate(&mut m);
            assert!(!manifest_fields_well_formed(&m), "{m:?}");
        }
        let mut logo = manifest();
        logo.component = ComponentId::UefiLogo;
        logo.arch = ComponentArch::Any;
        logo.payload_format = PayloadFormat::QoiImage;
        logo.payload_size = 22;
        assert!(
            !manifest_fields_well_formed(&logo),
            "logo without asset name"
        );
        logo.asset_name = Some("hp".into());
        assert!(manifest_fields_well_formed(&logo));
    }

    #[test]
    fn ledger_keys() {
        let mut m = manifest();
        assert_eq!(m.slot_key(), "recovery-ui");
        assert_eq!(m.entry_key(), "recovery-ui:dev");
        m.component = ComponentId::UefiLogo;
        m.asset_name = Some("hp".into());
        m.key_scope = KeyScope::Release;
        assert_eq!(m.slot_key(), "uefi-logo/hp");
        assert_eq!(m.entry_key(), "uefi-logo/hp:release");

        let mut ledger = ComponentLedger::default();
        let slot = LedgerSlot {
            active_key_scope: KeyScope::Dev,
            active_build_id: "b".into(),
            prev_ref: None,
        };
        ledger.slots.insert("uefi-logo/hp".into(), slot.clone());
        ledger.slots.insert("uefi-logo/dell".into(), slot.clone());
        ledger.slots.insert("uefi-ui".into(), slot);
        assert_eq!(ledger.logo_slot_count(), 2);
        assert_eq!(ledger.highest_sequence("uefi-ui:dev"), 0);
    }

    #[test]
    fn quarantine_dedups_and_evicts_fifo() {
        let entry = |i: usize| QuarantineEntry {
            component: ComponentId::Cored,
            asset_name: None,
            build_id: format!("b{i}"),
            sha256: format!("{i:064x}"),
            reason: "crash_loop".into(),
            recorded_at_unix: i as i64,
        };
        let mut q = ComponentQuarantine::default();
        q.push(entry(0));
        q.push(entry(0));
        assert_eq!(q.entries.len(), 1);
        assert!(q.contains(ComponentId::Cored, None, "b0", "x"));
        assert!(q.contains(ComponentId::Cored, None, "x", &format!("{:064x}", 0)));
        assert!(!q.contains(ComponentId::Ctl, None, "b0", "x"));
        for i in 1..=QUARANTINE_MAX_ENTRIES {
            q.push(entry(i));
        }
        assert_eq!(q.entries.len(), QUARANTINE_MAX_ENTRIES);
        assert!(
            !q.contains(ComponentId::Cored, None, "b0", "x"),
            "oldest evicted"
        );
        q.clear_component(ComponentId::Cored, None);
        assert!(q.entries.is_empty());
    }

    #[test]
    fn sbmc_frames() {
        let frame = encode_sbmc(b"{}", b"payload").unwrap();
        assert_eq!(&frame[..10], b"SBMC\x00\x01\x00\x00\x00\x02");
        assert_eq!(split_sbmc(&frame).unwrap(), (&b"{}"[..], &b"payload"[..]));
        assert_eq!(sbmc_expected_total(2, 7), Some(frame.len() as u64));
        assert_eq!(sbmc_expected_total(1, u64::MAX), None);

        let reject = |bytes: &[u8]| split_sbmc(bytes).unwrap_err();
        assert_eq!(
            reject(b"SBMX\x00\x01\x00\x00\x00\x02{}"),
            SbmErrorCode::InvalidComponentFrame
        );
        assert_eq!(
            reject(b"SBMC\x00\x02\x00\x00\x00\x02{}"),
            SbmErrorCode::InvalidComponentFrame
        );
        assert_eq!(
            reject(b"SBMC\x00\x01\x00\x00\x00\x00"),
            SbmErrorCode::InvalidComponentFrame
        );
        assert_eq!(
            reject(b"SBMC\x00\x01\x00\x00\x40\x01"),
            SbmErrorCode::InvalidComponentFrame
        );
        assert_eq!(
            reject(b"SBMC\x00\x01\x00\x00\x00\x05{}"),
            SbmErrorCode::InvalidComponentFrame
        );
        assert_eq!(reject(b"SBMC\x00"), SbmErrorCode::InvalidComponentFrame);
        assert!(encode_sbmc(b"", b"x").is_err());
        assert!(encode_sbmc(&vec![b' '; MANIFEST_MAX_BYTES + 1], b"x").is_err());
    }

    #[test]
    fn ui_launch_options_roundtrip_and_reject_ambiguity() {
        let sha = "a".repeat(64);
        let nonce = "b".repeat(64);
        let trial = UiLaunchOptions {
            role: UiLaunchRole::Trial,
            sha256: sha.clone(),
            build_id: "dev-1".into(),
            nonce: Some(nonce.clone()),
        };
        let text = trial.encode().unwrap();
        assert_eq!(
            text,
            format!("sbm-ui-role=trial;sha256={sha};build_id=dev-1;nonce={nonce}")
        );
        assert_eq!(UiLaunchOptions::parse(&text).unwrap(), Some(trial.clone()));
        // Firmware passes the image path first and may NUL-terminate the UCS-2 string.
        let loaded = format!("\\EFI\\sbm\\uefi-ui.efi {text}\0");
        assert_eq!(UiLaunchOptions::parse(&loaded).unwrap(), Some(trial));
        assert_eq!(
            UiLaunchOptions::parse("\\EFI\\BOOT\\BOOTX64.EFI").unwrap(),
            None
        );

        for bad in [
            format!("sbm-ui-role=trial;sha256={sha};build_id=dev-1"),
            format!("sbm-ui-role=active;sha256={sha};build_id=dev-1;nonce={nonce}"),
            format!("sbm-ui-role=active;sha256={sha};sha256={sha};build_id=dev-1"),
            format!("sbm-ui-role=active;sha256={sha};build_id=dev-1;extra=1"),
            format!("sbm-ui-role=root;sha256={sha};build_id=dev-1"),
            format!("sbm-ui-role=prev;sha256={};build_id=dev-1", "A".repeat(64)),
            format!("sbm-ui-role=prev;sha256={sha};build_id=dev 1"),
            "sbm-ui-role=prev".into(),
        ] {
            assert!(UiLaunchOptions::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn base_release_parsing() {
        let release = BaseOsRelease::parse(
            "# comment\nSBM_VERSION=\"26.11.28\"\nSBM_BASE_ABI=2\nSBM_BASE_BUILD_UNIX=1795000000\n\
             SBM_PRODUCTION_TRUST=0\nSBM_BASE_IPC_MIN=1.0\nSBM_BASE_IPC_MAX=1.2\n\
             SBM_BASE_EPOCH_CORED=3\nSBM_BASE_EPOCH_UNKNOWN=9\nOTHER=x\n",
        )
        .unwrap();
        assert_eq!(release.version, "26.11.28");
        assert_eq!(release.base_abi, 2);
        assert_eq!(release.build_unix, 1_795_000_000);
        assert!(!release.production_trust);
        assert_eq!(release.ipc_max, ProtocolVersion { major: 1, minor: 2 });
        assert_eq!(release.base_epoch(ComponentId::Cored), 3);
        assert_eq!(release.base_epoch(ComponentId::Ctl), 1);

        assert!(
            BaseOsRelease::parse("").unwrap().production_trust,
            "missing => production"
        );
        for bad in [
            "SBM_PRODUCTION_TRUST=yes",
            "SBM_BASE_ABI=0",
            "SBM_BASE_ABI=x",
            "SBM_BASE_EPOCH_CORED=-1",
            "SBM_BASE_IPC_MIN=2.0\nSBM_BASE_IPC_MAX=1.0",
        ] {
            assert!(BaseOsRelease::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn appearance_from_bundle_and_trial_meta_shape() {
        let mut bundle = UiBundleConfig {
            schema_version: "1.1".into(),
            generated_by: None,
            ui: None,
            profile: None,
            tools: vec![],
            hardware_logos: vec![],
            qoi_logos_cached: None,
            default_theme: Some("hc-light".into()),
            color_tint: Some(true),
            cache_policy: None,
            boot_mode: None,
            cloud_timeout_seconds: None,
            local_timeout_seconds: None,
        };
        assert_eq!(
            bundle.appearance(),
            AppearanceConfig::new(false, true, true)
        );
        bundle.default_theme = None;
        bundle.color_tint = None;
        assert_eq!(bundle.appearance(), AppearanceConfig::default());

        let mut meta = UefiTrialMeta {
            schema_version: "1.0".into(),
            trial_sha256: "a".repeat(64),
            build_id: "b1".into(),
            trial_nonce: "c".repeat(64),
        };
        assert!(meta.is_well_formed());
        meta.trial_nonce.pop();
        assert!(!meta.is_well_formed());
    }

    #[test]
    fn deploy_mode_matrix() {
        assert!(DeployMode::Ram.allows(ComponentId::Cored));
        assert!(!DeployMode::Ram.allows(ComponentId::UefiBoot));
        assert!(DeployMode::Trial.allows(ComponentId::UefiUi));
        assert!(!DeployMode::Trial.allows(ComponentId::UefiBundle));
        assert!(!DeployMode::Trial.allows(ComponentId::RecoveryUi));
        assert!(DeployMode::Storage.allows(ComponentId::UefiLogo));
        assert_eq!(DeployMode::parse("trial"), Some(DeployMode::Trial));
        assert_eq!(DeployMode::parse("flash"), None);
        assert_eq!(ResetScope::parse("all"), Some(ResetScope::All));
    }
}
