#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

/// Current canonical schema version string for v1 documents.
pub const SCHEMA_VERSION_V1: &str = "1.0";

/// Release manifest version that introduces combined boot media.
pub const RELEASE_MANIFEST_SCHEMA_VERSION_V1_1: &str = "1.1";

// ============================================================================
// 1. CPU Architecture, Firmware Platform & Capabilities (Spec 01)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum CpuArch {
    X86_64,
    Aarch64,
    Ia32,
    Riscv64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum FirmwarePlatform {
    UefiNative,
    UefiUboot,
    AppleSiliconM1n1Uboot,
    LegacyBios,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SecureBootState {
    Disabled,
    Enabled,
    SetupMode,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct PlatformCapabilities {
    pub arch: CpuArch,
    pub firmware: FirmwarePlatform,
    pub page_size_bytes: u32,
    pub secure_boot_state: SecureBootState,
    pub tpm_present: bool,
    pub nvram_writable: bool,
    pub gop_framebuffer: bool,
    pub uefi_networking: bool,
    pub can_chainload_efi: bool,
    pub can_direct_chainload_macos: bool,
    pub external_usb_boot_supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram_total_mib: Option<u64>,
}

// ============================================================================
// 2. Boot Targets & Persistent Identifiers (Spec 01)
// ============================================================================

/// Stable, persistent identifier for a boot target (never derived from `/dev/sdX`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(transparent)]
pub struct BootTargetId(pub String);

impl BootTargetId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_valid(&self) -> bool {
        let s = self.0.as_str();
        !s.is_empty()
            && s.len() <= 160
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'_' | b'.'))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    Linux,
    Windows,
    MacOs,
    Bsd,
    Recovery,
    FirmwareUtility,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BootTargetKind {
    EfiBinary,
    BlsType1,
    BlsUki,
    SbmCore,
    AppleMacOsReboot,
    FirmwareSetup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct BootTarget {
    pub id: BootTargetId,
    pub display_name: String,
    pub os_family: OsFamily,
    pub kind: BootTargetKind,
    pub arch: CpuArch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub efi_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_cmdline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_hint: Option<String>,
    #[serde(default)]
    pub removable_media: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_signature: Option<bool>,
}

// ============================================================================
// 3. Disk Identification, Storage Plans & Installation Plans (Spec 04)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DiskBus {
    Nvme,
    Sata,
    Usb,
    Virtio,
    Scsi,
    Mmc,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct DiskIdentity {
    pub stable_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpt_disk_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wwn_or_eui64: Option<String>,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_hash: Option<String>,
    pub size_bytes: u64,
    pub logical_sector_size: u32,
    pub bus: DiskBus,
    #[serde(default)]
    pub removable: bool,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PartitionProtectionClass {
    Normal,
    ProtectedEsp,
    ProtectedAppleSystem,
    ProtectedEncrypted,
    ProtectedSbmRecovery,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum StorageOp {
    CreatePartition {
        start_lba: u64,
        end_lba: u64,
        type_guid: String,
        label: Option<String>,
    },
    ResizePartition {
        partition_guid: String,
        new_end_lba: u64,
    },
    FormatFilesystem {
        partition_guid: String,
        filesystem: String,
        label: Option<String>,
    },
    DeletePartition {
        partition_guid: String,
    },
    WriteImage {
        partition_guid: String,
        artifact_sha256: String,
    },
    ClonePartition {
        source_partition_guid: String,
        destination_partition_guid: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct StorageOperationPlan {
    pub schema_version: String,
    pub plan_id: String,
    pub target_disk: DiskIdentity,
    pub expected_partition_table_sha256: String,
    pub operations: Vec<StorageOp>,
    pub destructive: bool,
    pub reversible: bool,
    #[serde(default)]
    pub touched_protected_classes: Vec<PartitionProtectionClass>,
    pub dry_run_summary: Vec<String>,
}

impl StorageOperationPlan {
    /// Returns true if any operation touches an Apple system partition or active recovery slot.
    pub fn blocks_by_default_safety(&self) -> bool {
        self.touched_protected_classes.iter().any(|c| {
            matches!(
                c,
                PartitionProtectionClass::ProtectedAppleSystem
                    | PartitionProtectionClass::ProtectedSbmRecovery
                    | PartitionProtectionClass::ProtectedEncrypted
            )
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum InstallStrategy {
    DirectInstallerBoot,
    RootfsImageExtract,
    BootcOci,
    WindowsWimApply,
    BsdImage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct VerifiedArtifactRef {
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub source_url_or_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct BootRegistrationPlan {
    pub register_bls_or_efi: bool,
    pub set_as_default: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct OsInstallPlan {
    pub schema_version: String,
    pub plan_id: String,
    pub catalog_entry_id: String,
    pub catalog_release_version: String,
    pub target_arch: CpuArch,
    pub strategy: InstallStrategy,
    pub artifact_verification: Vec<VerifiedArtifactRef>,
    pub storage_plan: StorageOperationPlan,
    pub boot_registration: BootRegistrationPlan,
    #[serde(default)]
    pub offline_media_only: bool,
}

// ============================================================================
// 4. OS Catalog Definitions (Spec 05)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ReleaseChannel {
    Stable,
    Lts,
    Rolling,
    Beta,
    Nightly,
    Testing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct CatalogArtifact {
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha512: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_signature_url: Option<String>,
    pub mirrors: Vec<String>,
    #[serde(default)]
    pub user_supplied_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct OsReleaseEntry {
    pub version: String,
    pub channel: ReleaseChannel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eol_date: Option<String>,
    pub architectures: Vec<CpuArch>,
    pub supported_platforms: Vec<FirmwarePlatform>,
    pub min_ram_mib: u32,
    pub min_disk_gib: u32,
    pub install_strategy: InstallStrategy,
    pub artifacts: Vec<CatalogArtifact>,
    pub recipe_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct OsCatalogEntry {
    pub schema_version: String,
    pub id: String,
    pub name: String,
    pub os_family: OsFamily,
    pub vendor: String,
    pub homepage_url: String,
    pub releases: Vec<OsReleaseEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct CatalogIndex {
    pub schema_version: String,
    pub catalog_revision: u64,
    pub published_at_unix: i64,
    pub entries: Vec<OsCatalogEntry>,
}

// ============================================================================
// 5. Releases & Diagnostics (Spec 07)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ComponentKind {
    SbmUefi,
    SbmCoreUki,
    SbmCoreSysext,
    SbmAsBootstrap,
    SbmInstaller,
    SbmServer,
    SbmAgent,
    SbmCatalog,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct ReleaseArtifact {
    pub component: ComponentKind,
    pub arch: CpuArch,
    pub platform: FirmwarePlatform,
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbat_generation: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_bundle_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct ReleaseMedia {
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub architectures: Vec<CpuArch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct ReleaseManifest {
    pub schema_version: String,
    pub release_version: String,
    pub channel: ReleaseChannel,
    pub published_at_unix: i64,
    pub git_commit: String,
    pub minimum_protocol_major: u16,
    pub minimum_protocol_minor: u16,
    pub artifacts: Vec<ReleaseArtifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media: Vec<ReleaseMedia>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SbmErrorCode {
    InvalidSchema,
    SignatureInvalid,
    ReplayDetected,
    CommandExpired,
    UnauthorizedScope,
    ProtectedPartitionBlocked,
    DiskIdentityMismatch,
    NetworkTimeout,
    TargetNotFound,
    ChainloadFailed,
    IncompatibleProtocolVersion,
    StorageIoError,
    UnsupportedPlatform,
    InternalError,
    // Signed components (modular signed components design, Appendix D).
    UnsupportedDeployMode,
    InvalidComponentFrame,
    DevKeyNotEnrolled,
    ProductionBuildRejectsDevKey,
    KeyRevoked,
    BitlockerAckRequired,
    SecureBootUnsignedPe,
    ComponentSlotEmpty,
    ReplayOrDowngrade,
    ComponentQuarantined,
    OperationInProgress,
    LocalShellActive,
    BootNextAlreadyArmed,
    BootNextUnsupportedOnMedium,
    BootMediumUnrecognized,
    TrialNotYetBooted,
    TooManyLogoAssets,
    DeprecatedEndpoint,
    ContentLengthRequired,
    PayloadTooLarge,
    InsufficientEspSpace,
}

impl SbmErrorCode {
    /// Wire string (`snake_case`), identical to the `serde` representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidSchema => "invalid_schema",
            Self::SignatureInvalid => "signature_invalid",
            Self::ReplayDetected => "replay_detected",
            Self::CommandExpired => "command_expired",
            Self::UnauthorizedScope => "unauthorized_scope",
            Self::ProtectedPartitionBlocked => "protected_partition_blocked",
            Self::DiskIdentityMismatch => "disk_identity_mismatch",
            Self::NetworkTimeout => "network_timeout",
            Self::TargetNotFound => "target_not_found",
            Self::ChainloadFailed => "chainload_failed",
            Self::IncompatibleProtocolVersion => "incompatible_protocol_version",
            Self::StorageIoError => "storage_io_error",
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::InternalError => "internal_error",
            Self::UnsupportedDeployMode => "unsupported_deploy_mode",
            Self::InvalidComponentFrame => "invalid_component_frame",
            Self::DevKeyNotEnrolled => "dev_key_not_enrolled",
            Self::ProductionBuildRejectsDevKey => "production_build_rejects_dev_key",
            Self::KeyRevoked => "key_revoked",
            Self::BitlockerAckRequired => "bitlocker_ack_required",
            Self::SecureBootUnsignedPe => "secure_boot_unsigned_pe",
            Self::ComponentSlotEmpty => "component_slot_empty",
            Self::ReplayOrDowngrade => "replay_or_downgrade",
            Self::ComponentQuarantined => "component_quarantined",
            Self::OperationInProgress => "operation_in_progress",
            Self::LocalShellActive => "local_shell_active",
            Self::BootNextAlreadyArmed => "boot_next_already_armed",
            Self::BootNextUnsupportedOnMedium => "boot_next_unsupported_on_medium",
            Self::BootMediumUnrecognized => "boot_medium_unrecognized",
            Self::TrialNotYetBooted => "trial_not_yet_booted",
            Self::TooManyLogoAssets => "too_many_logo_assets",
            Self::DeprecatedEndpoint => "deprecated_endpoint",
            Self::ContentLengthRequired => "content_length_required",
            Self::PayloadTooLarge => "payload_too_large",
            Self::InsufficientEspSpace => "insufficient_esp_space",
        }
    }

    /// HTTP status used by the LAN component API (Appendix D).
    pub fn http_status(self) -> u16 {
        match self {
            Self::InvalidSchema
            | Self::UnsupportedDeployMode
            | Self::InvalidComponentFrame
            | Self::DiskIdentityMismatch => 400,
            Self::SignatureInvalid
            | Self::DevKeyNotEnrolled
            | Self::ProductionBuildRejectsDevKey
            | Self::KeyRevoked
            | Self::BitlockerAckRequired
            | Self::SecureBootUnsignedPe
            | Self::UnauthorizedScope
            | Self::CommandExpired
            | Self::ProtectedPartitionBlocked => 403,
            Self::ComponentSlotEmpty | Self::TargetNotFound => 404,
            Self::ReplayOrDowngrade
            | Self::ReplayDetected
            | Self::ComponentQuarantined
            | Self::OperationInProgress
            | Self::LocalShellActive
            | Self::BootNextAlreadyArmed
            | Self::BootNextUnsupportedOnMedium
            | Self::BootMediumUnrecognized
            | Self::TrialNotYetBooted
            | Self::IncompatibleProtocolVersion
            | Self::TooManyLogoAssets => 409,
            Self::DeprecatedEndpoint => 410,
            Self::ContentLengthRequired => 411,
            Self::PayloadTooLarge => 413,
            Self::InsufficientEspSpace => 507,
            Self::NetworkTimeout => 504,
            Self::UnsupportedPlatform => 501,
            Self::ChainloadFailed | Self::StorageIoError | Self::InternalError => 500,
        }
    }
}

// ============================================================================
// 6. Modular Signed Components (docs/proposals/modular-signed-components-design.md)
// ============================================================================

const MIB: u64 = 1024 * 1024;
const KIB: u64 = 1024;

/// Architecture a signed component payload is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ComponentArch {
    X86_64,
    Aarch64,
    Any,
}

impl ComponentArch {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Any => "any",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "x86_64" => Some(Self::X86_64),
            "aarch64" => Some(Self::Aarch64),
            "any" => Some(Self::Any),
            _ => None,
        }
    }

    /// Map a concrete CPU architecture. Only `x86_64` and `aarch64` carry SBM components.
    pub fn from_cpu(arch: CpuArch) -> Option<Self> {
        match arch {
            CpuArch::X86_64 => Some(Self::X86_64),
            CpuArch::Aarch64 => Some(Self::Aarch64),
            CpuArch::Ia32 | CpuArch::Riscv64 => None,
        }
    }

    /// UEFI removable-media loader suffix (`X64` / `AA64`).
    pub fn efi_boot_suffix(self) -> Option<&'static str> {
        match self {
            Self::X86_64 => Some("X64"),
            Self::Aarch64 => Some("AA64"),
            Self::Any => None,
        }
    }
}

/// Where a component executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ComponentTier {
    Uefi,
    Linux,
}

/// Compile-time allowlist of updatable SBM components. Arbitrary target paths are forbidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ComponentId {
    UefiBoot,
    UefiUi,
    UefiBundle,
    UefiLogo,
    RecoveryUi,
    Cored,
    Ctl,
    Installer,
}

impl ComponentId {
    pub const ALL: [Self; 8] = [
        Self::UefiBoot,
        Self::UefiUi,
        Self::UefiBundle,
        Self::UefiLogo,
        Self::RecoveryUi,
        Self::Cored,
        Self::Ctl,
        Self::Installer,
    ];

    /// Linux components in boot verification order.
    pub const LINUX: [Self; 4] = [Self::Cored, Self::Ctl, Self::RecoveryUi, Self::Installer];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::UefiBoot => "uefi-boot",
            Self::UefiUi => "uefi-ui",
            Self::UefiBundle => "uefi-bundle",
            Self::UefiLogo => "uefi-logo",
            Self::RecoveryUi => "recovery-ui",
            Self::Cored => "cored",
            Self::Ctl => "ctl",
            Self::Installer => "installer",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == text)
    }

    pub fn tier(self) -> ComponentTier {
        match self {
            Self::UefiBoot | Self::UefiUi | Self::UefiBundle | Self::UefiLogo => {
                ComponentTier::Uefi
            }
            Self::RecoveryUi | Self::Cored | Self::Ctl | Self::Installer => ComponentTier::Linux,
        }
    }

    pub fn is_linux(self) -> bool {
        self.tier() == ComponentTier::Linux
    }

    /// `uefi-boot` and `uefi-ui`: PE images that UEFI firmware executes.
    pub fn is_uefi_executable(self) -> bool {
        matches!(self, Self::UefiBoot | Self::UefiUi)
    }

    pub fn expected_format(self) -> PayloadFormat {
        match self {
            Self::UefiBoot | Self::UefiUi => PayloadFormat::PeEfi,
            Self::UefiBundle => PayloadFormat::JsonBundle,
            Self::UefiLogo => PayloadFormat::QoiImage,
            Self::RecoveryUi | Self::Cored | Self::Ctl | Self::Installer => {
                PayloadFormat::ElfStaticMusl
            }
        }
    }

    pub fn max_bytes(self) -> u64 {
        match self {
            Self::UefiBoot | Self::UefiUi | Self::Ctl => 8 * MIB,
            Self::UefiBundle | Self::UefiLogo => 256 * KIB,
            Self::RecoveryUi | Self::Cored | Self::Installer => 16 * MIB,
        }
    }

    /// Whether `arch` is allowed for this component (`any` only for data assets).
    pub fn allows_arch(self, arch: ComponentArch) -> bool {
        match self {
            Self::UefiBundle | Self::UefiLogo => arch == ComponentArch::Any,
            _ => matches!(arch, ComponentArch::X86_64 | ComponentArch::Aarch64),
        }
    }

    /// Ledger directory: `common` for arch-independent assets, else the concrete arch.
    pub fn ledger_dir(self, arch: ComponentArch) -> &'static str {
        match self {
            Self::UefiBundle | Self::UefiLogo => "common",
            _ => arch.as_str(),
        }
    }

    /// Canonical read-only bind-mount target for Linux components.
    pub fn linux_target(self) -> Option<&'static str> {
        match self {
            Self::RecoveryUi => Some("/usr/bin/sbm-recovery-ui"),
            Self::Cored => Some("/usr/bin/sbm-cored"),
            Self::Ctl => Some("/usr/bin/sbm-ctl"),
            Self::Installer => Some("/usr/lib/sbm/sbm-live"),
            _ => None,
        }
    }

    /// `SBM_BASE_EPOCH_<NAME>` key suffix in `/usr/lib/sbm/release`.
    pub fn epoch_key(self) -> &'static str {
        match self {
            Self::UefiBoot => "UEFI_BOOT",
            Self::UefiUi => "UEFI_UI",
            Self::UefiBundle => "UEFI_BUNDLE",
            Self::UefiLogo => "UEFI_LOGO",
            Self::RecoveryUi => "RECOVERY_UI",
            Self::Cored => "CORED",
            Self::Ctl => "CTL",
            Self::Installer => "INSTALLER",
        }
    }
}

/// Structural payload format; MUST equal [`ComponentId::expected_format`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PayloadFormat {
    PeEfi,
    JsonBundle,
    QoiImage,
    ElfStaticMusl,
}

/// Trust scope of a signing key. Release keys and dev keys never verify each other's manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum KeyScope {
    Release,
    Dev,
}

impl KeyScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Dev => "dev",
        }
    }

    pub fn other(self) -> Self {
        match self {
            Self::Release => Self::Dev,
            Self::Dev => Self::Release,
        }
    }
}

/// `uefi-logo` asset names: `^[a-z0-9][a-z0-9_-]{0,63}$`.
pub fn is_valid_asset_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// Component `build_id`: `^[A-Za-z0-9._-]{1,64}$`.
pub fn is_valid_build_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Component `version`: 1..=64 printable ASCII (no spaces or control bytes).
pub fn is_valid_component_version(version: &str) -> bool {
    !version.is_empty() && version.len() <= 64 && version.bytes().all(|b| b.is_ascii_graphic())
}

/// Lowercase hexadecimal of exactly `len` characters.
pub fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct SbmError {
    pub code: SbmErrorCode,
    pub component: ComponentKind,
    pub recoverable: bool,
    pub message: String,
    #[serde(default)]
    pub context: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct DiagnosticBundle {
    pub schema_version: String,
    pub generated_at_unix: Option<i64>,
    pub platform: PlatformCapabilities,
    pub errors: Vec<SbmError>,
    pub notes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn component_ids_are_a_closed_consistent_allowlist() {
        for component in ComponentId::ALL {
            assert_eq!(ComponentId::parse(component.as_str()), Some(component));
            assert_eq!(component.linux_target().is_some(), component.is_linux());
            assert_eq!(
                ComponentId::LINUX.contains(&component),
                component.is_linux()
            );
            assert!(component.max_bytes() > 0);
            let data_asset = matches!(component, ComponentId::UefiBundle | ComponentId::UefiLogo);
            assert_eq!(component.allows_arch(ComponentArch::Any), data_asset);
            assert_eq!(component.allows_arch(ComponentArch::X86_64), !data_asset);
            assert_eq!(component.allows_arch(ComponentArch::Aarch64), !data_asset);
            let dir = component.ledger_dir(ComponentArch::Aarch64);
            assert_eq!(dir, if data_asset { "common" } else { "aarch64" });
        }
        assert_eq!(ComponentId::parse("../../bin/sh"), None);
        assert_eq!(ComponentId::parse("Cored"), None);
        assert!(ComponentId::UefiUi.is_uefi_executable());
        assert!(!ComponentId::UefiBundle.is_uefi_executable());
        assert_eq!(
            ComponentId::Installer.linux_target(),
            Some("/usr/lib/sbm/sbm-live")
        );
        assert_eq!(ComponentArch::from_cpu(CpuArch::Ia32), None);
        assert_eq!(ComponentArch::Aarch64.efi_boot_suffix(), Some("AA64"));
        assert_eq!(KeyScope::Dev.other(), KeyScope::Release);
    }

    #[test]
    fn component_field_validators() {
        for ok in ["hp", "0", "lenovo-thinkpad_x1", &"a".repeat(64)] {
            assert!(is_valid_asset_name(ok), "{ok}");
        }
        for bad in [
            "",
            "-hp",
            "_hp",
            "HP",
            "hp.qoi",
            "h p",
            "../hp",
            &"a".repeat(65),
        ] {
            assert!(!is_valid_asset_name(bad), "{bad}");
        }
        assert!(is_valid_build_id("dev-a1b2c3d4-1795900123"));
        assert!(is_valid_build_id("Rel_0.4.0"));
        assert!(!is_valid_build_id("a/b"));
        assert!(!is_valid_build_id(&"a".repeat(65)));
        assert!(is_valid_component_version("26.11.28-dev.1+g1a2b"));
        assert!(!is_valid_component_version("1.0 beta"));
        assert!(!is_valid_component_version(""));
        assert!(is_lower_hex("00ff", 4));
        assert!(!is_lower_hex("00FF", 4));
        assert!(!is_lower_hex("00f", 4));
    }

    #[test]
    fn component_error_codes_map_to_http() {
        let cases = [
            (
                SbmErrorCode::UnsupportedDeployMode,
                "unsupported_deploy_mode",
                400,
            ),
            (SbmErrorCode::DevKeyNotEnrolled, "dev_key_not_enrolled", 403),
            (
                SbmErrorCode::ComponentSlotEmpty,
                "component_slot_empty",
                404,
            ),
            (SbmErrorCode::ReplayOrDowngrade, "replay_or_downgrade", 409),
            (SbmErrorCode::DeprecatedEndpoint, "deprecated_endpoint", 410),
            (
                SbmErrorCode::ContentLengthRequired,
                "content_length_required",
                411,
            ),
            (SbmErrorCode::PayloadTooLarge, "payload_too_large", 413),
            (
                SbmErrorCode::InsufficientEspSpace,
                "insufficient_esp_space",
                507,
            ),
        ];
        for (code, text, status) in cases {
            assert_eq!(code.as_str(), text);
            assert_eq!(code.http_status(), status, "{text}");
        }
    }

    #[test]
    fn boot_target_id_validation() {
        assert!(BootTargetId("efi:1234-5678:abcdef012345".to_string()).is_valid());
        assert!(BootTargetId("sbm-core:slot-a".to_string()).is_valid());
        assert!(!BootTargetId(String::new()).is_valid());
        assert!(!BootTargetId("bad target/with spaces".to_string()).is_valid());
    }

    #[test]
    fn protected_apple_partition_blocks_by_default() {
        let plan = StorageOperationPlan {
            schema_version: SCHEMA_VERSION_V1.to_string(),
            plan_id: "019a0000-0000-7000-8000-000000000001".to_string(),
            target_disk: DiskIdentity {
                stable_id: "gpt:11111111-2222-3333-4444-555555555555".to_string(),
                gpt_disk_guid: Some("11111111-2222-3333-4444-555555555555".to_string()),
                wwn_or_eui64: None,
                model: "Virtual NVMe".to_string(),
                serial_hash: None,
                size_bytes: 64 * 1024 * 1024 * 1024,
                logical_sector_size: 4096,
                bus: DiskBus::Nvme,
                removable: false,
                read_only: false,
            },
            expected_partition_table_sha256: "0".repeat(64),
            operations: vec![],
            destructive: true,
            reversible: false,
            touched_protected_classes: vec![PartitionProtectionClass::ProtectedAppleSystem],
            dry_run_summary: vec!["Blocked test".to_string()],
        };
        assert!(plan.blocks_by_default_safety());
    }
}
