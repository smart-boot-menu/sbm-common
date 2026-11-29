//! Anti-rollback rules over the split `ComponentLedger` (§4.5.3, §9.3).
//!
//! The same functions decide boot-time acceptance in `sbm-component-boot` and
//! `sbm-uefi`, and deploy/commit transitions in `sbm-cored`, so the two sides cannot
//! drift. `highest_sequence` is never lowered by any function here.

use sbm_protocol::{
    ComponentLedger, ComponentManifest, LedgerSlot, PinnedOverride, PrevRef, entry_key,
};
use sbm_types::{KeyScope, SbmErrorCode};

use crate::VerifyError;

fn downgrade(reason: &'static str) -> VerifyError {
    VerifyError::new(SbmErrorCode::ReplayOrDowngrade, reason)
}

fn pin_of(manifest: &ComponentManifest) -> PinnedOverride {
    PinnedOverride {
        build_id: manifest.build_id.clone(),
        payload_sha256: manifest.payload_sha256.clone(),
        sequence: manifest.sequence,
    }
}

/// `.prev` reference for a manifest that is about to become the backup slot.
pub fn prev_ref_of(manifest: &ComponentManifest) -> PrevRef {
    PrevRef {
        key_scope: manifest.key_scope,
        build_id: manifest.build_id.clone(),
        payload_sha256: manifest.payload_sha256.clone(),
    }
}

/// Deploy mode requested over the API (defined in `sbm-protocol`).
pub use sbm_protocol::DeployMode;

/// How a storage commit records the new build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitKind {
    /// Normal deploy: advance `highest_sequence`.
    Advance,
    /// `dev` + `allow_downgrade`: keep the watermark and pin this exact build.
    Pin,
}

/// Boot-time acceptance of the active slot.
pub fn accept_active(
    ledger: &ComponentLedger,
    manifest: &ComponentManifest,
) -> Result<(), VerifyError> {
    if let Some(slot) = ledger.slot(&manifest.slot_key())
        && slot.active_key_scope != manifest.key_scope
    {
        return Err(downgrade("manifest scope differs from active slot scope"));
    }
    let entry = ledger.entry(&manifest.entry_key());
    let highest = entry.map_or(0, |e| e.highest_sequence);
    if manifest.sequence >= highest {
        return Ok(());
    }
    if entry
        .and_then(|e| e.pinned_override.as_ref())
        .is_some_and(|pin| *pin == pin_of(manifest))
    {
        return Ok(());
    }
    Err(downgrade("sequence below ledger watermark"))
}

/// Boot-time acceptance of the `.prev` fallback slot.
pub fn accept_prev(
    ledger: &ComponentLedger,
    manifest: &ComponentManifest,
) -> Result<(), VerifyError> {
    match ledger
        .slot(&manifest.slot_key())
        .and_then(|s| s.prev_ref.as_ref())
    {
        Some(prev) if *prev == prev_ref_of(manifest) => Ok(()),
        _ => Err(downgrade("prev slot does not match ledger prev_ref")),
    }
}

/// Trial acceptance (deploy and boot): strictly newer than the watermark.
pub fn accept_trial(
    ledger: &ComponentLedger,
    manifest: &ComponentManifest,
) -> Result<(), VerifyError> {
    if manifest.sequence > ledger.highest_sequence(&manifest.entry_key()) {
        Ok(())
    } else {
        Err(downgrade("trial sequence must exceed ledger watermark"))
    }
}

/// Deploy-time check. Returns how a later storage commit must record the build.
pub fn check_deploy(
    ledger: &ComponentLedger,
    manifest: &ComponentManifest,
    mode: DeployMode,
    allow_downgrade: bool,
    production_trust: bool,
) -> Result<CommitKind, VerifyError> {
    let highest = ledger.highest_sequence(&manifest.entry_key());
    let downgrade_ok = allow_downgrade && manifest.key_scope == KeyScope::Dev && !production_trust;
    if allow_downgrade && !downgrade_ok {
        return Err(VerifyError::new(
            SbmErrorCode::UnauthorizedScope,
            "allow_downgrade requires a dev key on a non-production build",
        ));
    }
    match mode {
        DeployMode::Trial => {
            if allow_downgrade {
                return Err(VerifyError::new(
                    SbmErrorCode::UnsupportedDeployMode,
                    "allow_downgrade is forbidden for trial deploys",
                ));
            }
            accept_trial(ledger, manifest).map(|()| CommitKind::Advance)
        }
        DeployMode::Ram => {
            if manifest.sequence >= highest || downgrade_ok {
                Ok(CommitKind::Advance)
            } else {
                Err(downgrade("sequence below ledger watermark"))
            }
        }
        DeployMode::Storage => {
            if manifest.sequence > highest {
                Ok(CommitKind::Advance)
            } else if downgrade_ok {
                Ok(CommitKind::Pin)
            } else {
                Err(downgrade("storage sequence must exceed ledger watermark"))
            }
        }
    }
}

fn clear_pins(ledger: &mut ComponentLedger, slot_key: &str) {
    for scope in [KeyScope::Dev, KeyScope::Release] {
        if let Some(entry) = ledger.entries.get_mut(&entry_key(slot_key, scope)) {
            entry.pinned_override = None;
        }
    }
}

/// Record a storage commit (deploy or promote). `prev` is the verified previous active
/// build that was copied to `.prev`, if any.
pub fn commit_storage(
    ledger: &mut ComponentLedger,
    manifest: &ComponentManifest,
    prev: Option<PrevRef>,
    kind: CommitKind,
) {
    let slot_key = manifest.slot_key();
    clear_pins(ledger, &slot_key);
    let entry = ledger.entries.entry(manifest.entry_key()).or_default();
    match kind {
        CommitKind::Advance => {
            entry.highest_sequence = entry.highest_sequence.max(manifest.sequence);
        }
        CommitKind::Pin => entry.pinned_override = Some(pin_of(manifest)),
    }
    ledger.slots.insert(
        slot_key,
        LedgerSlot {
            active_key_scope: manifest.key_scope,
            active_build_id: manifest.build_id.clone(),
            prev_ref: prev,
        },
    );
}

/// `rollback(to=prev)`: `.prev` becomes active, pinned on its own scope.
pub fn commit_rollback_prev(ledger: &mut ComponentLedger, promoted: &ComponentManifest) {
    let slot_key = promoted.slot_key();
    clear_pins(ledger, &slot_key);
    let entry = ledger.entries.entry(promoted.entry_key()).or_default();
    if promoted.sequence < entry.highest_sequence {
        entry.pinned_override = Some(pin_of(promoted));
    }
    ledger.slots.insert(
        slot_key,
        LedgerSlot {
            active_key_scope: promoted.key_scope,
            active_build_id: promoted.build_id.clone(),
            prev_ref: None,
        },
    );
}

/// `rollback(to=base)` / `reset(storage)`: drop slot state and pins, keep watermarks.
pub fn commit_rollback_base(ledger: &mut ComponentLedger, slot_key: &str) {
    clear_pins(ledger, slot_key);
    ledger.slots.remove(slot_key);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::sample_manifest;
    use sbm_types::ComponentId;

    fn manifest(seq: u64, scope: KeyScope, build: &str) -> ComponentManifest {
        let mut m = sample_manifest(ComponentId::RecoveryUi);
        m.sequence = seq;
        m.key_scope = scope;
        m.build_id = build.into();
        m.payload_sha256 = crate::sha256_hex(build.as_bytes());
        m
    }

    #[test]
    fn empty_ledger_accepts_everything_once() {
        let ledger = ComponentLedger::default();
        let m = manifest(1, KeyScope::Dev, "a");
        assert!(accept_active(&ledger, &m).is_ok());
        assert!(accept_prev(&ledger, &m).is_err());
        assert!(accept_trial(&ledger, &m).is_ok());
    }

    #[test]
    fn deploy_modes_follow_the_state_table() {
        let mut ledger = ComponentLedger::default();
        let m5 = manifest(5, KeyScope::Dev, "b5");
        commit_storage(&mut ledger, &m5, None, CommitKind::Advance);
        assert_eq!(ledger.highest_sequence("recovery-ui:dev"), 5);

        // ram allows re-testing the same sequence; storage and trial need strictly newer.
        assert!(check_deploy(&ledger, &m5, DeployMode::Ram, false, false).is_ok());
        assert!(check_deploy(&ledger, &m5, DeployMode::Storage, false, false).is_err());
        assert!(check_deploy(&ledger, &m5, DeployMode::Trial, false, false).is_err());
        let m6 = manifest(6, KeyScope::Dev, "b6");
        assert_eq!(
            check_deploy(&ledger, &m6, DeployMode::Storage, false, false),
            Ok(CommitKind::Advance)
        );

        // dev downgrade pins; forbidden for trial, release keys, and production builds.
        let m3 = manifest(3, KeyScope::Dev, "b3");
        assert_eq!(
            check_deploy(&ledger, &m3, DeployMode::Storage, true, false),
            Ok(CommitKind::Pin)
        );
        assert_eq!(
            check_deploy(&ledger, &m6, DeployMode::Trial, true, false)
                .unwrap_err()
                .code,
            SbmErrorCode::UnsupportedDeployMode
        );
        assert!(check_deploy(&ledger, &m3, DeployMode::Storage, true, true).is_err());
        let r3 = manifest(3, KeyScope::Release, "r3");
        assert!(check_deploy(&ledger, &r3, DeployMode::Storage, true, false).is_err());
    }

    #[test]
    fn pinned_downgrade_survives_reboot_and_is_cleared_by_next_commit() {
        let mut ledger = ComponentLedger::default();
        commit_storage(
            &mut ledger,
            &manifest(9, KeyScope::Dev, "b9"),
            None,
            CommitKind::Advance,
        );
        let old = manifest(4, KeyScope::Dev, "b4");
        commit_storage(&mut ledger, &old, None, CommitKind::Pin);
        assert_eq!(ledger.highest_sequence("recovery-ui:dev"), 9);
        assert!(accept_active(&ledger, &old).is_ok());
        // A different old build at the same sequence is not the pinned one.
        assert!(accept_active(&ledger, &manifest(4, KeyScope::Dev, "other")).is_err());
        commit_storage(
            &mut ledger,
            &manifest(10, KeyScope::Dev, "b10"),
            None,
            CommitKind::Advance,
        );
        assert!(accept_active(&ledger, &old).is_err());
    }

    #[test]
    fn cross_scope_prev_and_active_scope() {
        let mut ledger = ComponentLedger::default();
        let dev = manifest(7, KeyScope::Dev, "dev7");
        commit_storage(&mut ledger, &dev, None, CommitKind::Advance);
        let release = manifest(2, KeyScope::Release, "rel2");
        commit_storage(
            &mut ledger,
            &release,
            Some(prev_ref_of(&dev)),
            CommitKind::Advance,
        );

        // Active slot now belongs to release; the stale dev build is not active-eligible.
        assert!(accept_active(&ledger, &release).is_ok());
        assert!(accept_active(&ledger, &dev).is_err());
        // ...but it is still a valid `.prev` across scopes.
        assert!(accept_prev(&ledger, &dev).is_ok());
        assert!(accept_prev(&ledger, &release).is_err());

        // rollback(to=prev) pins the dev build without lowering any watermark.
        commit_rollback_prev(&mut ledger, &dev);
        assert!(accept_active(&ledger, &dev).is_ok());
        assert_eq!(ledger.highest_sequence("recovery-ui:dev"), 7);
        assert_eq!(ledger.highest_sequence("recovery-ui:release"), 2);
        assert!(ledger.slot("recovery-ui").unwrap().prev_ref.is_none());

        commit_rollback_base(&mut ledger, "recovery-ui");
        assert!(ledger.slot("recovery-ui").is_none());
        assert_eq!(ledger.highest_sequence("recovery-ui:dev"), 7);
    }

    #[test]
    fn rollback_prev_pins_only_when_below_watermark() {
        let mut ledger = ComponentLedger::default();
        let a = manifest(3, KeyScope::Dev, "a");
        let b = manifest(4, KeyScope::Dev, "b");
        commit_storage(&mut ledger, &a, None, CommitKind::Advance);
        commit_storage(&mut ledger, &b, Some(prev_ref_of(&a)), CommitKind::Advance);
        commit_rollback_prev(&mut ledger, &a);
        let entry = ledger.entry("recovery-ui:dev").unwrap();
        assert_eq!(entry.highest_sequence, 4);
        assert_eq!(entry.pinned_override.as_ref().unwrap().build_id, "a");
        assert!(accept_active(&ledger, &a).is_ok());
        assert!(accept_active(&ledger, &b).is_ok());
    }
}
