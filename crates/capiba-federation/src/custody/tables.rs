//! `redb` table definitions and HMAC-SHA256 domain separation prefixes for `capiba-federation::custody`.

use redb::TableDefinition;

/// Immutable control-intent tape keyed by monotonic 1-based sequence number.
pub const CONTROL_TAPE: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("control_tape");
/// Immutable world/contingency observation tape keyed by monotonic 1-based sequence number.
pub const CONTINGENCY_TAPE: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("contingency_tape");
/// Append-only attested counter-inductive reopening log keyed by 1-based sequence number.
pub const REOPEN_LOG: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("reopen_log");
/// Monotone grow-only set of consumed linear authorization identifiers (`UCAN` digests).
pub const SPENT_UCANS: TableDefinition<'static, &'static [u8; 32], &'static [u8; 32]> =
    TableDefinition::new("spent_ucans");
/// Monotone grow-only set of peaceful lineage refusal targets preserved across rollbacks.
pub const REFUSED_R2_TARGETS: TableDefinition<'static, &'static [u8; 32], &'static [u8; 32]> =
    TableDefinition::new("refused_r2_targets");
/// Named recovery checkpoints for bounded `R0` state rewinds.
pub const R0_SNAPSHOTS: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("r0_snapshots");
/// Monotonic transport delegation sequence numbers per sovereign identity (`seq` LE + `RFC 2104 HMAC-SHA256`).
pub const DELEGATION_SEQS: TableDefinition<'static, &'static [u8; 32], &'static [u8; 40]> =
    TableDefinition::new("delegation_seqs");
/// Durable monotonic FROST ceremony retry counters keyed by `(assembly_id, ucan_cid)` (`attempt` LE + `HMAC-SHA256`).
pub const CEREMONY_ATTEMPTS: TableDefinition<'static, &'static [u8; 64], &'static [u8; 40]> =
    TableDefinition::new("ceremony_attempts");
/// Sealed per-epoch guardian FROST `KeyPackage`, `PublicKeyPackage`, and committee ML-DSA-65 public keys.
pub const GUARDIAN_EPOCH_KEYS: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("guardian_epoch_keys");
/// Durable HMAC-authenticated constitutional emergency leases keyed by `lease_id`.
pub const EMERGENCY_LEASES: TableDefinition<'static, &'static [u8; 32], &'static [u8]> =
    TableDefinition::new("emergency_leases");
/// Durable HMAC-authenticated caregiver allostatic load ledgers keyed by logical ledger name.
pub const CARE_LEDGER_STATE: TableDefinition<'static, &'static str, &'static [u8]> =
    TableDefinition::new("care_ledger_state");
/// Authenticated secondary index mapping temporal vault `seal_id` to `control_tape` `seq` (`u64` LE + HMAC-SHA256).
pub const VAULT_SEAL_INDEX: TableDefinition<'static, &'static str, &'static [u8; 40]> =
    TableDefinition::new("vault_seal_index");
/// Authenticated metadata pointers tracking active heads and total immutable seal counts.
pub const META: TableDefinition<'static, &'static str, &'static [u8]> =
    TableDefinition::new("custody_meta");

pub(crate) const META_HEADS_KEY: &str = "heads_v1";

pub(crate) const DOMAIN_CONTROL: &[u8] = b"stoch-custody/control/v1";
pub(crate) const DOMAIN_CONTINGENCY: &[u8] = b"stoch-custody/contingency/v1";
pub(crate) const DOMAIN_REOPEN: &[u8] = b"stoch-custody/reopen/v1";
pub(crate) const DOMAIN_UCAN: &[u8] = b"stoch-custody/ucan-spent/v1";
pub(crate) const DOMAIN_R2_REFUSAL: &[u8] = b"stoch-custody/r2-refusal/v1";
pub(crate) const DOMAIN_DELEG_SEQ: &[u8] = b"stoch-custody/deleg-seq/v1";
pub(crate) const DOMAIN_CEREMONY_ATTEMPT: &[u8] = b"stoch-custody/ceremony-attempt/v1";
pub(crate) const DOMAIN_GUARDIAN_EPOCH_ENC: &[u8] = b"capiba-custody/guardian-epoch-enc/v1";
pub(crate) const DOMAIN_GUARDIAN_EPOCH_MAC: &[u8] = b"capiba-custody/guardian-epoch-mac/v1";
pub(crate) const DOMAIN_EMERGENCY_LEASE: &[u8] = b"capiba-custody/emergency-lease/v1";
pub(crate) const DOMAIN_CARE_LEDGER: &[u8] = b"capiba-custody/care-ledger/v1";
pub(crate) const DOMAIN_VAULT_SEAL_INDEX: &[u8] = b"capiba-custody/vault-seal-index/v1";
pub(crate) const DOMAIN_SNAPSHOT: &[u8] = b"stoch-custody/r0-snapshot/v1";
pub(crate) const DOMAIN_META: &[u8] = b"stoch-custody/meta-heads/v1";
