//! Constitutional emergency leases (Brake 3 non-self-extending sunsets), signed frontline
//! contestations (*Philoctetes* with zero status discounting), discrete caregiver
//! allostatic load (`W_allostatic_t`) feeding online `Params.vital_floor_breached`, and
//! contestatory peaceful lineage branching (`ForkLocalLineage`).

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::custody::CustodyLedger;
use crate::error::FederationError;

const DOMAIN_LEASE_ISSUE: &[u8] = b"stoch-host/lease-issue/v1";
const DOMAIN_LEASE_RENEW: &[u8] = b"stoch-host/lease-renew/v1";
const DOMAIN_CONTESTATION: &[u8] = b"stoch-host/contestation/v1";

/// Constitutional time-bounded emergency authorization lease (`sunset` strictly finite).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct EmergencyLease {
    /// Unique lease identifier.
    pub lease_id: [u8; 32],
    /// Epoch when the lease enters force.
    pub issued_epoch: u64,
    /// Hard expiration epoch (`sunset_epoch > issued_epoch`).
    pub sunset_epoch: u64,
    /// Maximum externally counter-signed renewals allowed (`0` for non-renewable).
    pub max_renewals: u8,
    /// Renewals consumed so far (`renewals_used <= max_renewals`).
    pub renewals_used: u8,
    /// Sovereign/custodian public key prohibited from self-extending this lease.
    pub custodian_pk: [u8; 32],
    /// Independent external accountability forum public key required to co-sign renewals.
    pub external_forum_pk: [u8; 32],
}

impl EmergencyLease {
    /// Constructs a time-bounded emergency lease rejecting inverted deadlines or identical keys.
    pub fn new(
        lease_id: [u8; 32],
        issued_epoch: u64,
        sunset_epoch: u64,
        max_renewals: u8,
        custodian_pk: [u8; 32],
        external_forum_pk: [u8; 32],
    ) -> Result<Self, FederationError> {
        if sunset_epoch <= issued_epoch {
            return Err(FederationError::LeaseViolation(
                "sunset_epoch must exceed issued_epoch",
            ));
        }
        if custodian_pk == external_forum_pk {
            return Err(FederationError::LeaseViolation(
                "emergency lease cannot self-countersign with identical custodian key",
            ));
        }
        Ok(Self {
            lease_id,
            issued_epoch,
            sunset_epoch,
            max_renewals,
            renewals_used: 0,
            custodian_pk,
            external_forum_pk,
        })
    }

    /// Returns `true` strictly while `issued_epoch <= now_epoch < sunset_epoch`.
    #[must_use]
    pub const fn is_active(&self, now_epoch: u64) -> bool {
        now_epoch >= self.issued_epoch && now_epoch < self.sunset_epoch
    }

    /// Canonical renewal message bound to `(lease_id, next_renewal_index, new_sunset_epoch)`.
    #[must_use]
    pub fn renewal_message(&self, new_sunset_epoch: u64) -> Vec<u8> {
        let next_idx = self.renewals_used.saturating_add(1);
        let mut msg = Vec::with_capacity(DOMAIN_LEASE_RENEW.len() + 41);
        msg.extend_from_slice(DOMAIN_LEASE_RENEW);
        msg.extend_from_slice(&self.lease_id);
        msg.push(next_idx);
        msg.extend_from_slice(&new_sunset_epoch.to_le_bytes());
        msg
    }

    /// Renews the emergency lease ONLY with a valid external accountability-forum signature
    /// (`verify_strict`), within `max_renewals`, and extending strictly forward (`> sunset_epoch`).
    pub fn renew(
        &mut self,
        new_sunset_epoch: u64,
        external_counter_sig: &[u8; 64],
    ) -> Result<(), FederationError> {
        if self.renewals_used >= self.max_renewals {
            return Err(FederationError::LeaseViolation("max_renewals exhausted"));
        }
        if new_sunset_epoch <= self.sunset_epoch {
            return Err(FederationError::LeaseViolation(
                "new sunset_epoch must strictly advance",
            ));
        }
        let forum_vk = VerifyingKey::from_bytes(&self.external_forum_pk).map_err(|_| {
            FederationError::LeaseViolation("invalid external forum verifying key")
        })?;
        let msg = self.renewal_message(new_sunset_epoch);
        let sig = Signature::from_bytes(external_counter_sig);
        forum_vk.verify_strict(&msg, &sig).map_err(|_| {
            FederationError::LeaseViolation("invalid external forum counter-signature")
        })?;
        self.renewals_used += 1;
        self.sunset_epoch = new_sunset_epoch;
        Ok(())
    }

    /// Constitutional Brake 3 (`50:278`): renews an emergency lease strictly while it is
    /// still active at `now_epoch` (`issued_epoch <= now_epoch < sunset_epoch`). An already-
    /// expired lease cannot be resurrected via renewal and must escalate to Regime III-B.
    pub fn renew_at(
        &mut self,
        now_epoch: u64,
        new_sunset_epoch: u64,
        external_counter_sig: &[u8; 64],
    ) -> Result<(), FederationError> {
        if !self.is_active(now_epoch) {
            return Err(FederationError::LeaseViolation(
                "emergency lease expired: escalate to Regime III-B",
            ));
        }
        self.renew(new_sunset_epoch, external_counter_sig)
    }

    /// Validates constitutional separation-of-powers, epoch ordering, renewal bounds, and
    /// Ed25519 public key syntax without checking clock expiration.
    pub fn validate_invariants(&self) -> Result<(), FederationError> {
        if self.sunset_epoch <= self.issued_epoch {
            return Err(FederationError::LeaseViolation(
                "sunset_epoch must exceed issued_epoch",
            ));
        }
        if self.custodian_pk == self.external_forum_pk {
            return Err(FederationError::LeaseViolation(
                "emergency lease cannot self-countersign with identical custodian key",
            ));
        }
        if self.renewals_used > self.max_renewals {
            return Err(FederationError::LeaseViolation(
                "renewals_used exceeds max_renewals",
            ));
        }
        let _ = VerifyingKey::from_bytes(&self.custodian_pk).map_err(|_| {
            FederationError::LeaseViolation("invalid custodian Ed25519 verifying key")
        })?;
        let _ = VerifyingKey::from_bytes(&self.external_forum_pk).map_err(|_| {
            FederationError::LeaseViolation("invalid external forum Ed25519 verifying key")
        })?;
        Ok(())
    }

    /// Validates invariants and ensures the lease is active at `now_epoch`
    /// (`issued_epoch <= now_epoch < sunset_epoch`).
    pub fn ensure_active(&self, now_epoch: u64) -> Result<(), FederationError> {
        self.validate_invariants()?;
        if !self.is_active(now_epoch) {
            return Err(FederationError::LeaseViolation(
                "emergency lease expired or not yet active",
            ));
        }
        Ok(())
    }

    /// Canonical issuance message co-signed by both `custodian_pk` and `external_forum_pk`.
    #[must_use]
    pub fn issuance_message(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(DOMAIN_LEASE_ISSUE.len() + 32 + 8 + 8 + 1 + 32 + 32);
        msg.extend_from_slice(DOMAIN_LEASE_ISSUE);
        msg.extend_from_slice(&self.lease_id);
        msg.extend_from_slice(&self.issued_epoch.to_le_bytes());
        msg.extend_from_slice(&self.sunset_epoch.to_le_bytes());
        msg.push(self.max_renewals);
        msg.extend_from_slice(&self.custodian_pk);
        msg.extend_from_slice(&self.external_forum_pk);
        msg
    }

    /// Strictly verifies lease invariants and dual Ed25519 issuance signatures from both
    /// `custodian_pk` and `external_forum_pk`.
    pub fn verify_issuance_signatures(
        &self,
        custodian_sig: &[u8; 64],
        external_forum_sig: &[u8; 64],
    ) -> Result<(), FederationError> {
        self.validate_invariants()?;
        if self.renewals_used != 0 {
            return Err(FederationError::LeaseViolation(
                "issuance signatures are only valid before renewal (renewals_used == 0)",
            ));
        }
        let custodian_vk = VerifyingKey::from_bytes(&self.custodian_pk).map_err(|_| {
            FederationError::LeaseViolation("invalid custodian Ed25519 verifying key")
        })?;
        let forum_vk = VerifyingKey::from_bytes(&self.external_forum_pk).map_err(|_| {
            FederationError::LeaseViolation("invalid external forum Ed25519 verifying key")
        })?;
        let msg = self.issuance_message();
        custodian_vk
            .verify_strict(&msg, &Signature::from_bytes(custodian_sig))
            .map_err(|_| FederationError::LeaseViolation("invalid custodian lease signature"))?;
        forum_vk
            .verify_strict(&msg, &Signature::from_bytes(external_forum_sig))
            .map_err(|_| {
                FederationError::LeaseViolation("invalid external forum lease signature")
            })?;
        Ok(())
    }

    /// Serializes this [`EmergencyLease`] to JSON after validating constitutional invariants.
    pub fn to_json(&self) -> Result<String, FederationError> {
        self.validate_invariants()?;
        serde_json::to_string(self).map_err(|e| FederationError::Serialization(e.to_string()))
    }

    /// Deserializes an [`EmergencyLease`] from JSON and validates invariants (and optional active epoch).
    pub fn from_json_validated(
        raw: &str,
        now_epoch: Option<u64>,
    ) -> Result<Self, FederationError> {
        let lease: Self = serde_json::from_str(raw)
            .map_err(|e| FederationError::Serialization(e.to_string()))?;
        lease.validate_invariants()?;
        if let Some(now) = now_epoch {
            lease.ensure_active(now)?;
        }
        Ok(lease)
    }

    /// Validates invariants, enforces `renewals_used == 0` and non-existence, and persists a
    /// newly issued lease to `ledger::EMERGENCY_LEASES`.
    pub fn issue_to_custody(&self, ledger: &CustodyLedger) -> Result<(), FederationError> {
        self.validate_invariants()?;
        if self.renewals_used != 0 {
            return Err(FederationError::LeaseViolation(
                "initial emergency lease issuance requires renewals_used == 0",
            ));
        }
        if Self::load_from_custody(ledger, &self.lease_id)?.is_some() {
            return Err(FederationError::LeaseViolation(
                "emergency lease already exists in custody",
            ));
        }
        let bytes =
            serde_json::to_vec(self).map_err(|e| FederationError::Serialization(e.to_string()))?;
        ledger.put_emergency_lease_bytes(&self.lease_id, &bytes)?;
        Ok(())
    }

    /// Validates invariants, enforces strict monotonicity against any prior persisted lease
    /// (preventing rollback/replay), and persists this lease to `ledger::EMERGENCY_LEASES`
    /// with HMAC-SHA256.
    pub fn save_to_custody(&self, ledger: &CustodyLedger) -> Result<(), FederationError> {
        self.validate_invariants()?;
        if let Some(prev) = Self::load_from_custody(ledger, &self.lease_id)? {
            let same_identity = self.issued_epoch == prev.issued_epoch
                && self.max_renewals == prev.max_renewals
                && self.custodian_pk == prev.custodian_pk
                && self.external_forum_pk == prev.external_forum_pk;
            if !same_identity
                || self.renewals_used <= prev.renewals_used
                || self.sunset_epoch <= prev.sunset_epoch
            {
                return Err(FederationError::LeaseViolation(
                    "non-monotonic emergency lease persistence rejected",
                ));
            }
        }
        let bytes =
            serde_json::to_vec(self).map_err(|e| FederationError::Serialization(e.to_string()))?;
        ledger.put_emergency_lease_bytes(&self.lease_id, &bytes)?;
        Ok(())
    }

    /// Loads, HMAC-verifies, and validates an [`EmergencyLease`] from `ledger::EMERGENCY_LEASES`.
    pub fn load_from_custody(
        ledger: &CustodyLedger,
        lease_id: &[u8; 32],
    ) -> Result<Option<Self>, FederationError> {
        match ledger.get_emergency_lease_bytes(lease_id)? {
            Some(bytes) => {
                let lease: Self = serde_json::from_slice(&bytes)
                    .map_err(|e| FederationError::Serialization(e.to_string()))?;
                lease.validate_invariants()?;
                Ok(Some(lease))
            }
            None => Ok(None),
        }
    }

    /// Lists and validates all persisted [`EmergencyLease`] records in `ledger::EMERGENCY_LEASES`.
    pub fn list_from_custody(ledger: &CustodyLedger) -> Result<Vec<Self>, FederationError> {
        let raw_entries = ledger.list_emergency_lease_bytes()?;
        let mut out = Vec::with_capacity(raw_entries.len());
        for bytes in raw_entries {
            let lease: Self = serde_json::from_slice(&bytes)
                .map_err(|e| FederationError::Serialization(e.to_string()))?;
            lease.validate_invariants()?;
            out.push(lease);
        }
        Ok(out)
    }

    /// Atomically renews this lease with an external accountability-forum signature and persists
    /// the updated lease to `ledger`.
    pub fn renew_and_persist(
        &mut self,
        new_sunset_epoch: u64,
        external_counter_sig: &[u8; 64],
        ledger: &CustodyLedger,
    ) -> Result<(), FederationError> {
        self.renew(new_sunset_epoch, external_counter_sig)?;
        self.save_to_custody(ledger)
    }

    /// Atomically renews an active lease at `now_epoch` and persists the updated lease to `ledger`.
    pub fn renew_at_and_persist(
        &mut self,
        now_epoch: u64,
        new_sunset_epoch: u64,
        external_counter_sig: &[u8; 64],
        ledger: &CustodyLedger,
    ) -> Result<(), FederationError> {
        self.renew_at(now_epoch, new_sunset_epoch, external_counter_sig)?;
        self.save_to_custody(ledger)
    }
}

/// Verifiable dual-signed [`EmergencyLease`] envelope bound by strict Ed25519 signatures from
/// both the custodian and an independent external accountability forum.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SignedEmergencyLease {
    /// Underlying time-bounded emergency lease.
    pub lease: EmergencyLease,
    /// Hex-encoded 64-byte strict Ed25519 signature by `lease.custodian_pk`.
    pub custodian_signature_hex: String,
    /// Hex-encoded 64-byte strict Ed25519 signature by `lease.external_forum_pk`.
    pub external_forum_signature_hex: String,
}

impl SignedEmergencyLease {
    /// Signs an [`EmergencyLease`] with both `custodian_sk` and `external_forum_sk`, rejecting
    /// mismatched or identical keys.
    pub fn sign(
        lease: EmergencyLease,
        custodian_sk: &SigningKey,
        external_forum_sk: &SigningKey,
    ) -> Result<Self, FederationError> {
        lease.validate_invariants()?;
        if lease.renewals_used != 0 {
            return Err(FederationError::LeaseViolation(
                "signed issuance envelope requires renewals_used == 0",
            ));
        }
        if custodian_sk.verifying_key().to_bytes() != lease.custodian_pk {
            return Err(FederationError::LeaseViolation(
                "custodian signing key does not match lease.custodian_pk",
            ));
        }
        if external_forum_sk.verifying_key().to_bytes() != lease.external_forum_pk {
            return Err(FederationError::LeaseViolation(
                "external forum signing key does not match lease.external_forum_pk",
            ));
        }
        let msg = lease.issuance_message();
        let custodian_sig = custodian_sk.sign(&msg);
        let forum_sig = external_forum_sk.sign(&msg);
        Ok(Self {
            lease,
            custodian_signature_hex: hex::encode(custodian_sig.to_bytes()),
            external_forum_signature_hex: hex::encode(forum_sig.to_bytes()),
        })
    }

    /// Strictly verifies invariants, both Ed25519 signatures, and optional active epoch check.
    pub fn verify(&self, now_epoch: Option<u64>) -> Result<(), FederationError> {
        let cust_vec = hex::decode(self.custodian_signature_hex.trim()).map_err(|e| {
            FederationError::InvalidEncoding(format!("custodian_signature_hex: {e}"))
        })?;
        let cust_arr: [u8; 64] = cust_vec
            .try_into()
            .map_err(|_| FederationError::MalformedSignature)?;

        let forum_vec = hex::decode(self.external_forum_signature_hex.trim()).map_err(|e| {
            FederationError::InvalidEncoding(format!("external_forum_signature_hex: {e}"))
        })?;
        let forum_arr: [u8; 64] = forum_vec
            .try_into()
            .map_err(|_| FederationError::MalformedSignature)?;

        self.lease
            .verify_issuance_signatures(&cust_arr, &forum_arr)?;
        if let Some(now) = now_epoch {
            self.lease.ensure_active(now)?;
        }
        Ok(())
    }

    /// Serializes this signed lease envelope to JSON after verification.
    pub fn to_json(&self) -> Result<String, FederationError> {
        self.verify(None)?;
        serde_json::to_string(self).map_err(|e| FederationError::Serialization(e.to_string()))
    }

    /// Deserializes a [`SignedEmergencyLease`] from JSON and strictly verifies its signatures
    /// and invariants (plus active window if `now_epoch` is provided).
    pub fn from_json_verified(
        raw: &str,
        now_epoch: Option<u64>,
    ) -> Result<Self, FederationError> {
        let env: Self = serde_json::from_str(raw)
            .map_err(|e| FederationError::Serialization(e.to_string()))?;
        env.verify(now_epoch)?;
        Ok(env)
    }
}

/// Signed frontline contestation record requiring zero status discounting (`delta_status_zero`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ContestationRecord {
    /// Signing frontline observer/custodian public key.
    pub issuer_pk: [u8; 32],
    /// Epoch in which contestation is filed.
    pub epoch: u64,
    /// `BLAKE3` digest of the challenged sealed tape record or institutional directive.
    pub target_seal_hash: [u8; 32],
    /// Constitutional guarantee that testimonial weight carries zero status discounting (`delta = 0`).
    pub delta_status_zero: bool,
    /// Contestation text / technical grounds.
    pub statement: Vec<u8>,
    /// Strict Ed25519 signature over `(DOMAIN_CONTESTATION || epoch || target_seal_hash || statement)`.
    pub signature: [u8; 64],
}

impl ContestationRecord {
    /// Canonical byte payload authenticated by `signature`.
    #[must_use]
    pub fn signing_payload(epoch: u64, target_seal_hash: &[u8; 32], statement: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(DOMAIN_CONTESTATION.len() + 40 + statement.len());
        msg.extend_from_slice(DOMAIN_CONTESTATION);
        msg.extend_from_slice(&epoch.to_le_bytes());
        msg.extend_from_slice(target_seal_hash);
        msg.extend_from_slice(statement);
        msg
    }

    /// Verifies `delta_status_zero == true`, non-empty statement, and strict Ed25519 signature.
    pub fn verify(&self) -> Result<(), FederationError> {
        if !self.delta_status_zero || self.statement.is_empty() {
            return Err(FederationError::LeaseViolation(
                "contestation requires delta_status_zero=true and non-empty statement",
            ));
        }
        let vk = VerifyingKey::from_bytes(&self.issuer_pk).map_err(|_| {
            FederationError::LeaseViolation("invalid contestation issuer public key")
        })?;
        let payload = Self::signing_payload(self.epoch, &self.target_seal_hash, &self.statement);
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&payload, &sig)
            .map_err(|_| FederationError::LeaseViolation("invalid contestation signature"))
    }
}

/// Discrete caregiver allostatic load carrier `W_allostatic,t` (`Ch. 42 §1.1.1`).
///
/// Monotonically accumulates emergency strain `psi_t >= 0` (`W_{t+1} = W_t + psi_t`) so online
/// `Params.vital_floor_breached` fires before human operators cross exhaustion even while
/// physical equipment reserves look intact.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AllostaticCareLedger {
    r0_care: u64,
    w_allostatic: u64,
    #[serde(default)]
    breached_latch: bool,
}

/// Evaluation snapshot of caregiver allostatic load and vital-floor status.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CareEvaluation {
    /// Baseline caregiver capacity `R_0^care`.
    pub r0_care: u64,
    /// Cumulative recorded wear `W_allostatic,t`.
    pub w_allostatic: u64,
    /// Remaining caregiver vital endurance `S_vital,t^care`.
    pub s_vital_care: u64,
    /// Threshold below which `Params.vital_floor_breached` triggers.
    pub floor_threshold: u64,
    /// Whether `s_vital_care < floor_threshold`.
    pub vital_floor_breached: bool,
}

impl AllostaticCareLedger {
    /// Initializes an unstrained caregiver ledger with baseline capacity `r0_care`.
    #[must_use]
    pub const fn new(r0_care: u64) -> Self {
        Self {
            r0_care,
            w_allostatic: 0,
            breached_latch: false,
        }
    }

    /// Accumulates non-negative step strain `psi_t` monotonically (`W_{t+1} = W_t + psi_t`).
    pub fn record_shift_wear(&mut self, psi_t: u64) {
        self.w_allostatic = self.w_allostatic.saturating_add(psi_t);
    }

    /// Baseline caregiver capacity `R_0^care`.
    #[must_use]
    pub const fn r0_care(&self) -> u64 {
        self.r0_care
    }

    /// Cumulative recorded wear `W_allostatic,t`.
    #[must_use]
    pub const fn w_allostatic(&self) -> u64 {
        self.w_allostatic
    }

    /// Remaining caregiver vital endurance `S_vital,t^care = max(0, R_0^care - W_allostatic,t)`.
    #[must_use]
    pub const fn s_vital_care(&self) -> u64 {
        self.r0_care.saturating_sub(self.w_allostatic)
    }

    /// Returns `true` when remaining care endurance falls below `floor_threshold` (or the
    /// asymmetric hysteresis latch remains active until rest crosses `wake_threshold`).
    #[must_use]
    pub const fn vital_floor_breached(&self, floor_threshold: u64) -> bool {
        self.s_vital_care() < floor_threshold || self.breached_latch
    }

    /// Computes a [`CareEvaluation`] snapshot against `floor_threshold`.
    #[must_use]
    pub const fn evaluate(&self, floor_threshold: u64) -> CareEvaluation {
        let s_vital_care = self.s_vital_care();
        CareEvaluation {
            r0_care: self.r0_care,
            w_allostatic: self.w_allostatic,
            s_vital_care,
            floor_threshold,
            vital_floor_breached: s_vital_care < floor_threshold || self.breached_latch,
        }
    }

    /// Persists this care ledger into `ledger::CARE_LEDGER_STATE` under `ledger_key` with HMAC-SHA256.
    pub fn save_to_custody(
        &self,
        ledger: &CustodyLedger,
        ledger_key: &str,
    ) -> Result<(), FederationError> {
        let bytes =
            serde_json::to_vec(self).map_err(|e| FederationError::Serialization(e.to_string()))?;
        ledger.put_care_ledger_bytes(ledger_key, &bytes)?;
        Ok(())
    }

    /// Loads and HMAC-verifies an [`AllostaticCareLedger`] from `ledger::CARE_LEDGER_STATE`.
    pub fn load_from_custody(
        ledger: &CustodyLedger,
        ledger_key: &str,
    ) -> Result<Option<Self>, FederationError> {
        match ledger.get_care_ledger_bytes(ledger_key)? {
            Some(bytes) => {
                let state: Self = serde_json::from_slice(&bytes)
                    .map_err(|e| FederationError::Serialization(e.to_string()))?;
                Ok(Some(state))
            }
            None => Ok(None),
        }
    }

    /// Loads, HMAC-verifies, and deserializes all [`AllostaticCareLedger`] entries from `ledger::CARE_LEDGER_STATE`.
    pub fn load_all_from_custody(
        ledger: &CustodyLedger,
    ) -> Result<BTreeMap<String, Self>, FederationError> {
        let raw_entries = ledger.list_all_care_ledger_bytes()?;
        let mut out = BTreeMap::new();
        for (key, bytes) in raw_entries {
            let state: Self = serde_json::from_slice(&bytes)
                .map_err(|e| FederationError::Serialization(e.to_string()))?;
            out.insert(key, state);
        }
        Ok(out)
    }

    /// Loads an existing [`AllostaticCareLedger`] for `ledger_key` or initializes and persists
    /// a new one with `default_r0_care`.
    pub fn load_or_init_from_custody(
        ledger: &CustodyLedger,
        ledger_key: &str,
        default_r0_care: u64,
    ) -> Result<Self, FederationError> {
        if let Some(existing) = Self::load_from_custody(ledger, ledger_key)? {
            return Ok(existing);
        }
        let created = Self::new(default_r0_care);
        created.save_to_custody(ledger, ledger_key)?;
        Ok(created)
    }

    /// Accumulates `psi_t`, persists the updated ledger to `custody_ledger`, and returns the
    /// resulting [`CareEvaluation`]. Mutates `self` only after custody persistence succeeds.
    pub fn record_shift_wear_and_persist(
        &mut self,
        ledger: &CustodyLedger,
        ledger_key: &str,
        psi_t: u64,
        floor_threshold: u64,
    ) -> Result<CareEvaluation, FederationError> {
        let mut next = *self;
        next.record_shift_wear(psi_t);
        if next.s_vital_care() < floor_threshold {
            next.breached_latch = true;
        }
        next.save_to_custody(ledger, ledger_key)?;
        *self = next;
        Ok(self.evaluate(floor_threshold))
    }

    /// Applies bounded caregiver rest/recovery (`W_{t+1} = max(0, W_t - recovery_units)`)
    /// under asymmetric Schmitt hysteresis (`wake_threshold > floor_threshold`, Cap. 47).
    pub fn record_rest_recovery(
        &mut self,
        recovery_units: u64,
        floor_threshold: u64,
        wake_threshold: u64,
    ) -> Result<CareEvaluation, FederationError> {
        if wake_threshold <= floor_threshold {
            return Err(FederationError::InvalidConfiguration(
                "wake_threshold must exceed floor_threshold",
            ));
        }
        let was_breached = self.breached_latch || self.s_vital_care() < floor_threshold;
        self.w_allostatic = self.w_allostatic.saturating_sub(recovery_units);
        let s_vital_care = self.s_vital_care();
        self.breached_latch = if s_vital_care < floor_threshold {
            true
        } else if was_breached {
            s_vital_care < wake_threshold
        } else {
            false
        };
        Ok(self.evaluate(floor_threshold))
    }

    /// Applies audited caregiver rest/recovery, persists to `custody_ledger`, and returns the
    /// updated [`CareEvaluation`]. Mutates `self` only after custody persistence succeeds.
    pub fn record_rest_recovery_and_persist(
        &mut self,
        ledger: &CustodyLedger,
        ledger_key: &str,
        recovery_units: u64,
        floor_threshold: u64,
        wake_threshold: u64,
    ) -> Result<CareEvaluation, FederationError> {
        let mut next = *self;
        let eval = next.record_rest_recovery(recovery_units, floor_threshold, wake_threshold)?;
        next.save_to_custody(ledger, ledger_key)?;
        *self = next;
        Ok(eval)
    }
}

/// Operations managing non-coercive peaceful lineage branching without Byzantine sanctions.
pub struct ForkLocalLineage;

impl ForkLocalLineage {
    /// Persists a peaceful local abstention (`r2-refuse`) against `target_id` without spending
    /// any `UCAN` authorization token in `SPENT_UCANS`.
    pub fn r2_refuse(ledger: &CustodyLedger, target_id: &[u8; 32]) -> Result<(), FederationError> {
        ledger.refuse_r2_target(target_id)?;
        Ok(())
    }

    /// Hot-revokes a prior peaceful local abstention (`r2-unrefuse`) leaving `SPENT_UCANS` and
    /// sealed custody tapes intact.
    pub fn r2_unrefuse(
        ledger: &CustodyLedger,
        target_id: &[u8; 32],
    ) -> Result<bool, FederationError> {
        Ok(ledger.unrefuse_r2_target(target_id)?)
    }

    /// Checks whether the remaining honest signers after peaceful abstentions can still meet `threshold`.
    #[must_use]
    pub fn remaining_quorum_viable(
        total_peers: usize,
        abstained_peers: usize,
        threshold: usize,
    ) -> bool {
        total_peers.saturating_sub(abstained_peers) >= threshold
    }
}

#[cfg(test)]
mod care_ledger_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn care_ledger_rest_recovery_enforces_hysteresis_and_persists() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let dir = std::env::temp_dir().join(format!("capiba_care_hyst_{unique}"));
        let ledger = CustodyLedger::open_with_key(&dir, [0x33_u8; 32]).expect("open custody");

        let mut care = AllostaticCareLedger::load_or_init_from_custody(&ledger, "op-1", 1_000_000)
            .expect("init");
        // Validation guard: wake_threshold <= floor_threshold rejected
        assert!(care.record_rest_recovery(50_000, 200_000, 200_000).is_err());

        // Push below floor (200_000): s_vital_care = 150_000 -> breached_latch = true
        let ev1 = care
            .record_shift_wear_and_persist(&ledger, "op-1", 850_000, 200_000)
            .expect("wear");
        assert!(ev1.vital_floor_breached);
        assert_eq!(ev1.s_vital_care, 150_000);

        // Rest lifts endurance above floor (220_000) but below wake_threshold (300_000): latch stays true
        let ev2 = care
            .record_rest_recovery_and_persist(&ledger, "op-1", 70_000, 200_000, 300_000)
            .expect("partial rest");
        assert_eq!(ev2.s_vital_care, 220_000);
        assert!(ev2.vital_floor_breached);

        // Reload from custody confirms hysteresis latch survived restart
        let mut reloaded = AllostaticCareLedger::load_from_custody(&ledger, "op-1")
            .expect("reload")
            .expect("present");
        assert!(reloaded.vital_floor_breached(200_000));

        // Additional rest crosses wake_threshold (320_000 >= 300_000): latch clears
        let ev3 = reloaded
            .record_rest_recovery_and_persist(&ledger, "op-1", 100_000, 200_000, 300_000)
            .expect("full rest");
        assert_eq!(ev3.s_vital_care, 320_000);
        assert!(!ev3.vital_floor_breached);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn emergency_lease_renew_at_rejects_expired_and_allows_active() {
        let cust_sk = SigningKey::from_bytes(&[91_u8; 32]);
        let forum_sk = SigningKey::from_bytes(&[92_u8; 32]);
        let mut lease = EmergencyLease::new(
            [0x42_u8; 32],
            1_000,
            2_000,
            2,
            cust_sk.verifying_key().to_bytes(),
            forum_sk.verifying_key().to_bytes(),
        )
        .expect("lease");
        let msg = lease.renewal_message(3_000);
        let sig = forum_sk.sign(&msg).to_bytes();

        // Expired (`now_epoch >= sunset_epoch`) must be rejected by Constitutional Brake 3
        let err = lease.renew_at(2_000, 3_000, &sig).expect_err("expired renew must fail");
        assert!(matches!(err, FederationError::LeaseViolation(_)));
        assert_eq!(lease.sunset_epoch, 2_000);

        // Active (`issued_epoch <= now_epoch < sunset_epoch`) succeeds
        lease.renew_at(1_500, 3_000, &sig).expect("active renew must succeed");
        assert_eq!(lease.sunset_epoch, 3_000);
        assert_eq!(lease.renewals_used, 1);
    }

    #[test]
    fn emergency_lease_blocks_replay_rollback_and_nonzero_issuance() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let dir = std::env::temp_dir().join(format!("capiba_lease_mono_{unique}"));
        let ledger = CustodyLedger::open_with_key(&dir, [0x44_u8; 32]).expect("open custody");

        let cust_sk = SigningKey::from_bytes(&[93_u8; 32]);
        let forum_sk = SigningKey::from_bytes(&[94_u8; 32]);
        let initial = EmergencyLease::new(
            [0x55_u8; 32],
            1_000,
            2_000,
            2,
            cust_sk.verifying_key().to_bytes(),
            forum_sk.verifying_key().to_bytes(),
        )
        .expect("lease");
        initial.issue_to_custody(&ledger).expect("initial issue");
        assert!(matches!(
            initial.issue_to_custody(&ledger),
            Err(FederationError::LeaseViolation(_))
        ));

        let mut renewed = initial;
        let msg = renewed.renewal_message(3_000);
        let sig = forum_sk.sign(&msg).to_bytes();
        renewed
            .renew_at_and_persist(1_500, 3_000, &sig, &ledger)
            .expect("renew persist");
        // Rollback attempt to stale state fails monotonicity check
        assert!(matches!(
            initial.save_to_custody(&ledger),
            Err(FederationError::LeaseViolation(_))
        ));

        // Forged issuance signatures with renewals_used > 0 must fail
        let msg_issue = renewed.issuance_message();
        let cust_sig = cust_sk.sign(&msg_issue).to_bytes();
        let forum_sig = forum_sk.sign(&msg_issue).to_bytes();
        assert!(matches!(
            renewed.verify_issuance_signatures(&cust_sig, &forum_sig),
            Err(FederationError::LeaseViolation(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
