//! Causal-conservative join-semilattices, revocable rehabilitation,
//! coordinator-free 1-hop Byzantine proofs, and delay-tolerant bundle queues
//! (`#![no_std] + alloc`, zero external dependencies, zero floats).
//!
//! ```
//! use capiba_stoch::crdt::{ExilePhase, JoinSemilattice, LeontiefEpochState, SpentCapabilities};
//!
//! let mut a = LeontiefEpochState::new(1, 700_000, 600_000, 900_000);
//! let mut b = LeontiefEpochState::new(1, 500_000, 800_000, 750_000);
//! a.join(&b);
//! b.join(&LeontiefEpochState::new(1, 700_000, 600_000, 900_000));
//! assert_eq!(a, b);
//! assert_eq!(a.min_s_epi, 500_000);
//! assert_eq!(a.min_s_vital, 600_000);
//! assert!(!ExilePhase::Pharmacovigilance.has_witness_power());
//!
//! let mut caps = SpentCapabilities::new();
//! assert!(caps.consume([1; 32]));
//! assert!(!caps.consume([1; 32]));
//! ```



use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

/// Fixed-point unit corresponding to `1.0` in millionths.
pub const UNIT: i64 = 1_000_000;

/// Domain, capacity, or quorum validation failure in `stoch-crdt`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CrdtError {
    /// Parameter violates declared mathematical or algebraic bounds.
    InvalidDomain(&'static str),
    /// Delay-tolerant custody buffer reached capacity or shed non-urgent load.
    CapacityFull,
    /// Byzantine quorum, self-report exclusion, or equivocation check failed.
    QuorumViolation(&'static str),
}

/// Associative, commutative, and idempotent join-semilattice operation.
pub trait JoinSemilattice {
    /// Merges `other` into `self` preserving associativity, commutativity, and idempotence.
    fn join(&mut self, other: &Self);
}

/// Grow-only set of consumed linear authorization identifiers (`G-Set`).
///
/// Once an identifier is inserted via [`SpentCapabilities::consume`], merging replicas
/// across partitioned logs never resurrects spent capability authority.
#[derive(Clone, PartialEq, Eq, Default, Debug)]
pub struct SpentCapabilities {
    spent: BTreeSet<[u8; 32]>,
}

impl SpentCapabilities {
    /// Constructs an empty capability-consumption set.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            spent: BTreeSet::new(),
        }
    }

    /// Consumes a capability identifier strictly at most once.
    ///
    /// Returns `true` when freshly recorded and `false` on replay.
    pub fn consume(&mut self, capability_id: [u8; 32]) -> bool {
        self.spent.insert(capability_id)
    }

    /// Returns `true` if `capability_id` has already been consumed.
    #[must_use]
    pub fn is_spent(&self, capability_id: &[u8; 32]) -> bool {
        self.spent.contains(capability_id)
    }

    /// Number of consumed capability identifiers in the set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.spent.len()
    }

    /// Returns `true` when no capabilities have been consumed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.spent.is_empty()
    }
}

impl JoinSemilattice for SpentCapabilities {
    fn join(&mut self, other: &Self) {
        self.spent.extend(other.spent.iter().copied());
    }
}

/// Causal-conservative replicated epoch summary state (`RFDE-CRDT`).
///
/// Merging selects the higher causal epoch, resolves same-epoch ties by component-wise
/// conservative minimum across `(S_epi, S_vital, S_gov)`, and unions spent capabilities.
/// This structure summarizes replicated state diagnostics without issuing live step commands.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LeontiefEpochState {
    /// Monotonic causal epoch index.
    pub epoch: u64,
    /// Conservative floor observed along the epistemic axis.
    pub min_s_epi: i64,
    /// Conservative floor observed along the vital axis.
    pub min_s_vital: i64,
    /// Conservative floor observed along the governance axis.
    pub min_s_gov: i64,
    /// Monotonically growing set of spent linear capability identifiers.
    pub spent_capabilities: SpentCapabilities,
}

impl LeontiefEpochState {
    /// Creates an epoch state summary with an empty capability set.
    #[must_use]
    pub const fn new(epoch: u64, min_s_epi: i64, min_s_vital: i64, min_s_gov: i64) -> Self {
        Self {
            epoch,
            min_s_epi,
            min_s_vital,
            min_s_gov,
            spent_capabilities: SpentCapabilities::new(),
        }
    }

    /// Returns the non-compensatory three-axis bottle-neck floor (`min(epi, vital, gov)`).
    #[must_use]
    pub fn leontief_floor(&self) -> i64 {
        self.min_s_epi.min(self.min_s_vital).min(self.min_s_gov)
    }
}

impl JoinSemilattice for LeontiefEpochState {
    fn join(&mut self, other: &Self) {
        if other.epoch > self.epoch {
            self.epoch = other.epoch;
            self.min_s_epi = other.min_s_epi;
            self.min_s_vital = other.min_s_vital;
            self.min_s_gov = other.min_s_gov;
        } else if other.epoch == self.epoch {
            self.min_s_epi = self.min_s_epi.min(other.min_s_epi);
            self.min_s_vital = self.min_s_vital.min(other.min_s_vital);
            self.min_s_gov = self.min_s_gov.min(other.min_s_gov);
        }
        self.spent_capabilities.join(&other.spent_capabilities);
    }
}

/// Clock-free monotonic rehabilitation phase within an exile generation.
///
/// Ordering obeys `Quarantined < Canary < Pharmacovigilance < Active`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum ExilePhase {
    /// Isolated in quarantine with zero flow conductance and zero witness weight.
    Quarantined,
    /// Restricted probe re-entry with tight conductance cap and zero witness weight.
    Canary,
    /// Extended probationary surveillance with elevated cap and zero witness weight.
    Pharmacovigilance,
    /// Fully reintegrated with nominal conductance and normal witness participation.
    Active,
}

impl ExilePhase {
    /// Returns `true` only when fully [`ExilePhase::Active`].
    ///
    /// Both `Canary` and `Pharmacovigilance` carry zero probationary witness weight.
    #[must_use]
    pub const fn has_witness_power(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Maximum permitted conductance relative to nominal flow, scaled by [`UNIT`].
    #[must_use]
    pub const fn conductance_cap_millionths(self) -> i64 {
        match self {
            Self::Active => UNIT,
            Self::Pharmacovigilance => 350_000,
            Self::Canary => 50_000,
            Self::Quarantined => 0,
        }
    }
}

/// Asymmetric quorum and exponential-backoff policy governing [`RehabLattice`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RehabPolicy {
    /// Minimum distinct witnesses required to trigger quarantine (`q_fraud < q_rehab`).
    pub q_fraud: usize,
    /// Minimum distinct witnesses required to advance a rehabilitation phase.
    pub q_rehab: usize,
    /// Baseline probation duration `T_base > 0` for generation-1 pharmacovigilance.
    pub t_base: u64,
    /// Optional ceiling on rehabilitation generations (`None` = uncapped; when `Some(g_max)`
    /// and `generation > g_max`, exile is permanent and advancement out of `Quarantined` fails).
    pub max_rehab_generations: Option<u64>,
}

impl RehabPolicy {
    /// Validates `0 < q_fraud < q_rehab` and `t_base > 0`.
    pub const fn new(q_fraud: usize, q_rehab: usize, t_base: u64) -> Result<Self, CrdtError> {
        if q_fraud == 0 || q_fraud >= q_rehab || t_base == 0 {
            return Err(CrdtError::InvalidDomain(
                "rehabilitation policy requires 0 < q_fraud < q_rehab and t_base > 0",
            ));
        }
        Ok(Self {
            q_fraud,
            q_rehab,
            t_base,
            max_rehab_generations: None,
        })
    }

    /// Configures a finite rehabilitation generation ceiling (`g_max`), after which any new
    /// quarantine at `generation > g_max` becomes permanent exile (`L18`).
    #[must_use]
    pub const fn with_max_generations(mut self, max_rehab_generations: Option<u64>) -> Self {
        self.max_rehab_generations = max_rehab_generations;
        self
    }

    /// Validates Byzantine-safe quorum parameters (`q_fraud >= max_byzantine + 1` and
    /// `q_fraud < q_rehab`, rejecting undersized `q_fraud = 1` when `max_byzantine >= 1`).
    pub const fn new_byzantine(
        q_fraud: usize,
        q_rehab: usize,
        t_base: u64,
        max_byzantine: usize,
    ) -> Result<Self, CrdtError> {
        let Some(min_fraud) = max_byzantine.checked_add(1) else {
            return Err(CrdtError::InvalidDomain("max_byzantine overflow"));
        };
        if q_fraud < min_fraud || q_fraud >= q_rehab || t_base == 0 {
            return Err(CrdtError::QuorumViolation(
                "rehabilitation policy requires max_byzantine + 1 <= q_fraud < q_rehab and t_base > 0",
            ));
        }
        Ok(Self {
            q_fraud,
            q_rehab,
            t_base,
            max_rehab_generations: None,
        })
    }

    /// Computes exponential probation horizon `T_vigil(g) = t_base * 2^(g - 1)` for `g >= 1`,
    /// or `0` when `generation == 0` (never exiled).
    pub fn vigil_duration(self, generation: u64) -> Result<u64, CrdtError> {
        if generation == 0 {
            return Ok(0);
        }
        let exp = u32::try_from(generation - 1)
            .map_err(|_| CrdtError::InvalidDomain("exile generation shift overflow"))?;
        let mult = 1_u64
            .checked_shl(exp)
            .ok_or(CrdtError::InvalidDomain("exponential backoff shift overflow"))?;
        self.t_base
            .checked_mul(mult)
            .ok_or(CrdtError::InvalidDomain("exponential backoff multiplication overflow"))
    }
}

/// Validates that `q_fraud` and `q_rehab` respect the rehabilitation graph floor (`App. A §A.6`).
impl RehabPolicy {
    /// Checks `min_degree >= 2*f + 2`, `num_nodes >= 2*f + 3`, `f + 1 <= q_fraud <= min_degree - f + 1`,
    /// and `q_fraud + 1 <= q_rehab <= min_degree - f` so an honest exiled peer can always reach `q_rehab`.
    pub fn validate_graph_floor(
        self,
        min_degree: usize,
        num_nodes: usize,
        max_byzantine: usize,
    ) -> Result<(), CrdtError> {
        let min_deg_req = max_byzantine
            .checked_mul(2)
            .and_then(|v| v.checked_add(2))
            .ok_or(CrdtError::InvalidDomain("degree floor overflow"))?;
        let min_nodes_req = min_deg_req
            .checked_add(1)
            .ok_or(CrdtError::InvalidDomain("node floor overflow"))?;
        if min_degree < min_deg_req || num_nodes < min_nodes_req {
            return Err(CrdtError::QuorumViolation(
                "graph violates minimum rehabilitation degree/size floor (2f+2 / 2f+3)",
            ));
        }
        let fraud_lo = max_byzantine + 1;
        let fraud_hi = min_degree - max_byzantine + 1;
        let rehab_hi = min_degree - max_byzantine;
        if self.q_fraud < fraud_lo || self.q_fraud > fraud_hi {
            return Err(CrdtError::QuorumViolation(
                "q_fraud outside [f+1, delta(G)-f+1]",
            ));
        }
        if self.q_rehab <= self.q_fraud || self.q_rehab > rehab_hi {
            return Err(CrdtError::QuorumViolation(
                "q_rehab outside [q_fraud+1, delta(G)-f] (rehabilitation deadlock risk)",
            ));
        }
        Ok(())
    }
}

/// Replicated, clock-free revocable rehabilitation lattice for a node.
///
/// Higher `(generation, phase)` dominates lexicographically, so a new quarantine at `g + 1`
/// dominates any concurrent promotion inside `g`, while attested fraud digests accumulate
/// permanently in `attested_fraud_logs`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RehabLattice {
    subject_id: [u8; 32],
    generation: u64,
    phase: ExilePhase,
    attested_fraud_logs: BTreeSet<[u8; 32]>,
    fraud_votes: BTreeSet<(u64, [u8; 32])>,
    rehab_votes: BTreeSet<(u64, ExilePhase, [u8; 32])>,
}

impl Default for RehabLattice {
    fn default() -> Self {
        Self::new_active()
    }
}

impl RehabLattice {
    /// Constructs a healthy peer at generation `0` in [`ExilePhase::Active`].
    #[must_use]
    pub const fn new_active() -> Self {
        Self::new_active_for([0_u8; 32])
    }

    /// Constructs a healthy peer bound to `subject_id` (enforcing non-self voting).
    #[must_use]
    pub const fn new_active_for(subject_id: [u8; 32]) -> Self {
        Self {
            subject_id,
            generation: 0,
            phase: ExilePhase::Active,
            attested_fraud_logs: BTreeSet::new(),
            fraud_votes: BTreeSet::new(),
            rehab_votes: BTreeSet::new(),
        }
    }

    /// Constructs a lattice snapshot directly at `(generation, phase)` for property testing or replay.
    #[must_use]
    pub const fn at_state(generation: u64, phase: ExilePhase) -> Self {
        Self {
            subject_id: [0_u8; 32],
            generation,
            phase,
            attested_fraud_logs: BTreeSet::new(),
            fraud_votes: BTreeSet::new(),
            rehab_votes: BTreeSet::new(),
        }
    }

    /// Subject identifier associated with this rehabilitation record.
    #[must_use]
    pub const fn subject_id(&self) -> [u8; 32] {
        self.subject_id
    }

    /// Current exile generation (`0` if never quarantined, `>= 1` once exiled).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Current phase within the active exile generation.
    #[must_use]
    pub const fn phase(&self) -> ExilePhase {
        self.phase
    }

    /// Count of permanent attested fraud digests retained across recoveries.
    #[must_use]
    pub fn attested_fraud_count(&self) -> usize {
        self.attested_fraud_logs.len()
    }

    /// Returns `nominal_weight` strictly when [`ExilePhase::Active`], otherwise `0`.
    #[must_use]
    pub const fn witness_weight(&self, nominal_weight: u64) -> u64 {
        if self.phase.has_witness_power() {
            nominal_weight
        } else {
            0
        }
    }

    /// Records a peer vote to quarantine for an attested fraud digest at the next generation.
    ///
    /// Rejects self-votes (`voter_id == subject_id`). Transitions into
    /// `(generation + 1, Quarantined)` once `policy.q_fraud` distinct voters endorse.
    pub fn vote_quarantine(
        &mut self,
        policy: &RehabPolicy,
        voter_id: [u8; 32],
        fraud_digest: [u8; 32],
    ) -> Result<bool, CrdtError> {
        if voter_id == self.subject_id {
            return Err(CrdtError::QuorumViolation("self-attestation forbidden"));
        }
        self.attested_fraud_logs.insert(fraud_digest);
        let next_gen = self
            .generation
            .checked_add(1)
            .ok_or(CrdtError::InvalidDomain("exile generation overflow"))?;
        self.fraud_votes.insert((next_gen, voter_id));
        let count = self
            .fraud_votes
            .range((next_gen, [0u8; 32])..=(next_gen, [u8::MAX; 32]))
            .count();
        if count >= policy.q_fraud {
            self.generation = next_gen;
            self.phase = ExilePhase::Quarantined;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Records a quarantine vote only from a witness currently holding [`ExilePhase::Active`] power.
    pub fn vote_quarantine_verified(
        &mut self,
        policy: &RehabPolicy,
        voter_id: [u8; 32],
        voter_phase: ExilePhase,
        fraud_digest: [u8; 32],
    ) -> Result<bool, CrdtError> {
        if !voter_phase.has_witness_power() {
            return Err(CrdtError::QuorumViolation(
                "probationary peer carries zero witness voting weight",
            ));
        }
        self.vote_quarantine(policy, voter_id, fraud_digest)
    }

    /// Records a witness vote to advance `self.phase` one step forward within the current generation.
    ///
    /// Rejects self-votes (`voter_id == subject_id`). Transitions occur strictly along
    /// `Quarantined -> Canary -> Pharmacovigilance -> Active`, require at least
    /// `policy.q_rehab` votes, and guard `Pharmacovigilance -> Active` with
    /// `vigil_ticks >= policy.vigil_duration(self.generation)`.
    pub fn vote_advance(
        &mut self,
        policy: &RehabPolicy,
        voter_id: [u8; 32],
        vigil_ticks: u64,
    ) -> Result<ExilePhase, CrdtError> {
        if voter_id == self.subject_id {
            return Err(CrdtError::QuorumViolation("self-attestation forbidden"));
        }
        if self.phase != ExilePhase::Active
            && let Some(g_max) = policy.max_rehab_generations
            && self.generation > g_max
        {
            return Err(CrdtError::QuorumViolation(
                "permanent exile: node exceeded max_rehab_generations ceiling",
            ));
        }
        let target = match self.phase {
            ExilePhase::Quarantined => ExilePhase::Canary,
            ExilePhase::Canary => ExilePhase::Pharmacovigilance,
            ExilePhase::Pharmacovigilance => ExilePhase::Active,
            ExilePhase::Active => return Ok(ExilePhase::Active),
        };
        if target == ExilePhase::Active {
            let required = policy.vigil_duration(self.generation)?;
            if vigil_ticks < required {
                return Err(CrdtError::QuorumViolation(
                    "pharmacovigilance backoff window has not elapsed",
                ));
            }
        }
        self.rehab_votes.insert((self.generation, target, voter_id));
        let count = self
            .rehab_votes
            .range((self.generation, target, [0u8; 32])..=(self.generation, target, [u8::MAX; 32]))
            .count();
        if count >= policy.q_rehab {
            self.phase = target;
        }
        Ok(self.phase)
    }

    /// Records a rehabilitation advancement vote only from an [`ExilePhase::Active`] witness.
    pub fn vote_advance_verified(
        &mut self,
        policy: &RehabPolicy,
        voter_id: [u8; 32],
        voter_phase: ExilePhase,
        vigil_ticks: u64,
    ) -> Result<ExilePhase, CrdtError> {
        if !voter_phase.has_witness_power() {
            return Err(CrdtError::QuorumViolation(
                "probationary peer carries zero witness voting weight",
            ));
        }
        self.vote_advance(policy, voter_id, vigil_ticks)
    }

    /// Re-evaluates accumulated vote cardinalities after a CRDT join against `policy`.
    pub fn apply_quorum(
        &mut self,
        policy: &RehabPolicy,
        observed_vigil_ticks: u64,
    ) -> Result<(), CrdtError> {
        loop {
            let next_gen = self
                .generation
                .checked_add(1)
                .ok_or(CrdtError::InvalidDomain("exile generation overflow"))?;
            let f_count = self
                .fraud_votes
                .range((next_gen, [0u8; 32])..=(next_gen, [u8::MAX; 32]))
                .filter(|(_, id)| *id != self.subject_id)
                .count();
            if f_count >= policy.q_fraud {
                self.generation = next_gen;
                self.phase = ExilePhase::Quarantined;
                continue;
            }
            break;
        }
        loop {
            if let Some(g_max) = policy.max_rehab_generations
                && self.generation > g_max
            {
                break;
            }
            let target = match self.phase {
                ExilePhase::Quarantined => ExilePhase::Canary,
                ExilePhase::Canary => ExilePhase::Pharmacovigilance,
                ExilePhase::Pharmacovigilance => ExilePhase::Active,
                ExilePhase::Active => break,
            };
            if target == ExilePhase::Active
                && observed_vigil_ticks < policy.vigil_duration(self.generation)?
            {
                break;
            }
            let r_count = self
                .rehab_votes
                .range(
                    (self.generation, target, [0u8; 32])
                        ..=(self.generation, target, [u8::MAX; 32]),
                )
                .filter(|(_, _, id)| *id != self.subject_id)
                .count();
            if r_count >= policy.q_rehab {
                self.phase = target;
            } else {
                break;
            }
        }
        Ok(())
    }

    /// Joins `other` safely, returning `Err(CrdtError::InvalidDomain)` on `subject_id` mismatch.
    pub fn join_checked(&mut self, other: &Self) -> Result<(), CrdtError> {
        if self.subject_id != other.subject_id {
            return Err(CrdtError::InvalidDomain(
                "cannot merge RehabLattice states across distinct subject_id values",
            ));
        }
        self.join(other);
        Ok(())
    }

    /// Joins `other` as a join-semilattice and immediately re-evaluates merged quorums.
    pub fn join_with_policy(
        &mut self,
        other: &Self,
        policy: &RehabPolicy,
        observed_vigil_ticks: u64,
    ) -> Result<(), CrdtError> {
        self.join_checked(other)?;
        self.apply_quorum(policy, observed_vigil_ticks)
    }
}

impl JoinSemilattice for RehabLattice {
    fn join(&mut self, other: &Self) {
        if self.subject_id != other.subject_id {
            // Deterministic ordinal-sum tie-break across distinct subject fibers so
            // JoinSemilattice::join satisfies global ACI while join_checked rejects mismatches.
            if other.subject_id < self.subject_id {
                *self = other.clone();
            }
            return;
        }
        if (other.generation, other.phase) > (self.generation, self.phase) {
            self.generation = other.generation;
            self.phase = other.phase;
        }
        self.attested_fraud_logs
            .extend(other.attested_fraud_logs.iter().copied());
        self.fraud_votes.extend(other.fraud_votes.iter().copied());
        self.rehab_votes.extend(other.rehab_votes.iter().copied());
    }
}

/// Signed neighbor health witness receipt excluding self-attestation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SignedWitness {
    /// Neighbor identifier authoring the witness statement.
    pub issuer: [u8; 32],
    /// Target peer being witnessed.
    pub subject: [u8; 32],
    /// Epoch for which conductance is attested.
    pub epoch: u64,
    /// Witnessed peer conductance or health score in millionths.
    pub conductance_millionths: i64,
    /// Content digest binding the attested state payload.
    pub digest: [u8; 32],
}

impl SignedWitness {
    /// Validates that a receipt is not a self-report (`issuer != subject`).
    pub fn ensure_non_self(&self) -> Result<(), CrdtError> {
        if self.issuer == self.subject {
            Err(CrdtError::QuorumViolation("self-report witness rejected"))
        } else {
            Ok(())
        }
    }
}

/// Self-verifying certificate proving a single witness issued conflicting claims
/// for `(subject, epoch)` across partitioned logs.
///
/// Claims are stored in canonical `(claim_a <= claim_b)` order so identical
/// conflicting receipts produce identical certificates regardless of arrival order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct EquivocationCertificate {
    /// Equivocating issuer identifier.
    pub issuer: [u8; 32],
    /// Subject peer identifier.
    pub subject: [u8; 32],
    /// Epoch in which conflicting receipts were authored.
    pub epoch: u64,
    /// Lexicographically smaller `(conductance_millionths, digest)` claim.
    pub claim_a: (i64, [u8; 32]),
    /// Lexicographically larger `(conductance_millionths, digest)` claim.
    pub claim_b: (i64, [u8; 32]),
}

impl EquivocationCertificate {
    /// Constructs a canonically ordered equivocation certificate from two conflicting claims.
    pub fn from_claims(
        issuer: [u8; 32],
        subject: [u8; 32],
        epoch: u64,
        first: (i64, [u8; 32]),
        second: (i64, [u8; 32]),
    ) -> Result<Self, CrdtError> {
        let (claim_a, claim_b) = if second < first {
            (second, first)
        } else {
            (first, second)
        };
        let cert = Self {
            issuer,
            subject,
            epoch,
            claim_a,
            claim_b,
        };
        cert.verify()?;
        Ok(cert)
    }

    /// Verifies that the certificate is non-self and pairs two strictly distinct claims.
    pub fn verify(&self) -> Result<(), CrdtError> {
        if self.issuer == self.subject {
            return Err(CrdtError::QuorumViolation(
                "equivocation certificate cannot cite self-attestation",
            ));
        }
        if self.claim_a == self.claim_b {
            return Err(CrdtError::QuorumViolation(
                "equivocation certificate requires two distinct claims",
            ));
        }
        Ok(())
    }
}

/// Paraconsistent witness reconciliation outcome separating locally consistent
/// quorums (`circ A`) from partitioned conflict states (`Both`) carrying proofs.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum WitnessOutcome {
    /// All active witnesses for `(subject, epoch)` are locally consistent; holds lower median.
    Consistent {
        /// Lower median conductance in millionths across active witnesses.
        median_millionths: i64,
    },
    /// Active witness equivocation occurred; holds conservative minimum and self-verifying proofs.
    Conflicted {
        /// Conservative component-wise minimum across all observed active claims (no LWW erasure).
        conservative_min_millionths: i64,
        /// Canonical self-verifying certificates documenting each detected equivocation.
        certificates: Vec<EquivocationCertificate>,
    },
}

/// Reconciles neighbor health receipts for `(subject, epoch)` without erasing dissent.
///
/// Enforces:
/// 1. Self-reports (`issuer == subject`) are rejected;
/// 2. Only peers currently in [`ExilePhase::Active`] contribute witness readings;
/// 3. Conflicting claims from the same `issuer` surface as [`WitnessOutcome::Conflicted`]
///    carrying canonical [`EquivocationCertificate`]s and a conservative minimum rather than
///    a last-write-wins overwrite.
pub fn cross_witness_reconcile(
    subject: &[u8; 32],
    epoch: u64,
    receipts: &[(&SignedWitness, ExilePhase)],
) -> Result<WitnessOutcome, CrdtError> {
    let mut per_issuer: BTreeMap<[u8; 32], BTreeSet<(i64, [u8; 32])>> = BTreeMap::new();
    for (receipt, issuer_phase) in receipts {
        if receipt.subject != *subject || receipt.epoch != epoch {
            continue;
        }
        receipt.ensure_non_self()?;
        if !issuer_phase.has_witness_power() {
            continue;
        }
        per_issuer
            .entry(receipt.issuer)
            .or_default()
            .insert((receipt.conductance_millionths, receipt.digest));
    }
    if per_issuer.is_empty() {
        return Err(CrdtError::QuorumViolation(
            "no active cross-witness receipts available",
        ));
    }

    let mut certificates = Vec::new();
    for (issuer, claims) in &per_issuer {
        if claims.len() > 1 {
            let mut iter = claims.iter();
            if let Some(&first) = iter.next() {
                for &other in iter {
                    certificates.push(EquivocationCertificate::from_claims(
                        *issuer, *subject, epoch, first, other,
                    )?);
                }
            }
        }
    }

    if !certificates.is_empty() {
        let conservative_min_millionths = per_issuer
            .values()
            .flat_map(|claims| claims.iter().map(|(v, _)| *v))
            .min()
            .ok_or(CrdtError::QuorumViolation(
                "no active cross-witness receipts available",
            ))?;
        return Ok(WitnessOutcome::Conflicted {
            conservative_min_millionths,
            certificates,
        });
    }

    let mut values: Vec<i64> = per_issuer
        .values()
        .filter_map(|claims| claims.iter().next().map(|(v, _)| *v))
        .collect();
    values.sort_unstable();
    Ok(WitnessOutcome::Consistent {
        median_millionths: values[(values.len() - 1) / 2],
    })
}

/// Quorum-enforcing variant of [`cross_witness_reconcile`] requiring at least `2 * max_byzantine + 1`
/// distinct active neighbor issuers for `(subject, epoch)`.
pub fn cross_witness_reconcile_quorum(
    subject: &[u8; 32],
    epoch: u64,
    max_byzantine: usize,
    receipts: &[(&SignedWitness, ExilePhase)],
) -> Result<WitnessOutcome, CrdtError> {
    let required = max_byzantine
        .checked_mul(2)
        .and_then(|v| v.checked_add(1))
        .ok_or(CrdtError::InvalidDomain("witness quorum overflow"))?;
    let mut issuers = BTreeSet::new();
    for (receipt, issuer_phase) in receipts {
        if receipt.subject != *subject || receipt.epoch != epoch {
            continue;
        }
        receipt.ensure_non_self()?;
        if issuer_phase.has_witness_power() {
            issuers.insert(receipt.issuer);
        }
    }
    if issuers.len() < required {
        return Err(CrdtError::QuorumViolation(
            "active neighbor witness count below 2f + 1",
        ));
    }
    cross_witness_reconcile(subject, epoch, receipts)
}

/// Computes the lower median conductance for `subject` at `epoch` from neighbor receipts.
///
/// Enforces three invariants:
/// 1. Self-reports (`issuer == subject`) are rejected;
/// 2. Only peers currently in [`ExilePhase::Active`] contribute non-zero witness weight;
/// 3. Conflicting claims by the same `issuer` for `(subject, epoch)` raise an equivocation error.
pub fn cross_witness_median(
    subject: &[u8; 32],
    epoch: u64,
    receipts: &[(&SignedWitness, ExilePhase)],
) -> Result<i64, CrdtError> {
    match cross_witness_reconcile(subject, epoch, receipts)? {
        WitnessOutcome::Consistent { median_millionths } => Ok(median_millionths),
        WitnessOutcome::Conflicted { .. } => Err(CrdtError::QuorumViolation(
            "equivocating witness receipts from same issuer in epoch",
        )),
    }
}

/// Objective, delay-free proof that a peer under-reported its neighbor count or degree.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DegreeLieProof {
    /// Accused unit identifier.
    pub accused: [u8; 32],
    /// Epoch in which the degree report occurred.
    pub epoch: u64,
    /// Degree claimed by the accused peer.
    pub claimed_deg: u32,
    /// Distinct neighbors independently corroborated as adjacent to `accused`.
    pub witnessed_neighbors: Vec<[u8; 32]>,
    /// Active peer witnesses signing this proof.
    pub witnesses: Vec<[u8; 32]>,
}

impl DegreeLieProof {
    /// Verifies that `witnesses` satisfies quorum `q_fraud`, excludes the accused, and that
    /// the count of distinct corroborated neighbors strictly exceeds `claimed_deg`.
    pub fn verify(&self, q_fraud: usize) -> Result<(), CrdtError> {
        if q_fraud == 0 {
            return Err(CrdtError::InvalidDomain("q_fraud must be positive"));
        }
        let distinct_witnesses: BTreeSet<[u8; 32]> = self
            .witnesses
            .iter()
            .copied()
            .filter(|w| *w != self.accused)
            .collect();
        if distinct_witnesses.len() < q_fraud {
            return Err(CrdtError::QuorumViolation(
                "insufficient distinct active witnesses for DegreeLieProof",
            ));
        }
        let distinct_neighbors: BTreeSet<[u8; 32]> = self
            .witnessed_neighbors
            .iter()
            .copied()
            .filter(|n| *n != self.accused)
            .collect();
        if distinct_neighbors.len() <= usize::try_from(self.claimed_deg).unwrap_or(usize::MAX) {
            return Err(CrdtError::QuorumViolation(
                "corroborated neighbor count does not contradict claimed_deg",
            ));
        }
        Ok(())
    }

    /// Verifies quorum `q_fraud` counting only distinct non-accused witnesses whose declared
    /// `witness_phases` entry explicitly carries [`ExilePhase::Active`].
    pub fn verify_active(
        &self,
        q_fraud: usize,
        witness_phases: &[([u8; 32], ExilePhase)],
    ) -> Result<(), CrdtError> {
        if q_fraud == 0 {
            return Err(CrdtError::InvalidDomain("q_fraud must be positive"));
        }
        let mut active_map: BTreeMap<[u8; 32], ExilePhase> = BTreeMap::new();
        for &(id, phase) in witness_phases {
            active_map.insert(id, phase);
        }
        let distinct_active: BTreeSet<[u8; 32]> = self
            .witnesses
            .iter()
            .copied()
            .filter(|w| {
                *w != self.accused
                    && matches!(active_map.get(w), Some(phase) if phase.has_witness_power())
            })
            .collect();
        if distinct_active.len() < q_fraud {
            return Err(CrdtError::QuorumViolation(
                "insufficient distinct active witnesses for DegreeLieProof",
            ));
        }
        let distinct_neighbors: BTreeSet<[u8; 32]> = self
            .witnessed_neighbors
            .iter()
            .copied()
            .filter(|n| *n != self.accused)
            .collect();
        if distinct_neighbors.len() <= usize::try_from(self.claimed_deg).unwrap_or(usize::MAX) {
            return Err(CrdtError::QuorumViolation(
                "corroborated neighbor count does not contradict claimed_deg",
            ));
        }
        Ok(())
    }
}

/// Bundle held in delay-tolerant custody across intermittent partitions.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoreCarryBundle<T> {
    /// Payload held in custody.
    pub payload: T,
    /// Last epoch during which delivery remains valid.
    pub expiry_epoch: u64,
    /// Marks critical safety/algedonic bundles prioritized over routine telemetry.
    pub urgent: bool,
}

/// Bounded delay-tolerant store-carry-forward queue with Kingman congestion backpressure.
///
/// When buffered occupancy reaches `shed_threshold`, routine non-urgent telemetry is refused
/// (`Err(CrdtError::CapacityFull)`) while preserving headroom up to `capacity` for urgent
/// survival signals; stale expired bundles are evicted deterministically ahead of insertion.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoreCarryQueue<T> {
    capacity: usize,
    shed_threshold: usize,
    items: VecDeque<StoreCarryBundle<T>>,
}

impl<T> StoreCarryQueue<T> {
    /// Creates a bounded DTN custody queue with Kingman backpressure shedding above `shed_threshold`.
    pub fn new(capacity: usize, shed_threshold: usize) -> Result<Self, CrdtError> {
        if capacity == 0 || shed_threshold == 0 || shed_threshold > capacity {
            return Err(CrdtError::InvalidDomain(
                "StoreCarryQueue requires 1 <= shed_threshold <= capacity",
            ));
        }
        Ok(Self {
            capacity,
            shed_threshold,
            items: VecDeque::with_capacity(capacity),
        })
    }

    /// Number of bundles currently buffered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` when no bundles are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns `true` if any stored bundle satisfies `pred` without mutating queue order.
    #[must_use]
    pub fn any<F: FnMut(&T) -> bool>(&self, mut pred: F) -> bool {
        self.items.iter().any(|b| pred(&b.payload))
    }

    /// Iterates over stored payloads in FIFO order without mutating queue order.
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.items.iter().map(|b| &b.payload)
    }

    /// Fixed-point utilization in millionths (`0..=UNIT`).
    pub fn utilization_millionths(&self) -> Result<i64, CrdtError> {
        let len_i = i64::try_from(self.items.len())
            .map_err(|_| CrdtError::InvalidDomain("queue length exceeds i64"))?;
        let cap_i = i64::try_from(self.capacity)
            .map_err(|_| CrdtError::InvalidDomain("queue capacity exceeds i64"))?;
        let scaled = i128::from(len_i) * i128::from(UNIT) / i128::from(cap_i);
        i64::try_from(scaled).map_err(|_| CrdtError::InvalidDomain("utilization overflow"))
    }

    /// Purges bundles strictly past `now_epoch` (`expiry_epoch < now_epoch`), returning purged count.
    pub fn purge_expired(&mut self, now_epoch: u64) -> usize {
        let before = self.items.len();
        self.items.retain(|b| b.expiry_epoch >= now_epoch);
        before - self.items.len()
    }

    /// Enqueues `bundle` at `now_epoch`, shedding expired entries first and applying Kingman
    /// backpressure (`len >= shed_threshold` sheds non-urgent payloads).
    pub fn enqueue(&mut self, bundle: StoreCarryBundle<T>, now_epoch: u64) -> Result<(), CrdtError> {
        self.purge_expired(now_epoch);
        if bundle.expiry_epoch < now_epoch {
            return Err(CrdtError::InvalidDomain("bundle already expired"));
        }
        if !bundle.urgent && self.items.len() >= self.shed_threshold {
            return Err(CrdtError::CapacityFull);
        }
        if self.items.len() >= self.capacity {
            if bundle.urgent {
                if let Some(idx) = self.items.iter().position(|b| !b.urgent) {
                    let _ = self.items.remove(idx);
                } else {
                    return Err(CrdtError::CapacityFull);
                }
            } else {
                return Err(CrdtError::CapacityFull);
            }
        }
        self.items.push_back(bundle);
        Ok(())
    }

    /// Pops the oldest non-expired bundle, preferring urgent signals when saturated at or above
    /// `shed_threshold`.
    pub fn pop_ready(&mut self, now_epoch: u64) -> Option<StoreCarryBundle<T>> {
        self.purge_expired(now_epoch);
        if self.items.len() >= self.shed_threshold
            && let Some(idx) = self.items.iter().position(|b| b.urgent)
        {
            return self.items.remove(idx);
        }
        self.items.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn spent_capabilities_and_epoch_state_satisfy_aci() {
        let mut a = LeontiefEpochState::new(3, 700_000, 600_000, 800_000);
        assert!(a.spent_capabilities.consume(id(1)));
        assert!(!a.spent_capabilities.consume(id(1)));

        let mut b = LeontiefEpochState::new(3, 500_000, 900_000, 750_000);
        assert!(b.spent_capabilities.consume(id(2)));

        let mut ab = a.clone();
        ab.join(&b);
        let mut ba = b.clone();
        ba.join(&a);
        assert_eq!(ab, ba);
        assert_eq!(ab.min_s_epi, 500_000);
        assert_eq!(ab.min_s_vital, 600_000);
        assert_eq!(ab.min_s_gov, 750_000);
        assert!(ab.spent_capabilities.is_spent(&id(1)));
        assert!(ab.spent_capabilities.is_spent(&id(2)));
        assert_eq!(ab.leontief_floor(), 500_000);

        // Idempotence.
        let before = ab.clone();
        ab.join(&before);
        assert_eq!(ab, before);

        // Higher epoch supersedes older epoch vector while keeping spent capabilities.
        let mut c = LeontiefEpochState::new(4, 950_000, 950_000, 950_000);
        c.spent_capabilities.consume(id(3));
        ab.join(&c);
        assert_eq!(ab.epoch, 4);
        assert_eq!(ab.leontief_floor(), 950_000);
        assert!(ab.spent_capabilities.is_spent(&id(1)));
        assert!(ab.spent_capabilities.is_spent(&id(2)));
        assert!(ab.spent_capabilities.is_spent(&id(3)));
    }

    #[test]
    fn rehabilitation_lattice_enforces_probation_zero_weight_and_backoff() {
        let policy = RehabPolicy::new(2, 3, 100).expect("valid policy");
        assert!(matches!(RehabPolicy::new(3, 3, 100), Err(CrdtError::InvalidDomain(_))));
        assert!(matches!(RehabPolicy::new(1, 2, 0), Err(CrdtError::InvalidDomain(_))));

        let mut node = RehabLattice::new_active();
        assert_eq!(node.witness_weight(10), 10);

        // First fraud vote alone does not quarantine.
        assert!(!node.vote_quarantine(&policy, id(1), id(99)).expect("ok"));
        // Second distinct vote transitions into gen 1 Quarantined.
        assert!(node.vote_quarantine(&policy, id(2), id(99)).expect("ok"));
        assert_eq!(node.generation(), 1);
        assert_eq!(node.phase(), ExilePhase::Quarantined);
        assert_eq!(node.witness_weight(10), 0);
        assert_eq!(node.conductance_cap_or_default(), 0);

        // Advance to Canary then Pharmacovigilance with q_rehab = 3; witness weight stays zero.
        for v in [id(1), id(2), id(3)] {
            node.vote_advance(&policy, v, 0).expect("advance canary");
        }
        assert_eq!(node.phase(), ExilePhase::Canary);
        assert!(!node.phase().has_witness_power());
        assert_eq!(node.witness_weight(10), 0);
        assert_eq!(node.phase().conductance_cap_millionths(), 50_000);

        for v in [id(1), id(2), id(3)] {
            node.vote_advance(&policy, v, 0).expect("advance vigil");
        }
        assert_eq!(node.phase(), ExilePhase::Pharmacovigilance);
        assert!(!node.phase().has_witness_power());
        assert_eq!(node.witness_weight(10), 0);
        assert_eq!(node.phase().conductance_cap_millionths(), 350_000);

        // Cannot enter Active before vigil duration (t_base * 2^(1-1) = 100).
        assert!(matches!(
            node.vote_advance(&policy, id(1), 99),
            Err(CrdtError::QuorumViolation(_))
        ));
        for v in [id(1), id(2), id(3)] {
            node.vote_advance(&policy, v, 100).expect("advance active");
        }
        assert_eq!(node.phase(), ExilePhase::Active);
        assert_eq!(node.witness_weight(10), 10);
        // Fraud log stays preserved forever after rehabilitation.
        assert_eq!(node.attested_fraud_count(), 1);

        // Second exile doubles probation to 200.
        assert_eq!(policy.vigil_duration(2), Ok(200));
        assert_eq!(policy.vigil_duration(3), Ok(400));

        // Graph floor validation: f = 1 requires delta >= 4, n >= 5, q_rehab <= 3.
        assert_eq!(policy.validate_graph_floor(4, 5, 1), Ok(()));
        assert!(matches!(
            policy.validate_graph_floor(3, 4, 1),
            Err(CrdtError::QuorumViolation(_))
        ));

        // Non-self & active voter checks plus partition-merge quorum evaluation.
        let subject = id(42);
        let mut a = RehabLattice::new_active_for(subject);
        assert!(matches!(
            a.vote_quarantine(&policy, subject, id(99)),
            Err(CrdtError::QuorumViolation(_))
        ));
        assert!(matches!(
            a.vote_quarantine_verified(&policy, id(1), ExilePhase::Quarantined, id(99)),
            Err(CrdtError::QuorumViolation(_))
        ));
        let mut b = RehabLattice::new_active_for(subject);
        assert!(!a.vote_quarantine_verified(&policy, id(1), ExilePhase::Active, id(99)).unwrap());
        assert!(!b.vote_quarantine_verified(&policy, id(2), ExilePhase::Active, id(99)).unwrap());
        a.join_with_policy(&b, &policy, 0).expect("quorum join ok");
        assert_eq!(a.generation(), 1);
        assert_eq!(a.phase(), ExilePhase::Quarantined);
    }

    impl RehabLattice {
        fn conductance_cap_or_default(&self) -> i64 {
            self.phase.conductance_cap_millionths()
        }
    }

    #[test]
    fn cross_witness_excludes_self_probation_and_equivocation() {
        let target = id(10);
        let w_self = SignedWitness {
            issuer: target,
            subject: target,
            epoch: 5,
            conductance_millionths: 999_999,
            digest: id(1),
        };
        assert!(matches!(w_self.ensure_non_self(), Err(CrdtError::QuorumViolation(_))));

        let w1 = SignedWitness {
            issuer: id(1),
            subject: target,
            epoch: 5,
            conductance_millionths: 400_000,
            digest: id(11),
        };
        let w2 = SignedWitness {
            issuer: id(2),
            subject: target,
            epoch: 5,
            conductance_millionths: 800_000,
            digest: id(12),
        };
        let w3_probation = SignedWitness {
            issuer: id(3),
            subject: target,
            epoch: 5,
            conductance_millionths: 50_000,
            digest: id(13),
        };

        // Probationary peers (Canary / Pharmacovigilance) contribute zero witness weight.
        let med = cross_witness_median(
            &target,
            5,
            &[
                (&w1, ExilePhase::Active),
                (&w2, ExilePhase::Active),
                (&w3_probation, ExilePhase::Pharmacovigilance),
                (&w3_probation, ExilePhase::Canary),
            ],
        )
        .expect("median");
        assert_eq!(med, 400_000);

        // Conflicting claim from same issuer in same epoch is flagged as equivocation.
        let w2_equiv = SignedWitness {
            issuer: id(2),
            subject: target,
            epoch: 5,
            conductance_millionths: 100_000,
            digest: id(99),
        };
        assert!(matches!(
            cross_witness_median(
                &target,
                5,
                &[(&w1, ExilePhase::Active), (&w2, ExilePhase::Active), (&w2_equiv, ExilePhase::Active)],
            ),
            Err(CrdtError::QuorumViolation(_))
        ));

        // Paraconsistent reconciliation keeps dissent via conservative min + EquivocationCertificate.
        let outcome = cross_witness_reconcile(
            &target,
            5,
            &[(&w1, ExilePhase::Active), (&w2, ExilePhase::Active), (&w2_equiv, ExilePhase::Active)],
        )
        .expect("reconciles into conflicted outcome");
        match outcome {
            WitnessOutcome::Conflicted {
                conservative_min_millionths,
                certificates,
            } => {
                assert_eq!(conservative_min_millionths, 100_000);
                assert_eq!(certificates.len(), 1);
                assert_eq!(certificates[0].issuer, id(2));
                assert_eq!(certificates[0].verify(), Ok(()));
            }
            WitnessOutcome::Consistent { .. } => panic!("expected conflicted witness outcome"),
        }

        // Quorum wrapper requires at least 2f + 1 = 3 distinct active issuers for f = 1.
        assert!(matches!(
            cross_witness_reconcile_quorum(
                &target,
                5,
                1,
                &[(&w1, ExilePhase::Active), (&w2, ExilePhase::Active)],
            ),
            Err(CrdtError::QuorumViolation(_))
        ));
        let w3 = SignedWitness {
            issuer: id(3),
            subject: target,
            epoch: 5,
            conductance_millionths: 700_000,
            digest: id(30),
        };
        assert!(matches!(
            cross_witness_reconcile_quorum(
                &target,
                5,
                1,
                &[(&w1, ExilePhase::Active), (&w2, ExilePhase::Active), (&w3, ExilePhase::Active)],
            ),
            Ok(WitnessOutcome::Consistent { median_millionths: 700_000 })
        ));
    }

    #[test]
    fn degree_lie_proof_and_dtn_backpressure() {
        let proof = DegreeLieProof {
            accused: id(9),
            epoch: 12,
            claimed_deg: 1,
            witnessed_neighbors: alloc::vec![id(1), id(2)],
            witnesses: alloc::vec![id(3), id(4)],
        };
        assert_eq!(proof.verify(2), Ok(()));
        assert!(matches!(proof.verify(3), Err(CrdtError::QuorumViolation(_))));

        let mut dtn = StoreCarryQueue::new(3, 2).expect("valid");
        dtn.enqueue(StoreCarryBundle { payload: 1_u8, expiry_epoch: 10, urgent: false }, 1)
            .expect("slot 1");
        dtn.enqueue(StoreCarryBundle { payload: 2_u8, expiry_epoch: 10, urgent: false }, 1)
            .expect("slot 2");
        // Non-urgent telemetry is shed once utilization reaches shed_threshold (2).
        assert_eq!(
            dtn.enqueue(StoreCarryBundle { payload: 3_u8, expiry_epoch: 10, urgent: false }, 1),
            Err(CrdtError::CapacityFull)
        );
        // Urgent bundle still enters the reserved slot and pops first under saturation.
        dtn.enqueue(StoreCarryBundle { payload: 99_u8, expiry_epoch: 10, urgent: true }, 1)
            .expect("urgent bypass");
        assert_eq!(dtn.pop_ready(1).map(|b| b.payload), Some(99));
    }

    #[test]
    fn cross_subject_join_byzantine_policy_and_active_degree_lie_guards() {
        assert!(matches!(
            RehabPolicy::new_byzantine(1, 2, 100, 1),
            Err(CrdtError::QuorumViolation(_))
        ));
        assert!(RehabPolicy::new_byzantine(2, 3, 100, 1).is_ok());

        let mut left = RehabLattice::new_active_for(id(1));
        let mut right = RehabLattice::new_active_for(id(2));
        let policy = RehabPolicy::new(2, 3, 100).unwrap();
        assert!(!right
            .vote_quarantine_verified(&policy, id(10), ExilePhase::Active, id(99))
            .unwrap());
        assert!(right
            .vote_quarantine_verified(&policy, id(11), ExilePhase::Active, id(99))
            .unwrap());
        assert_eq!(right.phase(), ExilePhase::Quarantined);
        assert!(matches!(left.join_checked(&right), Err(CrdtError::InvalidDomain(_))));
        left.join(&right);
        assert_eq!(left.subject_id, id(1));
        assert_eq!(left.phase(), ExilePhase::Active);

        let proof = DegreeLieProof {
            accused: id(9),
            epoch: 12,
            claimed_deg: 1,
            witnessed_neighbors: alloc::vec![id(1), id(2)],
            witnesses: alloc::vec![id(3), id(4)],
        };
        assert!(matches!(
            proof.verify_active(2, &[(id(3), ExilePhase::Active), (id(4), ExilePhase::Canary)]),
            Err(CrdtError::QuorumViolation(_))
        ));
        assert_eq!(
            proof.verify_active(2, &[(id(3), ExilePhase::Active), (id(4), ExilePhase::Active)]),
            Ok(())
        );
    }

    #[test]
    fn rehab_policy_enforces_max_rehab_generations_permanent_exile() {
        let policy = RehabPolicy::new(2, 3, 10)
            .expect("valid")
            .with_max_generations(Some(2));
        let mut lattice = RehabLattice::new_active_for(id(1));

        // Generations 1 and 2 can advance cleanly to Active
        for g in 1..=2 {
            lattice.vote_quarantine(&policy, id(10), id(50 + g)).expect("q1");
            lattice.vote_quarantine(&policy, id(11), id(50 + g)).expect("q2");
            assert_eq!(lattice.phase(), ExilePhase::Quarantined);
            assert_eq!(lattice.generation(), g as u64);

            let req = policy.vigil_duration(g as u64).expect("vigil");
            for step_idx in 0..3 {
                let ticks = if step_idx == 2 { req } else { 0 };
                lattice.vote_advance(&policy, id(20), ticks).expect("v1");
                lattice.vote_advance(&policy, id(21), ticks).expect("v2");
                lattice.vote_advance(&policy, id(22), ticks).expect("v3");
            }
            assert_eq!(lattice.phase(), ExilePhase::Active);
        }

        // Generation 3 exceeds max_rehab_generations = 2 -> permanently locked in Quarantined
        lattice.vote_quarantine(&policy, id(10), id(99)).expect("q3_1");
        lattice.vote_quarantine(&policy, id(11), id(99)).expect("q3_2");
        assert_eq!(lattice.generation(), 3);
        assert_eq!(lattice.phase(), ExilePhase::Quarantined);
        assert!(matches!(
            lattice.vote_advance(&policy, id(20), 1_000),
            Err(CrdtError::QuorumViolation(_))
        ));
        // Even direct apply_quorum cannot bypass permanent exile
        lattice.apply_quorum(&policy, 1_000).expect("apply_quorum safe");
        assert_eq!(lattice.phase(), ExilePhase::Quarantined);
    }

    #[test]
    fn rehab_lattice_cross_subject_join_satisfies_global_aci() {
        let policy = RehabPolicy::new(2, 3, 100).unwrap();

        let mut a0 = RehabLattice::new_active_for(id(1));
        a0.vote_quarantine_verified(&policy, id(10), ExilePhase::Active, id(50))
            .unwrap();

        let mut a1 = RehabLattice::new_active_for(id(1));
        a1.vote_quarantine_verified(&policy, id(11), ExilePhase::Active, id(51))
            .unwrap();

        let mut b = RehabLattice::new_active_for(id(2));
        b.vote_quarantine_verified(&policy, id(10), ExilePhase::Active, id(60))
            .unwrap();
        b.vote_quarantine_verified(&policy, id(11), ExilePhase::Active, id(60))
            .unwrap();
        assert_eq!(b.phase(), ExilePhase::Quarantined);

        let mut c = RehabLattice::new_active_for(id(3));
        c.vote_quarantine_verified(&policy, id(12), ExilePhase::Active, id(70))
            .unwrap();

        let samples = [a0, a1, b, c];
        let join_of = |x: &RehabLattice, y: &RehabLattice| {
            let mut out = x.clone();
            out.join(y);
            out
        };

        for x in &samples {
            assert_eq!(&join_of(x, x), x);
            for y in &samples {
                assert_eq!(join_of(x, y), join_of(y, x));
                for z in &samples {
                    assert_eq!(join_of(&join_of(x, y), z), join_of(x, &join_of(y, z)));
                }
            }
        }
    }
}
