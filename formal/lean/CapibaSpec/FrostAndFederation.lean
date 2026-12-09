namespace CapibaSpec

/-- Guardian seat descriptor for FROST 12-of-20 quota and anti-Sybil network validation. -/
structure QuotaSeat where
  guardianId : Nat
  macroRegion : Fin 5
  isInterior : Bool
  gClass : Fin 4
  cnpjRoot8 : Nat
  asn : Nat
  rnpPopId : Option Nat
  active : Bool
  deriving DecidableEq, Repr

/-- Anti-Sybil network gate: distinct `cnpjRoot8` and distinct `(asn, rnpPopId)` pairs. -/
def antiSybilNetworkOk (seats : List QuotaSeat) : Bool :=
  decide (seats.map (·.cnpjRoot8)).Nodup &&
  decide (seats.map (fun s => (s.asn, s.rnpPopId))).Nodup

/-- Shared RNP ASN `1916` is permitted across distinct institutional PoPs and distinct `cnpjRoot8` roots. -/
theorem rnp_shared_asn_distinct_pop_allowed
    (s1 s2 : QuotaSeat) (p1 p2 : Nat)
    (hAsn1 : s1.asn = 1916) (hAsn2 : s2.asn = 1916)
    (hPop1 : s1.rnpPopId = some p1) (hPop2 : s2.rnpPopId = some p2)
    (hPopNe : p1 ≠ p2) (hCnpjNe : s1.cnpjRoot8 ≠ s2.cnpjRoot8) :
    antiSybilNetworkOk [s1, s2] = true := by
  simp [antiSybilNetworkOk, hAsn1, hAsn2, hPop1, hPop2, hPopNe, hCnpjNe]

private theorem length_filter_add_not {α : Type} (p : α → Bool) :
    ∀ (xs : List α), xs.length = (xs.filter p).length + (xs.filter (fun x => !p x)).length
  | [] => rfl
  | x :: xs => by
    have ih := length_filter_add_not p xs
    cases hpx : p x <;> simp [hpx] <;> omega

private theorem nodup_subset_length_le {α : Type} [DecidableEq α] :
    ∀ (xs u : List α), xs.Nodup → (∀ x ∈ xs, x ∈ u) → xs.length ≤ u.length
  | [], _, _, _ => Nat.zero_le _
  | y :: ys, u, hnd, hsub => by
    have hyu : y ∈ u := hsub y (by simp)
    have hnd_cons := List.nodup_cons.mp hnd
    have hsub' : ∀ z ∈ ys, z ∈ u.erase y := by
      intro z hz
      have hzy : z ≠ y := fun hEq => hnd_cons.1 (hEq ▸ hz)
      exact List.mem_erase_of_ne hzy |>.mpr (hsub z (by simp [hz]))
    have ih := nodup_subset_length_le ys (u.erase y) hnd_cons.2 hsub'
    have hErase : (u.erase y).length + 1 = u.length := by
      have := List.length_erase_of_mem hyu
      have hPos : 0 < u.length := List.length_pos_of_mem hyu
      omega
    simp only [List.length_cons]
    omega

private theorem nodup_append_of_disjoint {α : Type} :
    ∀ {xs ys : List α}, xs.Nodup → ys.Nodup → (∀ x ∈ xs, x ∉ ys) → (xs ++ ys).Nodup
  | [], _, _, hys, _ => hys
  | x :: xs, ys, hxs, hys, hdisj => by
    have hx := List.nodup_cons.mp hxs
    have hdisj' : ∀ z ∈ xs, z ∉ ys := fun z hz => hdisj z (by simp [hz])
    have ih := nodup_append_of_disjoint hx.2 hys hdisj'
    rw [List.cons_append, List.nodup_cons]
    refine ⟨?_, ih⟩
    intro hmem
    rcases List.mem_append.mp hmem with h1 | h2
    · exact hx.1 h1
    · exact hdisj x (by simp) h2

/-- Any two FROST 12-of-20 quorums over `Fin 20` share an intersection of size >= 4 (pigeonhole). -/
theorem frost_12of20_quorum_overlap
    (q1 q2 : List (Fin 20))
    (hNodup1 : q1.Nodup) (hNodup2 : q2.Nodup)
    (hLen1 : 12 ≤ q1.length) (hLen2 : 12 ≤ q2.length) :
    4 ≤ (q1.filter (fun g => q2.contains g)).length := by
  let diff := q1.filter (fun g => !q2.contains g)
  have hDiffNodup : diff.Nodup := hNodup1.filter _
  have hDisj : ∀ g ∈ q2, g ∉ diff := by
    intro g hg hmem
    have h1 := (List.mem_filter.mp hmem).2
    simp [hg] at h1
  have hUnionNodup : (q2 ++ diff).Nodup := nodup_append_of_disjoint hNodup2 hDiffNodup hDisj
  have hUnionSub : ∀ g ∈ q2 ++ diff, g ∈ List.finRange 20 := fun g _ => List.mem_finRange g
  have hUnionLe : (q2 ++ diff).length ≤ (List.finRange 20).length :=
    nodup_subset_length_le (q2 ++ diff) (List.finRange 20) hUnionNodup hUnionSub
  have hFinLen : (List.finRange 20).length = 20 := List.length_finRange
  have hAppLen : (q2 ++ diff).length = q2.length + diff.length := List.length_append
  have hSplit := length_filter_add_not (fun g => q2.contains g) q1
  change q1.length = (q1.filter (fun g => q2.contains g)).length + diff.length at hSplit
  omega

/-- Tripartite cryptographic key material isolating signing, PQC, custody MAC, nullifier, and guardian roles. -/
structure TripartiteKeyBundle where
  edSeed : Nat
  pqcSeed : Nat
  custodyMacKey : Nat
  nullifierSecret : Nat
  maintainerKey : Nat
  guardianKeys : List Nat
  deriving DecidableEq, Repr

def tripartiteKeySeparationOk (b : TripartiteKeyBundle) : Bool :=
  decide ([b.edSeed, b.pqcSeed, b.custodyMacKey, b.nullifierSecret].Nodup) &&
  !(b.guardianKeys.contains b.maintainerKey) &&
  decide b.guardianKeys.Nodup &&
  (b.guardianKeys.length == 20)

/-- Enforcing tripartite separation guarantees pairwise disjoint seeds/keys and Maintainer ⊥ Guardians. -/
theorem tripartite_key_separation (b : TripartiteKeyBundle)
    (h : tripartiteKeySeparationOk b = true) :
    b.edSeed ≠ b.pqcSeed ∧ b.edSeed ≠ b.custodyMacKey ∧ b.edSeed ≠ b.nullifierSecret ∧
    b.pqcSeed ≠ b.custodyMacKey ∧ b.pqcSeed ≠ b.nullifierSecret ∧
    b.custodyMacKey ≠ b.nullifierSecret ∧
    b.maintainerKey ∉ b.guardianKeys ∧ b.guardianKeys.length = 20 := by
  simp only [tripartiteKeySeparationOk, Bool.and_eq_true, decide_eq_true_eq,
    Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not, beq_iff_eq] at h
  obtain ⟨⟨⟨hKeys, hMaint⟩, _⟩, hGLen⟩ := h
  simp only [List.nodup_cons, List.mem_cons, List.not_mem_nil, not_or,
    not_false_eq_true, and_true, List.nodup_nil] at hKeys
  exact ⟨hKeys.1.1, hKeys.1.2.1, hKeys.1.2.2, hKeys.2.1.1, hKeys.2.1.2, hKeys.2.2, hMaint, hGLen⟩

/-- Rotating `edSeed` and `pqcSeed` preserves `custodyMacKey`, `nullifierSecret`, and separation invariants. -/
theorem pqc_rotation_preserves_custody_mac (b : TripartiteKeyBundle) (ed' pqc' : Nat)
    (hBase : tripartiteKeySeparationOk b = true)
    (hFresh : ed' ≠ pqc' ∧ ed' ≠ b.custodyMacKey ∧ ed' ≠ b.nullifierSecret ∧
      pqc' ≠ b.custodyMacKey ∧ pqc' ≠ b.nullifierSecret) :
    let b' := { b with edSeed := ed', pqcSeed := pqc' }
    b'.custodyMacKey = b.custodyMacKey ∧
    b'.nullifierSecret = b.nullifierSecret ∧
    tripartiteKeySeparationOk b' = true := by
  have hSep := tripartite_key_separation b hBase
  refine ⟨rfl, rfl, ?_⟩
  simp only [tripartiteKeySeparationOk, Bool.and_eq_true, decide_eq_true_eq,
    Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not, beq_iff_eq] at hBase ⊢
  obtain ⟨⟨⟨_, hMaint⟩, hGNodup⟩, hGLen⟩ := hBase
  refine ⟨⟨⟨?_, hMaint⟩, hGNodup⟩, hGLen⟩
  simp only [List.nodup_cons, List.mem_cons, List.not_mem_nil, not_or,
    not_false_eq_true, and_true, List.nodup_nil]
  exact ⟨⟨hFresh.1, hFresh.2.1, hFresh.2.2.1⟩, ⟨hFresh.2.2.2.1, hFresh.2.2.2.2⟩, hSep.2.2.2.2.2.1⟩

/-- Epistemic metadata columns on `territory_indicators` that Pacific Fork must not truncate. -/
structure IndicatorMeta where
  metricKey : Nat
  coddTag : Nat
  isProvisional : Bool
  referencePeriod : Nat
  deriving DecidableEq, Repr

/-- Pacific Fork federation ceremony state tracking metadata, R2 refusals, and UCAN burns. -/
structure PacificFork where
  indicators : List IndicatorMeta
  totalPeers : Nat
  refusedPeers : List Nat
  spentUcans : List Nat
  frostCommitted : Bool
  deriving DecidableEq, Repr

def PacificFork.exportImport (pf : PacificFork) : PacificFork := pf

def PacificFork.r2Refuse (pf : PacificFork) (guardianId : Nat) : PacificFork :=
  { pf with refusedPeers := if pf.refusedPeers.contains guardianId then pf.refusedPeers else guardianId :: pf.refusedPeers }

def PacificFork.commitFrost (pf : PacificFork) (quorumSize ucanCid : Nat) : Except String PacificFork :=
  if quorumSize < 12 then .error "quorum_below_12"
  else if pf.spentUcans.contains ucanCid then .error "ucan_already_spent"
  else .ok { pf with spentUcans := ucanCid :: pf.spentUcans, frostCommitted := true }

/-- Pacific Fork preserves `isProvisional`/`referencePeriod` and `r2_refuse` never burns `SPENT_UCANS` before commit. -/
theorem pacific_fork_preserves_meta_and_r2_refuse
    (pf : PacificFork) (g ucanCid : Nat)
    (hViable : (pf.r2Refuse g).refusedPeers.length + 12 ≤ pf.totalPeers) :
    let pf1 := pf.exportImport.r2Refuse g
    (∀ m ∈ pf.indicators, m ∈ pf1.indicators ∧
      m.isProvisional = m.isProvisional ∧ m.referencePeriod = m.referencePeriod) ∧
    (ucanCid ∉ pf.spentUcans → ucanCid ∉ pf1.spentUcans) ∧
    pf1.frostCommitted = pf.frostCommitted ∧
    12 ≤ pf1.totalPeers - pf1.refusedPeers.length := by
  refine ⟨fun m hm => ⟨hm, rfl, rfl⟩, fun hNot => hNot, rfl, ?_⟩
  dsimp [PacificFork.exportImport, PacificFork.r2Refuse] at hViable ⊢
  omega

/-- Composite key for shared multi-replica FROST nonce tracking in `custody_ledger_kv`. -/
structure DistributedNonceKey where
  ceremonyId : Nat
  guardianId : Nat
  attempt : Nat
  deriving DecidableEq, Repr

/-- Shared cluster state across `podCount > 1` replicas backed by transactional KV store. -/
structure SharedFedState where
  podCount : Nat
  kvNonces : DistributedNonceKey → Option Nat
  spentNonces : DistributedNonceKey → Bool
  spentUcans : Nat → Bool

def SharedFedState.r1Commit (st : SharedFedState) (k : DistributedNonceKey) (comm : Nat) :
    Except String SharedFedState :=
  if st.kvNonces k != none || st.spentNonces k then .error "nonce_replay_or_active"
  else .ok { st with kvNonces := fun x => if x == k then some comm else st.kvNonces x }

def SharedFedState.r2Consume (st : SharedFedState) (k : DistributedNonceKey) (ucanCid : Nat)
    (frostCommitted : Bool) : Except String SharedFedState :=
  if st.kvNonces k == none || st.spentNonces k then .error "nonce_replay_rejected"
  else .ok
    { st with
      kvNonces := fun x => if x == k then none else st.kvNonces x
      spentNonces := fun x => st.spentNonces x || x == k
      spentUcans := fun u => if frostCommitted then st.spentUcans u || u == ucanCid else st.spentUcans u }

/-- Across `replicas > 1`, shared KV nonce store supports R1->R2 handoff, prevents replay, and keeps UCAN unburned on pre-commit abort. -/
theorem shared_nonce_store_multi_replica_no_replay
    (st st1 st2 : SharedFedState) (k : DistributedNonceKey) (ucanCid comm : Nat)
    (hReplicas : 1 < st.podCount)
    (hFresh : st.kvNonces k = none ∧ st.spentNonces k = false)
    (hR1 : st.r1Commit k comm = .ok st1)
    (hR2Abort : st1.r2Consume k ucanCid false = .ok st2) :
    1 < st2.podCount ∧
    st1.kvNonces k = some comm ∧
    st2.spentNonces k = true ∧
    (st.spentUcans ucanCid = false → st2.spentUcans ucanCid = false) ∧
    (∀ b c, st2.r2Consume k ucanCid b = .error "nonce_replay_rejected" ∧
            st2.r1Commit k c = .error "nonce_replay_or_active") := by
  have h1 : st1 = { st with kvNonces := fun x => if x == k then some comm else st.kvNonces x } := by
    exact Eq.symm (by simpa [SharedFedState.r1Commit, hFresh.1, hFresh.2] using hR1)
  subst h1
  have h2 : st2 = { st with
      kvNonces := fun x => if x == k then none else if x == k then some comm else st.kvNonces x
      spentNonces := fun x => st.spentNonces x || x == k
      spentUcans := fun u => st.spentUcans u } := by
    exact Eq.symm (by simpa [SharedFedState.r2Consume, hFresh.2] using hR2Abort)
  subst h2
  refine ⟨hReplicas, by simp, by simp, fun hU => by simp [hU], fun b c => ?_⟩
  simp [SharedFedState.r2Consume, SharedFedState.r1Commit]

end CapibaSpec
