namespace CapibaSpec

/-- Audit-ledger stewardship entry keyed by `cnpjRoot8` and `fiscalYear`. -/
structure LedgerEntry where
  funderHash : Nat
  cnpjRoot8 : Nat
  fiscalYear : Nat
  cents : Int
  isB2GOrParty : Bool
  boardQuarantineMonths : Nat
  deriving DecidableEq, Repr

/-- Conservation sum over `audit_ledger` grouped by `(cnpjRoot8, fiscalYear)`. -/
def sumRootYear (es : List LedgerEntry) (root year : Nat) : Int :=
  (es.filter (fun e => e.cnpjRoot8 == root && e.fiscalYear == year)).foldl
    (fun acc e => acc + e.cents) 0

private theorem foldl_add_cents_init (es : List LedgerEntry) (init : Int) :
    es.foldl (fun acc e => acc + e.cents) init =
      init + es.foldl (fun acc e => acc + e.cents) 0 := by
  induction es generalizing init with
  | nil => simp
  | cons x xs ih =>
    simp only [List.foldl_cons, Int.zero_add]
    rw [ih (init + x.cents), ih x.cents]
    omega

/-- Adding a ledger entry conserves the `(cnpjRoot8, fiscalYear)` aggregate sum. -/
theorem sumRootYear_cons_same (es : List LedgerEntry) (cand : LedgerEntry) :
    sumRootYear (cand :: es) cand.cnpjRoot8 cand.fiscalYear =
      sumRootYear es cand.cnpjRoot8 cand.fiscalYear + cand.cents := by
  unfold sumRootYear
  simp only [List.filter_cons, beq_self_eq_true, Bool.and_self, ↓reduceIte,
    List.foldl_cons, Int.zero_add]
  rw [foldl_add_cents_init]
  omega

/-- Partitioning `audit_ledger` across two lists conserves `(cnpjRoot8, fiscalYear)` totals. -/
theorem sumRootYear_append (es1 es2 : List LedgerEntry) (root year : Nat) :
    sumRootYear (es1 ++ es2) root year =
      sumRootYear es1 root year + sumRootYear es2 root year := by
  unfold sumRootYear
  rw [List.filter_append, List.foldl_append, foldl_add_cents_init]

/-- Constitutional 5% cap over `audit_ledger` blocking B2G/party funding, <36m quarantine, and root splitting. -/
def stewardshipCap5PctOk (es : List LedgerEntry) (cand : LedgerEntry) (budget : Int) : Bool :=
  0 < budget &&
  0 < cand.cents &&
  !cand.isB2GOrParty &&
  36 ≤ cand.boardQuarantineMonths &&
  !es.any (fun e => e.cnpjRoot8 == cand.cnpjRoot8 && e.isB2GOrParty) &&
  (sumRootYear es cand.cnpjRoot8 cand.fiscalYear + cand.cents) * 20 ≤ budget

/-- Passing the stewardship gate blocks B2G/party links, enforces 36m quarantine, and holds <= 5% (50_000 ppm) across the root group. -/
theorem stewardship_cap_blocks_b2g_and_splitting
    (es : List LedgerEntry) (cand : LedgerEntry) (budget : Int)
    (h : stewardshipCap5PctOk es cand budget = true) :
    cand.isB2GOrParty = false ∧
    36 ≤ cand.boardQuarantineMonths ∧
    (∀ e ∈ es, e.cnpjRoot8 = cand.cnpjRoot8 → e.isB2GOrParty = false) ∧
    (sumRootYear (cand :: es) cand.cnpjRoot8 cand.fiscalYear) * 1000000 ≤ 50000 * budget := by
  simp only [stewardshipCap5PctOk, Bool.and_eq_true, Bool.not_eq_true',
    decide_eq_true_eq, List.any_eq_false] at h
  obtain ⟨⟨⟨⟨⟨_, _⟩, hB2G⟩, hQuar⟩, hHist⟩, hCap⟩ := h
  refine ⟨hB2G, hQuar, ?_, ?_⟩
  · intro e he hRoot
    have he' := hHist e he
    cases hB : e.isB2GOrParty
    · rfl
    · simp [hRoot, hB] at he'
  · rw [sumRootYear_cons_same]
    omega

/-- Splitting contributions across distinct `funderHash` entries with the same `cnpjRoot8` still trips the 5% cap. -/
theorem stewardship_cap_rejects_root_splitting
    (es : List LedgerEntry) (c1 c2 : LedgerEntry) (budget : Int)
    (hSameRoot : c2.cnpjRoot8 = c1.cnpjRoot8) (hSameYear : c2.fiscalYear = c1.fiscalYear)
    (hExceeds : budget < (sumRootYear es c1.cnpjRoot8 c1.fiscalYear + c1.cents + c2.cents) * 20) :
    stewardshipCap5PctOk (c1 :: es) c2 budget = false := by
  unfold stewardshipCap5PctOk
  have hSum : sumRootYear (c1 :: es) c2.cnpjRoot8 c2.fiscalYear =
      sumRootYear es c1.cnpjRoot8 c1.fiscalYear + c1.cents := by
    rw [hSameRoot, hSameYear, sumRootYear_cons_same]
  have hNotLe : ¬((sumRootYear (c1 :: es) c2.cnpjRoot8 c2.fiscalYear + c2.cents) * 20 ≤ budget) := by
    rw [hSum]
    omega
  simp [hNotLe]

/-- OSC vote for community resolution routes requiring Ed25519 signature and distinct evidence hash. -/
structure OscResolutionVote where
  oscId : Nat
  ed25519Verified : Bool
  pncpQsaConflict : Bool
  evidenceHash : Option Nat
  deriving DecidableEq, Repr

/-- OSC quorum envelope enforcing >= 2 distinct OSCs, distinct evidence hashes, and Ed25519 auth. -/
structure OscQuorum where
  votes : List OscResolutionVote
  deriving DecidableEq, Repr

def OscQuorum.isValid (q : OscQuorum) : Bool :=
  2 ≤ q.votes.length &&
  q.votes.all (fun v => v.ed25519Verified && !v.pncpQsaConflict && v.evidenceHash.isSome) &&
  decide (q.votes.map (·.oscId)).Nodup &&
  decide (q.votes.filterMap (·.evidenceHash)).Nodup

/-- OSC routes forbid citizen/operator fallback when an organization route is targeted. -/
def oscRouteAuthOk (isOrgRoute oscEd25519Verified citizenFallbackUsed : Bool) : Bool :=
  !isOrgRoute || (oscEd25519Verified && !citizenFallbackUsed)

theorem osc_route_blocks_citizen_fallback (oscEd citFall : Bool)
    (hNoEd : oscEd = false ∨ citFall = true) :
    oscRouteAuthOk true oscEd citFall = false := by
  rcases hNoEd with rfl | rfl <;> simp [oscRouteAuthOk]

private theorem two_elems_of_nodup_ge_two {α : Type} :
    ∀ (xs : List α), xs.Nodup → 2 ≤ xs.length →
      ∃ x y, x ∈ xs ∧ y ∈ xs ∧ x ≠ y
  | [], _, h => by simp at h
  | [_], _, h => by simp at h
  | x :: y :: _, hnd, _ => by
    refine ⟨x, y, by simp, by simp, ?_⟩
    intro hxy
    subst hxy
    simp [List.nodup_cons] at hnd

private theorem filterMap_nodup_ne {α β : Type} {f : α → Option β} :
    ∀ {xs : List α} {a b : α} {x : β},
      (xs.filterMap f).Nodup → a ∈ xs → b ∈ xs → a ≠ b → f a = some x → f b = some x → False
  | [], _, _, _, _, ha, _, _, _, _ => by cases ha
  | w :: ws, a, b, x, hnd, ha, hb, hne, hfa, hfb => by
    simp only [List.filterMap_cons] at hnd
    rcases List.mem_cons.mp ha with haw | has <;>
    rcases List.mem_cons.mp hb with hbw | hbs
    · exact hne (haw.trans hbw.symm)
    · rw [haw] at hfa
      have hmem : x ∈ ws.filterMap f := List.mem_filterMap.mpr ⟨b, hbs, hfb⟩
      simp [hfa, List.nodup_cons, hmem] at hnd
    · rw [hbw] at hfb
      have hmem : x ∈ ws.filterMap f := List.mem_filterMap.mpr ⟨a, has, hfa⟩
      simp [hfb, List.nodup_cons, hmem] at hnd
    · cases hfw : f w with
      | none =>
        have hnd' : (ws.filterMap f).Nodup := by simpa [hfw] using hnd
        exact filterMap_nodup_ne hnd' has hbs hne hfa hfb
      | some y =>
        have hnd' : (y :: ws.filterMap f).Nodup := by simpa [hfw] using hnd
        exact filterMap_nodup_ne (List.nodup_cons.mp hnd').2 has hbs hne hfa hfb

/-- Valid `OscQuorum` guarantees >= 2 distinct Ed25519-verified OSCs with distinct `evidenceHash` values. -/
theorem osc_resolution_requires_quorum_and_evidence (q : OscQuorum)
    (h : q.isValid = true) :
    ∃ v1 v2, v1 ∈ q.votes ∧ v2 ∈ q.votes ∧
      v1.oscId ≠ v2.oscId ∧
      v1.ed25519Verified = true ∧ v2.ed25519Verified = true ∧
      ∃ h1 h2, v1.evidenceHash = some h1 ∧ v2.evidenceHash = some h2 ∧ h1 ≠ h2 := by
  simp only [OscQuorum.isValid, Bool.and_eq_true, decide_eq_true_eq,
    List.all_eq_true, Bool.not_eq_true'] at h
  obtain ⟨⟨⟨hLen, hAll⟩, hOscNodup⟩, hEvNodup⟩ := h
  have hMapLen : 2 ≤ (q.votes.map (·.oscId)).length := by simpa using hLen
  obtain ⟨id1, id2, hid1, hid2, hIdNe⟩ :=
    two_elems_of_nodup_ge_two (q.votes.map (·.oscId)) hOscNodup hMapLen
  rcases List.mem_map.mp hid1 with ⟨v1, hv1, rfl⟩
  rcases List.mem_map.mp hid2 with ⟨v2, hv2, rfl⟩
  have hv1p := hAll v1 hv1
  have hv2p := hAll v2 hv2
  obtain ⟨⟨hEd1, _⟩, hSome1⟩ := hv1p
  obtain ⟨⟨hEd2, _⟩, hSome2⟩ := hv2p
  obtain ⟨h1, he1⟩ := Option.isSome_iff_exists.mp hSome1
  obtain ⟨h2, he2⟩ := Option.isSome_iff_exists.mp hSome2
  have hVNe : v1 ≠ v2 := fun hEq => hIdNe (congrArg (·.oscId) hEq)
  have hEvNe : h1 ≠ h2 := fun hEq =>
    filterMap_nodup_ne hEvNodup hv1 hv2 hVNe he1 (hEq ▸ he2)
  exact ⟨v1, v2, hv1, hv2, hIdNe, hEd1, hEd2, h1, h2, he1, he2, hEvNe⟩

/-- Decision 2-A substantive response record checked against pro-forma reuse. -/
structure ProForma2ARecord where
  signalId : Nat
  authorityId : Nat
  evidenceHash : Nat
  summaryHash : Nat
  expiredOverdue : Bool
  deriving DecidableEq, Repr

/-- Stateful guard tracking previously used `evidenceHash` values per `authorityId`. -/
structure ProForma2AGuard where
  priorHashesByAuthority : Nat → List Nat

def ProForma2AGuard.accepts (g : ProForma2AGuard) (r : ProForma2ARecord) : Bool :=
  r.evidenceHash != r.summaryHash &&
  !(g.priorHashesByAuthority r.authorityId).contains r.evidenceHash &&
  !r.expiredOverdue

def ProForma2AGuard.record (g : ProForma2AGuard) (r : ProForma2ARecord) : ProForma2AGuard :=
  { priorHashesByAuthority := fun a =>
      if a == r.authorityId then r.evidenceHash :: g.priorHashesByAuthority a
      else g.priorHashesByAuthority a }

/-- Decision 2-A rejects summary-echo hashes, expired overdue records, and previously used hashes. -/
theorem proforma_2a_rejects_reused_or_invalid (g : ProForma2AGuard) (r : ProForma2ARecord)
    (hBad : r.evidenceHash = r.summaryHash ∨
      r.evidenceHash ∈ g.priorHashesByAuthority r.authorityId ∨
      r.expiredOverdue = true) :
    g.accepts r = false := by
  rcases hBad with hEq | hMem | hExp
  · simp [ProForma2AGuard.accepts, hEq]
  · simp [ProForma2AGuard.accepts, hMem]
  · simp [ProForma2AGuard.accepts, hExp]

/-- Once accepted for an authority, an identical `evidenceHash` cannot be reused in Decision 2-A. -/
theorem proforma_2a_blocks_identical_reuse (g : ProForma2AGuard) (r1 r2 : ProForma2ARecord)
    (hSameAuth : r2.authorityId = r1.authorityId)
    (hSameHash : r2.evidenceHash = r1.evidenceHash) :
    (g.record r1).accepts r2 = false := by
  simp [ProForma2AGuard.accepts, ProForma2AGuard.record, hSameAuth, hSameHash]

end CapibaSpec
