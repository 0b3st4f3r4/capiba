import Stochology.TopologyTable

namespace Stochology

def fin3All : List (Fin 3) := List.finRange 3

/-- All ordered pairs `(a, b)` of distinct triad planes (`Fin 3`). -/
def orderedDistinctPairsFin3 : List (Fin 3 × Fin 3) :=
  fin3All.flatMap fun a => fin3All.filterMap fun b => if a != b then some (a, b) else none

theorem allSites_spec :
    allSites.length = 7 ∧ allSites.Nodup ∧ (∀ s : Site, s ∈ allSites) := by
  refine ⟨rfl, by decide, ?_⟩
  intro s
  cases s <;> decide

theorem orderedDistinctPairsFin3_spec :
    orderedDistinctPairsFin3.Nodup ∧
    (∀ a b : Fin 3, (a, b) ∈ orderedDistinctPairsFin3 ↔ a ≠ b) := by
  decide

/-- Structural replacement for `seven_guard_sites`: `|OrderedDistinctPairs (Fin 3)| + 1 = 7 = |Site|`. -/
theorem seven_guard_sites_structural :
    orderedDistinctPairsFin3.length + 1 = 7 ∧
    orderedDistinctPairsFin3.length + 1 = allSites.length := by
  decide

/-- Exact `3/2/2` axis partition via `Site.axis`. -/
theorem site_axis_partition :
    allSites.filter (fun s => s.axis == .epi) = [.t1, .t2, .t3] ∧
    allSites.filter (fun s => s.axis == .vital) = [.t4, .t5] ∧
    allSites.filter (fun s => s.axis == .gov) = [.t6, .t7] ∧
    (allSites.filter (fun s => s.axis == .epi)).length = 3 ∧
    (allSites.filter (fun s => s.axis == .vital)).length = 2 ∧
    (allSites.filter (fun s => s.axis == .gov)).length = 2 := by
  decide

/-- All $\binom{7}{3} = 35$ strictly increasing guard-site triples. -/
def siteTriples : List (Site × Site × Site) :=
  allSites.flatMap fun a => allSites.flatMap fun b => allSites.filterMap fun c =>
    if a.toNat < b.toNat && b.toNat < c.toNat then some (a, b, c) else none

def regimeCounts (ts : List (Site × Site × Site)) : List Nat :=
  allRegimes.map fun r => ts.countP fun t => exposureOf (tripleSig t) == some r

def choose : Nat → Nat → Nat
  | _, 0 => 1
  | 0, _ + 1 => 0
  | n + 1, k + 1 => choose n k + choose n (k + 1)

def vandermondeTriples : List (Nat × Nat × Nat) :=
  (List.range 4).flatMap fun ke => (List.range 3).flatMap fun kv => (List.range 3).filterMap fun kg =>
    if ke + kv + kg == 3 then some (ke, kv, kg) else none

def vandermondeClassCount (sig : Nat × Nat × Nat) : Nat :=
  choose 3 sig.1 * choose 2 sig.2.1 * choose 2 sig.2.2

/-- Structural replacement for `vandermonde_35_and_partition`:
    computes `(E, V, G)` via `Site.axis` on every triple and proves `[12, 9, 9, 4, 1]`. -/
theorem vandermonde_35_structural :
    siteTriples.length = 35 ∧
    siteTriples.Nodup ∧
    (∀ t ∈ siteTriples, (exposureOf (tripleSig t)).isSome = true) ∧
    regimeCounts siteTriples = [12, 9, 9, 4, 1] ∧
    (regimeCounts siteTriples).foldl (· + ·) 0 = 35 ∧
    (vandermondeTriples.map vandermondeClassCount).foldl (· + ·) 0 = 35 ∧
    (allRegimes.map fun r =>
      (vandermondeTriples.filter (fun s => exposureOf s == some r)).foldl
        (fun acc s => acc + vandermondeClassCount s) 0) = [12, 9, 9, 4, 1] := by
  decide

def overlap2Triple (x y : Site × Site × Site) : Bool :=
  ((tripleToList x).countP (fun s => (tripleToList y).contains s)) == 2

def tripleLt (x y : Site × Site × Site) : Bool :=
  x.1.toNat < y.1.toNat ||
  (x.1 == y.1 && (x.2.1.toNat < y.2.1.toNat || (x.2.1 == y.2.1 && x.2.2.toNat < y.2.2.toNat)))

def j73DegSite (x : Site × Site × Site) : Nat :=
  siteTriples.countP (overlap2Triple x)

theorem j73_site_regular :
    siteTriples.length = 35 ∧
    siteTriples.all (fun x => j73DegSite x == 12) = true := by
  decide

/-- Johnson graph `J(7,3)` invariants over `siteTriples`: 35 vertices, 12-regular, 210 edges. -/
theorem j73_site_invariants :
    siteTriples.length = 35 ∧
    (∀ x ∈ siteTriples, j73DegSite x = 12) ∧
    (siteTriples.foldl (fun acc x => acc + j73DegSite x) 0) / 2 = 210 := by
  refine ⟨j73_site_regular.1, ?_, ?_⟩
  · intro x hx
    have h := List.all_eq_true.mp j73_site_regular.2 x hx
    exact beq_iff_eq.mp h
  · have hsum : ∀ xs : List (Site × Site × Site),
        (∀ x ∈ xs, j73DegSite x = 12) →
        xs.foldl (fun acc x => acc + j73DegSite x) 0 = xs.length * 12 := by
      intro xs hxs
      suffices gen : ∀ n, xs.foldl (fun acc x => acc + j73DegSite x) n = n + xs.length * 12 from by
        simpa using gen 0
      intro n
      induction xs generalizing n with
      | nil => simp
      | cons y ys ih =>
        have hy : j73DegSite y = 12 := hxs y (by simp)
        have hys : ∀ x ∈ ys, j73DegSite x = 12 := fun x hx => hxs x (by simp [hx])
        simp [List.foldl, hy, ih hys, Nat.succ_mul]
        omega
    rw [hsum siteTriples (fun x hx => beq_iff_eq.mp (List.all_eq_true.mp j73_site_regular.2 x hx)),
      j73_site_regular.1]

def expectedStratum (ch : Nat) : Nat := (ch - 51) / 5 + 1

theorem tableB1_row_and_signature_parity :
    tableB1.length = 35 ∧
    (tableB1.map (·.order)) = allOrders ∧
    tableB1.all (fun r =>
      r.chapter == 51 + r.order.val &&
      r.stratum.toNat == expectedStratum r.chapter &&
      r.triple.1.toNat < r.triple.2.1.toNat &&
      r.triple.2.1.toNat < r.triple.2.2.toNat &&
      r.sig == tripleSig r.triple &&
      exposureOf r.sig == some r.regime &&
      (tripleToList r.triple).contains r.primary) = true := by
  decide

theorem tableB1_exhausts_triples :
    (tableB1.map (·.triple)).Nodup ∧
    siteTriples.all (fun t => (tableB1.map (·.triple)).contains t) = true ∧
    tableB1.all (fun r => siteTriples.contains r.triple) = true := by
  refine ⟨by decide, by decide, by decide⟩

/-- Five pairwise-distinct primary sites per stratum, and each site primary in 5 strata. -/
theorem tableB1_stratum_and_primary_parity :
    allStrata.all (fun s =>
      let rows := tableB1.filter (fun r => r.stratum == s)
      rows.length == 5 && (rows.map (·.primary)).Nodup) = true ∧
    allSites.all (fun site =>
      (tableB1.filter (fun r => r.primary == site)).length == 5 &&
      (allStrata.filter (fun s =>
        tableB1.any (fun r => r.stratum == s && r.primary == site))).length == 5) = true := by
  decide

theorem tableB1_anchors_parity :
    stratumAnchors.length = 7 ∧
    (stratumAnchors.map (·.1)).Nodup ∧
    (stratumAnchors.map (·.2)).Nodup ∧
    stratumAnchors.all (fun a =>
      (tableB1.filter (fun r => r.stratum == a.1 && r.primary == a.2)).length == 1) = true := by
  decide

theorem tableB1_j73_invariants :
    tableB1.length = 35 ∧
    tableB1.all (fun r =>
      (tableB1.filter (fun r' => overlap2Triple r.triple r'.triple)).length == 12) = true ∧
    (tableB1.foldl (fun acc r =>
      acc + (tableB1.filter (fun r' => overlap2Triple r.triple r'.triple)).length) 0) / 2 = 210 := by
  decide

end Stochology
