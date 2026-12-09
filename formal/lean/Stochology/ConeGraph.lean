import Stochology.ConeGraphData

namespace Stochology

theorem g1_edges_count : g1Edges.length = 84 ∧ g1Edges.Nodup := by
  decide

/-- 1-line acyclicity proof: every `G1` directed edge strictly increases order index. -/
theorem g1_acyclic_order : ∀ e ∈ g1Edges, e.1 < e.2 := by decide

/-- Non-empty directed paths in `G1`. -/
inductive G1Path : OrderId → OrderId → Prop
  | single {u v : OrderId} : (u, v) ∈ g1Edges → G1Path u v
  | step {u v w : OrderId} : (u, v) ∈ g1Edges → G1Path v w → G1Path u w

theorem g1_path_lt {u v : OrderId} (h : G1Path u v) : u < v := by
  induction h with
  | single he => exact g1_acyclic_order _ he
  | step he _ ih => exact Fin.lt_trans (g1_acyclic_order _ he) ih

theorem g1_no_cycles (u : OrderId) : ¬ G1Path u u :=
  fun h => Nat.lt_irrefl u.val (g1_path_lt h)

/-- Reflexive-transitive closure of `G1` edges (`G1Reach j i` means `j` is an ancestor of `i`). -/
inductive G1Reach : OrderId → OrderId → Prop
  | refl (u : OrderId) : G1Reach u u
  | step {u v w : OrderId} : G1Reach u v → (v, w) ∈ g1Edges → G1Reach u w

theorem g1_topology_invariants :
    allOrders.filter (fun o => (g1Parents o).isEmpty) = [layer 1] ∧
    allOrders.filter (fun o => (g1Children o).isEmpty) =
      [layer 20, layer 21, layer 22, layer 25, layer 35] ∧
    (cone (layer 35)).length = 28 ∧
    allOrders.filter (fun o => !(cone (layer 35)).contains o) =
      [layer 14, layer 18, layer 19, layer 20, layer 21, layer 22, layer 25] := by
  decide

theorem g1_j73_shared_edges :
    (g1Edges.filter (fun e => j73AdjOrder e.1 e.2)).length = 53 := by
  decide

theorem j73_undirected_edges_count :
    countJ73Pairs (fun _ _ => true) = 210 := by
  decide

theorem g1_j73_couplings :
    (g1Edges.filter (fun e => j73AdjOrder e.1 e.2)).length = 53 ∧
    countJ73Pairs (fun _ _ => true) = 210 ∧
    (let ct := coneTable
     countJ73Pairs (fun u v => (ct[v.val]?.getD []).contains u || (ct[u.val]?.getD []).contains v)) = 127 ∧
    (let ct := coneTable
     countJ73Pairs (fun u v => !((ct[v.val]?.getD []).contains u || (ct[u.val]?.getD []).contains v))) = 83 := by
  refine ⟨g1_j73_shared_edges, j73_undirected_edges_count, ?_, ?_⟩
  · decide
  · decide

private theorem cone_self_all :
    let ct := coneTable
    allOrders.all (fun o => (ct[o.val]?.getD [o]).contains o) = true := by decide

private theorem cone_edge_closed_all :
    let ct := coneTable
    g1Edges.all (fun e => (ct[e.1.val]?.getD [e.1]).all (fun x => (ct[e.2.val]?.getD [e.2]).contains x)) = true := by
  decide

private theorem cone_unfold_all :
    let ct := coneTable
    allOrders.all (fun i =>
      (ct[i.val]?.getD [i]).all (fun j =>
        j == i || (g1Parents i).any (fun p => (ct[p.val]?.getD [p]).contains j))) = true := by
  decide

private theorem g1_parent_lt_all :
    allOrders.all (fun i => (g1Parents i).all (fun p => p < i)) = true := by decide

private theorem cone_subset_all :
    let ct := coneTable
    allOrders.all (fun i =>
      (ct[i.val]?.getD [i]).all (fun j =>
        (ct[j.val]?.getD [j]).all (fun x => (ct[i.val]?.getD [i]).contains x))) = true := by
  decide

theorem mem_cone_self (o : OrderId) : o ∈ cone o := by
  have ho : o ∈ allOrders := List.mem_finRange o
  exact List.contains_iff_mem.mp (List.all_eq_true.mp cone_self_all o ho)

theorem cone_edge_closed {u v x : OrderId} (he : (u, v) ∈ g1Edges) (hx : x ∈ cone u) :
    x ∈ cone v := by
  have h1 := List.all_eq_true.mp cone_edge_closed_all (u, v) he
  have h2 := List.all_eq_true.mp h1 x hx
  exact List.contains_iff_mem.mp h2

theorem cone_trans {i j x : OrderId} (hj : j ∈ cone i) (hx : x ∈ cone j) : x ∈ cone i := by
  have hi : i ∈ allOrders := List.mem_finRange i
  have h1 := List.all_eq_true.mp cone_subset_all i hi
  have h2 := List.all_eq_true.mp h1 j hj
  exact List.contains_iff_mem.mp (List.all_eq_true.mp h2 x hx)

theorem g1Reach_iff_mem_cone (j i : OrderId) : G1Reach j i ↔ j ∈ cone i := by
  constructor
  · intro hr
    induction hr with
    | refl => exact mem_cone_self _
    | step _ he ih => exact cone_edge_closed he ih
  · rcases i with ⟨n, hn⟩
    revert hn
    induction n using Nat.strongRecOn generalizing j with
    | ind n ih =>
      intro hn hj
      let i : OrderId := ⟨n, hn⟩
      have h1 := List.all_eq_true.mp cone_unfold_all i (List.mem_finRange i)
      have h2 := Bool.or_eq_true_iff.mp (List.all_eq_true.mp h1 j hj)
      rcases h2 with hEq | hAny
      · have hjEq : j = i := beq_iff_eq.mp hEq
        rw [hjEq]
        exact G1Reach.refl i
      · rcases List.any_eq_true.mp hAny with ⟨p, hpMem, hpCone⟩
        have hpLt : p < i :=
          of_decide_eq_true (List.all_eq_true.mp (List.all_eq_true.mp g1_parent_lt_all i (List.mem_finRange i)) p hpMem)
        have hReachP : G1Reach j p :=
          ih p.val hpLt j p.isLt (List.contains_iff_mem.mp hpCone)
        have hEdge : (p, i) ∈ g1Edges := by
          unfold g1Parents at hpMem
          rw [List.mem_filterMap] at hpMem
          rcases hpMem with ⟨⟨a, b⟩, hab, hSome⟩
          by_cases hb : b == i
          · simp only [hb, ↓reduceIte, Option.some.injEq] at hSome
            subst hSome
            simpa [beq_iff_eq.mp hb] using hab
          · simp [hb] at hSome
        exact G1Reach.step hReachP hEdge

private theorem zero_axis_inherited_bool :
    allOrders.all (fun o =>
      allAxes.all (fun a =>
        axisCountInSig a (orderSig o) != 0 ||
        (cone o).any (fun anc => anc != o && axisCountInSig a (orderSig anc) > 0))) = true := by
  decide

/-- Every zero coordinate `(E/V/G)` in Table B.1 has a strict upstream supplier in `Cone(L_i)`. -/
theorem zero_axis_upstream_inheritance (o : OrderId) (a : Axis)
    (ha : a ∈ allAxes) (hzero : axisCountInSig a (orderSig o) = 0) :
    ∃ anc ∈ cone o, anc ≠ o ∧ 0 < axisCountInSig a (orderSig anc) := by
  have h1 := List.all_eq_true.mp zero_axis_inherited_bool o (List.mem_finRange o)
  have h2 := List.all_eq_true.mp h1 a ha
  have hne : (axisCountInSig a (orderSig o) != 0) = false := by simp [hzero]
  rw [hne, Bool.false_or] at h2
  rcases List.any_eq_true.mp h2 with ⟨anc, hanc, hcond⟩
  have hpair := Bool.and_eq_true_iff.mp hcond
  exact ⟨anc, hanc, bne_iff_ne.mp hpair.1, by simpa using hpair.2⟩

theorem coneH_le (m : OrderId → Int) (i j : OrderId) (hj : j ∈ cone i) :
    coneH m i ≤ m j :=
  foldl_min_le_mem m (cone i) (m i) hj

theorem coneH_monotone_cone (m : OrderId → Int) {i j : OrderId} (hj : j ∈ cone i) :
    coneH m i ≤ coneH m j := by
  apply foldl_min_ge_of_all m (cone j) (m j) (coneH m i)
  · exact coneH_le m i j hj
  · intro k hk
    exact coneH_le m i k (cone_trans hj hk)

/-- Cone homomorphism monotonicity (Appendix A.6): any basal zero in `Cone(L_i)` forces `H(L_i) = 0`. -/
theorem coneH_zero_of_basal_zero (m : OrderId → Int) (hNonneg : ∀ j, 0 ≤ m j)
    {i basal : OrderId} (hBasal : basal ∈ cone i) (hZero : m basal = 0) :
    coneH m i = 0 := by
  have hle : coneH m i ≤ 0 := by
    calc coneH m i ≤ m basal := coneH_le m i basal hBasal
      _ = 0 := hZero
  have hge : 0 ≤ coneH m i :=
    foldl_min_ge_of_all m (cone i) (m i) 0 (hNonneg i) (fun k _ => hNonneg k)
  omega

theorem coneH_leontief_collapse (epi vital gov : OrderId → Int)
    (hNonneg : ∀ j, 0 ≤ epi j ∧ 0 ≤ vital j ∧ 0 ≤ gov j)
    {i basal : OrderId} (hBasal : basal ∈ cone i)
    (hCollapse : epi basal = 0 ∨ vital basal = 0 ∨ gov basal = 0) :
    coneH (fun j => min3 (epi j) (vital j) (gov j)) i = 0 := by
  let m := fun j => min3 (epi j) (vital j) (gov j)
  have hmNonneg : ∀ j, 0 ≤ m j := by
    intro j
    rcases hNonneg j with ⟨he, hv, hg⟩
    dsimp [m, min3]
    omega
  have hmZero : m basal = 0 := by
    rcases hNonneg basal with ⟨he, hv, hg⟩
    dsimp [m, min3]
    rcases hCollapse with h | h | h <;> omega
  exact coneH_zero_of_basal_zero m hmNonneg hBasal hmZero

end Stochology
