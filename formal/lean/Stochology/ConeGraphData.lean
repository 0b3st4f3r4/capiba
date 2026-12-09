import Stochology.Topology

namespace Stochology

/-- All 84 directed edges `(parent, child)` of the `G1` ancestor DAG (`L01`–`L35`). -/
def g1Edges : List (OrderId × OrderId) :=
  [ (layer 1, layer 2), (layer 1, layer 3), (layer 2, layer 3), (layer 1, layer 4),
    (layer 3, layer 4), (layer 1, layer 5), (layer 2, layer 5), (layer 1, layer 6),
    (layer 5, layer 7), (layer 6, layer 7), (layer 4, layer 8), (layer 7, layer 8),
    (layer 7, layer 9), (layer 8, layer 9), (layer 6, layer 10), (layer 7, layer 10),
    (layer 1, layer 11), (layer 2, layer 11), (layer 8, layer 11), (layer 3, layer 12),
    (layer 11, layer 13), (layer 12, layer 13), (layer 6, layer 14), (layer 12, layer 14),
    (layer 4, layer 15), (layer 12, layer 15), (layer 9, layer 16), (layer 13, layer 16),
    (layer 2, layer 17), (layer 3, layer 17), (layer 9, layer 17), (layer 16, layer 17),
    (layer 9, layer 18), (layer 16, layer 18), (layer 17, layer 18), (layer 8, layer 19),
    (layer 9, layer 19), (layer 18, layer 19), (layer 1, layer 20), (layer 8, layer 20),
    (layer 16, layer 20), (layer 2, layer 21), (layer 6, layer 21), (layer 14, layer 21),
    (layer 9, layer 22), (layer 14, layer 22), (layer 15, layer 23), (layer 9, layer 24),
    (layer 3, layer 25), (layer 19, layer 25), (layer 1, layer 26), (layer 7, layer 26),
    (layer 9, layer 26), (layer 7, layer 27), (layer 10, layer 27), (layer 26, layer 27),
    (layer 3, layer 28), (layer 26, layer 28), (layer 27, layer 28), (layer 8, layer 29),
    (layer 9, layer 29), (layer 23, layer 29), (layer 28, layer 29), (layer 27, layer 30),
    (layer 28, layer 30), (layer 29, layer 30), (layer 9, layer 31), (layer 23, layer 31),
    (layer 24, layer 31), (layer 5, layer 32), (layer 30, layer 32), (layer 31, layer 32),
    (layer 2, layer 33), (layer 3, layer 33), (layer 10, layer 33), (layer 4, layer 34),
    (layer 5, layer 34), (layer 32, layer 34), (layer 33, layer 34), (layer 15, layer 35),
    (layer 17, layer 35), (layer 29, layer 35), (layer 32, layer 35), (layer 34, layer 35) ]

def g1Parents (o : OrderId) : List OrderId :=
  g1Edges.filterMap fun e => if e.2 == o then some e.1 else none

def g1Children (o : OrderId) : List OrderId :=
  g1Edges.filterMap fun e => if e.1 == o then some e.2 else none

/-- Bottom-up transitive ancestor cone table `Cone(L_i)` computed from `g1Edges`. -/
def coneTable : List (List OrderId) :=
  allOrders.foldl (fun acc o =>
    let parentCones := (g1Parents o).map (fun p => acc[p.val]?.getD [])
    let c := allOrders.filter fun x =>
      x == o || parentCones.any (fun pc => pc.contains x)
    acc ++ [c]) []

def cone (o : OrderId) : List OrderId :=
  coneTable[o.val]?.getD [o]

def orderTriple (o : OrderId) : Site × Site × Site :=
  (tableB1[o.val]?.map (·.triple)).getD (.t1, .t2, .t3)

def orderSig (o : OrderId) : Nat × Nat × Nat :=
  (tableB1[o.val]?.map (·.sig)).getD (0, 0, 0)

def j73AdjOrder (u v : OrderId) : Bool :=
  overlap2Triple (orderTriple u) (orderTriple v)

def axisCountInSig (a : Axis) (sig : Nat × Nat × Nat) : Nat :=
  match a with | .epi => sig.1 | .vital => sig.2.1 | .gov => sig.2.2

/-- Count unordered `J(7,3)` edges `(u, v)` (`u < v`) satisfying predicate `p`. -/
def countJ73Pairs (p : OrderId → OrderId → Bool) : Nat :=
  let rows := tableB1
  rows.foldl (fun acc ru =>
    acc + rows.countP (fun rv =>
      ru.order < rv.order && overlap2Triple ru.triple rv.triple && p ru.order rv.order)) 0

def isG1Comparable (u v : OrderId) : Bool :=
  (cone v).contains u || (cone u).contains v

/-- Cone homomorphism $\mathcal{H}(L_i) = \min_{L_j \in \mathrm{Cone}(L_i)} M_{\mathrm{Leontief}}(L_j)$. -/
def coneH (m : OrderId → Int) (i : OrderId) : Int :=
  (cone i).foldl (fun acc j => min acc (m j)) (m i)

theorem foldl_min_le_init (m : OrderId → Int) (xs : List OrderId) (acc : Int) :
    xs.foldl (fun a j => min a (m j)) acc ≤ acc := by
  induction xs generalizing acc with
  | nil => exact Int.le_refl _
  | cons y ys ih =>
    have hstep : min acc (m y) ≤ acc := by
      change (if acc ≤ m y then acc else m y) ≤ acc
      split <;> omega
    exact Int.le_trans (ih (min acc (m y))) hstep

theorem foldl_min_le_mem (m : OrderId → Int) (xs : List OrderId) (acc : Int)
    {j : OrderId} (hj : j ∈ xs) :
    xs.foldl (fun a k => min a (m k)) acc ≤ m j := by
  induction xs generalizing acc with
  | nil => cases hj
  | cons y ys ih =>
    simp only [List.mem_cons] at hj
    rcases hj with rfl | hys
    · have hstep : min acc (m j) ≤ m j := by
        change (if acc ≤ m j then acc else m j) ≤ m j
        split <;> omega
      exact Int.le_trans (foldl_min_le_init m ys (min acc (m j))) hstep
    · exact ih (min acc (m y)) hys

theorem foldl_min_ge_of_all (m : OrderId → Int) (xs : List OrderId) (acc c : Int)
    (hacc : c ≤ acc) (hxs : ∀ j ∈ xs, c ≤ m j) :
    c ≤ xs.foldl (fun a k => min a (m k)) acc := by
  induction xs generalizing acc with
  | nil => exact hacc
  | cons y ys ih =>
    apply ih
    · have hy : c ≤ m y := hxs y (by simp)
      change c ≤ (if acc ≤ m y then acc else m y)
      split <;> omega
    · intro k hk
      exact hxs k (by simp [hk])

end Stochology
