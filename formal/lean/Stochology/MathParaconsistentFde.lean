import Stochology.Basic

namespace Stochology

/-- Belnap--Dunn four-valued epistemic state (`FDE`) separating gaps from gluts (`paraconsistent.rs`). -/
inductive FdeState
  | neither
  | true
  | false
  | both
  deriving DecidableEq, Repr

namespace FdeState

/-- Information-order join (`<=_k`): bottom `neither`, top `both`. -/
def infoJoin : FdeState → FdeState → FdeState
  | .neither, x => x
  | x, .neither => x
  | .true, .true => .true
  | .false, .false => .false
  | _, _ => .both

/-- Information-order meet (`<=_k`): top `both`, bottom `neither`. -/
def infoMeet : FdeState → FdeState → FdeState
  | .both, x => x
  | x, .both => x
  | .true, .true => .true
  | .false, .false => .false
  | _, _ => .neither

/-- Truth-order meet (`<=_t`): `false < {neither, both} < true`. -/
def truthMeet : FdeState → FdeState → FdeState
  | .false, _ => .false
  | _, .false => .false
  | .true, x => x
  | x, .true => x
  | .neither, .neither => .neither
  | .both, .both => .both
  | .neither, .both => .false
  | .both, .neither => .false

/-- Truth-order join (`<=_t`): `false < {neither, both} < true`. -/
def truthJoin : FdeState → FdeState → FdeState
  | .true, _ => .true
  | _, .true => .true
  | .false, x => x
  | x, .false => x
  | .neither, .neither => .neither
  | .both, .both => .both
  | .neither, .both => .true
  | .both, .neither => .true

/-- De Morgan negation preserving `neither` and `both`. -/
def negate : FdeState → FdeState
  | .neither => .neither
  | .true => .false
  | .false => .true
  | .both => .both

def isGap : FdeState → Bool
  | .neither => Bool.true
  | _ => Bool.false

def isGlut : FdeState → Bool
  | .both => Bool.true
  | _ => Bool.false

theorem isGap_iff (a : FdeState) : a.isGap = Bool.true ↔ a = .neither := by
  cases a <;> simp [isGap]

theorem isGlut_iff (a : FdeState) : a.isGlut = Bool.true ↔ a = .both := by
  cases a <;> simp [isGlut]

/-! ### Information lattice (`<=_k`) laws -/

theorem infoJoin_assoc (a b c : FdeState) : (a.infoJoin b).infoJoin c = a.infoJoin (b.infoJoin c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem infoJoin_comm (a b : FdeState) : a.infoJoin b = b.infoJoin a := by
  cases a <;> cases b <;> rfl

theorem infoJoin_idem (a : FdeState) : a.infoJoin a = a := by
  cases a <;> rfl

theorem infoJoin_neither_left (a : FdeState) : FdeState.neither.infoJoin a = a := by
  cases a <;> rfl

theorem infoJoin_neither_right (a : FdeState) : a.infoJoin .neither = a := by
  cases a <;> rfl

theorem infoJoin_both_left (a : FdeState) : FdeState.both.infoJoin a = .both := by
  cases a <;> rfl

theorem infoJoin_both_right (a : FdeState) : a.infoJoin .both = .both := by
  cases a <;> rfl

theorem infoMeet_assoc (a b c : FdeState) : (a.infoMeet b).infoMeet c = a.infoMeet (b.infoMeet c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem infoMeet_comm (a b : FdeState) : a.infoMeet b = b.infoMeet a := by
  cases a <;> cases b <;> rfl

theorem infoMeet_idem (a : FdeState) : a.infoMeet a = a := by
  cases a <;> rfl

theorem info_absorb_join_meet (a b : FdeState) : a.infoJoin (a.infoMeet b) = a := by
  cases a <;> cases b <;> rfl

theorem info_absorb_meet_join (a b : FdeState) : a.infoMeet (a.infoJoin b) = a := by
  cases a <;> cases b <;> rfl

/-! ### Truth lattice (`<=_t`) laws -/

theorem truthMeet_assoc (a b c : FdeState) : (a.truthMeet b).truthMeet c = a.truthMeet (b.truthMeet c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem truthMeet_comm (a b : FdeState) : a.truthMeet b = b.truthMeet a := by
  cases a <;> cases b <;> rfl

theorem truthMeet_idem (a : FdeState) : a.truthMeet a = a := by
  cases a <;> rfl

theorem truthJoin_assoc (a b c : FdeState) : (a.truthJoin b).truthJoin c = a.truthJoin (b.truthJoin c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem truthJoin_comm (a b : FdeState) : a.truthJoin b = b.truthJoin a := by
  cases a <;> cases b <;> rfl

theorem truthJoin_idem (a : FdeState) : a.truthJoin a = a := by
  cases a <;> rfl

theorem truth_absorb_join_meet (a b : FdeState) : a.truthJoin (a.truthMeet b) = a := by
  cases a <;> cases b <;> rfl

theorem truth_absorb_meet_join (a b : FdeState) : a.truthMeet (a.truthJoin b) = a := by
  cases a <;> cases b <;> rfl

theorem truthMeet_distrib_join (a b c : FdeState) :
    a.truthMeet (b.truthJoin c) = (a.truthMeet b).truthJoin (a.truthMeet c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem truthJoin_distrib_meet (a b c : FdeState) :
    a.truthJoin (b.truthMeet c) = (a.truthJoin b).truthMeet (a.truthJoin c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem truth_bounds (a : FdeState) :
    a.truthMeet .false = .false ∧ a.truthMeet .true = a ∧
    a.truthJoin .false = a ∧ a.truthJoin .true = .true := by
  cases a <;> decide

/-! ### Bilattice interlacing & De Morgan laws -/

theorem negate_involutive (a : FdeState) : a.negate.negate = a := by
  cases a <;> rfl

theorem negate_fixed_points :
    FdeState.neither.negate = .neither ∧ FdeState.both.negate = .both := by
  decide

theorem deMorgan_truthMeet (a b : FdeState) :
    (a.truthMeet b).negate = a.negate.truthJoin b.negate := by
  cases a <;> cases b <;> rfl

theorem deMorgan_truthJoin (a b : FdeState) :
    (a.truthJoin b).negate = a.negate.truthMeet b.negate := by
  cases a <;> cases b <;> rfl

theorem negate_infoJoin (a b : FdeState) :
    (a.infoJoin b).negate = a.negate.infoJoin b.negate := by
  cases a <;> cases b <;> rfl

theorem negate_infoMeet (a b : FdeState) :
    (a.infoMeet b).negate = a.negate.infoMeet b.negate := by
  cases a <;> cases b <;> rfl

theorem infoJoin_distrib_truthMeet (a b c : FdeState) :
    a.infoJoin (b.truthMeet c) = (a.infoJoin b).truthMeet (a.infoJoin c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem infoJoin_distrib_truthJoin (a b c : FdeState) :
    a.infoJoin (b.truthJoin c) = (a.infoJoin b).truthJoin (a.infoJoin c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem truthMeet_distrib_infoJoin (a b c : FdeState) :
    a.truthMeet (b.infoJoin c) = (a.truthMeet b).infoJoin (a.truthMeet c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem truthJoin_distrib_infoJoin (a b c : FdeState) :
    a.truthJoin (b.infoJoin c) = (a.truthJoin b).infoJoin (a.truthJoin c) := by
  cases a <;> cases b <;> cases c <;> rfl

end FdeState

end Stochology
