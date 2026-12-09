import Stochology.Basic

namespace Stochology

/-- Four-state Codd relational semantics (`lib.rs`: never coerces missingness to zero). -/
inductive CoddValue
  | known (v : Int)
  | applicableUnknown
  | inapplicable
  | notAskable
  deriving DecidableEq, Repr

namespace CoddValue

def known? : CoddValue → Option Int
  | .known v => some v
  | _ => none

def isKnown : CoddValue → Bool
  | .known _ => true
  | _ => false

theorem isKnown_iff (c : CoddValue) : c.isKnown = true ↔ ∃ v, c = .known v := by
  cases c with
  | known v => exact ⟨fun _ => ⟨v, rfl⟩, fun _ => rfl⟩
  | _ => simp [isKnown]

theorem known?_some_iff (c : CoddValue) (v : Int) : c.known? = some v ↔ c = .known v := by
  cases c with
  | known w => simp [known?, eq_comm]
  | _ => simp [known?]

theorem known_zero_distinguishable :
    CoddValue.known 0 ≠ .applicableUnknown ∧
    CoddValue.known 0 ≠ .inapplicable ∧
    CoddValue.known 0 ≠ .notAskable ∧
    (CoddValue.known 0).isKnown = true ∧
    CoddValue.applicableUnknown.known? = none ∧
    CoddValue.inapplicable.known? = none ∧
    CoddValue.notAskable.known? = none := by
  decide

end CoddValue

/-- Stevens measurement scale gating arithmetic averages (`lib.rs`). -/
inductive ScaleKind
  | nominal
  | ordinal
  | intervalScale
  | ratio
  deriving DecidableEq, Repr

namespace ScaleKind

def permitsArithmeticMean : ScaleKind → Bool
  | .intervalScale | .ratio => true
  | .nominal | .ordinal => false

def level : ScaleKind → Nat
  | .nominal => 0
  | .ordinal => 1
  | .intervalScale => 2
  | .ratio => 3

theorem permitsArithmeticMean_iff (s : ScaleKind) :
    s.permitsArithmeticMean = true ↔ s = .intervalScale ∨ s = .ratio := by
  cases s <;> simp [permitsArithmeticMean]

theorem permitsArithmeticMean_iff_level (s : ScaleKind) :
    s.permitsArithmeticMean = true ↔ 2 ≤ s.level := by
  cases s <;> decide

theorem nominal_ordinal_forbid_mean :
    ScaleKind.nominal.permitsArithmeticMean = false ∧
    ScaleKind.ordinal.permitsArithmeticMean = false := by
  decide

end ScaleKind

end Stochology
