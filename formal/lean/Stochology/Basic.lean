namespace Stochology

inductive Axis | epi | vital | gov deriving DecidableEq, Repr
inductive Site | t1 | t2 | t3 | t4 | t5 | t6 | t7 deriving DecidableEq, Repr
inductive PropId | p1 | p2 | p3 deriving DecidableEq, Repr
inductive Reason | skeleton | axial | marginMissing | budget | reopen deriving DecidableEq, Repr
inductive Verdict
  | interior
  | boundary (s : Site) (m : Int)
  | collapse (p : PropId) (s : Site) (step : Nat)
  | unparsable (r : Reason)
  deriving DecidableEq, Repr
inductive Out | err (code : Int) | ok (v : Verdict) deriving DecidableEq, Repr

def Site.axis : Site → Axis
  | .t1 | .t2 | .t3 => .epi
  | .t4 | .t5 => .vital
  | .t6 | .t7 => .gov

def PropId.axis : PropId → Axis
  | .p1 => .epi | .p2 => .vital | .p3 => .gov

def maxAbs : Int := 1000000000
def scale : Int := 1000000
def min3 (a b c : Int) : Int := if a ≤ b then (if a ≤ c then a else c) else (if b ≤ c then b else c)

def inBounds (q : Int) : Bool := q ≤ maxAbs && q ≥ -maxAbs
def inScale : Option Int → Bool
  | none => true
  | some v => 0 ≤ v && v ≤ scale

def foldList : List Int → Option Int
  | [] => none
  | x :: xs => some (xs.foldl min x)

theorem non_compensatory_leontief_iff (e v g τ : Int) :
    min3 e v g < τ ↔ e < τ ∨ v < τ ∨ g < τ := by
  unfold min3
  omega

theorem leontief_non_compensatory_immunity (e v g τ δ₁ δ₂ : Int)
    (_h₁ : 0 ≤ δ₁) (_h₂ : 0 ≤ δ₂) :
    (e < τ → min3 e (v + δ₁) (g + δ₂) < τ) ∧
    (v < τ → min3 (e + δ₁) v (g + δ₂) < τ) ∧
    (g < τ → min3 (e + δ₁) (v + δ₂) g < τ) := by
  unfold min3
  omega

theorem leontief_ordinal_invariance (f : Int → Int)
    (hf : ∀ a b : Int, a ≤ b → f a ≤ f b) (e v g : Int) :
    f (min3 e v g) = min3 (f e) (f v) (f g) := by
  unfold min3
  by_cases hev : e ≤ v <;> by_cases heg : e ≤ g <;> by_cases hvg : v ≤ g
  · have := hf e v hev; have := hf e g heg; simp only [hev, heg, ↓reduceIte]; repeat' split <;> omega
  · have := hf e v hev; have := hf e g heg; simp only [hev, heg, ↓reduceIte]; repeat' split <;> omega
  · have := hf e v hev; have := hf g e (by omega); have := hf g v (by omega); simp only [hev, heg, ↓reduceIte]; repeat' split <;> omega
  · have := hf e v hev; have := hf g e (by omega); have := hf g v (by omega); simp only [hev, heg, ↓reduceIte]; repeat' split <;> omega
  · have := hf v e (by omega); have := hf v g hvg; simp only [hev, hvg, ↓reduceIte]; repeat' split <;> omega
  · have := hf v e (by omega); have := hf g v (by omega); have := hf g e (by omega); simp only [hev, hvg, ↓reduceIte]; repeat' split <;> omega
  · have := hf v e (by omega); have := hf v g hvg; simp only [hev, hvg, ↓reduceIte]; repeat' split <;> omega
  · have := hf v e (by omega); have := hf g v (by omega); have := hf g e (by omega); simp only [hev, hvg, ↓reduceIte]; repeat' split <;> omega

end Stochology
