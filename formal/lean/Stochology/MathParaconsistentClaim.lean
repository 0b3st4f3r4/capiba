import Stochology.Basic
import Stochology.MathParaconsistentFde
import Stochology.MathParaconsistentCodd

namespace Stochology

/-- LFI primitive consistency marker (`paraconsistent.rs`). -/
inductive LocalConsistency
  | consistent
  | contested
  deriving DecidableEq, Repr

/-- Pre-decisional Filter I record pairing Codd missingness with Belnap--Dunn conflict tracking. -/
structure Filter1Claim where
  value : CoddValue
  fde : FdeState
  consistency : LocalConsistency
  deriving DecidableEq, Repr

namespace Filter1Claim

def canSeal (c : Filter1Claim) : Bool :=
  c.value.isKnown && !c.fde.isGap && !c.fde.isGlut && (c.consistency == .consistent)

def canonicalize (c : Filter1Claim) : Filter1Claim :=
  match c.value with
  | .notAskable => { value := .notAskable, fde := .neither, consistency := .consistent }
  | _ => if c.fde.isGlut then { value := c.value, fde := .both, consistency := .contested } else c

def mergeCanonical (a b : Filter1Claim) : Filter1Claim :=
  match a.value, b.value with
  | .notAskable, _ => { value := .notAskable, fde := .neither, consistency := .consistent }
  | _, .notAskable => { value := .notAskable, fde := .neither, consistency := .consistent }
  | _, _ =>
    let fde0 := a.fde.infoJoin b.fde
    let cons0 := match a.consistency, b.consistency with
      | .consistent, .consistent => LocalConsistency.consistent
      | _, _ => LocalConsistency.contested
    let (value, fde1, cons1) := match a.value, b.value with
      | .inapplicable, .inapplicable => (CoddValue.inapplicable, fde0, cons0)
      | .known x, .known y =>
        if x == y then (.known x, fde0, cons0)
        else (.applicableUnknown, .both, .contested)
      | .applicableUnknown, .applicableUnknown => (.applicableUnknown, fde0, cons0)
      | _, _ => (.applicableUnknown, .both, .contested)
    let cons2 := if fde1.isGlut then LocalConsistency.contested else cons1
    { value := value, fde := fde1, consistency := cons2 }

def mergeClaim (a b : Filter1Claim) : Filter1Claim :=
  if a == b then a else mergeCanonical a.canonicalize b.canonicalize

/-- Canonical Filter I invariant: `notAskable` has `(neither, consistent)` and gluts (`both`) are `contested`. -/
def isCanonical (c : Filter1Claim) : Prop :=
  (c.value = .notAskable → c.fde = .neither ∧ c.consistency = .consistent) ∧
  (c.fde = .both → c.consistency = .contested)

theorem canSeal_iff (c : Filter1Claim) :
    c.canSeal = true ↔
      (∃ v, c.value = .known v) ∧ c.fde ≠ .neither ∧ c.fde ≠ .both ∧ c.consistency = .consistent := by
  rcases c with ⟨v, f, k⟩
  cases v <;> cases f <;> cases k <;> simp [canSeal, CoddValue.isKnown, FdeState.isGap, FdeState.isGlut]

theorem canonicalize_isCanonical (c : Filter1Claim) : c.canonicalize.isCanonical := by
  rcases c with ⟨v, f, k⟩
  cases v <;> cases f <;> cases k <;> simp [canonicalize, isCanonical, FdeState.isGlut]

theorem canonicalize_eq_self {c : Filter1Claim} (hc : c.isCanonical) : c.canonicalize = c := by
  rcases c with ⟨v, f, k⟩
  cases v <;> cases f <;> cases k <;> simp_all [canonicalize, isCanonical, FdeState.isGlut]

theorem mergeCanonical_isCanonical (a b : Filter1Claim) : (mergeCanonical a b).isCanonical := by
  rcases a with ⟨va, fa, ca⟩; rcases b with ⟨vb, fb, cb⟩
  cases va <;> cases vb <;> simp only [mergeCanonical, isCanonical]
  all_goals try exact ⟨fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩
  case known.known x y =>
    by_cases h : x = y
    · subst h; cases fa <;> cases fb <;> cases ca <;> cases cb <;> simp [FdeState.infoJoin, FdeState.isGlut]
    · simp [beq_false_of_ne h, FdeState.isGlut]
  all_goals cases fa <;> cases fb <;> cases ca <;> cases cb <;> simp [FdeState.infoJoin, FdeState.isGlut]

theorem mergeCanonical_idem (c : Filter1Claim) (hc : c.isCanonical) : mergeCanonical c c = c := by
  rcases c with ⟨v, f, k⟩
  cases v <;> cases f <;> cases k <;> simp_all [mergeCanonical, isCanonical, FdeState.infoJoin, FdeState.isGlut]

theorem mergeCanonical_comm (a b : Filter1Claim) : mergeCanonical a b = mergeCanonical b a := by
  rcases a with ⟨va, fa, ca⟩; rcases b with ⟨vb, fb, cb⟩
  cases va <;> cases vb <;> simp only [mergeCanonical]
  case known.known x y =>
    by_cases h : x = y
    · subst h; cases fa <;> cases fb <;> cases ca <;> cases cb <;> rfl
    · simp [beq_false_of_ne h, beq_false_of_ne (Ne.symm h), FdeState.isGlut]
  all_goals cases fa <;> cases fb <;> cases ca <;> cases cb <;> rfl

private theorem mergeCanonical_notAskable_left (a b : Filter1Claim) (h : a.value = .notAskable) :
    mergeCanonical a b = ⟨.notAskable, .neither, .consistent⟩ := by
  rcases a with ⟨va, _, _⟩; simp at h; subst h; simp [mergeCanonical]

private theorem mergeCanonical_notAskable_right (a b : Filter1Claim) (h : b.value = .notAskable) :
    mergeCanonical a b = ⟨.notAskable, .neither, .consistent⟩ := by
  rcases b with ⟨vb, _, _⟩; simp at h; subst h; cases va : a.value <;> simp [mergeCanonical, va]

private theorem mergeCanonical_same_val {va vb : CoddValue} (hne : va ≠ .notAskable) (heq : va = vb)
    (fa fb : FdeState) (ca cb : LocalConsistency) :
    mergeCanonical ⟨va, fa, ca⟩ ⟨vb, fb, cb⟩ =
      ⟨va, fa.infoJoin fb,
        if (fa.infoJoin fb).isGlut then .contested
        else match ca, cb with | .consistent, .consistent => .consistent | _, _ => .contested⟩ := by
  subst heq; cases va with | notAskable => exact absurd rfl hne | _ => simp [mergeCanonical]

private theorem mergeCanonical_diff_val {va vb : CoddValue} (ha : va ≠ .notAskable) (hb : vb ≠ .notAskable)
    (hdiff : va ≠ vb) (fa fb : FdeState) (ca cb : LocalConsistency) :
    mergeCanonical ⟨va, fa, ca⟩ ⟨vb, fb, cb⟩ = ⟨.applicableUnknown, .both, .contested⟩ := by
  cases va <;> cases vb <;> simp_all [mergeCanonical, FdeState.isGlut]

private theorem mergeCanonical_conflict_absorb (c : Filter1Claim) (hc : c.value ≠ .notAskable) :
    mergeCanonical ⟨.applicableUnknown, .both, .contested⟩ c = ⟨.applicableUnknown, .both, .contested⟩ := by
  rcases c with ⟨vc, _, _⟩
  cases vc with
  | notAskable => exact absurd rfl hc
  | applicableUnknown => simp [mergeCanonical, FdeState.infoJoin_both_left, FdeState.isGlut]
  | _ => simp [mergeCanonical, FdeState.isGlut]

theorem mergeCanonical_assoc (a b c : Filter1Claim) :
    mergeCanonical (mergeCanonical a b) c = mergeCanonical a (mergeCanonical b c) := by
  by_cases ha : a.value = .notAskable
  · have h1 := mergeCanonical_notAskable_left a b ha
    rw [h1, mergeCanonical_notAskable_left _ c (by simp), mergeCanonical_notAskable_left a _ ha]
  · by_cases hb : b.value = .notAskable
    · have h1 := mergeCanonical_notAskable_right a b hb
      have h2 := mergeCanonical_notAskable_left b c hb
      rw [h1, h2, mergeCanonical_notAskable_left _ c (by simp),
          mergeCanonical_notAskable_right a _ (by simp)]
    · by_cases hc : c.value = .notAskable
      · have h2 := mergeCanonical_notAskable_right b c hc
        rw [h2, mergeCanonical_notAskable_right _ c hc,
            mergeCanonical_notAskable_right a _ (by simp)]
      · rcases a with ⟨va, fa, ca⟩; rcases b with ⟨vb, fb, cb⟩; rcases c with ⟨vc, fc, cc⟩
        simp only at ha hb hc
        by_cases hab : va = vb <;> by_cases hbc : vb = vc
        · rw [mergeCanonical_same_val ha hab fa fb ca cb, mergeCanonical_same_val hb hbc fb fc cb cc,
              mergeCanonical_same_val ha (hab.trans hbc) (fa.infoJoin fb) fc _ cc,
              mergeCanonical_same_val ha hab fa (fb.infoJoin fc) ca _,
              FdeState.infoJoin_assoc fa fb fc]
          cases fa <;> cases fb <;> cases fc <;> cases ca <;> cases cb <;> cases cc <;> rfl
        · have hac : va ≠ vc := fun h => hbc (hab.symm.trans h)
          rw [mergeCanonical_same_val ha hab fa fb ca cb, mergeCanonical_diff_val ha hc hac,
              mergeCanonical_diff_val hb hc hbc,
              mergeCanonical_comm ⟨va, fa, ca⟩ ⟨.applicableUnknown, .both, .contested⟩,
              mergeCanonical_conflict_absorb ⟨va, fa, ca⟩ ha]
        · rw [mergeCanonical_diff_val ha hb hab, mergeCanonical_conflict_absorb ⟨vc, fc, cc⟩ hc,
              mergeCanonical_same_val hb hbc fb fc cb cc, mergeCanonical_diff_val ha hb hab]
        · rw [mergeCanonical_diff_val ha hb hab, mergeCanonical_conflict_absorb ⟨vc, fc, cc⟩ hc,
              mergeCanonical_diff_val hb hc hbc, mergeCanonical_comm ⟨va, fa, ca⟩ _,
              mergeCanonical_conflict_absorb ⟨va, fa, ca⟩ ha]

private theorem mergeClaim_canL {a b : Filter1Claim} (ha : a.isCanonical) :
    mergeClaim a b = mergeCanonical a b.canonicalize := by
  by_cases h : a = b
  · subst h; simp [mergeClaim, canonicalize_eq_self ha, mergeCanonical_idem a ha]
  · simp [mergeClaim, beq_false_of_ne h, canonicalize_eq_self ha]

private theorem mergeClaim_canR {a b : Filter1Claim} (hb : b.isCanonical) :
    mergeClaim a b = mergeCanonical a.canonicalize b := by
  by_cases h : a = b
  · subst h; simp [mergeClaim, canonicalize_eq_self hb, mergeCanonical_idem a hb]
  · simp [mergeClaim, beq_false_of_ne h, canonicalize_eq_self hb]

theorem mergeClaim_idem (c : Filter1Claim) : mergeClaim c c = c := by simp [mergeClaim]

theorem mergeClaim_comm (a b : Filter1Claim) : mergeClaim a b = mergeClaim b a := by
  by_cases h : a = b
  · subst h; rfl
  · simp [mergeClaim, beq_false_of_ne h, beq_false_of_ne (Ne.symm h), mergeCanonical_comm]

theorem mergeClaim_assoc (a b c : Filter1Claim) :
    mergeClaim (mergeClaim a b) c = mergeClaim a (mergeClaim b c) := by
  by_cases hab : a = b <;> by_cases hbc : b = c
  · subst hab; subst hbc; simp [mergeClaim_idem]
  · subst hab
    have hbc' : mergeClaim a c = mergeCanonical a.canonicalize c.canonicalize := by
      simp [mergeClaim, beq_false_of_ne hbc]
    rw [mergeClaim_idem a, hbc', mergeClaim_canR (mergeCanonical_isCanonical _ _),
        ← mergeCanonical_assoc, mergeCanonical_idem _ (canonicalize_isCanonical a)]
  · subst hbc
    have hab' : mergeClaim a b = mergeCanonical a.canonicalize b.canonicalize := by
      simp [mergeClaim, beq_false_of_ne hab]
    rw [mergeClaim_idem b, hab', mergeClaim_canL (mergeCanonical_isCanonical _ _),
        mergeCanonical_assoc, mergeCanonical_idem _ (canonicalize_isCanonical b)]
  · have hab' : mergeClaim a b = mergeCanonical a.canonicalize b.canonicalize := by
      simp [mergeClaim, beq_false_of_ne hab]
    have hbc' : mergeClaim b c = mergeCanonical b.canonicalize c.canonicalize := by
      simp [mergeClaim, beq_false_of_ne hbc]
    rw [hab', hbc', mergeClaim_canL (mergeCanonical_isCanonical _ _),
        mergeClaim_canR (mergeCanonical_isCanonical _ _), mergeCanonical_assoc]

/-- Non-canonical `(Known(100), Both, Consistent)` now satisfies exact idempotence. -/
def nonCanonicalKnown100 : Filter1Claim :=
  { value := .known 100, fde := .both, consistency := .consistent }

theorem known100_both_consistent_idem :
    ¬ nonCanonicalKnown100.isCanonical ∧
    mergeClaim nonCanonicalKnown100 nonCanonicalKnown100 = nonCanonicalKnown100 :=
  ⟨fun h => by have := h.2 rfl; contradiction, mergeClaim_idem _⟩

theorem mergeClaim_discrepant_known_blocks_seal (x y : Int) (hxy : x ≠ y)
    (fa fb : FdeState) (ca cb : LocalConsistency) :
    let m := mergeClaim ⟨.known x, fa, ca⟩ ⟨.known y, fb, cb⟩
    m = ⟨.applicableUnknown, .both, .contested⟩ ∧ m.canSeal = false := by
  have hne : (⟨.known x, fa, ca⟩ : Filter1Claim) ≠ ⟨.known y, fb, cb⟩ := by
    intro h; injection h with hv; exact hxy (CoddValue.known.inj hv)
  cases fa <;> cases fb <;>
    simp [mergeClaim, beq_false_of_ne hne, canonicalize, mergeCanonical, hxy,
          FdeState.isGlut, canSeal, CoddValue.isKnown]

end Filter1Claim
end Stochology
