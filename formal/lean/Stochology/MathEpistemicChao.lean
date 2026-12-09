import Stochology.Basic
import Stochology.MathEpistemicTypes

namespace Stochology

def chao1LowerBound (f1 f2 : Int) : Except MathError Int := do
  if f1 < 0 || f2 < 0 then .error (.invalidDomain "negative count")
  else if f1 == 0 then .ok 0
  else if f2 > 0 then
    let num0 ← checkedMul128 f1 f1
    let num ← checkedMul128 num0 UNIT
    let den ← checkedMul128 f2 2
    narrow64 (Int.tdiv num den)
  else
    let num0 ← checkedMul128 f1 (f1 - 1)
    let num ← checkedMul128 num0 UNIT
    narrow64 (Int.tdiv num 2)

def chao2TwoListLowerBound (n10 n01 m : Int) : Except MathError Int := do
  if n10 < 0 || n01 < 0 || m < 0 then .error (.invalidDomain "negative count")
  else
    let f1 ← checkedAdd128 n10 n01
    if f1 == 0 then .ok 0
    else if m > 0 then
      let num0 ← checkedMul128 f1 f1
      let num ← checkedMul128 num0 UNIT
      let den ← checkedMul128 m 4
      narrow64 (Int.tdiv num den)
    else
      let num0 ← checkedMul128 f1 (f1 - 1)
      let num ← checkedMul128 num0 UNIT
      narrow64 (Int.tdiv num 4)

def lpUnseenScaled (n10 n01 m : Int) : Except MathError Int :=
  if n10 < 0 || n01 < 0 || m ≤ 0 then .error (.invalidDomain "invalid LP counts")
  else do
    let num0 ← checkedMul128 n10 n01
    let num ← checkedMul128 num0 UNIT
    narrow64 (Int.tdiv num m)

theorem chao1LowerBound_nonneg {f1 f2 r : Int} (h : chao1LowerBound f1 f2 = .ok r) : 0 ≤ r := by
  unfold chao1LowerBound at h
  by_cases hneg : (f1 < 0 || f2 < 0) = true
  · simp [hneg] at h
  · have hnn : 0 ≤ f1 ∧ 0 ≤ f2 := by simp only [Bool.or_eq_true, decide_eq_true_eq] at hneg; omega
    simp only [hneg, Bool.false_eq_true, ↓reduceIte, Bind.bind, Except.bind] at h
    by_cases hf0 : (f1 == 0) = true
    · simp only [hf0, ↓reduceIte, Except.ok.injEq] at h; omega
    · simp only [hf0, Bool.false_eq_true, ↓reduceIte] at h
      have hf1_pos : 1 ≤ f1 := by simp only [beq_iff_eq] at hf0; omega
      by_cases hf2 : f2 > 0
      · simp only [hf2, ↓reduceIte] at h
        cases h0 : checkedMul128 f1 f1 with
        | error _ => simp [h0] at h
        | ok n0 =>
          simp only [h0] at h; have hn0 := checkedMul128_eq h0
          cases h1 : checkedMul128 n0 UNIT with
          | error _ => simp [h1] at h
          | ok num =>
            simp only [h1] at h; have hnum := checkedMul128_eq h1
            cases hd : checkedMul128 f2 2 with
            | error _ => simp [hd] at h
            | ok den =>
              simp only [hd] at h; have hden := checkedMul128_eq hd
              obtain ⟨hr, _⟩ := narrow64_eq h
              have : 0 ≤ num := by rw [hnum, hn0]; exact Int.mul_nonneg (Int.mul_nonneg (by omega) (by omega)) (by decide)
              rw [hr]; exact Int.tdiv_nonneg this (by omega)
      · simp only [hf2, ↓reduceIte] at h
        cases h0 : checkedMul128 f1 (f1 - 1) with
        | error _ => simp [h0] at h
        | ok n0 =>
          simp only [h0] at h; have hn0 := checkedMul128_eq h0
          cases h1 : checkedMul128 n0 UNIT with
          | error _ => simp [h1] at h
          | ok num =>
            simp only [h1] at h; have hnum := checkedMul128_eq h1
            obtain ⟨hr, _⟩ := narrow64_eq h
            have : 0 ≤ num := by rw [hnum, hn0]; exact Int.mul_nonneg (Int.mul_nonneg (by omega) (by omega)) (by decide)
            rw [hr]; exact Int.tdiv_nonneg this (by decide)

theorem am_gm_int (a b : Int) : 4 * (a * b) ≤ (a + b) * (a + b) := by
  have hsq : 0 ≤ (a - b) * (a - b) := by
    rcases Int.le_total 0 (a - b) with h | h
    · exact Int.mul_nonneg h h
    · exact Int.mul_nonneg_of_nonpos_of_nonpos h h
  have hid : (a + b) * (a + b) - 4 * (a * b) = (a - b) * (a - b) := by
    rw [Int.add_mul, Int.mul_add, Int.mul_add, Int.sub_mul, Int.mul_sub, Int.mul_sub,
      Int.mul_comm b a]
    omega
  omega

theorem chao2_ge_lp_unseen {n10 n01 m c2 lp : Int}
    (hn10 : 0 ≤ n10) (hn01 : 0 ≤ n01) (hm : 0 < m)
    (hc : chao2TwoListLowerBound n10 n01 m = .ok c2)
    (hl : lpUnseenScaled n10 n01 m = .ok lp) : lp ≤ c2 := by
  have hdom1 : (n10 < 0 || n01 < 0 || m < 0) = false := by
    simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]; omega
  have hdom2 : (n10 < 0 || n01 < 0 || m ≤ 0) = false := by
    simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]; omega
  unfold chao2TwoListLowerBound at hc
  simp only [hdom1, Bool.false_eq_true, ↓reduceIte, Bind.bind, Except.bind] at hc
  unfold lpUnseenScaled at hl
  simp only [hdom2, Bool.false_eq_true, ↓reduceIte, Bind.bind, Except.bind] at hl
  cases hf1 : checkedAdd128 n10 n01 with
  | error _ => simp [hf1] at hc
  | ok f1 =>
    simp only [hf1] at hc; have hf1_eq := checkedAdd128_eq hf1
    cases h0 : checkedMul128 n10 n01 with
    | error _ => simp [h0] at hl
    | ok lp0 =>
      simp only [h0] at hl; have hlp0 := checkedMul128_eq h0
      cases h1 : checkedMul128 lp0 UNIT with
      | error _ => simp [h1] at hl
      | ok lpNum =>
        simp only [h1] at hl; have hlpNum := checkedMul128_eq h1
        obtain ⟨hlp_eq, _⟩ := narrow64_eq hl
        by_cases hf0 : (f1 == 0) = true
        · simp only [hf0, ↓reduceIte, Except.ok.injEq] at hc
          have hzero : n10 = 0 ∧ n01 = 0 := by simp only [beq_iff_eq] at hf0; omega
          rw [hlp_eq, hlpNum, hlp0, hzero.1, hzero.2]; simp [← hc]
        · simp only [hf0, Bool.false_eq_true, ↓reduceIte, hm, ↓reduceIte] at hc
          cases hn0 : checkedMul128 f1 f1 with
          | error _ => simp [hn0] at hc
          | ok c0 =>
            simp only [hn0] at hc; have hc0 := checkedMul128_eq hn0
            cases hn1 : checkedMul128 c0 UNIT with
            | error _ => simp [hn1] at hc
            | ok cNum =>
              simp only [hn1] at hc; have hcNum := checkedMul128_eq hn1
              cases hd : checkedMul128 m 4 with
              | error _ => simp [hd] at hc
              | ok cDen =>
                simp only [hd] at hc; have hcDen := checkedMul128_eq hd
                obtain ⟨hc_eq, _⟩ := narrow64_eq hc
                have ham := am_gm_int n10 n01
                have hmul := Int.mul_le_mul_of_nonneg_right ham (by decide : 0 ≤ UNIT)
                rw [Int.mul_assoc 4 (n10 * n01) UNIT] at hmul
                have hamu : 4 * (n10 * n01 * UNIT) ≤ f1 * f1 * UNIT := by rw [hf1_eq]; exact hmul
                have hlp_nn : 0 ≤ n10 * n01 * UNIT :=
                  Int.mul_nonneg (Int.mul_nonneg hn10 hn01) (by decide)
                have hc_nn : 0 ≤ f1 * f1 * UNIT := by omega
                rw [hlp_eq, hlpNum, hlp0, hc_eq, hcNum, hc0, hcDen,
                  Int.tdiv_eq_ediv_of_nonneg hlp_nn, Int.tdiv_eq_ediv_of_nonneg hc_nn]
                have hcancel : n10 * n01 * UNIT / m = 4 * (n10 * n01 * UNIT) / (4 * m) :=
                  (Int.mul_ediv_mul_of_pos (n10 * n01 * UNIT) m (by decide : (0 : Int) < 4)).symm
                rw [hcancel, Int.mul_comm m 4]
                exact Int.ediv_le_ediv (by omega : 0 < 4 * m) hamu

end Stochology
