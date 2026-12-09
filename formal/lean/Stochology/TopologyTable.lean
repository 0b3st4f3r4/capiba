import Stochology.Basic

namespace Stochology

/-- The seven knowledge strata `S1`–`S7` of Part V. -/
inductive Stratum | s1 | s2 | s3 | s4 | s5 | s6 | s7 deriving DecidableEq, Repr

/-- The five mutually exclusive exposure regimes of Appendix A.6 / Table B.1. -/
inductive ExposureRegime
  | transTriadicKeystone
  | governanceAxialExposure
  | vitalAxialExposure
  | epistemicAxialExposure
  | pureEpistemicConcentration
  deriving DecidableEq, Repr

abbrev OrderId := Fin 35

def layer (n : Nat) (h : 1 ≤ n ∧ n ≤ 35 := by decide) : OrderId := ⟨n - 1, by omega⟩

def Site.toNat : Site → Nat
  | .t1 => 1 | .t2 => 2 | .t3 => 3 | .t4 => 4 | .t5 => 5 | .t6 => 6 | .t7 => 7

def Stratum.toNat : Stratum → Nat
  | .s1 => 1 | .s2 => 2 | .s3 => 3 | .s4 => 4 | .s5 => 5 | .s6 => 6 | .s7 => 7

def allAxes : List Axis := [.epi, .vital, .gov]
def allSites : List Site := [.t1, .t2, .t3, .t4, .t5, .t6, .t7]
def allStrata : List Stratum := [.s1, .s2, .s3, .s4, .s5, .s6, .s7]
def allOrders : List OrderId := List.finRange 35
def allRegimes : List ExposureRegime :=
  [ .transTriadicKeystone, .governanceAxialExposure, .vitalAxialExposure,
    .epistemicAxialExposure, .pureEpistemicConcentration ]

def tripleToList (t : Site × Site × Site) : List Site := [t.1, t.2.1, t.2.2]

def countAxisInTriple (a : Axis) (t : Site × Site × Site) : Nat :=
  (tripleToList t).countP (fun s => s.axis == a)

def tripleSig (t : Site × Site × Site) : Nat × Nat × Nat :=
  (countAxisInTriple .epi t, countAxisInTriple .vital t, countAxisInTriple .gov t)

def exposureOf : Nat × Nat × Nat → Option ExposureRegime
  | (1, 1, 1) => some .transTriadicKeystone
  | (3, 0, 0) => some .pureEpistemicConcentration
  | (0, _, _) => some .epistemicAxialExposure
  | (_, 0, _) => some .vitalAxialExposure
  | (_, _, 0) => some .governanceAxialExposure
  | _ => none

structure TableRow where
  order : OrderId
  chapter : Nat
  stratum : Stratum
  primary : Site
  triple : Site × Site × Site
  sig : Nat × Nat × Nat
  regime : ExposureRegime
  deriving DecidableEq, Repr

/-- Recorded stratum-to-anchor-site designations (Appendix B.2, Table B.1). -/
def stratumAnchors : List (Stratum × Site) :=
  [(.s1, .t5), (.s2, .t1), (.s3, .t4), (.s4, .t2), (.s5, .t3), (.s6, .t6), (.s7, .t7)]

/-- Complete 35-row Table B.1 of Appendix B (`L01`–`L35`, Chapters 51–85). -/
def tableB1 : List TableRow :=
  [ ⟨0, 51, .s1, .t5, (.t1, .t5, .t7), (1, 1, 1), .transTriadicKeystone⟩,
    ⟨1, 52, .s1, .t7, (.t4, .t6, .t7), (0, 1, 2), .epistemicAxialExposure⟩,
    ⟨2, 53, .s1, .t6, (.t4, .t5, .t6), (0, 2, 1), .epistemicAxialExposure⟩,
    ⟨3, 54, .s1, .t3, (.t3, .t4, .t5), (1, 2, 0), .governanceAxialExposure⟩,
    ⟨4, 55, .s1, .t4, (.t2, .t4, .t7), (1, 1, 1), .transTriadicKeystone⟩,
    ⟨5, 56, .s2, .t1, (.t1, .t4, .t5), (1, 2, 0), .governanceAxialExposure⟩,
    ⟨6, 57, .s2, .t4, (.t1, .t2, .t4), (2, 1, 0), .governanceAxialExposure⟩,
    ⟨7, 58, .s2, .t3, (.t3, .t4, .t6), (1, 1, 1), .transTriadicKeystone⟩,
    ⟨8, 59, .s2, .t2, (.t1, .t2, .t3), (3, 0, 0), .pureEpistemicConcentration⟩,
    ⟨9, 60, .s2, .t7, (.t2, .t6, .t7), (1, 0, 2), .vitalAxialExposure⟩,
    ⟨10, 61, .s3, .t2, (.t2, .t5, .t6), (1, 1, 1), .transTriadicKeystone⟩,
    ⟨11, 62, .s3, .t5, (.t1, .t5, .t6), (1, 1, 1), .transTriadicKeystone⟩,
    ⟨12, 63, .s3, .t7, (.t2, .t5, .t7), (1, 1, 1), .transTriadicKeystone⟩,
    ⟨13, 64, .s3, .t4, (.t1, .t3, .t4), (2, 1, 0), .governanceAxialExposure⟩,
    ⟨14, 65, .s3, .t1, (.t1, .t3, .t5), (2, 1, 0), .governanceAxialExposure⟩,
    ⟨15, 66, .s4, .t4, (.t2, .t4, .t5), (1, 2, 0), .governanceAxialExposure⟩,
    ⟨16, 67, .s4, .t3, (.t2, .t3, .t5), (2, 1, 0), .governanceAxialExposure⟩,
    ⟨17, 68, .s4, .t2, (.t2, .t3, .t7), (2, 0, 1), .vitalAxialExposure⟩,
    ⟨18, 69, .s4, .t6, (.t2, .t3, .t6), (2, 0, 1), .vitalAxialExposure⟩,
    ⟨19, 70, .s4, .t1, (.t1, .t4, .t6), (1, 1, 1), .transTriadicKeystone⟩,
    ⟨20, 71, .s5, .t7, (.t3, .t6, .t7), (1, 0, 2), .vitalAxialExposure⟩,
    ⟨21, 72, .s5, .t3, (.t2, .t3, .t4), (2, 1, 0), .governanceAxialExposure⟩,
    ⟨22, 73, .s5, .t5, (.t3, .t5, .t7), (1, 1, 1), .transTriadicKeystone⟩,
    ⟨23, 74, .s5, .t1, (.t1, .t3, .t7), (2, 0, 1), .vitalAxialExposure⟩,
    ⟨24, 75, .s5, .t6, (.t1, .t3, .t6), (2, 0, 1), .vitalAxialExposure⟩,
    ⟨25, 76, .s6, .t5, (.t1, .t2, .t5), (2, 1, 0), .governanceAxialExposure⟩,
    ⟨26, 77, .s6, .t2, (.t1, .t2, .t6), (2, 0, 1), .vitalAxialExposure⟩,
    ⟨27, 78, .s6, .t6, (.t2, .t4, .t6), (1, 1, 1), .transTriadicKeystone⟩,
    ⟨28, 79, .s6, .t3, (.t3, .t4, .t7), (1, 1, 1), .transTriadicKeystone⟩,
    ⟨29, 80, .s6, .t1, (.t1, .t6, .t7), (1, 0, 2), .vitalAxialExposure⟩,
    ⟨30, 81, .s7, .t2, (.t1, .t2, .t7), (2, 0, 1), .vitalAxialExposure⟩,
    ⟨31, 82, .s7, .t7, (.t1, .t4, .t7), (1, 1, 1), .transTriadicKeystone⟩,
    ⟨32, 83, .s7, .t5, (.t5, .t6, .t7), (0, 1, 2), .epistemicAxialExposure⟩,
    ⟨33, 84, .s7, .t4, (.t4, .t5, .t7), (0, 2, 1), .epistemicAxialExposure⟩,
    ⟨34, 85, .s7, .t6, (.t3, .t5, .t6), (1, 1, 1), .transTriadicKeystone⟩ ]

end Stochology
