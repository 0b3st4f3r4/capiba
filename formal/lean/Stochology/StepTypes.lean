import Stochology.Basic

namespace Stochology

def extentNotProvided : Int := -1
def i64Min : Int := -9223372036854775808
def i64Max : Int := 9223372036854775807
def inI64 (x : Int) : Bool := i64Min ≤ x && x ≤ i64Max

def checkedSub (a b : Int) : Option Int :=
  let r := a - b; if inI64 r then some r else none

def checkedMul (a b : Int) : Option Int :=
  let r := a * b; if inI64 r then some r else none

def checkedDiv (a b : Int) : Option Int :=
  if b == 0 || (a == i64Min && b == -1) then none
  else let r := Int.tdiv a b; if inI64 r then some r else none

inductive CoreError
  | aggregateForbidden | boundsInverted | capacityNonPositive | reserveNegative
  | scaleOverflow | extentMissing | tapeUnsealed | axisUnguarded
  | probeUnderflow | boundaryUnlicensed | sitePropositionMismatch | abiMismatch
  deriving DecidableEq, Repr

def CoreError.code : CoreError → Int
  | .aggregateForbidden => -1 | .boundsInverted => -2 | .capacityNonPositive => -3
  | .reserveNegative => -4 | .scaleOverflow => -5 | .extentMissing => -6
  | .tapeUnsealed => -7 | .axisUnguarded => -8 | .probeUnderflow => -9
  | .boundaryUnlicensed => -10 | .sitePropositionMismatch => -11 | .abiMismatch => -12

def Site.code : Site → Nat
  | .t1 => 1 | .t2 => 2 | .t3 => 3 | .t4 => 4 | .t5 => 5 | .t6 => 6 | .t7 => 7

inductive Constraint | vitalFloor | governanceFloor deriving DecidableEq, Repr
def Constraint.code : Constraint → Nat | .vitalFloor => 0 | .governanceFloor => 1

inductive HaltCause
  | survivalLatency | governanceChannel | irreversibleProbeRefused
  | survivalAndGovernance | lethalOmissionImpasse
  deriving DecidableEq, Repr

def HaltCause.code : HaltCause → Nat
  | .survivalLatency => 0 | .governanceChannel => 1
  | .irreversibleProbeRefused => 2 | .survivalAndGovernance => 3
  | .lethalOmissionImpasse => 4

inductive ControlTape | attested | unattested deriving DecidableEq, Repr

structure SevenReadings where
  (m1 m2 m3 m4 m5 m6 m7 : Int)
  deriving DecidableEq, Repr

def SevenReadings.all (v : Int) : SevenReadings := ⟨v, v, v, v, v, v, v⟩
def SevenReadings.toList (r : SevenReadings) : List Int :=
  [r.m1, r.m2, r.m3, r.m4, r.m5, r.m6, r.m7]

inductive Instrument
  | sealed (readings : SevenReadings)
  | incomplete (slot : Site)
  deriving DecidableEq, Repr

def Instrument.isSealed : Instrument → Bool
  | .sealed _ => true
  | .incomplete _ => false

structure Guards where instrument : Instrument deriving DecidableEq, Repr
structure Bounds where (l u nEff defect : Int) deriving DecidableEq, Repr
structure Capacity where (c b r : Int) deriving DecidableEq, Repr
structure Thresholds where (acceptThreshold bandWidth : Int) deriving DecidableEq, Repr

structure Params where
  (tts ttrEff : Int)
  (reversible vitalFloorBreached govFloorBreached govCorrupt : Bool)
  lethalOmission : Bool := false
  clocksMissing : Bool := false
  reopenSealed : Bool := false
  thresholds : Thresholds
  deriving DecidableEq, Repr

structure State where
  bounds : Bounds
  capacity : Capacity
  guards : Guards
  params : Params
  deriving DecidableEq, Repr

inductive ActionSet | external | inwardOnly | none deriving DecidableEq, Repr

inductive Regime
  | bufferedAction
  | reversibleFractionalProbe (fraction : Int)
  | inwardAction (breached : Constraint)
  | quarantine (missing : Site)
  | algedonicHalt (cause : HaltCause)
  | noAction
  deriving DecidableEq, Repr

def Regime.tag : Regime → Nat
  | .bufferedAction => 0 | .reversibleFractionalProbe _ => 1
  | .inwardAction _ => 2 | .quarantine _ => 3
  | .algedonicHalt _ => 4 | .noAction => 5

def Regime.permitted : Regime → ActionSet
  | .bufferedAction | .reversibleFractionalProbe _ => .external
  | .inwardAction _ | .quarantine _ | .algedonicHalt _ => .inwardOnly
  | .noAction => .none

def State.sealScalars (b : Bounds) (c : Capacity) (p : Params) : List Int :=
  [b.l, b.u, b.nEff, b.defect, c.c, c.b, c.r, p.tts, p.ttrEff]

def State.marginsInScale : Instrument → Bool
  | .incomplete _ => true
  | .sealed r => r.toList.all (fun m => 0 ≤ m && m ≤ scale)

def State.isSealedState (s : State) : Prop :=
  s.bounds.l ≠ extentNotProvided ∧
  (State.sealScalars s.bounds s.capacity s.params).all inBounds = true ∧
  s.bounds.l ≤ s.bounds.u ∧ 0 < s.capacity.c ∧ 0 ≤ s.capacity.r ∧
  State.marginsInScale s.guards.instrument = true

def State.seal (tape : ControlTape) (b : Bounds) (c : Capacity) (g : Guards) (p : Params) :
    Except CoreError State :=
  if tape != .attested then .error .tapeUnsealed
  else if b.l == extentNotProvided then .error .extentMissing
  else if !(State.sealScalars b c p).all inBounds then .error .scaleOverflow
  else if b.l > b.u then .error .boundsInverted
  else if c.c ≤ 0 then .error .capacityNonPositive
  else if c.r < 0 then .error .reserveNegative
  else if !State.marginsInScale g.instrument then .error .scaleOverflow
  else .ok ⟨b, c, g, p⟩

def probeFraction (b : Bounds) (c : Int) : Except CoreError Int :=
  match checkedSub b.u c with
  | none => .error .scaleOverflow
  | some num =>
    match checkedSub b.u b.l with
    | none => .error .scaleOverflow
    | some den =>
      if den ≤ 0 then .error .boundsInverted
      else if num ≤ 0 then .error .boundaryUnlicensed
      else if num ≥ den then .error .boundaryUnlicensed
      else match checkedMul num scale with
        | none => .error .scaleOverflow
        | some scaled =>
          match checkedDiv scaled den with
          | none => .error .scaleOverflow
          | some q => if q == 0 then .error .probeUnderflow else .ok q

def step (s : State) : Except CoreError Regime :=
  if s.params.clocksMissing || s.params.tts < 0 || s.params.ttrEff < 0 then
    if s.params.govCorrupt then .ok (.algedonicHalt .governanceChannel)
    else .ok (.quarantine .t5)
  else if s.params.tts < s.params.ttrEff then
    if s.params.govCorrupt then .ok (.algedonicHalt .survivalAndGovernance)
    else .ok (.algedonicHalt .survivalLatency)
  else if s.params.govCorrupt then
    .ok (.algedonicHalt .governanceChannel)
  else
    match s.guards.instrument with
    | .incomplete slot => .ok (.quarantine slot)
    | .sealed _ =>
      if s.params.reopenSealed then .ok (.quarantine .t1)
      else if s.params.vitalFloorBreached then .ok (.inwardAction .vitalFloor)
      else if s.params.govFloorBreached then .ok (.inwardAction .governanceFloor)
      else
        match compare s.bounds.l s.capacity.c, compare s.bounds.u s.capacity.c with
        | .gt, _ | .eq, .gt => .ok .bufferedAction
        | .lt, .gt =>
          if s.params.reversible then
            (probeFraction s.bounds s.capacity.c).map .reversibleFractionalProbe
          else if s.params.lethalOmission then .ok (.algedonicHalt .lethalOmissionImpasse)
          else .ok (.algedonicHalt .irreversibleProbeRefused)
        | .lt, .lt | .lt, .eq | .eq, .eq => .ok .noAction
        | .eq, .lt => .error .boundsInverted

end Stochology
