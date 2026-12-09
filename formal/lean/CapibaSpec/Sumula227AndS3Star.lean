import Stochology.StepTypes

namespace CapibaSpec

/-- Signal trust lifecycle for Súmula 227 STJ suppression and dossier gating. -/
inductive TrustTier
  | logged
  | flaggedAnomaly
  | mediated
  | corroborated
  | alertReady
  | retracted
  deriving DecidableEq, Repr

/-- Signal record carrying actor, subject target, quorum, and promotion status. -/
structure SignalRec where
  actor : Nat
  target : Nat
  signalId : Nat
  tier : TrustTier
  dualQuorumMet : Bool
  prePromotion : Bool
  deriving DecidableEq, Repr

/-- Subject-scoped nullifier keyed by `(actor, target)` rather than `signalId`. -/
def contractSubjectNullifier (s : SignalRec) : Nat × Nat :=
  (s.actor, s.target)

/-- Súmula 227 suppression predicate: pre-promotion or pre-quorum non-retracted signals stay masked. -/
def isSuppressedPreQuorum (s : SignalRec) : Bool :=
  s.tier != .retracted && (s.prePromotion || !s.dualQuorumMet)

/-- Dossier exposure gate: summary text is never exposed while redacted or pre-quorum suppressed. -/
def dossierExposesSummary (s : SignalRec) (redacted : Bool) : Bool :=
  !redacted && !isSuppressedPreQuorum s

/-- Any pre-quorum suppressed signal never exposes a raw summary in a dossier. -/
theorem dossier_respects_sumula227 (s : SignalRec) (red : Bool)
    (hSup : isSuppressedPreQuorum s = true) :
    dossierExposesSummary s red = false := by
  simp [dossierExposesSummary, hSup]

/-- Contractor reputation view parity for `/api/reputation/contractor` and rankings. -/
structure ContractorSignalView where
  isContractOrConcession : Bool
  quorumMet : Bool
  hasVerifiedS3Star : Bool
  exposesSummaryOrProtocol : Bool
  exposesSeverityOrTier : Bool
  deriving DecidableEq, Repr

def sumula227Suppressed (v : ContractorSignalView) : Bool :=
  v.isContractOrConcession && !v.quorumMet && !v.hasVerifiedS3Star

def sumula227Compliant (v : ContractorSignalView) : Bool :=
  !(sumula227Suppressed v && (v.exposesSummaryOrProtocol || v.exposesSeverityOrTier))

theorem sumula227_contractor_route_closed (v : ContractorSignalView)
    (hc : sumula227Compliant v = true) (hs : sumula227Suppressed v = true) :
    v.exposesSummaryOrProtocol = false ∧ v.exposesSeverityOrTier = false := by
  cases he : v.exposesSummaryOrProtocol <;> cases hs2 : v.exposesSeverityOrTier <;>
    simp_all [sumula227Compliant]

private theorem eraseDups_constant_le_one {α : Type} [BEq α] [LawfulBEq α]
    (a : α) : ∀ (xs : List α), (∀ x ∈ xs, x = a) → (xs.eraseDups).length ≤ 1
  | [], _ => by simp
  | y :: ys, hy => by
    have hya : y = a := hy y (by simp)
    have hrest : ys.filter (fun b => !(b == y)) = [] := by
      rw [List.filter_eq_nil_iff]
      intro z hz
      have hza : z = a := hy z (by simp [hz])
      subst hya hza
      simp
    simp [List.eraseDups_cons, hrest]

/-- A single `(actor, target)` pair cannot contribute more than 1 distinct nullifier (hence < 5). -/
theorem single_actor_cannot_reach_k5 (actor target : Nat) (sigs : List SignalRec)
    (hSame : ∀ s ∈ sigs, s.actor = actor ∧ s.target = target) :
    ((sigs.map contractSubjectNullifier).eraseDups).length ≤ 1 ∧
    ((sigs.map contractSubjectNullifier).eraseDups).length < 5 := by
  have hConst : ∀ p ∈ sigs.map contractSubjectNullifier, p = (actor, target) := by
    intro p hp
    rcases List.mem_map.mp hp with ⟨s, hs, rfl⟩
    obtain ⟨ha, ht⟩ := hSame s hs
    simp [contractSubjectNullifier, ha, ht]
  have h1 := eraseDups_constant_le_one (actor, target) (sigs.map contractSubjectNullifier) hConst
  exact ⟨h1, by omega⟩

/-- Protective embargo finite-state machine with mandatory 168h auto-escalation. -/
def embargoWindowHours : Nat := 168
def embargoWindowSecs : Nat := embargoWindowHours * 3600

inductive EmbargoState
  | active
  | embargoed (untilTs : Nat)
  | autoEscalated168h
  | cleared
  deriving DecidableEq, Repr

def sweepEmbargo (now : Nat) : EmbargoState → EmbargoState
  | .embargoed u => if now ≥ u then .autoEscalated168h else .embargoed u
  | st => st

/-- An expired embargo transitions deterministically to `autoEscalated168h`, preventing perpetual silence. -/
theorem stepEmbargo_no_perpetual_silence (now u : Nat) (hExp : now ≥ u) :
    sweepEmbargo now (.embargoed u) = .autoEscalated168h := by
  simp [sweepEmbargo, hExp]

theorem stepEmbargo_168h_window (startTs now : Nat) (hExp : startTs + embargoWindowSecs ≤ now) :
    sweepEmbargo now (.embargoed (startTs + embargoWindowSecs)) = .autoEscalated168h :=
  stepEmbargo_no_perpetual_silence now (startTs + embargoWindowSecs) hExp

/-- Signal transition tiers for vital preemption across `logged` and `embargoed168h`. -/
inductive SignalTier
  | logged
  | mediatedInst
  | corroborated
  | dispatched
  | embargoed168h
  deriving DecidableEq, Repr

def stepSafetyTransition (tier : SignalTier) (tts ttr : Int) (protective : Bool) : Stochology.Regime :=
  if tts < 0 || ttr < 0 then .quarantine .t5
  else if tts < ttr then .algedonicHalt .survivalLatency
  else if protective then .inwardAction .vitalFloor
  else match tier with
    | .logged => .noAction
    | _ => .bufferedAction

/-- When survival latency `tts < ttr` holds on valid clocks, `algedonicHalt` preempts `logged` and `embargoed168h`. -/
theorem vital_halt_preempts_logged_and_embargo (tier : SignalTier) (tts ttr : Int)
    (protective : Bool) (hClk : 0 ≤ tts ∧ 0 ≤ ttr) (hLat : tts < ttr) :
    stepSafetyTransition tier tts ttr protective = .algedonicHalt .survivalLatency := by
  have h1 : decide (tts < 0) = false := decide_eq_false (by omega)
  have h2 : decide (ttr < 0) = false := decide_eq_false (by omega)
  simp [stepSafetyTransition, h1, h2, hLat]

/-- Silent high-value `S3*` queue eligibility record. -/
structure S3StarContract where
  corroboratedSignals : Nat
  uncorroboratedLogged : Nat
  fieldAuditsCount : Nat
  s3starReopened : Bool
  capitalDivergenceAlert : Bool
  totalValueCents : Nat
  thresholdCents : Nat
  deriving DecidableEq, Repr

def s3StarEligible (c : S3StarContract) : Bool :=
  !c.capitalDivergenceAlert && c.corroboratedSignals == 0 &&
  (c.fieldAuditsCount == 0 || c.s3starReopened) && c.totalValueCents ≥ c.thresholdCents

/-- Adding uncorroborated `logged` signals never expels an eligible contract from the `S3*` queue. -/
theorem single_logged_never_expels_s3star (c : S3StarContract)
    (h : s3StarEligible c = true) (k : Nat) :
    s3StarEligible { c with uncorroboratedLogged := c.uncorroboratedLogged + k } = true := by
  simpa [s3StarEligible] using h

/-- Noise-free count for `S3*` queue triage excludes `flaggedAnomaly` and `retracted`. -/
def s3StarNoiseFreeCount (tiers : List TrustTier) : Nat :=
  tiers.countP (fun t => t != .flaggedAnomaly && t != .retracted)

end CapibaSpec
