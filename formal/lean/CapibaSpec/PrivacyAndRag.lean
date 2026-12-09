import Stochology.MathParaconsistentCodd

namespace CapibaSpec

/-- Nominal wrapper for source URL preventing argument swap with SHA-256 hex digest. -/
structure SourceUrl where
  val : String
  deriving DecidableEq, Repr

/-- Nominal wrapper for payload SHA-256 digest preventing swap with source URL. -/
structure PayloadSha256 where
  hex : String
  deriving DecidableEq, Repr

/-- Typed SRAG provenance record requiring URL before SHA-256 at compile time. -/
structure SragProvenance where
  sourceUrl : SourceUrl
  payloadSha256 : PayloadSha256
  deriving DecidableEq, Repr

def mkSragProvenance (url : SourceUrl) (sha : PayloadSha256) : SragProvenance :=
  ⟨url, sha⟩

/-- SRAG cell counts gated under coupled `k >= 5` anonymity across cases, deaths, and delays. -/
structure SragCell where
  casos : Nat
  obitos : Nat
  delaySamples : Nat
  deriving DecidableEq, Repr

def emitSragRate? (c : SragCell) : Option (Nat × Nat) :=
  if 5 ≤ c.casos && (c.obitos == 0 || 5 ≤ c.obitos) then some (c.obitos, c.casos) else none

def emitSragDelay? (c : SragCell) : Option Nat :=
  if 5 ≤ c.casos && 5 ≤ c.delaySamples then some c.delaySamples else none

/-- Emitting a fatality rate enforces `casos >= 5` and blocks small non-zero death cells `1..4`. -/
theorem srag_rate_blocks_small_cell {c : SragCell} {p : Nat × Nat}
    (h : emitSragRate? c = some p) :
    5 ≤ c.casos ∧ (c.obitos = 0 ∨ 5 ≤ c.obitos) := by
  unfold emitSragRate? at h
  split at h
  · rename_i hc
    simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq] at hc
    exact hc
  · contradiction

theorem srag_delay_blocks_small_cell {c : SragCell} {d : Nat}
    (h : emitSragDelay? c = some d) :
    5 ≤ c.casos ∧ 5 ≤ c.delaySamples := by
  unfold emitSragDelay? at h
  split at h
  · rename_i hc
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
    exact hc
  · contradiction

/-- InfoDengue alert level is strictly ordinal, forbidding arithmetic mean and cardinal DiD. -/
def infoDengueAlertScale : Stochology.ScaleKind := .ordinal

theorem infoDengueAlert_forbids_did_mean :
    infoDengueAlertScale.permitsArithmeticMean = false := by
  decide

/-- Signal trust tiers entering the RAG vector indexing gate. -/
inductive SignalTrustTier
  | logged
  | flaggedAnomaly
  | retracted
  | corroborated
  | alertReady
  | dispatched
  | responseUnderReview
  | resolvedConfirmed
  | escalated
  deriving DecidableEq, Repr

def SignalTrustTier.isCorroborated : SignalTrustTier → Bool
  | .corroborated | .alertReady | .dispatched | .responseUnderReview
  | .resolvedConfirmed | .escalated => true
  | _ => false

/-- Strict pre-RAG indexation gate blocking uncorroborated, embargoed, and small-cell signals. -/
def canIndexSignal (t : SignalTrustTier) (embargoPending smallCellSuppressed : Bool) : Bool :=
  t.isCorroborated && !embargoPending && !smallCellSuppressed

theorem rag_gate_blocks_unsafe (t : SignalTrustTier) (e s : Bool)
    (h : canIndexSignal t e s = true) :
    t ≠ .logged ∧ t ≠ .retracted ∧ t ≠ .flaggedAnomaly ∧ e = false ∧ s = false := by
  cases t <;> cases e <;> cases s <;> simp_all [canIndexSignal, SignalTrustTier.isCorroborated]

/-- All five RAG vector collections that must honor regional territory expansion. -/
inductive VectorCollection
  | sanitizedSignals
  | pncpContracts
  | responsesAndS3Star
  | publicDocuments
  | legalLoaCorpus
  deriving DecidableEq, Repr

def allVectorCollections : List VectorCollection :=
  [.sanitizedSignals, .pncpContracts, .responsesAndS3Star, .publicDocuments, .legalLoaCorpus]

def scopeForCollection (regionalIds : Option (List String)) (localTid : Option String)
    (_ : VectorCollection) : List String :=
  match regionalIds, localTid with
  | some ids, _ => ids
  | none, some tid => [tid]
  | none, none => []

/-- Regional scope expands uniformly across all five vector collections without silent omission. -/
theorem regional_scope_covers_all_five (ids : List String) (tid : Option String)
    (col : VectorCollection) :
    allVectorCollections.length = 5 ∧ scopeForCollection (some ids) tid col = ids := by
  refine ⟨rfl, ?_⟩
  cases col <;> rfl

/-- Public signal summary fields including PEP attributes vulnerable to re-identification. -/
structure PublicSignalSummary where
  summaryText : Option String
  facilityId : Option Nat
  reporterPepDeclared : Bool
  pepCorroborations : Nat
  deriving DecidableEq, Repr

def redactSignalSummary (smallCellSuppressed embargoed : Bool)
    (s : PublicSignalSummary) : PublicSignalSummary :=
  if smallCellSuppressed || embargoed then
    { summaryText := none
      facilityId := none
      reporterPepDeclared := false
      pepCorroborations := 0 }
  else s

/-- Under small-cell suppression or protective embargo, PEP declaration and counts are cleared alongside text. -/
theorem pep_redaction_clears_fields (smallCellSuppressed embargoed : Bool)
    (s : PublicSignalSummary)
    (hMask : smallCellSuppressed = true ∨ embargoed = true) :
    let out := redactSignalSummary smallCellSuppressed embargoed s
    out.summaryText = none ∧
    out.facilityId = none ∧
    out.reporterPepDeclared = false ∧
    out.pepCorroborations = 0 := by
  rcases hMask with rfl | rfl <;> simp [redactSignalSummary]

/-- Authorship and corroboration authority controlling signal retraction. -/
structure SignalAuth where
  mediatedOrg : Option Nat
  corroboratingOrgs : List Nat
  deriving DecidableEq, Repr

def canOscRetract (sig : SignalAuth) (actorOrg : Nat) : Bool :=
  sig.mediatedOrg == some actorOrg || sig.corroboratingOrgs.contains actorOrg

/-- A third-party OSC that neither mediated nor corroborated the signal cannot retract it. -/
theorem third_party_osc_cannot_retract (sig : SignalAuth) (oid : Nat)
    (h1 : sig.mediatedOrg ≠ some oid) (h2 : oid ∉ sig.corroboratingOrgs) :
    canOscRetract sig oid = false := by
  simp [canOscRetract, h1, h2]

end CapibaSpec
