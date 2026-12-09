import Stochology.MathParaconsistentClaim
import Stochology.StepTypes
import Stochology.ConeGraph

namespace CapibaSpec

/-! ## 1. L20 · ParticipatoryL20 (Wave 2 intragroup `n >= 30` & neutral fallback) -/

structure Wave2Session where
  lowEdu : Bool
  plainGuideActive : Bool
  jargonLeaks : Nat
  t1Ok : Bool
  t2Ok : Bool
  t3Ok : Bool
  t4Ok : Bool
  zUnaided : Nat
  zAssisted : Nat
  deriving DecidableEq, Repr

/-- Participatory L20 policy state tracking Wave 2 sessions and regional language flag. -/
structure ParticipatoryL20 where
  sessions : List Wave2Session
  regionalVoice : Bool
  fallbackToNeutral : Bool
  deriving DecidableEq, Repr

def wave2LowEduSessions (xs : List Wave2Session) : List Wave2Session :=
  xs.filter (fun s => s.lowEdu && s.plainGuideActive)

def wave2PlainJargonLeaks (xs : List Wave2Session) : Nat :=
  (xs.filter (·.plainGuideActive)).foldl (fun a s => a + s.jargonLeaks) 0

def wave2LowEduApproved (xs : List Wave2Session) : Bool :=
  let low := wave2LowEduSessions xs
  let n := low.length
  let leaks := wave2PlainJargonLeaks xs
  30 ≤ n && leaks == 0 &&
  (low.countP (·.t1Ok)) * 100 ≥ 80 * n && (low.countP (·.t2Ok)) * 100 ≥ 75 * n &&
  (low.countP (·.t3Ok)) * 100 ≥ 75 * n && (low.countP (·.t4Ok)) * 100 ≥ 75 * n

def resolveSignalTerm {α : Type} (regionalVoice fallbackToNeutral : Bool)
    (ufTerm defaultTerm : α) : α :=
  if regionalVoice && !fallbackToNeutral then ufTerm else defaultTerm

/-- Wave 2 approval cannot pass via Simpson aggregation when `lowEdu && plainGuideActive` has `< 30` sessions. -/
theorem wave2_requires_intragroup_30 (xs : List Wave2Session)
    (h : wave2LowEduApproved xs = true) :
    30 ≤ (wave2LowEduSessions xs).length ∧ wave2PlainJargonLeaks xs = 0 := by
  unfold wave2LowEduApproved at h
  simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
  exact ⟨h.1.1.1.1.1, h.1.1.1.1.2⟩

/-- When `regionalVoice = false` or neutral fallback is forced, UI resolves strictly to `defaultTerm`. -/
theorem neutral_fallback_when_regional_off {α : Type} (rv fb : Bool)
    (ufTerm defaultTerm : α) (h : rv = false ∨ fb = true) :
    resolveSignalTerm rv fb ufTerm defaultTerm = defaultTerm := by
  rcases h with rfl | rfl <;> simp [resolveSignalTerm]

theorem l20_sink_outside_cone_l35 :
    (Stochology.g1Children (Stochology.layer 20)).isEmpty = true ∧
    !(Stochology.cone (Stochology.layer 35)).contains (Stochology.layer 20) = true := by
  decide

/-! ## 2. L21 · EvidentialL21 (`AnswerEnvelope`, FDE grounding, `VEC:S3*`/`SYS:` prefix cap) -/

inductive EvidKind
  | officialRecord | provisionalRecord | communitySignal | contestedBoth | archiveGap | deduction
  deriving DecidableEq, Repr

inductive RefClass
  | dossierOfficial | dossierProvisional | dossierFallback | vecS3 | sigCitizen | sysNote
  deriving DecidableEq, Repr

structure GroundedClaim where
  evid : Option EvidKind
  ref : RefClass
  claim : Stochology.Filter1Claim
  deriving DecidableEq, Repr

def GroundedClaim.admissible (g : GroundedClaim) : Bool :=
  match g.evid with
  | none => false
  | some k =>
    !(g.claim.fde.isGap || g.claim.fde.isGlut) &&
    match g.ref with
    | .dossierOfficial => true
    | .dossierProvisional => k != .officialRecord
    | .vecS3 | .sigCitizen =>
      k == .communitySignal || k == .deduction || k == .contestedBoth || k == .archiveGap
    | .dossierFallback | .sysNote => k == .deduction

/-- Evidential envelope guarding `structured.answer` against ungrounded claims and source upgrading. -/
structure AnswerEnvelope where
  claims : List GroundedClaim
  activeCaveatsPresent : Bool
  answerCoversClaims : Bool
  deriving DecidableEq, Repr

def AnswerEnvelope.valid (e : AnswerEnvelope) : Bool :=
  !e.claims.isEmpty && e.claims.all GroundedClaim.admissible &&
  e.activeCaveatsPresent && e.answerCoversClaims

structure EvidentialL21 where
  envelope : AnswerEnvelope
  verifiedByAuthority : Bool
  hasEd25519 : Bool
  hasEvidenceHash : Bool
  deriving DecidableEq, Repr

/-- `structured.answer` is rejected when claims lack FDE grounding, caveats are absent, or prefixes escalate. -/
theorem ungrounded_answer_rejected (e : AnswerEnvelope)
    (hBad : e.claims = [] ∨
      (∃ c ∈ e.claims, c.evid = none ∨ c.claim.fde.isGap = true ∨ c.claim.fde.isGlut = true) ∨
      e.activeCaveatsPresent = false ∨ e.answerCoversClaims = false) :
    e.valid = false := by
  unfold AnswerEnvelope.valid
  rcases hBad with hEmpty | ⟨c, hcMem, hcBad⟩ | hCav | hCov
  · simp [hEmpty]
  · have hNotAdm : c.admissible = false := by
      rcases hcBad with hNone | hGap | hGlut
      · simp [GroundedClaim.admissible, hNone]
      · cases hEv : c.evid <;> simp [GroundedClaim.admissible, hEv, hGap]
      · cases hEv : c.evid <;> simp [GroundedClaim.admissible, hEv, hGlut]
    have hAllFalse : e.claims.all GroundedClaim.admissible = false :=
      List.all_eq_false.mpr ⟨c, hcMem, by simp [hNotAdm]⟩
    simp [hAllFalse]
  · simp [hCav]
  · simp [hCov]

/-- `VEC:S3*`, `SIG:`, `SYS:`, and `DOSSIER_FALLBACK:` prefixes can never escalate to `officialRecord`. -/
theorem vecS3_and_sys_cannot_pass_as_official (g : GroundedClaim)
    (hRef : g.ref = .vecS3 ∨ g.ref = .sigCitizen ∨ g.ref = .sysNote ∨ g.ref = .dossierFallback)
    (hOff : g.evid = some .officialRecord) :
    g.admissible = false := by
  rcases hRef with h | h | h | h <;> simp [GroundedClaim.admissible, h, hOff]

/-! ## 3. L22 · TextualL22 (`Base_MUNIC` error cells & PII redactor) -/

inductive MunicAnswer | yes | no | inProgress | missing
  deriving DecidableEq, Repr

def isMunicErrorToken (norm : String) : Bool :=
  norm ∈ ["#DIV/0!", "#N/D", "#REF!", "#VALOR!", "#NOME?", "\uFFFD"] ||
  norm.any (· == '\uFFFD') ||
  norm.startsWith "sem resposta" ||
  norm.startsWith "sem declaracao"

def parseMunicSafe (normalize : String → String)
    (classifyKnown : String → Bool → MunicAnswer) (raw : String) (isStruct : Bool) : MunicAnswer :=
  let n := normalize raw
  if isMunicErrorToken n then .missing else classifyKnown n isStruct

/-- `#DIV/0!`, `\u{FFFD}`, and related error cells in `Base_MUNIC` map to `.missing` and never become `.yes`. -/
theorem error_cell_never_yes (normalize : String → String)
    (classifyKnown : String → Bool → MunicAnswer) (raw : String) (isStruct : Bool)
    (hErr : isMunicErrorToken (normalize raw) = true) :
    parseMunicSafe normalize classifyKnown raw isStruct = .missing ∧
    parseMunicSafe normalize classifyKnown raw isStruct ≠ .yes := by
  simp [parseMunicSafe, hErr]

theorem div0_and_replacement_never_yes (classifyKnown : String → Bool → MunicAnswer)
    (isStruct : Bool) :
    parseMunicSafe id classifyKnown "#DIV/0!" isStruct ≠ .yes ∧
    parseMunicSafe id classifyKnown "\uFFFD" isStruct ≠ .yes := by
  refine ⟨?_, ?_⟩
  · exact (error_cell_never_yes id classifyKnown "#DIV/0!" isStruct (by decide)).2
  · exact (error_cell_never_yes id classifyKnown "\uFFFD" isStruct (by decide)).2

private def stripTrailingPunctChars (cs : List Char) : List Char :=
  (cs.reverse.dropWhile (fun c => c == '.' || c == ',' || c == ';' || c == ':')).reverse

private def splitAtAt : List Char → Option (List Char × List Char)
  | [] => none
  | '@' :: rest => if rest.contains '@' then none else some ([], rest)
  | c :: rest => match splitAtAt rest with | some (l, r) => some (c :: l, r) | none => none

def isEmailWithPunctChars (cs : List Char) : Bool :=
  match splitAtAt (stripTrailingPunctChars cs) with
  | some (localPart, domain) =>
    !localPart.isEmpty && !domain.isEmpty && domain.contains '.' && domain.getLast? != some '.'
  | none => false

def isSpacedCpfChars (cs : List Char) : Bool :=
  cs.all (fun c => c.isDigit || c == ' ' || c == '.' || c == '-') &&
  (cs.filter Char.isDigit).length == 11

def redactPiiChars (cs : List Char) : List Char :=
  if isEmailWithPunctChars cs || isSpacedCpfChars cs then
    ['[', 'R', 'E', 'D', 'A', 'C', 'T', 'E', 'D', ']']
  else cs

def redactPiiToken (s : String) : String :=
  if isEmailWithPunctChars s.toList || isSpacedCpfChars s.toList then "[REDACTED_PII]" else s

/-- Textual L22 bundle pairing safe `Base_MUNIC` parsing with trailing-dot email and spaced-CPF PII redaction. -/
structure TextualL22 where
  redactedSample : String
  deriving DecidableEq, Repr

theorem pii_redactor_handles_dot_email_and_spaced_cpf :
    redactPiiChars ['m','a','r','i','a','@','g','o','v','.','b','r','.'] =
      ['[', 'R', 'E', 'D', 'A', 'C', 'T', 'E', 'D', ']'] ∧
    redactPiiChars ['1','2','3',' ','4','5','6',' ','7','8','9',' ','0','0'] =
      ['[', 'R', 'E', 'D', 'A', 'C', 'T', 'E', 'D', ']'] ∧
    redactPiiChars ['2','0','2','6','-','1','2','-','0','9'] = ['2','0','2','6','-','1','2','-','0','9'] ∧
    redactPiiChars ['5','0','0','1','0','-','0','0','0'] = ['5','0','0','1','0','-','0','0','0'] := by
  decide

/-! ## 4. L23 · ProvCoverageL23 (Uncensored `prov_denom` & no `BufferedAction` without signal) -/

/-- Provenance coverage counts including unavailable/pending/truncated dynamic sources. -/
structure ProvCoverageL23 where
  ingested : Nat
  measuredZero : Nat
  inapplicable : Nat
  truncatedAudited : Nat
  omissionsVerified : Nat
  unavailable : Nat
  pending : Nat
  deriving DecidableEq, Repr

def ProvCoverageL23.provDenom (p : ProvCoverageL23) : Nat :=
  p.ingested + p.measuredZero + p.inapplicable + p.omissionsVerified + p.unavailable + p.pending

def ProvCoverageL23.auditedOk (p : ProvCoverageL23) : Nat :=
  (p.ingested + p.measuredZero + p.inapplicable) - p.truncatedAudited

/-- Downed (`unavailable`), `pending`, or truncated sources enter `prov_denom` and strictly prevent 100% coverage. -/
theorem downed_source_counted_in_denom (p : ProvCoverageL23)
    (hTrunc : p.truncatedAudited ≤ p.ingested + p.measuredZero + p.inapplicable)
    (hGap : 0 < p.truncatedAudited ∨ 0 < p.unavailable ∨ 0 < p.pending) :
    p.unavailable ≤ p.provDenom ∧ p.auditedOk < p.provDenom := by
  unfold ProvCoverageL23.provDenom ProvCoverageL23.auditedOk
  omega

structure SignalRegimeInput where
  eligibleSignals : Nat
  criticalDynamicUnavailable : Bool
  blindSpotWarning : Bool
  strongOfficialOutcomes : Bool
  deriving DecidableEq, Repr

def classifyLevel1Regime (s : SignalRegimeInput) : Stochology.Regime :=
  if s.eligibleSignals == 0 || s.criticalDynamicUnavailable || s.blindSpotWarning then
    .quarantine .t3
  else if s.strongOfficialOutcomes then
    .bufferedAction
  else
    .reversibleFractionalProbe 500000

/-- Zero active signals, critical dynamic outage, or blind-spot warning blocks `BufferedAction`. -/
theorem no_buffered_action_without_signal (s : SignalRegimeInput)
    (hNoSig : s.eligibleSignals = 0 ∨ s.criticalDynamicUnavailable = true ∨ s.blindSpotWarning = true) :
    classifyLevel1Regime s ≠ .bufferedAction := by
  rcases hNoSig with h0 | hUn | hBs
  · simp [classifyLevel1Regime, h0]
  · simp [classifyLevel1Regime, hUn]
  · simp [classifyLevel1Regime, hBs]

end CapibaSpec
