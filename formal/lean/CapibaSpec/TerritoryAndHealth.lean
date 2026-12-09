import Stochology.MathParaconsistentCodd
import Stochology.StepTypes

namespace CapibaSpec

/-! ## 1. L12 · TerritorialStratumGuard (Quilombola / Indigena vs SINISA geral) -/

inductive DemographicGroup | municipalGeneral | quilombola | indigena | favela
  deriving DecidableEq, Repr

inductive IndicatorOrigin | municipalSinisaGeneral | censusGroupSpecific
  deriving DecidableEq, Repr

structure GroupPool where
  group : DemographicGroup
  origin : IndicatorOrigin
  (pop events : Nat)
  numPpm : Int
  deriving DecidableEq, Repr

/-- Territorial stratum guard banning general municipal `SINISA` proxies for traditional groups. -/
structure TerritorialStratumGuard where
  targetGroup : DemographicGroup
  minPop : Nat := 5000
  minEvents : Nat := 5
  deriving DecidableEq, Repr

def TerritorialStratumGuard.validInput (g : TerritorialStratumGuard) (p : GroupPool) : Bool :=
  p.group == g.targetGroup && (g.targetGroup == .municipalGeneral || p.origin == .censusGroupSpecific)

def TerritorialStratumGuard.resolvePool (g : TerritorialStratumGuard)
    (mun : GroupPool) (rgi : Option GroupPool) : Option GroupPool :=
  if g.validInput mun && g.minPop ≤ mun.pop && g.minEvents ≤ mun.events then some mun
  else match rgi with
    | some p => if g.validInput p && g.minPop ≤ p.pop && g.minEvents ≤ p.events then some p else none
    | none => none

private theorem validInput_trad (g : TerritorialStratumGuard)
    (hNotGen : g.targetGroup ≠ .municipalGeneral) (p : GroupPool)
    (h : g.validInput p = true) : p.group = g.targetGroup ∧ p.origin = .censusGroupSpecific := by
  simp only [TerritorialStratumGuard.validInput, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at h
  rcases h.2 with hGen | hSpec
  · exact absurd hGen hNotGen
  · exact ⟨h.1, hSpec⟩

/-- Quilombola and Indigenous strata never substitute general municipal SINISA data, even via RGI fallback. -/
theorem traditional_stratum_never_uses_general_sinisa (g : TerritorialStratumGuard)
    (hTrad : g.targetGroup = .quilombola ∨ g.targetGroup = .indigena)
    (mun : GroupPool) (rgi : Option GroupPool) (out : GroupPool)
    (hRes : g.resolvePool mun rgi = some out) :
    out.group = g.targetGroup ∧ out.origin = .censusGroupSpecific ∧
    out.origin ≠ .municipalSinisaGeneral := by
  have hNotGen : g.targetGroup ≠ .municipalGeneral := by rcases hTrad with h | h <;> simp [h]
  unfold TerritorialStratumGuard.resolvePool at hRes
  split at hRes
  · rename_i hc; cases hRes; simp only [Bool.and_eq_true] at hc
    obtain ⟨h1, h2⟩ := validInput_trad g hNotGen _ hc.1.1; exact ⟨h1, h2, by simp [h2]⟩
  · cases rgi with
    | none => contradiction
    | some p =>
      dsimp at hRes; split at hRes <;> try contradiction
      rename_i hc; cases hRes; simp only [Bool.and_eq_true] at hc
      obtain ⟨h1, h2⟩ := validInput_trad g hNotGen _ hc.1.1; exact ⟨h1, h2, by simp [h2]⟩

/-! ## 2. L14 · DseiMultiRel (M:N IBGE7 <-> DSEI without single-holotype UF collapse) -/

/-- Many-to-many territorial relation between `IBGE7` municipalities, UFs, and official `DSEI` districts. -/
structure DseiMultiRel where
  ibgeToDseis : Nat → List String
  ufToDseis : String → List String

inductive DseiResolution
  | exact (dsei : String)
  | multiCandidates (dseis : List String) (status : Stochology.CoddValue)
  | federalFallback (unitId : String) (status : Stochology.CoddValue)
  deriving DecidableEq, Repr

private def resolveDseiList : List String → DseiResolution
  | [d] => .exact d
  | d1 :: d2 :: ds => .multiCandidates (d1 :: d2 :: ds) .applicableUnknown
  | [] => .federalFallback "sesai-br" .applicableUnknown

def DseiMultiRel.resolve (rel : DseiMultiRel) (hint : Option String)
    (mun : Nat) (uf : Option String) : DseiResolution :=
  match hint with
  | some d => .exact d
  | none => match rel.ibgeToDseis mun with
    | [] => match uf with
      | some u => resolveDseiList (rel.ufToDseis u)
      | none => .federalFallback "sesai-br" .applicableUnknown
    | ds => resolveDseiList ds

/-- A multi-DSEI UF never collapses to an arbitrary single DSEI holotype and preserves all candidate DSEIs. -/
theorem multi_dsei_uf_preserves_all (rel : DseiMultiRel) (mun : Nat) (u d1 d2 : String)
    (ds : List String) (hMun : rel.ibgeToDseis mun = []) (hMulti : rel.ufToDseis u = d1 :: d2 :: ds) :
    rel.resolve none mun (some u) = .multiCandidates (d1 :: d2 :: ds) .applicableUnknown ∧
    (∀ d ∈ d1 :: d2 :: ds, match rel.resolve none mun (some u) with
      | .multiCandidates xs .applicableUnknown => d ∈ xs
      | _ => False) := by
  have hEq : rel.resolve none mun (some u) = .multiCandidates (d1 :: d2 :: ds) .applicableUnknown := by
    simp [DseiMultiRel.resolve, resolveDseiList, hMun, hMulti]
  exact ⟨hEq, fun d hd => by rw [hEq]; exact hd⟩

/-! ## 3. L16 · HealthSUS (ESF deduplication and regional `sus_cir` beds for < 20k) -/

inductive EsfTeamType | eSF | eAP | eSB | eMulti | prisional
  deriving DecidableEq, Repr

def EsfTeamType.isPrimary : EsfTeamType → Bool | .eSF | .eAP => true | _ => false

structure EsfTeamRecord where
  (ine seqEquipe : Nat)
  teamType : EsfTeamType
  deriving DecidableEq, Repr

private def dedupSeen (seen : List Nat) : List Nat → List Nat
  | [] => []
  | x :: xs => if seen.contains x then dedupSeen seen xs else x :: dedupSeen (x :: seen) xs

private theorem mem_dedupSeen_not_seen :
    ∀ (seen xs : List Nat) (z : Nat), z ∈ dedupSeen seen xs → z ∉ seen
  | _, [], _, h => by simp [dedupSeen] at h
  | seen, x :: xs, z, h => by
    unfold dedupSeen at h; split at h
    · exact mem_dedupSeen_not_seen seen xs z h
    · rename_i hNot
      rcases List.mem_cons.mp h with hzx | htail
      · subst hzx; intro hs; exact hNot (List.contains_iff_mem.mpr hs)
      · exact fun hs => mem_dedupSeen_not_seen (x :: seen) xs z htail (by simp [hs])

private theorem dedupSeen_nodup : ∀ (seen xs : List Nat), (dedupSeen seen xs).Nodup
  | _, [] => by simp [dedupSeen]
  | seen, x :: xs => by
    unfold dedupSeen; split
    · exact dedupSeen_nodup seen xs
    · rw [List.nodup_cons]
      exact ⟨fun hm => mem_dedupSeen_not_seen (x :: seen) xs x hm (by simp), dedupSeen_nodup (x :: seen) xs⟩

/-- Deduplicate primary family-health teams (`eSF`/`eAP`) by canonical `ine`, preventing `seq_equipe` inflation. -/
def dedupEsfTeams (teams : List EsfTeamRecord) : List Nat :=
  dedupSeen [] ((teams.filter (fun t => t.teamType.isPrimary)).map (·.ine))

theorem esf_dedup_is_nodup (teams : List EsfTeamRecord) : (dedupEsfTeams teams).Nodup :=
  dedupSeen_nodup [] _

/-- Health network capacity model pairing local basic care, regional `sus_cir` beds, and ambulatory care. -/
structure HealthSUS where
  (esfNorm localBedsNorm cirBedsNorm ambNorm : Int)
  localPop : Nat
  deriving DecidableEq, Repr

def HealthSUS.effectiveBeds (h : HealthSUS) : Int :=
  if h.localPop < 20000 then h.cirBedsNorm else h.localBedsNorm
def HealthSUS.vitalCapacityPpm (h : HealthSUS) : Int :=
  min h.esfNorm (min h.effectiveBeds h.ambNorm)

/-- Municipalities `< 20k` inhabitants accept regionalized `sus_cir` hospital beds even when local beds are zero. -/
theorem small_muni_cir_beds_valid (h : HealthSUS)
    (hSmall : h.localPop < 20000) (hEsf : 0 < h.esfNorm)
    (hCir : 0 < h.cirBedsNorm) (hAmb : 0 < h.ambNorm) :
    h.effectiveBeds = h.cirBedsNorm ∧ 0 < h.vitalCapacityPpm := by
  have hEff : h.effectiveBeds = h.cirBedsNorm := by simp [HealthSUS.effectiveBeds, hSmall]
  refine ⟨hEff, ?_⟩
  unfold HealthSUS.vitalCapacityPpm; rw [hEff]; omega

/-! ## 4. L18 · SanctionVetoGate (CGU/MTE/SNISB veto and cache TTL invalidation) -/

structure CacheTtlState where
  (online etagVerified : Bool)
  (ageSecs ttlSecs : Nat)
  deriving DecidableEq, Repr

def CacheTtlState.isFresh (c : CacheTtlState) : Bool :=
  !c.online || (c.ageSecs ≤ c.ttlSecs && c.etagVerified)

/-- Non-decorative sanction veto gate across CGU/TCU, MTE Lista Suja, and SNISB critical dams. -/
structure SanctionVetoGate where
  (cguActive snisbCriAlto snisbDpaAlto snisbHasPae prevCguSanctioned : Bool)
  mteDirtyCount : Nat
  deriving DecidableEq, Repr

def SanctionVetoGate.snisbCriticalNoPae (s : SanctionVetoGate) : Bool :=
  s.snisbCriAlto && s.snisbDpaAlto && !s.snisbHasPae
def SanctionVetoGate.hasActiveVeto (s : SanctionVetoGate) : Bool :=
  s.cguActive || decide (0 < s.mteDirtyCount) || s.snisbCriticalNoPae
def SanctionVetoGate.releaseSealOk (s : SanctionVetoGate) (c : CacheTtlState) : Bool :=
  c.isFresh && !s.hasActiveVeto
def SanctionVetoGate.nextCguSanctioned (s : SanctionVetoGate) (c : CacheTtlState) : Bool :=
  if c.isFresh then s.cguActive else s.prevCguSanctioned || s.cguActive

/-- Active CGU/MTE/SNISB sanctions or expired online cache TTL invalidate compliance seal release. -/
theorem sanction_veto_blocks_release (s : SanctionVetoGate) (c : CacheTtlState)
    (hBlock : s.cguActive = true ∨ 0 < s.mteDirtyCount ∨
      (s.snisbCriAlto = true ∧ s.snisbDpaAlto = true ∧ s.snisbHasPae = false) ∨
      (c.online = true ∧ c.ttlSecs < c.ageSecs)) :
    s.releaseSealOk c = false ∧
    (c.online = true → c.ttlSecs < c.ageSecs → s.prevCguSanctioned = true →
      s.nextCguSanctioned c = true) := by
  refine ⟨?_, ?_⟩
  · unfold SanctionVetoGate.releaseSealOk SanctionVetoGate.hasActiveVeto
      SanctionVetoGate.snisbCriticalNoPae CacheTtlState.isFresh
    rcases hBlock with hCgu | hMte | ⟨hCri, hDpa, hPae⟩ | ⟨hOn, hExp⟩
    · simp [hCgu]
    · simp [hMte]
    · simp [hCri, hDpa, hPae]
    · have hNotLe : ¬(c.ageSecs ≤ c.ttlSecs) := by omega
      simp [hOn, hNotLe]
  · intro hOn hExp hPrev
    have hFreshFalse : c.isFresh = false := by
      have hNotLe : ¬(c.ageSecs ≤ c.ttlSecs) := by omega
      simp [CacheTtlState.isFresh, hOn, hNotLe]
    simp [SanctionVetoGate.nextCguSanctioned, hFreshFalse, hPrev]

/-! ## 5. L02 · S2Outbox (Durable per-(seq, peer_node_id) cursor without urgent skip) -/

inductive OutboxState | pending | deferred (retries nextEpoch : Nat) | acked | shed
  deriving DecidableEq, Repr

def OutboxState.isTerminal : OutboxState → Bool | .acked | .shed => true | _ => false

structure OutboxEntry where
  (seq peerNodeId : Nat)
  urgent : Bool
  state : OutboxState
  deriving DecidableEq, Repr

/-- Durable S2/DTN outbox keyed by `(seq, peerNodeId)` preventing cursor advance past deferred urgent items. -/
structure S2Outbox where
  entries : List OutboxEntry
  cursorByPeer : Nat → Nat

def S2Outbox.safeCursorForPeer (o : S2Outbox) (peer c : Nat) : Prop :=
  ∀ e ∈ o.entries, e.peerNodeId = peer → e.urgent = true → e.seq ≤ c → e.state.isTerminal = true

def S2Outbox.canAdvanceCursor (o : S2Outbox) (peer proposed : Nat) : Bool :=
  o.cursorByPeer peer ≤ proposed &&
  !o.entries.any (fun e => e.peerNodeId == peer && e.urgent && !e.state.isTerminal && e.seq ≤ proposed)

def S2Outbox.advanceCursor (o : S2Outbox) (peer proposed : Nat) : S2Outbox :=
  if o.canAdvanceCursor peer proposed then
    { o with cursorByPeer := fun p => if p == peer then proposed else o.cursorByPeer p }
  else o

/-- A durable S2 cursor never skips a deferred/non-terminal urgent entry for `(seq, peer_node_id)`. -/
theorem s2_urgent_cursor_never_skips_deferred (o : S2Outbox) (peer proposed : Nat)
    (hSafe : o.safeCursorForPeer peer (o.cursorByPeer peer))
    (e : OutboxEntry) (he : e ∈ o.entries) (hPeer : e.peerNodeId = peer)
    (hUrg : e.urgent = true) (hNonTerm : e.state.isTerminal = false) :
    let o' := o.advanceCursor peer proposed
    o'.safeCursorForPeer peer (o'.cursorByPeer peer) ∧ o'.cursorByPeer peer < e.seq ∧
    (e.seq ≤ proposed → o'.cursorByPeer peer = o.cursorByPeer peer) := by
  have hCurLt : o.cursorByPeer peer < e.seq := by
    rcases Nat.lt_or_ge (o.cursorByPeer peer) e.seq with hLt | hGe
    · exact hLt
    · have hTerm := hSafe e he hPeer hUrg hGe; rw [hNonTerm] at hTerm; contradiction
  by_cases hAdv : o.canAdvanceCursor peer proposed = true
  · have hPropGt : proposed < e.seq := by
      simp only [S2Outbox.canAdvanceCursor, Bool.and_eq_true, Bool.not_eq_true',
        List.any_eq_false, decide_eq_true_eq, beq_iff_eq] at hAdv
      rcases Nat.lt_or_ge proposed e.seq with hLt | hGe
      · exact hLt
      · have hEntry := hAdv.2 e he; simp [hPeer, hUrg, hNonTerm, hGe] at hEntry
    have hSafe' : o.safeCursorForPeer peer proposed := by
      simp only [S2Outbox.canAdvanceCursor, Bool.and_eq_true, Bool.not_eq_true',
        List.any_eq_false, decide_eq_true_eq, beq_iff_eq] at hAdv
      intro x hx hxP hxU hxLe
      cases hTerm : x.state.isTerminal
      · exfalso; have hxNo := hAdv.2 x hx; simp [hxP, hxU, hTerm, hxLe] at hxNo
      · rfl
    have hNotLe : ¬(e.seq ≤ proposed) := Nat.not_le_of_gt hPropGt
    simp only [S2Outbox.advanceCursor, hAdv, ↓reduceIte, beq_self_eq_true]
    exact ⟨hSafe', hPropGt, fun h => absurd h hNotLe⟩
  · have hAdvFalse : o.canAdvanceCursor peer proposed = false := Bool.eq_false_iff.mpr hAdv
    simp [S2Outbox.advanceCursor, hAdvFalse, hSafe, hCurLt]

end CapibaSpec
