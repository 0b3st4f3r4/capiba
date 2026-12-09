namespace CapibaSpec

/-- Account lifecycle states under LGPD Art. 18 (consent revocation, portability, erasure). -/
inductive AccountLifecycle
  | active
  | consentRevoked
  | erased
  deriving DecidableEq, Repr

/-- Mandatory LGPD Art. 18 API surface (`DELETE /api/auth/me`, `GET /api/auth/export`, TTL purge). -/
structure LgpdRetention where
  deleteAuthMeSupported : Bool
  exportAuthSupported : Bool
  ttlPurgeEnabled : Bool
  deriving DecidableEq, Repr

/-- Identity & challenge record subject to LGPD Art. 18 erasure, export, and TTL expiry. -/
structure LgpdIdentityRecord where
  lifecycle : AccountLifecycle
  hasPlainEmailChallenge : Bool
  hasPendingGovbrSignup : Bool
  hasExportablePersonalData : Bool
  challengeExpiresAt : Nat
  ttlGrace : Nat
  deriving DecidableEq, Repr

def deleteAuthMe (r : LgpdIdentityRecord) : LgpdIdentityRecord :=
  { r with
    lifecycle := .erased
    hasPlainEmailChallenge := false
    hasPendingGovbrSignup := false
    hasExportablePersonalData := false }

def exportAuthProfile (cap : LgpdRetention) (r : LgpdIdentityRecord) : Option Bool :=
  if cap.exportAuthSupported && r.lifecycle != .erased then
    some r.hasExportablePersonalData
  else
    none

def purgeExpiredTtl (now : Nat) (r : LgpdIdentityRecord) : LgpdIdentityRecord :=
  if now > r.challengeExpiresAt + r.ttlGrace then
    { r with hasPlainEmailChallenge := false, hasPendingGovbrSignup := false }
  else
    r

def lgpdArt18Compliant (cap : LgpdRetention) (now : Nat) (r : LgpdIdentityRecord) : Bool :=
  cap.deleteAuthMeSupported &&
  cap.exportAuthSupported &&
  cap.ttlPurgeEnabled &&
  match r.lifecycle with
  | .erased =>
    !r.hasPlainEmailChallenge && !r.hasPendingGovbrSignup && !r.hasExportablePersonalData
  | .consentRevoked | .active =>
    (!r.hasPlainEmailChallenge && !r.hasPendingGovbrSignup) ||
    now ≤ r.challengeExpiresAt + r.ttlGrace

theorem lgpd_art18_requires_delete_and_export (cap : LgpdRetention) (now : Nat)
    (r : LgpdIdentityRecord) (h : lgpdArt18Compliant cap now r = true) :
    cap.deleteAuthMeSupported = true ∧
    cap.exportAuthSupported = true ∧
    cap.ttlPurgeEnabled = true := by
  unfold lgpdArt18Compliant at h
  simp only [Bool.and_eq_true] at h
  exact ⟨h.1.1.1, h.1.1.2, h.1.2⟩

theorem lgpd_delete_me_erases_pii (r : LgpdIdentityRecord) :
    let r' := deleteAuthMe r
    r'.lifecycle = .erased ∧
    r'.hasPlainEmailChallenge = false ∧
    r'.hasPendingGovbrSignup = false ∧
    r'.hasExportablePersonalData = false := by
  simp [deleteAuthMe]

theorem lgpd_art18_erasure_and_ttl_sound (cap : LgpdRetention) (now : Nat)
    (r : LgpdIdentityRecord) (hComp : lgpdArt18Compliant cap now r = true)
    (hCond : r.lifecycle = .erased ∨ now > r.challengeExpiresAt + r.ttlGrace) :
    r.hasPlainEmailChallenge = false ∧ r.hasPendingGovbrSignup = false := by
  unfold lgpdArt18Compliant at hComp
  simp only [Bool.and_eq_true] at hComp
  have hRec := hComp.2
  cases hLife : r.lifecycle with
  | erased =>
    simp only [hLife, Bool.and_eq_true, Bool.not_eq_true'] at hRec
    exact ⟨hRec.1.1, hRec.1.2⟩
  | consentRevoked =>
    rw [hLife] at hRec hCond
    rcases hCond with hAbs | hExp
    · contradiction
    · simp only [Bool.or_eq_true, Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hRec
      rcases hRec with hCleared | hLe
      · exact hCleared
      · omega
  | active =>
    rw [hLife] at hRec hCond
    rcases hCond with hAbs | hExp
    · contradiction
    · simp only [Bool.or_eq_true, Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hRec
      rcases hRec with hCleared | hLe
      · exact hCleared
      · omega

theorem lgpd_ttl_purge_enforces_expiry (now : Nat) (r : LgpdIdentityRecord)
    (hExp : now > r.challengeExpiresAt + r.ttlGrace) :
    (purgeExpiredTtl now r).hasPlainEmailChallenge = false ∧
    (purgeExpiredTtl now r).hasPendingGovbrSignup = false := by
  simp [purgeExpiredTtl, hExp]

/-- All 27 Brazilian federative units (26 states + Distrito Federal). -/
inductive Uf
  | ac | al | am | ap | ba | ce | df | es | go
  | ma | mg | ms | mt | pa | pb | pe | pi | pr
  | rj | rn | ro | rr | rs | sc | se | sp | to
  deriving DecidableEq, Repr

def allUfs : List Uf :=
  [.ac, .al, .am, .ap, .ba, .ce, .df, .es, .go,
   .ma, .mg, .ms, .mt, .pa, .pb, .pe, .pi, .pr,
   .rj, .rn, .ro, .rr, .rs, .sc, .se, .sp, .to]

def Uf.sigla : Uf → String
  | .ac => "AC" | .al => "AL" | .am => "AM" | .ap => "AP" | .ba => "BA"
  | .ce => "CE" | .df => "DF" | .es => "ES" | .go => "GO" | .ma => "MA"
  | .mg => "MG" | .ms => "MS" | .mt => "MT" | .pa => "PA" | .pb => "PB"
  | .pe => "PE" | .pi => "PI" | .pr => "PR" | .rj => "RJ" | .rn => "RN"
  | .ro => "RO" | .rr => "RR" | .rs => "RS" | .sc => "SC" | .se => "SE"
  | .sp => "SP" | .to => "TO"

inductive AuditSphere
  | federal
  | state
  | municipal
  deriving DecidableEq, Repr

inductive AuditCourt
  | tcu
  | tcdf
  | tcmSp
  | tcmRj
  | tcmBa
  | tcmGo
  | tcmPa
  | tce (uf : Uf)
  deriving DecidableEq, Repr

def AuditCourt.code : AuditCourt → String
  | .tcu => "TCU"
  | .tcdf => "TCDF"
  | .tcmSp => "TCM-SP"
  | .tcmRj => "TCM-RJ"
  | .tcmBa => "TCM-BA"
  | .tcmGo => "TCM-GO"
  | .tcmPa => "TCM-PA"
  | .tce uf => "TCE-" ++ uf.sigla

/-- Total constitutional mapping covering all 27 UFs, `TCDF`, and the 5 municipal courts (`TCM-SP/RJ/BA/GO/PA`). -/
def AuditCourtMap (uf : Uf) (ibge7 : String) : AuditSphere → AuditCourt
  | .federal => .tcu
  | .state =>
    match uf with
    | .df => .tcdf
    | _ => .tce uf
  | .municipal =>
    match uf with
    | .df => .tcdf
    | .ba => .tcmBa
    | .go => .tcmGo
    | .pa => .tcmPa
    | .sp => if ibge7 == "3550308" then .tcmSp else .tce .sp
    | .rj => if ibge7 == "3304557" then .tcmRj else .tce .rj
    | _ => .tce uf

def isAuditCourtAllowed (uf : Uf) (ibge7 : String) (sphere : AuditSphere)
    (court : AuditCourt) : Bool :=
  AuditCourtMap uf ibge7 sphere == court

theorem audit_court_map_covers_27_ufs :
    allUfs.length = 27 ∧ allUfs.Nodup ∧ (∀ u : Uf, u ∈ allUfs) := by
  refine ⟨by decide, by decide, ?_⟩
  intro u
  cases u <;> decide

theorem df_routes_exclusively_tcdf (ibge7 : String) (sphere : AuditSphere)
    (hNonFed : sphere ≠ .federal) :
    AuditCourtMap .df ibge7 sphere = .tcdf ∧
    (AuditCourtMap .df ibge7 sphere).code = "TCDF" := by
  cases sphere
  · contradiction
  · simp [AuditCourtMap, AuditCourt.code]
  · simp [AuditCourtMap, AuditCourt.code]

theorem audit_court_never_emits_tce_df (uf : Uf) (ibge7 : String) (sphere : AuditSphere) :
    AuditCourtMap uf ibge7 sphere ≠ .tce .df ∧
    (AuditCourtMap uf ibge7 sphere).code ≠ "TCE-DF" := by
  have hNotTceDf : AuditCourtMap uf ibge7 sphere ≠ .tce .df := by
    cases sphere <;> cases uf <;> simp [AuditCourtMap] <;> split <;> simp
  refine ⟨hNotTceDf, ?_⟩
  cases hC : AuditCourtMap uf ibge7 sphere with
  | tcu | tcdf | tcmSp | tcmRj | tcmBa | tcmGo | tcmPa => decide
  | tce u =>
    have hu : u ≠ .df := fun h => hNotTceDf (by rw [hC, h])
    cases u
    all_goals first | contradiction | decide

theorem five_tcms_total_and_consistent :
    (AuditCourtMap .sp "3550308" .municipal).code = "TCM-SP" ∧
    (AuditCourtMap .rj "3304557" .municipal).code = "TCM-RJ" ∧
    (AuditCourtMap .ba "2927408" .municipal).code = "TCM-BA" ∧
    (AuditCourtMap .go "5208707" .municipal).code = "TCM-GO" ∧
    (AuditCourtMap .pa "1501402" .municipal).code = "TCM-PA" ∧
    (∀ ibge, ibge ≠ "3550308" → AuditCourtMap .sp ibge .municipal = .tce .sp) ∧
    (∀ ibge, ibge ≠ "3304557" → AuditCourtMap .rj ibge .municipal = .tce .rj) := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro ibge hNe
    simp [AuditCourtMap, hNe]
  · intro ibge hNe
    simp [AuditCourtMap, hNe]

theorem audit_court_deterministic_uniqueness (uf : Uf) (ibge7 : String)
    (sphere : AuditSphere) (c1 c2 : AuditCourt)
    (h1 : isAuditCourtAllowed uf ibge7 sphere c1 = true)
    (h2 : isAuditCourtAllowed uf ibge7 sphere c2 = true) :
    c1 = c2 := by
  simp only [isAuditCourtAllowed, beq_iff_eq] at h1 h2
  rw [← h1, ← h2]

/-- Anti-conflict oversight routing excluding amendment authors and interested parties. -/
structure RoutingCandidate where
  actorId : Nat
  isAmendmentAuthor : Bool
  isInterestedParty : Bool
  score : Nat
  deriving DecidableEq, Repr

structure RoutingAntiConflict where
  candidates : List RoutingCandidate
  amendmentAuthors : List Nat
  interestedParties : List Nat
  deriving DecidableEq, Repr

def isConflictedForOversight (r : RoutingAntiConflict) (c : RoutingCandidate) : Bool :=
  c.isAmendmentAuthor ||
  c.isInterestedParty ||
  r.amendmentAuthors.contains c.actorId ||
  r.interestedParties.contains c.actorId

def routeOversightTargets (r : RoutingAntiConflict) : List RoutingCandidate :=
  r.candidates.filter (fun c => !isConflictedForOversight r c)

def routedOversightActorIds (r : RoutingAntiConflict) : List Nat :=
  (routeOversightTargets r).map (·.actorId)

theorem amendment_author_excluded_from_routing (r : RoutingAntiConflict)
    (c : RoutingCandidate) (hc : c ∈ routeOversightTargets r) :
    c.isAmendmentAuthor = false ∧
    c.isInterestedParty = false ∧
    c.actorId ∉ r.amendmentAuthors ∧
    c.actorId ∉ r.interestedParties := by
  unfold routeOversightTargets at hc
  rw [List.mem_filter] at hc
  have hClear := hc.2
  simp only [isConflictedForOversight, Bool.not_eq_true', Bool.or_eq_false_iff,
    List.contains_eq_mem, decide_eq_false_iff_not] at hClear
  rcases hClear with ⟨⟨⟨hAuth, hInt⟩, hAuthList⟩, hIntList⟩
  exact ⟨hAuth, hInt, hAuthList, hIntList⟩

theorem amendment_author_id_never_routed (r : RoutingAntiConflict) (aid : Nat)
    (hAuth : aid ∈ r.amendmentAuthors ∨ aid ∈ r.interestedParties) :
    aid ∉ routedOversightActorIds r := by
  unfold routedOversightActorIds
  rw [List.mem_map]
  rintro ⟨c, hc, rfl⟩
  have hEx := amendment_author_excluded_from_routing r c hc
  rcases hAuth with h1 | h2
  · exact hEx.2.2.1 h1
  · exact hEx.2.2.2 h2

end CapibaSpec
