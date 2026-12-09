import Stochology.StepTypes

namespace CapibaSpec

/-- Explicit field protocol modes required under fail-closed safety audit. -/
inductive ProtocolMode
  | neutralPoint
  | unbrandedPaper
  | standard
  deriving DecidableEq, Repr

/-- Fail-closed safety audit DTO: every safety flag must be explicitly attested. -/
structure FieldProtocolSafetyAudit where
  auditProvided : Option Bool
  mode : Option ProtocolMode
  pwaInstalledInCoercionArea : Option Bool
  realCpfUsed : Option Bool
  localStorageWiped : Option Bool
  coercionShadowFlag : Bool
  deriving DecidableEq, Repr

def evalSafetyAuditFailClosed (a : FieldProtocolSafetyAudit) :
    Except Stochology.CoreError ProtocolMode :=
  match a.auditProvided, a.mode, a.pwaInstalledInCoercionArea, a.realCpfUsed, a.localStorageWiped with
  | some true, some m, some false, some false, some true =>
      if a.coercionShadowFlag && m == .standard then .error .boundaryUnlicensed else .ok m
  | _, _, _, _, _ => .error .extentMissing

def FieldProtocolSafetyAudit.isCompliant (a : FieldProtocolSafetyAudit) : Bool :=
  match evalSafetyAuditFailClosed a with
  | .ok _ => true
  | .error _ => false

/-- Omitting any mandatory attestation or using `.standard` under coercion shadow never yields compliance. -/
theorem safety_audit_omission_never_compliant (a : FieldProtocolSafetyAudit)
    (hMiss : a.auditProvided ≠ some true ∨
      a.mode = none ∨
      a.pwaInstalledInCoercionArea ≠ some false ∨
      a.realCpfUsed ≠ some false ∨
      a.localStorageWiped ≠ some true ∨
      (a.coercionShadowFlag = true ∧ a.mode = some .standard)) :
    ∃ e, evalSafetyAuditFailClosed a = .error e := by
  rcases a with ⟨ap, md, pwa, cpf, lsw, csf⟩
  rcases hMiss with h | h | h | h | h | ⟨h1, h2⟩
  · rcases ap with _ | ⟨_ | _⟩ <;> simp_all [evalSafetyAuditFailClosed]
  · dsimp at h; subst h; simp [evalSafetyAuditFailClosed]
  · rcases pwa with _ | ⟨_ | _⟩ <;> simp_all [evalSafetyAuditFailClosed]
  · rcases cpf with _ | ⟨_ | _⟩ <;> simp_all [evalSafetyAuditFailClosed]
  · rcases lsw with _ | ⟨_ | _⟩ <;> simp_all [evalSafetyAuditFailClosed]
  · dsimp at h1 h2; subst h1 h2
    rcases ap with _ | ⟨_ | _⟩ <;> rcases pwa with _ | ⟨_ | _⟩ <;>
      rcases cpf with _ | ⟨_ | _⟩ <;> rcases lsw with _ | ⟨_ | _⟩ <;>
      simp [evalSafetyAuditFailClosed]

theorem safety_audit_omission_not_compliant_bool (a : FieldProtocolSafetyAudit)
    (h : ∃ e, evalSafetyAuditFailClosed a = .error e) :
    a.isCompliant = false := by
  rcases h with ⟨e, he⟩
  simp [FieldProtocolSafetyAudit.isCompliant, he]

/-- Seven persistent browser/device surfaces that leak coercion evidence if uncleaned. -/
structure DeviceSurfaceState where
  deviceCryptoDb : Bool
  offlineQueueDb : Bool
  localStorageDirty : Bool
  sessionStorageDirty : Bool
  shellAndHeroCache : Bool
  apiReadCache : Bool
  swRegistered : Bool
  deriving DecidableEq, Repr

def DeviceSurfaceState.isFullyWiped (d : DeviceSurfaceState) : Bool :=
  !d.deviceCryptoDb && !d.offlineQueueDb && !d.localStorageDirty &&
  !d.sessionStorageDirty && !d.shellAndHeroCache && !d.apiReadCache && !d.swRegistered

def panicWipe (_ : DeviceSurfaceState) : DeviceSurfaceState :=
  ⟨false, false, false, false, false, false, false⟩

/-- Panic wipe clears all seven coercion-sensitive device surfaces. -/
theorem panicWipe_clears_all_coercion_surfaces (d : DeviceSurfaceState) :
    (panicWipe d).isFullyWiped = true := rfl

/-- Partial logout clearing only `apiReadCache` leaves coercion surfaces dirty when `deviceCryptoDb` remains. -/
theorem partial_logout_leaves_coercion_dirty (d : DeviceSurfaceState)
    (hDb : d.deviceCryptoDb = true) :
    ({ d with apiReadCache := false }).isFullyWiped = false := by
  simp [DeviceSurfaceState.isFullyWiped, hDb]

/-- Safe-channel entry tagged by server-derived `boxQuotaHmac` and `dayEpoch`. -/
structure SafeChannelMsg where
  boxQuotaHmac : Nat
  dayEpoch : Nat
  isHonest : Bool
  deriving DecidableEq, Repr

/-- Dead-drop FIFO-64 buffer enforcing real `COUNT(*)` per `(boxQuotaHmac, dayEpoch)`. -/
structure SafeChannelQuota where
  fifoCap : Nat
  perBoxCap : Nat
  entries : List SafeChannelMsg
  deriving DecidableEq, Repr

def SafeChannelQuota.countBox (q : SafeChannelQuota) (boxHmac dayEpoch : Nat) : Nat :=
  q.entries.countP (fun m => m.boxQuotaHmac == boxHmac && m.dayEpoch == dayEpoch)

def SafeChannelQuota.tryInsert (q : SafeChannelQuota)
    (serverDerivedHmac : Bool) (msg : SafeChannelMsg) : Except String SafeChannelQuota :=
  if !serverDerivedHmac then .error "missing_server_hmac"
  else if q.countBox msg.boxQuotaHmac msg.dayEpoch ≥ q.perBoxCap then .error "box_quota_exceeded"
  else
    let next := q.entries ++ [msg]
    let bounded := if next.length > q.fifoCap then next.drop (next.length - q.fifoCap) else next
    .ok { q with entries := bounded }

def SafeChannelQuota.stepFlood (q : SafeChannelQuota)
    (serverDerivedHmac : Bool) (msg : SafeChannelMsg) : Nat → SafeChannelQuota
  | 0 => q
  | n + 1 =>
    let q' := match q.tryInsert serverDerivedHmac msg with
      | .ok nxt => nxt
      | .error _ => q
    q'.stepFlood serverDerivedHmac msg n

private theorem countBox_append_same (q : SafeChannelQuota) (m : SafeChannelMsg) :
    SafeChannelQuota.countBox { q with entries := q.entries ++ [m] } m.boxQuotaHmac m.dayEpoch =
      q.countBox m.boxQuotaHmac m.dayEpoch + 1 := by
  simp [SafeChannelQuota.countBox, List.countP_append]

private theorem tryInsert_preserves_if_room (q q' : SafeChannelQuota) (hHmac : Bool)
    (m : SafeChannelMsg) (hRoom : q.entries.length < q.fifoCap)
    (hOk : q.tryInsert hHmac m = .ok q') :
    q'.entries = q.entries ++ [m] ∧
    q'.countBox m.boxQuotaHmac m.dayEpoch = q.countBox m.boxQuotaHmac m.dayEpoch + 1 ∧
    q'.fifoCap = q.fifoCap ∧ q'.perBoxCap = q.perBoxCap := by
  unfold SafeChannelQuota.tryInsert at hOk
  cases hHmac
  · simp at hOk
  · by_cases hQuota : q.countBox m.boxQuotaHmac m.dayEpoch ≥ q.perBoxCap
    · simp [hQuota] at hOk
    · have hLen : ¬(q.fifoCap < q.entries.length + 1) := by omega
      simp [hQuota, hLen] at hOk
      subst hOk
      refine ⟨rfl, countBox_append_same q m, rfl, rfl⟩

/-- Real `COUNT(*)` quota bounds any single-box flood of `n` POSTs and prevents FIFO-64 eviction of honest entries. -/
theorem quota_anti_fifo64_flood (q : SafeChannelQuota) (hHmac : Bool) (att : SafeChannelMsg)
    (n : Nat)
    (hInit : q.countBox att.boxQuotaHmac att.dayEpoch ≤ q.perBoxCap)
    (hSlack : q.entries.length + (q.perBoxCap - q.countBox att.boxQuotaHmac att.dayEpoch) ≤ q.fifoCap) :
    let qFinal := q.stepFlood hHmac att n
    (∀ m ∈ q.entries, m ∈ qFinal.entries) ∧
    qFinal.countBox att.boxQuotaHmac att.dayEpoch ≤ q.perBoxCap := by
  induction n generalizing q with
  | zero =>
    exact ⟨fun _ hm => hm, hInit⟩
  | succ k ih =>
    dsimp [SafeChannelQuota.stepFlood]
    cases hStep : q.tryInsert hHmac att with
    | error _ =>
      exact ih q hInit hSlack
    | ok q' =>
      have hLt : q.countBox att.boxQuotaHmac att.dayEpoch < q.perBoxCap := by
        unfold SafeChannelQuota.tryInsert at hStep
        cases hHmac
        · simp at hStep
        · by_cases hQ : q.countBox att.boxQuotaHmac att.dayEpoch ≥ q.perBoxCap
          · simp [hQ] at hStep
          · omega
      have hRoom : q.entries.length < q.fifoCap := by omega
      obtain ⟨hEnt, hCnt, hFifo, hPer⟩ := tryInsert_preserves_if_room q q' hHmac att hRoom hStep
      have hInit' : q'.countBox att.boxQuotaHmac att.dayEpoch ≤ q'.perBoxCap := by omega
      have hSlack' : q'.entries.length + (q'.perBoxCap - q'.countBox att.boxQuotaHmac att.dayEpoch) ≤ q'.fifoCap := by
        rw [hEnt, hCnt, hFifo, hPer]
        simp
        omega
      obtain ⟨hMem', hBound'⟩ := ih q' hInit' hSlack'
      refine ⟨fun m hm => hMem' m ?_, ?_⟩
      · rw [hEnt]
        exact List.mem_append_left [att] hm
      · dsimp
        omega

end CapibaSpec
