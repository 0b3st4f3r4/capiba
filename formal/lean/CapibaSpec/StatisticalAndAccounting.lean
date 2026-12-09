import Stochology.MathParaconsistentCodd
import Stochology.MathEpistemicChao

namespace CapibaSpec

/-! ## 1. Paridade do Filtro Escolar (`FacilityFilterParity`) -/

/-- Situação operacional de unidade escolar no Censo/INEP. -/
inductive OperationalStatus | ativa | paralisada | extinta deriving DecidableEq, Repr

/-- Registro escolar utilizado no cálculo de oferta ativa municipal. -/
structure SchoolRecord where
  isSchoolOrDaycare : Bool
  status : OperationalStatus
  deriving DecidableEq, Repr

/-- Predicado de oferta ativa: exige `isSchoolOrDaycare` e `status = .ativa`. -/
def isActiveOffer (r : SchoolRecord) : Bool :=
  r.isSchoolOrDaycare && r.status == .ativa

/-- Paridade entre contagem oficial (`activeCount`) e lista de registros escolares. -/
structure FacilityFilterParity where
  records : List SchoolRecord
  deriving DecidableEq, Repr

def FacilityFilterParity.activeCount (f : FacilityFilterParity) : Nat :=
  f.records.countP isActiveOffer

/-- Unidades `paralisada` ou `extinta` jamais entram na contagem de oferta ativa. -/
theorem paralyzed_extinct_never_counted (r : SchoolRecord) (xs : List SchoolRecord)
    (hClosed : r.status = .paralisada ∨ r.status = .extinta) :
    isActiveOffer r = false ∧
    (FacilityFilterParity.mk (r :: xs)).activeCount = (FacilityFilterParity.mk xs).activeCount := by
  have hAct : isActiveOffer r = false := by
    rcases hClosed with h | h <;> simp [isActiveOffer, h]
  refine ⟨hAct, ?_⟩
  simp [FacilityFilterParity.activeCount, hAct]

/-- Contar unidades sem filtrar `status = .ativa` inflaciona estritamente a oferta quando há fechadas. -/
theorem lakehouse_unfiltered_inflates_active_offer :
    ∀ (xs : List SchoolRecord),
      (∃ r ∈ xs, r.isSchoolOrDaycare = true ∧ r.status ≠ .ativa) →
      xs.countP isActiveOffer < xs.countP (·.isSchoolOrDaycare)
  | [], ⟨_, hMem, _⟩ => by simp at hMem
  | x :: xs, ⟨r, hMem, hSch, hNotAct⟩ => by
    have hLe : xs.countP isActiveOffer ≤ xs.countP (·.isSchoolOrDaycare) := by
      clear hMem hSch hNotAct x r
      induction xs with
      | nil => simp
      | cons y ys ih =>
        rcases y with ⟨yd, yst⟩
        simp only [List.countP_cons, isActiveOffer]
        cases yd <;> cases yst <;> simp <;> omega
    simp only [List.mem_cons] at hMem
    rcases hMem with rfl | hTail
    · have hx : isActiveOffer r = false := by
        cases hs : r.status <;> simp [isActiveOffer, hs] at hNotAct ⊢
      simp [hx, hSch]
      omega
    · have ih := lakehouse_unfiltered_inflates_active_offer xs ⟨r, hTail, hSch, hNotAct⟩
      rcases x with ⟨xd, xst⟩
      simp only [List.countP_cons, isActiveOffer]
      cases xd <;> cases xst <;> simp <;> omega

/-! ## 2. Reserva Fiscal (`reserve_i64`) e `RREO-07` (`FiscalReserveAndRreo07`) -/

/-- Origem da reserva fiscal em contabilidade pública (SICONFI/CAPAG). -/
inductive ReserveSource
  | rgf05AfterRp | capagNetCash | dcaNetCashSameYear | loaAppropriationBalance
  deriving DecidableEq, Repr

/-- Contrato combinado de reserva fiscal pós-RP e resolução Codd de `RREO-07`. -/
structure FiscalReserveAndRreo07 where
  reserveSrc : Option ReserveSource
  reserveValCents : Option Int
  rreoMatchedTotalZero : Bool
  rreoBestCents : Option Int
  deriving DecidableEq, Repr

/-- Resolve disponibilidade líquida: rejeita `(loa_auth - loa_comm)` e preserva caixa negativo. -/
def resolveFiscalReserve (src : Option ReserveSource) (valCents : Option Int) : Stochology.CoddValue :=
  match src, valCents with
  | some .rgf05AfterRp, some v
  | some .capagNetCash, some v
  | some .dcaNetCashSameYear, some v => .known v
  | _, _ => .applicableUnknown

/-- `resolveFiscalReserve` rejeita saldo de dotação `(loa_auth - loa_comm)` e preserva `caixa < 0`. -/
theorem reserve_forbids_loa_and_keeps_negative (v : Int) :
    resolveFiscalReserve (some .loaAppropriationBalance) (some v) = .applicableUnknown ∧
    (v < 0 → resolveFiscalReserve (some .rgf05AfterRp) (some v) = .known v) :=
  ⟨rfl, fun _ => rfl⟩

/-- Resolução Codd do `RREO-07`: rótulo não listado nunca vira `known 0` sem total casado. -/
def rreo07Resolve (matchedTotalZero : Bool) (bestCents : Option Int) : Stochology.CoddValue :=
  match bestCents with
  | some c => .known c
  | none => if matchedTotalZero then .known 0 else .applicableUnknown

theorem rreo07_unlisted_label_not_zero :
    rreo07Resolve false none = .applicableUnknown ∧
    Stochology.CoddValue.known 0 ≠ rreo07Resolve false none :=
  ⟨rfl, Stochology.CoddValue.known_zero_distinguishable.1⟩

/-! ## 3. Partição Total das Funções MOG 42/1999 (`MogPartition`) -/

/-- Domínios orçamentários que particionam integralmente os códigos da Portaria MOG 42/1999. -/
inductive PolicyDomain
  | saude | educacao | assistenciaSocial | infraSaneamentoHab | culturaEsporteLazer | outrasFuncoesLoa
  deriving DecidableEq, Repr

/-- Mapeamento total MOG incluindo `16` (Habitação), `17` (Saneamento) e `27` (Desporto/Lazer). -/
def mogDomain : Nat → PolicyDomain
  | 10 => .saude
  | 12 => .educacao
  | 8 => .assistenciaSocial
  | 15 | 16 | 17 => .infraSaneamentoHab
  | 13 | 27 => .culturaEsporteLazer
  | _ => .outrasFuncoesLoa

def allPolicyDomains : List PolicyDomain :=
  [.saude, .educacao, .assistenciaSocial, .infraSaneamentoHab, .culturaEsporteLazer, .outrasFuncoesLoa]

/-- Partição contabilizada por domínio sobre uma lista de códigos LOA. -/
structure MogPartition where
  codes : List Nat
  deriving DecidableEq, Repr

def MogPartition.domainCounts (p : MogPartition) : List Nat :=
  allPolicyDomains.map (fun dom => p.codes.countP (fun c => mogDomain c == dom))

theorem mog_16_17_27_mapped :
    mogDomain 16 = .infraSaneamentoHab ∧
    mogDomain 17 = .infraSaneamentoHab ∧
    mogDomain 27 = .culturaEsporteLazer := by
  decide

private theorem sum_counts_eq_length (rows : List Nat) :
    rows.countP (fun c => mogDomain c == .saude) +
    rows.countP (fun c => mogDomain c == .educacao) +
    rows.countP (fun c => mogDomain c == .assistenciaSocial) +
    rows.countP (fun c => mogDomain c == .infraSaneamentoHab) +
    rows.countP (fun c => mogDomain c == .culturaEsporteLazer) +
    rows.countP (fun c => mogDomain c == .outrasFuncoesLoa) = rows.length := by
  induction rows with
  | nil => simp
  | cons c cs ih =>
    simp only [List.countP_cons, List.length_cons]
    cases mogDomain c <;> simp <;> omega

/-- A partição MOG conserva exatamente o total de linhas sem perda residual. -/
theorem mog_partition_conserves_total (rows : List Nat) :
    (MogPartition.mk rows).domainCounts.foldl (· + ·) 0 = rows.length := by
  simp only [MogPartition.domainCounts, allPolicyDomains, List.map_cons, List.map_nil,
    List.foldl_cons, List.foldl_nil, Nat.zero_add]
  exact sum_counts_eq_length rows

/-! ## 4. Reconciliação `TCE × PNCP`, Clientelismo Homogêneo e Paginação `e-BH` -/

/-- Estado de pareamento record-level entre `TCE` e `PNCP`. -/
inductive RecStatus | tceOnly | pncpOnly | matched deriving DecidableEq, Repr

structure TcePncpReconciliation where
  recs : List RecStatus
  independent : Bool
  deriving DecidableEq, Repr

/-- `paid_value_cents = 0` sem conector TCE ativo jamais produz `known 0`. -/
def resolvePaidCodd (paidCents : Int) (hasActiveTce : Bool) : Stochology.CoddValue :=
  if paidCents < 0 || (paidCents == 0 && !hasActiveTce) then .applicableUnknown else .known paidCents

theorem no_false_zero_without_tce :
    resolvePaidCodd 0 false = .applicableUnknown ∧
    resolvePaidCodd 0 false ≠ .known 0 := by
  decide

def TcePncpReconciliation.runChao2 (r : TcePncpReconciliation) :
    Option (Except Stochology.MathError Int) :=
  let n10 := Int.ofNat (r.recs.filter (· == .tceOnly)).length
  let n01 := Int.ofNat (r.recs.filter (· == .pncpOnly)).length
  let m   := Int.ofNat (r.recs.filter (· == .matched)).length
  if !r.independent || m == 0 then none
  else some (Stochology.chao2TwoListLowerBound n10 n01 m)

/-- Esfera e cargo eleitoral para evitar mistura heterogênea no HHI. -/
inductive Sphere | federal | municipal deriving DecidableEq, Repr
inductive Office | deputy | mayor | councilor deriving DecidableEq, Repr

structure VoteSlice where
  year : Nat
  sphere : Sphere
  office : Office
  votes : Int
  deriving DecidableEq, Repr

structure ClientelismHomogeneity where
  voteCycleYear : Nat
  amendmentFiscalYear : Nat
  rclFiscalYear : Nat
  isPixOrIndividual : Bool
  hhiBps : Nat
  deriving DecidableEq, Repr

def filterHomogeneousVotes (vs : List VoteSlice) (targetYear : Nat) : List VoteSlice :=
  vs.filter fun v => v.year == targetYear && v.sphere == .federal && v.office == .deputy && 0 ≤ v.votes

/-- Alerta clientelista exige mesmo ciclo eleitoral/fiscal e votos homogêneos federais. -/
def clientelism_risk_alert (c : ClientelismHomogeneity) (vs : List VoteSlice)
    (hhiThresholdBps : Nat) : Option Bool :=
  let hom := filterHomogeneousVotes vs c.voteCycleYear
  if c.voteCycleYear == c.amendmentFiscalYear &&
     c.amendmentFiscalYear == c.rclFiscalYear &&
     c.isPixOrIndividual && !hom.isEmpty
  then some (hhiThresholdBps ≤ c.hhiBps)
  else none

theorem homogeneous_hhi_excludes_municipal (vs : List VoteSlice) (yr : Nat)
    (v : VoteSlice) (hv : v ∈ filterHomogeneousVotes vs yr) :
    v.year = yr ∧ v.sphere = .federal ∧ v.office = .deputy ∧ 0 ≤ v.votes := by
  simp only [filterHomogeneousVotes, List.mem_filter, Bool.and_eq_true,
    beq_iff_eq, decide_eq_true_eq] at hv
  exact ⟨hv.2.1.1.1, hv.2.1.1.2, hv.2.1.2, hv.2.2⟩

theorem clientelism_alert_requires_same_cycle (c : ClientelismHomogeneity)
    (vs : List VoteSlice) (thr : Nat) (res : Bool)
    (hOk : clientelism_risk_alert c vs thr = some res) :
    c.voteCycleYear = c.amendmentFiscalYear ∧
    c.amendmentFiscalYear = c.rclFiscalYear ∧
    c.isPixOrIndividual = true := by
  unfold clientelism_risk_alert at hOk
  dsimp only at hOk
  split at hOk
  · rename_i hc
    simp only [Bool.and_eq_true, beq_iff_eq] at hc
    exact ⟨hc.1.1.1, hc.1.1.2, hc.1.2⟩
  · contradiction

/-- Contrato de paginação honesta para gate `e-BH` municipal (`5.571` municípios). -/
structure CapibaPaginationEbh where
  count : Nat
  limit : Nat
  coveredMunicipalities : Nat
  usedPartialCache : Bool
  isTruncated : Bool
  deriving DecidableEq, Repr

/-- `batchIsTruncated` é verdadeiro sempre que `count == limit` (ou flag explícito). -/
def batchIsTruncated (count limit : Nat) (explicitFlag : Bool) : Bool :=
  explicitFlag || count == limit

def honestPaginationEbh (p : CapibaPaginationEbh) : Bool :=
  !(p.count == p.limit || p.coveredMunicipalities < 5571 || p.usedPartialCache) || p.isTruncated

theorem batchIsTruncated_of_count_eq_limit (count limit : Nat) (flag : Bool)
    (h : count = limit) :
    batchIsTruncated count limit flag = true := by
  simp [batchIsTruncated, h]

theorem capiba_pagination_ebh_forces_truncated (p : CapibaPaginationEbh)
    (hHon : honestPaginationEbh p = true) (hEq : p.count = p.limit) :
    p.isTruncated = true := by
  simp [honestPaginationEbh, hEq] at hHon
  exact hHon

end CapibaSpec
