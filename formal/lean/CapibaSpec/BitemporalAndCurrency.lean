import Stochology.MathParaconsistentCodd
import Stochology.MathEpistemicTypes

namespace CapibaSpec

/-!
## 1. Bitemporalidade (`validYear` vs `sourceRecordedAt` e `isProvisional`)
-/

/-- Observação Silver bitemporal: `sourceRecordedAt` vem da fonte, nunca de `computedAt`. -/
structure SilverObs where
  validYear : Nat
  sourceRecordedAt : Nat
  computedAt : Nat
  isProvisional : Bool
  value : Int
  deriving DecidableEq, Repr

/-- Corte bitemporal `asOf tCut` filtra exclusivamente por `sourceRecordedAt ≤ tCut`. -/
def asOf (tCut : Nat) (rows : List SilverObs) : List SilverObs :=
  rows.filter (fun r => r.sourceRecordedAt ≤ tCut)

/-- Upsert Silver que preserva integralmente `sourceRecordedAt` e `isProvisional` da origem. -/
def upsertSilverObs (src dst : SilverObs) : SilverObs :=
  { dst with
    validYear := src.validYear
    sourceRecordedAt := src.sourceRecordedAt
    isProvisional := src.isProvisional
    value := src.value }

/-- Âncora de deflação IPCA exige série fechada (`!isProvisional`) a partir do Plano Real. -/
def validIpcaAnchor (r : SilverObs) : Bool :=
  !r.isProvisional && 1994 ≤ r.validYear

/-- Histórico selado com `sourceRecordedAt ≤ tCut` sobrevive a qualquer `asOf tCut`, independente de `computedAt`. -/
theorem bitemporal_cutoff_preserves_sealed_history
    (r : SilverObs) (tCut tRun : Nat)
    (hHist : r.sourceRecordedAt ≤ tCut) (_hRun : tCut < tRun) :
    r ∈ asOf tCut [r] := by
  simp [asOf, hHist]

/-- Em qualquer lista de observações, toda linha com `sourceRecordedAt ≤ tCut` permanece após `asOf tCut`. -/
theorem asOf_preserves_mem {rows : List SilverObs} {r : SilverObs} {tCut : Nat}
    (hMem : r ∈ rows) (hHist : r.sourceRecordedAt ≤ tCut) :
    r ∈ asOf tCut rows := by
  simp [asOf, hMem, hHist]

/-- Sobrescrever `sourceRecordedAt` com `computed_at > tCut` apaga a série histórica do corte `asOf`. -/
theorem computed_at_overwrite_breaks_cutoff (r : SilverObs) (tCut tRun : Nat)
    (hRun : tCut < tRun) :
    asOf tCut [{ r with sourceRecordedAt := tRun }] = [] := by
  have hNotLe : ¬(tRun ≤ tCut) := by omega
  simp [asOf, hNotLe]

/-- `validYear ≤ tCut` não basta quando `sourceRecordedAt > tCut`: os dois eixos não se confundem. -/
theorem valid_year_distinct_from_source_recorded (r : SilverObs) (tCut : Nat)
    (_hValid : r.validYear ≤ tCut) (hLate : tCut < r.sourceRecordedAt) :
    r ∉ asOf tCut [r] := by
  have hNotLe : ¬(r.sourceRecordedAt ≤ tCut) := by omega
  simp [asOf, hNotLe]

/-- O upsert Silver jamais converte observação provisória em definitiva. -/
theorem upsert_preserves_provisional (src dst : SilverObs)
    (hp : src.isProvisional = true) :
    (upsertSilverObs src dst).isProvisional = true := by
  simp [upsertSilverObs, hp]

/-- Série IPCA provisória é recusada como âncora de deflação. -/
theorem provisional_ipca_anchor_rejected (r : SilverObs) (hp : r.isProvisional = true) :
    validIpcaAnchor r = false := by
  simp [validIpcaAnchor, hp]

/-!
## 2. Moeda Tipada (`Cr$` / `CR$` / `BRL`) e Soma Segura em `i128`
-/

/-- Moeda histórica brasileira determinada pela data do evento (`yyyymmdd`). -/
inductive CurrencyTag
  | crCruzeiro
  | crzReal
  | brl
  deriving DecidableEq, Repr

/-- Classificação monetária por data do evento: `1993-08-01` (`CR$`) e `1994-07-01` (`BRL`). -/
def currencyOfEventDate (yyyymmdd : Nat) : CurrencyTag :=
  if yyyymmdd < 19930801 then .crCruzeiro
  else if yyyymmdd < 19940701 then .crzReal
  else .brl

/-- Soma monetária exige mesma `CurrencyTag` e verifica limites `i128`, proibindo soma sem conversão. -/
def addMonetarySameTag (a b : CurrencyTag × Int) : Except String (CurrencyTag × Int) :=
  if a.1 == b.1 then
    match Stochology.checkedAdd128 a.2 b.2 with
    | .ok s => .ok (a.1, s)
    | .error _ => .error "i128_overflow"
  else
    .error "currency_mismatch"

/-- Corte de `1994-07-01` segrega estritamente Cruzeiro Real (`CR$`) de Real (`BRL`). -/
theorem jul1994_segregates_crz_and_brl (a b : Int) :
    addMonetarySameTag (currencyOfEventDate 19940630, a) (currencyOfEventDate 19940701, b) =
      .error "currency_mismatch" := rfl

/-- Corte de `1993-08-01` segrega Cruzeiro (`Cr$`) de Cruzeiro Real (`CR$`). -/
theorem aug1993_segregates_cruzeiro_and_crz (a b : Int) :
    addMonetarySameTag (currencyOfEventDate 19930731, a) (currencyOfEventDate 19930801, b) =
      .error "currency_mismatch" := rfl

/-- Qualquer soma aceita preserva exatamente a etiqueta monetária e respeita `inI128`. -/
theorem addMonetarySameTag_sound {a b res : CurrencyTag × Int}
    (hOk : addMonetarySameTag a b = .ok res) :
    a.1 = b.1 ∧ res = (a.1, a.2 + b.2) ∧ Stochology.inI128 (a.2 + b.2) = true := by
  unfold addMonetarySameTag at hOk
  by_cases hTag : (a.1 == b.1) = true
  · have hEq : a.1 = b.1 := beq_iff_eq.mp hTag
    simp only [hTag, ↓reduceIte] at hOk
    cases hAdd : Stochology.checkedAdd128 a.2 b.2 with
    | error _ => simp [hAdd] at hOk
    | ok s =>
      simp only [hAdd, Except.ok.injEq] at hOk
      have hs : s = a.2 + b.2 := Stochology.checkedAdd128_eq hAdd
      unfold Stochology.checkedAdd128 at hAdd
      split at hAdd
      · rename_i hIn
        subst hOk
        exact ⟨hEq, by simp [hs], by simpa [hs] using hIn⟩
      · contradiction
  · simp [hTag] at hOk

/-!
## 3. Linhagem Municipal IBGE-7 (1989–2025) e Semântica Codd `notAskable`
-/

/-- Registro de linhagem municipal IBGE-7 cobrindo emancipações (1989–2025). -/
structure IbgeLineageCodd where
  ibge7 : Nat
  emancipationYear : Option Nat
  deriving DecidableEq, Repr

/-- Classificação Codd por ano de referência: pré-emancipação é obrigatoriamente `notAskable`. -/
def IbgeLineageCodd.classifyYear (lin : IbgeLineageCodd) (yr : Nat) (obs : Option Int) :
    Stochology.CoddValue :=
  match lin.emancipationYear with
  | some ey =>
    if yr < ey then .notAskable
    else match obs with | some v => .known v | none => .applicableUnknown
  | none =>
    match obs with | some v => .known v | none => .applicableUnknown

/-- Antes do ano de emancipação (`1989–2025`), o município é `notAskable`, nunca zero nem missing genérico. -/
theorem pre_emancipation_is_notAskable (ibge7 ey yr : Nat) (obs : Option Int)
    (hPre : yr < ey) :
    (IbgeLineageCodd.mk ibge7 (some ey)).classifyYear yr obs = .notAskable ∧
    (IbgeLineageCodd.mk ibge7 (some ey)).classifyYear yr obs ≠ .known 0 ∧
    (IbgeLineageCodd.mk ibge7 (some ey)).classifyYear yr obs ≠ .applicableUnknown := by
  simp [IbgeLineageCodd.classifyYear, hPre]

/-- Agregação RGI não promove resultado a `known` quando qualquer membro é `notAskable` ou `applicableUnknown`. -/
def aggregateRgiCodd (vals : List Stochology.CoddValue) : Stochology.CoddValue :=
  if vals.any (fun v => !v.isKnown) then .applicableUnknown
  else .known (vals.foldl (fun acc v => match v with | .known x => acc + x | _ => acc) 0)

theorem rgi_partial_missing_blocks_known (vals : List Stochology.CoddValue)
    (hGap : ∃ v ∈ vals, v = .notAskable ∨ v = .applicableUnknown) :
    aggregateRgiCodd vals = .applicableUnknown := by
  rcases hGap with ⟨v, hv, hKind⟩
  have hAny : vals.any (fun x => !x.isKnown) = true := by
    rw [List.any_eq_true]
    refine ⟨v, hv, ?_⟩
    rcases hKind with rfl | rfl <;> rfl
  simp [aggregateRgiCodd, hAny]

/-!
## 4. Outage Codd (INPE/Portal) e Zero Conhecido no SIM (`"-"`)
-/

/-- Proveniência de sensor/portal para impedir coerção de falha de coleta em `0`. -/
inductive OutageCodd
  | observed (count : Nat)
  | sensorOutage
  | noCompdec
  | portalTruncated
  deriving DecidableEq, Repr

/-- Mapeia proveniência para `CoddValue`: apenas `observed` pode produzir `.known`. -/
def OutageCodd.toCodd : OutageCodd → Stochology.CoddValue
  | .observed n => .known (Int.ofNat n)
  | .sensorOutage => .applicableUnknown
  | .noCompdec => .applicableUnknown
  | .portalTruncated => .applicableUnknown

/-- INPE/portal caído, truncado ou sem COMPDEC jamais grava `known 0`. -/
theorem outage_never_imputes_zero (o : OutageCodd) (hNotObs : ∀ n, o ≠ .observed n) :
    o.toCodd ≠ .known 0 := by
  cases o with
  | observed n => exact False.elim (hNotObs n rfl)
  | sensorOutage => decide
  | noCompdec => decide
  | portalTruncated => decide

/-- Token bruto de óbitos infantis no SIM-DATASUS. -/
inductive RawSimToken
  | numeric (v : Int)
  | dash
  | blankOrSuppressed
  deriving DecidableEq, Repr

/-- Decodificação Codd do SIM cruzada com nascidos vivos (SINASC). -/
def decodeSimInfantDeaths (tok : RawSimToken) (sinascBirths : Nat) : Stochology.CoddValue :=
  match tok with
  | .numeric d => if 0 ≤ d then .known d else .applicableUnknown
  | .dash => if 0 < sinascBirths then .known 0 else .inapplicable
  | .blankOrSuppressed => .applicableUnknown

/-- `"-"` no SIM com nascidos vivos `> 0` significa zero conhecido (`known 0`), jamais `applicableUnknown`. -/
theorem sim_dash_with_births_is_known_zero {b : Nat} (hb : 0 < b) :
    decodeSimInfantDeaths .dash b = .known 0 ∧
    decodeSimInfantDeaths .dash b ≠ .applicableUnknown := by
  simp [decodeSimInfantDeaths, hb]

end CapibaSpec
