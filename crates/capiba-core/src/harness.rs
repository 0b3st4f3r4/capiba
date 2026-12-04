//! Núcleo estocológico determinístico do Harness de IA (`#![no_std]` + `alloc`, zero `float`).
//!
//! Separa por tipo o operador canônico de decisão (`step: SealedState -> Regime`),
//! o predicado de aceitação pós-geração em 5 estágios (`accept: SealedTranscript -> Verdict`)
//! e o diagnóstico opaco de leitura (`diagnose -> Diagnosis`), além de prover o contêiner
//! paraconsistente de Filtro I (`FdeState` / `Filter1Claim`) sobre os 7 sítios de guarda (`T1`–`T7`).

use alloc::format;
use alloc::string::String;

use crate::sha256::sha256_hex;

/// Unidade inteira de ponto fixo (`1.000000 = 100%`).
pub const HARNESS_SCALE: i64 = 1_000_000;

/// Estado epistêmico tetravalente de Belnap–Dunn (`FDE`) separando lacuna (`Neither`) de conflito (`Both`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FdeState {
    Neither,
    True,
    False,
    Both,
}

impl FdeState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Neither => "neither",
            Self::True => "true",
            Self::False => "false",
            Self::Both => "both",
        }
    }

    #[must_use]
    pub const fn info_join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Neither, x) | (x, Self::Neither) => x,
            (Self::True, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Both,
        }
    }

    #[must_use]
    pub const fn truth_meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, x) | (x, Self::True) => x,
            (Self::Neither, Self::Neither) => Self::Neither,
            (Self::Both, Self::Both) => Self::Both,
            (Self::Neither, Self::Both) | (Self::Both, Self::Neither) => Self::False,
        }
    }
}

/// Consistência local no Filtro I (Lógicas da Inconsistência Formal).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LocalConsistency {
    Consistent,
    Contested,
}

/// Afirmação pré-decisional no Filtro I antes da selagem.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Filter1Claim {
    pub fde: FdeState,
    pub consistency: LocalConsistency,
    pub margin_ppm: Option<i64>,
}

impl Filter1Claim {
    #[must_use]
    pub const fn new(fde: FdeState, consistency: LocalConsistency, margin_ppm: Option<i64>) -> Self {
        Self {
            fde,
            consistency,
            margin_ppm,
        }
    }

    /// Reconcilia duas fontes pré-decisionalmente: `True` + `False` preserva o conflito em `Both` (`Contested`).
    #[must_use]
    pub const fn merge_claim(self, other: Self) -> Self {
        let fde = self.fde.info_join(other.fde);
        let consistency = match (self.consistency, other.consistency, fde) {
            (LocalConsistency::Contested, _, _)
            | (_, LocalConsistency::Contested, _)
            | (_, _, FdeState::Both) => LocalConsistency::Contested,
            _ => LocalConsistency::Consistent,
        };
        let margin_ppm = match (self.margin_ppm, other.margin_ppm) {
            (Some(a), Some(b)) => Some(if a < b { a } else { b }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        Self {
            fde,
            consistency,
            margin_ppm,
        }
    }

    /// Só pode ser selada diretamente sem mediação se for consistente e determinada (`True` ou `False`).
    #[must_use]
    pub const fn can_seal(self) -> bool {
        matches!(self.consistency, LocalConsistency::Consistent)
            && matches!(self.fde, FdeState::True | FdeState::False)
            && self.margin_ppm.is_some()
    }
}

/// Os três eixos não-compensáveis da Tríade Nuclear (Leontief).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Axis {
    Epistemic,
    Vital,
    Governance,
}

impl Axis {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Epistemic => "epistemic",
            Self::Vital => "vital",
            Self::Governance => "governance",
        }
    }

    #[must_use]
    pub const fn label_pt(self) -> &'static str {
        match self {
            Self::Epistemic => "Margem Epistêmica",
            Self::Vital => "Margem Vital",
            Self::Governance => "Governança Institucional",
        }
    }
}

/// Os sete sítios de guarda (`T1`–`T7`), particionados 3 / 2 / 2 sobre `(S_epi, S_vital, S_gov)`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GuardSite {
    T1Framing,
    T2Refutation,
    T3ArchiveOmission,
    T4Formalization,
    T5VitalMargin,
    T6Performativity,
    T7IntegralGovernance,
}

impl GuardSite {
    pub const ALL: [GuardSite; 7] = [
        Self::T1Framing,
        Self::T2Refutation,
        Self::T3ArchiveOmission,
        Self::T4Formalization,
        Self::T5VitalMargin,
        Self::T6Performativity,
        Self::T7IntegralGovernance,
    ];

    #[must_use]
    pub const fn axis(self) -> Axis {
        match self {
            Self::T1Framing | Self::T2Refutation | Self::T3ArchiveOmission => Axis::Epistemic,
            Self::T4Formalization | Self::T5VitalMargin => Axis::Vital,
            Self::T6Performativity | Self::T7IntegralGovernance => Axis::Governance,
        }
    }

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::T1Framing => "T1",
            Self::T2Refutation => "T2",
            Self::T3ArchiveOmission => "T3",
            Self::T4Formalization => "T4",
            Self::T5VitalMargin => "T5",
            Self::T6Performativity => "T6",
            Self::T7IntegralGovernance => "T7",
        }
    }

    #[must_use]
    pub const fn label_pt(self) -> &'static str {
        match self {
            Self::T1Framing => "T1 · Enquadramento e privacidade",
            Self::T2Refutation => "T2 · Refutabilidade e evidência de campo",
            Self::T3ArchiveOmission => "T3 · Cobertura de arquivo e omissão",
            Self::T4Formalization => "T4 · Piso de Leontief e não-mascaramento",
            Self::T5VitalMargin => "T5 · Margem vital e variação temporal",
            Self::T6Performativity => "T6 · Integridade anti-captura / divergência",
            Self::T7IntegralGovernance => "T7 · Governança oficial e canal algedônico",
        }
    }

    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::T1Framing => 0,
            Self::T2Refutation => 1,
            Self::T3ArchiveOmission => 2,
            Self::T4Formalization => 3,
            Self::T5VitalMargin => 4,
            Self::T6Performativity => 5,
            Self::T7IntegralGovernance => 6,
        }
    }
}

/// Leitura de margem onde ausência (`Missing`) nunca equivale a zero.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Score {
    Missing,
    Present(i64),
}

/// Estado do instrumento de observação nos 7 sítios.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Instrument {
    Incomplete(GuardSite),
    Sealed([i64; 7]),
}

/// Fita de controle atestada antes da selagem.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ControlTape {
    Unattested,
    Attested,
}

/// Limites de identificação `(L, U)` contra capacidade `C` em partes por milhão (`0..=HARNESS_SCALE`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Bounds {
    pub lower_ppm: i64,
    pub upper_ppm: i64,
    pub capacity_ppm: i64,
}

/// Limiares selados no registro (`accept_ppm` e banda de fronteira `band_width_ppm`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Thresholds {
    pub accept_ppm: i64,
    pub band_width_ppm: i64,
}

/// Orçamento de derivação da chamada ao LLM (`limit_ms`, `elapsed_ms`, `max_tools`, `used_tools`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Budget {
    pub limit_ms: i64,
    pub elapsed_ms: i64,
    pub max_tools: u8,
    pub used_tools: u8,
}

/// Causa de interrupção algedônica imediata por latência vital ou falha de canal de governança.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HaltCause {
    SurvivalLatency,
    GovernanceCorruption,
    SurvivalAndGovernance,
}

impl HaltCause {
    #[must_use]
    pub const fn label_pt(self) -> &'static str {
        match self {
            Self::SurvivalLatency => "Latência de sobrevivência (TTS < TTR)",
            Self::GovernanceCorruption => "Corrupção de canal de governança",
            Self::SurvivalAndGovernance => "Latência de sobrevivência e falha de governança",
        }
    }
}

/// Os 6 regimes operacionais emitidos exclusivamente por `step`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Regime {
    BufferedAction,
    ReversibleProbe { fraction_ppm: i64 },
    InwardAction,
    Quarantine(GuardSite),
    AlgedonicHalt(HaltCause),
    NoAction,
}

impl Regime {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BufferedAction => "buffered_action",
            Self::ReversibleProbe { .. } => "reversible_probe",
            Self::InwardAction => "inward_action",
            Self::Quarantine(_) => "quarantine",
            Self::AlgedonicHalt(_) => "algedonic_halt",
            Self::NoAction => "no_action",
        }
    }

    #[must_use]
    pub const fn label_pt(self) -> &'static str {
        match self {
            Self::BufferedAction => "Ação com Margem (Buffered)",
            Self::ReversibleProbe { .. } => "Sonda Reversível",
            Self::InwardAction => "Auditoria Interna Defensiva",
            Self::Quarantine(_) => "Quarentena de Instrumento",
            Self::AlgedonicHalt(_) => "Parada Algedônica",
            Self::NoAction => "Abstenção Honesta (No Action)",
        }
    }
}

/// Erros estruturais na selagem ou cálculo de fração de sonda.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HarnessError {
    TapeUnsealed,
    BoundsInverted,
    ScaleOverflow,
    ProbeUnderflow,
    NegativeClock,
}

/// Estado selado de entrada para o operador canônico `step`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SealedState {
    bounds: Bounds,
    instrument: Instrument,
    thresholds: Thresholds,
    tts_ms: i64,
    ttr_eff_ms: i64,
    gov_channel_ok: bool,
}

impl SealedState {
    /// Sela um estado verificando atestação, inversão de limites, escala `0..=HARNESS_SCALE` e relógios não-negativos.
    pub fn seal(
        tape: ControlTape,
        bounds: Bounds,
        instrument: Instrument,
        thresholds: Thresholds,
        tts_ms: i64,
        ttr_eff_ms: i64,
        gov_channel_ok: bool,
    ) -> Result<Self, HarnessError> {
        if !matches!(tape, ControlTape::Attested) {
            return Err(HarnessError::TapeUnsealed);
        }
        if bounds.lower_ppm > bounds.upper_ppm
            || bounds.lower_ppm < 0
            || bounds.upper_ppm > HARNESS_SCALE
            || bounds.capacity_ppm < 0
            || bounds.capacity_ppm > HARNESS_SCALE
        {
            return Err(HarnessError::BoundsInverted);
        }
        if thresholds.accept_ppm < 0
            || thresholds.accept_ppm > HARNESS_SCALE
            || thresholds.band_width_ppm < 0
            || thresholds.band_width_ppm > HARNESS_SCALE
        {
            return Err(HarnessError::ScaleOverflow);
        }
        if tts_ms < 0 || ttr_eff_ms < 0 {
            return Err(HarnessError::NegativeClock);
        }
        if let Instrument::Sealed(readings) = instrument {
            for r in readings {
                if !(0..=HARNESS_SCALE).contains(&r) {
                    return Err(HarnessError::ScaleOverflow);
                }
            }
        }
        Ok(Self {
            bounds,
            instrument,
            thresholds,
            tts_ms,
            ttr_eff_ms,
            gov_channel_ok,
        })
    }

    #[must_use]
    pub const fn instrument(&self) -> Instrument {
        self.instrument
    }
}

/// Fração de sonda reversível `a*_MMR = (U - C) / (U - L)` truncada para zero em inteiros (`1..=HARNESS_SCALE-1`).
pub fn probe_fraction(bounds: Bounds) -> Result<i64, HarnessError> {
    let den = bounds
        .upper_ppm
        .checked_sub(bounds.lower_ppm)
        .ok_or(HarnessError::ScaleOverflow)?;
    let num = bounds
        .upper_ppm
        .checked_sub(bounds.capacity_ppm)
        .ok_or(HarnessError::ScaleOverflow)?;
    if den <= 0 || num <= 0 || num >= den {
        return Err(HarnessError::BoundsInverted);
    }
    let scaled = num
        .checked_mul(HARNESS_SCALE)
        .ok_or(HarnessError::ScaleOverflow)?;
    let q = scaled
        .checked_div(den)
        .ok_or(HarnessError::ScaleOverflow)?;
    if q == 0 {
        return Err(HarnessError::ProbeUnderflow);
    }
    Ok(q)
}

/// Operador canônico `SealedState -> Regime` em precedência estrita não-comutativa.
#[must_use]
pub fn step(state: &SealedState) -> Regime {
    // 1. Preempção por latência de sobrevivência (vence até instrumento incompleto)
    if state.tts_ms < state.ttr_eff_ms {
        let cause = if state.gov_channel_ok {
            HaltCause::SurvivalLatency
        } else {
            HaltCause::SurvivalAndGovernance
        };
        return Regime::AlgedonicHalt(cause);
    }

    // 2. Q1: Instrumento incompleto entra em quarentena no sítio faltante
    let readings = match state.instrument {
        Instrument::Incomplete(site) => return Regime::Quarantine(site),
        Instrument::Sealed(r) => r,
    };

    // 3. Q2: Canal de governança ou pisos vitais/governança abaixo do limiar selado
    let vital_min = if readings[3] < readings[4] {
        readings[3]
    } else {
        readings[4]
    };
    let gov_min = if readings[5] < readings[6] {
        readings[5]
    } else {
        readings[6]
    };
    if !state.gov_channel_ok
        || vital_min < state.thresholds.accept_ppm
        || gov_min < state.thresholds.accept_ppm
    {
        return Regime::InwardAction;
    }

    // 4. Q3: Geometria de identificação (L, C, U)
    let b = state.bounds;
    if b.lower_ppm > b.capacity_ppm || (b.lower_ppm == b.capacity_ppm && b.capacity_ppm < b.upper_ppm)
    {
        Regime::BufferedAction
    } else if b.lower_ppm < b.capacity_ppm && b.capacity_ppm < b.upper_ppm {
        match probe_fraction(b) {
            Ok(fraction_ppm) => Regime::ReversibleProbe { fraction_ppm },
            Err(_) => Regime::NoAction,
        }
    } else {
        Regime::NoAction
    }
}

/// Leitura de um eixo da Tríade para o predicado de aceitação.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AxisReading {
    pub count: usize,
    pub weakest: Score,
    pub weakest_site: GuardSite,
}

impl AxisReading {
    #[must_use]
    pub const fn new(count: usize, weakest: Score, weakest_site: GuardSite) -> Self {
        Self {
            count,
            weakest,
            weakest_site,
        }
    }
}

/// As três leituras axiais na ordem fixa da dobra de Leontief.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AxialReadings {
    pub epi: AxisReading,
    pub vital: AxisReading,
    pub gov: AxisReading,
}

impl AxialReadings {
    #[must_use]
    pub const fn new(epi: AxisReading, vital: AxisReading, gov: AxisReading) -> Self {
        Self { epi, vital, gov }
    }
}

/// Motivo de recusa estrutural em `Verdict::Unparsable`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnparsableReason {
    Skeleton,
    BudgetExceeded,
    UnverifiedCitation,
    AxialCoverage,
    MarginMissing,
}

impl UnparsableReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Skeleton => "skeleton",
            Self::BudgetExceeded => "budget_exceeded",
            Self::UnverifiedCitation => "unverified_citation",
            Self::AxialCoverage => "axial_coverage",
            Self::MarginMissing => "margin_missing",
        }
    }

    #[must_use]
    pub const fn label_pt(self) -> &'static str {
        match self {
            Self::Skeleton => "Esqueleto inválido",
            Self::BudgetExceeded => "Orçamento excedido",
            Self::UnverifiedCitation => "Citação não verificada no arquivo",
            Self::AxialCoverage => "Cobertura axial incompleta",
            Self::MarginMissing => "Margem ausente (ausência != zero)",
        }
    }
}

/// Os 4 vereditos do predicado de aceitação em precedência estrita.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Interior {
        fold_ppm: i64,
    },
    Boundary {
        fold_ppm: i64,
        weakest_site: GuardSite,
        weakest_axis: Axis,
    },
    Collapse {
        fold_ppm: i64,
        weakest_site: GuardSite,
        weakest_axis: Axis,
    },
    Unparsable(UnparsableReason),
}

impl Verdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Interior { .. } => "interior",
            Self::Boundary { .. } => "boundary",
            Self::Collapse { .. } => "collapse",
            Self::Unparsable(_) => "unparsable",
        }
    }

    #[must_use]
    pub const fn label_pt(self) -> &'static str {
        match self {
            Self::Interior { .. } => "Interior (Margem íntegra)",
            Self::Boundary { .. } => "Fronteira (Zona crítica)",
            Self::Collapse { .. } => "Colapso de Margem (Piso violado)",
            Self::Unparsable(_) => "Não-analisável (Quarentena)",
        }
    }

    #[must_use]
    pub const fn fold_ppm(self) -> Option<i64> {
        match self {
            Self::Interior { fold_ppm }
            | Self::Boundary { fold_ppm, .. }
            | Self::Collapse { fold_ppm, .. } => Some(fold_ppm),
            Self::Unparsable(_) => None,
        }
    }

    #[must_use]
    pub const fn weakest_site(self) -> Option<GuardSite> {
        match self {
            Self::Boundary { weakest_site, .. } | Self::Collapse { weakest_site, .. } => {
                Some(weakest_site)
            }
            Self::Interior { .. } | Self::Unparsable(_) => None,
        }
    }
}

/// Transcrição selada após execução do modelo para julgamento por `accept`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SealedTranscript {
    budget: Budget,
    readings: AxialReadings,
    thresholds: Thresholds,
    skeleton_ok: bool,
    unverified_citations: usize,
}

impl SealedTranscript {
    pub fn seal(
        tape: ControlTape,
        budget: Budget,
        readings: AxialReadings,
        thresholds: Thresholds,
        skeleton_ok: bool,
        unverified_citations: usize,
    ) -> Result<Self, HarnessError> {
        if !matches!(tape, ControlTape::Attested) {
            return Err(HarnessError::TapeUnsealed);
        }
        if thresholds.accept_ppm < 0
            || thresholds.accept_ppm > HARNESS_SCALE
            || thresholds.band_width_ppm < 0
            || thresholds.band_width_ppm > HARNESS_SCALE
        {
            return Err(HarnessError::ScaleOverflow);
        }
        if budget.limit_ms < 0 || budget.elapsed_ms < 0 {
            return Err(HarnessError::NegativeClock);
        }
        for score in [
            readings.epi.weakest,
            readings.vital.weakest,
            readings.gov.weakest,
        ] {
            if let Score::Present(v) = score
                && !(0..=HARNESS_SCALE).contains(&v)
            {
                return Err(HarnessError::ScaleOverflow);
            }
        }
        Ok(Self {
            budget,
            readings,
            thresholds,
            skeleton_ok,
            unverified_citations,
        })
    }
}

/// Predicado de aceitação em 5 estágios não-comutativos (`SealedTranscript -> Verdict`).
#[must_use]
pub fn accept(transcript: &SealedTranscript) -> Verdict {
    // Estágio 1: esqueleto sintático, orçamento e citações verificadas
    if !transcript.skeleton_ok {
        return Verdict::Unparsable(UnparsableReason::Skeleton);
    }
    if transcript.budget.elapsed_ms > transcript.budget.limit_ms
        || transcript.budget.used_tools > transcript.budget.max_tools
    {
        return Verdict::Unparsable(UnparsableReason::BudgetExceeded);
    }
    if transcript.unverified_citations > 0 {
        return Verdict::Unparsable(UnparsableReason::UnverifiedCitation);
    }

    // Estágio 2: cobertura axial (cada eixo da Tríade precisa de >= 1 leitura)
    let r = transcript.readings;
    if r.epi.count == 0 || r.vital.count == 0 || r.gov.count == 0 {
        return Verdict::Unparsable(UnparsableReason::AxialCoverage);
    }

    // Estágio 3: finitude (ausência não é zero)
    let (epi_val, vital_val, gov_val) = match (r.epi.weakest, r.vital.weakest, r.gov.weakest) {
        (Score::Present(e), Score::Present(v), Score::Present(g)) => (e, v, g),
        _ => return Verdict::Unparsable(UnparsableReason::MarginMissing),
    };

    // Estágio 4: dobra de Leontief — min(S_epi, S_vital, S_gov)
    let (mut fold_ppm, mut weakest_site, mut weakest_axis) =
        (epi_val, r.epi.weakest_site, Axis::Epistemic);
    if vital_val < fold_ppm {
        fold_ppm = vital_val;
        weakest_site = r.vital.weakest_site;
        weakest_axis = Axis::Vital;
    }
    if gov_val < fold_ppm {
        fold_ppm = gov_val;
        weakest_site = r.gov.weakest_site;
        weakest_axis = Axis::Governance;
    }

    if fold_ppm < transcript.thresholds.accept_ppm {
        return Verdict::Collapse {
            fold_ppm,
            weakest_site,
            weakest_axis,
        };
    }

    // Estágio 5: banda de fronteira acima do limiar
    let frontier_ceiling = transcript
        .thresholds
        .accept_ppm
        .saturating_add(transcript.thresholds.band_width_ppm);
    if fold_ppm < frontier_ceiling {
        Verdict::Boundary {
            fold_ppm,
            weakest_site,
            weakest_axis,
        }
    } else {
        Verdict::Interior { fold_ppm }
    }
}

/// Visão somente-leitura do diagnóstico emitido por `diagnose`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DiagnosisView {
    pub regime: Regime,
    pub verdict: Verdict,
}

/// Diagnóstico opaco: relata apenas estado e veredito sem jamais acionar ações.
pub struct Diagnosis {
    regime: Regime,
    verdict: Verdict,
}

impl Diagnosis {
    #[must_use]
    pub const fn view(&self) -> DiagnosisView {
        DiagnosisView {
            regime: self.regime,
            verdict: self.verdict,
        }
    }
}

/// Função de diagnóstico estritamente separada de ação (`diagnose` nunca muda o mundo).
#[must_use]
pub const fn diagnose(regime: Regime, verdict: Verdict) -> Diagnosis {
    Diagnosis { regime, verdict }
}

/// Gera o hash SHA-256 canônico do recibo da execução do harness (sem armazenar PII).
#[must_use]
pub fn compute_harness_receipt_hash(
    regime_code: &str,
    verdict_code: &str,
    weakest_site: Option<&str>,
    prompt_sha256: &str,
    evidence_hashes: &[&str],
) -> String {
    let joined = evidence_hashes.join(",");
    let site = weakest_site.unwrap_or("none");
    let canonical = format!(
        "capiba:stochology-harness:v1|regime={regime_code}|verdict={verdict_code}|site={site}|prompt={prompt_sha256}|evidence={joined}"
    );
    sha256_hex(canonical.as_bytes())
}

/// Constrói `AxialReadings` a partir dos 7 escores de sítios `T1`–`T7`.
#[must_use]
pub fn axial_readings_from_sites(scores: [Score; 7]) -> AxialReadings {
    fn fold_slice(pairs: &[(GuardSite, Score)]) -> AxisReading {
        let mut present_cnt = 0usize;
        let mut missing_site = None;
        let mut min_val = i64::MAX;
        let mut min_site = pairs[0].0;
        for &(site, score) in pairs {
            match score {
                Score::Present(v) => {
                    present_cnt += 1;
                    if v < min_val {
                        min_val = v;
                        min_site = site;
                    }
                }
                Score::Missing => {
                    if missing_site.is_none() {
                        missing_site = Some(site);
                    }
                }
            }
        }
        if let Some(ms) = missing_site {
            AxisReading::new(pairs.len(), Score::Missing, ms)
        } else if present_cnt == 0 {
            AxisReading::new(0, Score::Missing, pairs[0].0)
        } else {
            AxisReading::new(pairs.len(), Score::Present(min_val), min_site)
        }
    }

    let epi = fold_slice(&[
        (GuardSite::T1Framing, scores[0]),
        (GuardSite::T2Refutation, scores[1]),
        (GuardSite::T3ArchiveOmission, scores[2]),
    ]);
    let vital = fold_slice(&[
        (GuardSite::T4Formalization, scores[3]),
        (GuardSite::T5VitalMargin, scores[4]),
    ]);
    let gov = fold_slice(&[
        (GuardSite::T6Performativity, scores[5]),
        (GuardSite::T7IntegralGovernance, scores[6]),
    ]);
    AxialReadings::new(epi, vital, gov)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fde_merge_detects_paraconsistent_conflict() {
        let official = Filter1Claim::new(FdeState::True, LocalConsistency::Consistent, Some(700_000));
        let field = Filter1Claim::new(FdeState::False, LocalConsistency::Consistent, Some(300_000));
        let merged = official.merge_claim(field);
        assert_eq!(merged.fde, FdeState::Both);
        assert_eq!(merged.consistency, LocalConsistency::Contested);
        assert_eq!(merged.margin_ppm, Some(300_000));
        assert!(!merged.can_seal());
    }

    #[test]
    fn step_enforces_precedence_and_all_regimes() {
        let th = Thresholds {
            accept_ppm: 400_000,
            band_width_ppm: 150_000,
        };
        let sealed_ok = Instrument::Sealed([700_000; 7]);

        // Preempção por latência vence até instrumento incompleto
        let halt = SealedState::seal(
            ControlTape::Attested,
            Bounds {
                lower_ppm: 600_000,
                upper_ppm: 900_000,
                capacity_ppm: 300_000,
            },
            Instrument::Incomplete(GuardSite::T3ArchiveOmission),
            th,
            100,
            500,
            true,
        )
        .unwrap();
        assert_eq!(step(&halt), Regime::AlgedonicHalt(HaltCause::SurvivalLatency));

        // Q1: instrumento incompleto -> Quarantine
        let q = SealedState::seal(
            ControlTape::Attested,
            Bounds {
                lower_ppm: 600_000,
                upper_ppm: 900_000,
                capacity_ppm: 300_000,
            },
            Instrument::Incomplete(GuardSite::T3ArchiveOmission),
            th,
            500,
            100,
            true,
        )
        .unwrap();
        assert_eq!(step(&q), Regime::Quarantine(GuardSite::T3ArchiveOmission));

        // Q2: governança / vital abaixo do piso -> InwardAction
        let inward = SealedState::seal(
            ControlTape::Attested,
            Bounds {
                lower_ppm: 600_000,
                upper_ppm: 900_000,
                capacity_ppm: 300_000,
            },
            Instrument::Sealed([700_000, 700_000, 700_000, 700_000, 700_000, 200_000, 700_000]),
            th,
            500,
            100,
            true,
        )
        .unwrap();
        assert_eq!(step(&inward), Regime::InwardAction);

        // Q3a: L > C -> BufferedAction
        let buffered = SealedState::seal(
            ControlTape::Attested,
            Bounds {
                lower_ppm: 500_000,
                upper_ppm: 800_000,
                capacity_ppm: 300_000,
            },
            sealed_ok,
            th,
            500,
            100,
            true,
        )
        .unwrap();
        assert_eq!(step(&buffered), Regime::BufferedAction);

        // Q3b: L < C < U -> ReversibleProbe com truncamento exato
        let probe = SealedState::seal(
            ControlTape::Attested,
            Bounds {
                lower_ppm: 120_000,
                upper_ppm: 400_000,
                capacity_ppm: 200_000,
            },
            sealed_ok,
            th,
            500,
            100,
            true,
        )
        .unwrap();
        assert_eq!(
            step(&probe),
            Regime::ReversibleProbe {
                fraction_ppm: 714_285
            }
        );

        // Q3c: U <= C -> NoAction
        let no_act = SealedState::seal(
            ControlTape::Attested,
            Bounds {
                lower_ppm: 100_000,
                upper_ppm: 300_000,
                capacity_ppm: 500_000,
            },
            sealed_ok,
            th,
            500,
            100,
            true,
        )
        .unwrap();
        assert_eq!(step(&no_act), Regime::NoAction);
    }

    #[test]
    fn accept_enforces_five_non_commuting_stages() {
        let th = Thresholds {
            accept_ppm: 400_000,
            band_width_ppm: 150_000,
        };
        let budget_ok = Budget {
            limit_ms: 25_000,
            elapsed_ms: 1_200,
            max_tools: 4,
            used_tools: 1,
        };
        let readings_interior = axial_readings_from_sites([
            Score::Present(900_000),
            Score::Present(800_000),
            Score::Present(750_000),
            Score::Present(700_000),
            Score::Present(720_000),
            Score::Present(680_000),
            Score::Present(850_000),
        ]);

        // Estágio 1: citação não verificada ganha até de colapso
        let readings_collapse = axial_readings_from_sites([
            Score::Present(900_000),
            Score::Present(800_000),
            Score::Present(100_000),
            Score::Present(700_000),
            Score::Present(720_000),
            Score::Present(680_000),
            Score::Present(850_000),
        ]);
        let bad_cite = SealedTranscript::seal(
            ControlTape::Attested,
            budget_ok,
            readings_collapse,
            th,
            true,
            1,
        )
        .unwrap();
        assert_eq!(
            accept(&bad_cite),
            Verdict::Unparsable(UnparsableReason::UnverifiedCitation)
        );

        // Estágio 3: ausência não é zero -> MarginMissing
        let missing = axial_readings_from_sites([
            Score::Present(900_000),
            Score::Present(800_000),
            Score::Missing,
            Score::Present(700_000),
            Score::Present(720_000),
            Score::Present(680_000),
            Score::Present(850_000),
        ]);
        let miss_tx =
            SealedTranscript::seal(ControlTape::Attested, budget_ok, missing, th, true, 0).unwrap();
        assert_eq!(
            accept(&miss_tx),
            Verdict::Unparsable(UnparsableReason::MarginMissing)
        );

        // Estágio 4: dobra de Leontief < accept -> Collapse no sítio T3
        let col_tx = SealedTranscript::seal(
            ControlTape::Attested,
            budget_ok,
            readings_collapse,
            th,
            true,
            0,
        )
        .unwrap();
        assert_eq!(
            accept(&col_tx),
            Verdict::Collapse {
                fold_ppm: 100_000,
                weakest_site: GuardSite::T3ArchiveOmission,
                weakest_axis: Axis::Epistemic,
            }
        );

        // Estágio 5: banda de fronteira vs Interior
        let boundary_readings = axial_readings_from_sites([
            Score::Present(900_000),
            Score::Present(800_000),
            Score::Present(750_000),
            Score::Present(700_000),
            Score::Present(720_000),
            Score::Present(450_000),
            Score::Present(850_000),
        ]);
        let b_tx = SealedTranscript::seal(
            ControlTape::Attested,
            budget_ok,
            boundary_readings,
            th,
            true,
            0,
        )
        .unwrap();
        assert_eq!(
            accept(&b_tx),
            Verdict::Boundary {
                fold_ppm: 450_000,
                weakest_site: GuardSite::T6Performativity,
                weakest_axis: Axis::Governance,
            }
        );

        let i_tx = SealedTranscript::seal(
            ControlTape::Attested,
            budget_ok,
            readings_interior,
            th,
            true,
            0,
        )
        .unwrap();
        assert_eq!(
            accept(&i_tx),
            Verdict::Interior { fold_ppm: 680_000 }
        );

        let diag = diagnose(Regime::BufferedAction, accept(&i_tx));
        assert_eq!(diag.view().regime, Regime::BufferedAction);
        let h1 = compute_harness_receipt_hash(
            "buffered_action",
            "interior",
            None,
            "abcd",
            &["1111", "2222"],
        );
        assert_eq!(h1.len(), 64);
    }
}
