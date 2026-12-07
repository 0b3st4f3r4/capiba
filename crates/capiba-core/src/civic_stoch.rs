//! Integração estocológica cívica do Capiba sobre [`capiba_stoch`] (`#![no_std]` + `alloc`, zero float).
//!
//! Substitui a antiga cópia manual de 1.078 linhas em `harness.rs` delegando `step`, `accept`,
//! `probe_fraction`, lógica paraconsistente `FDE`/`LFI`, semântica de Codd (`CoddValue`),
//! cegueira amostral (Meng / Chao2), CRDTs causais-conservadores e interface de divulgação
//! em 2 níveis (`<= 10 bits/s`) diretamente ao kernel verificado `capiba-stoch`.

use alloc::format;
use alloc::string::String;

pub use capiba_stoch::core;
pub use capiba_stoch::crdt::{
    EquivocationCertificate, ExilePhase, RehabLattice, RehabPolicy, SignedWitness,
    SpentCapabilities, WitnessOutcome, cross_witness_reconcile, cross_witness_reconcile_quorum,
};
pub use capiba_stoch::disclosure::{
    BindingAxisTag, CoddStatusTag, Level1Cue, RegimeTag,
};
pub use capiba_stoch::math::{
    CoddValue, MathError, OperatorError, UNIT, chao2_two_list_lower_bound, epistemic,
    paraconsistent,
};

use crate::sha256::sha256_hex;

/// Unidade inteira de ponto fixo (`1.000000 = 100%`).
pub const HARNESS_SCALE: i64 = core::SCALE;

pub use capiba_stoch::core::{Axis, ControlTape, Score};
pub use capiba_stoch::math::paraconsistent::{
    AnnotatedEvidence, FdeState, Filter1Claim as StochFilter1Claim, LocalConsistency,
};

/// Avaliação determinística de ponto cego de arquivo (Chao2 + equação de Meng + Kish DEFF).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlindSpotAssessment {
    pub chao2_total_lower_bound: i64,
    pub unobserved_lower_bound: i64,
    pub observed_union: u64,
    pub effective_n: i64,
    pub meng_abs_bias_ppm: i64,
    pub meng_signed_bias_ppm: i64,
    pub debiased_level_ppm: i64,
}

/// Regime escolhido para captura-recaptura em duas listas (`DEC-034`, Cap. 06 / Cap. 34).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CaptureRecaptureEstimator {
    /// Listas dependentes/subconjunto (ex.: PNCP x S3*) ou sobreposição nula: cálculo recusado.
    RefusedDependentOrZeroOverlap,
    /// Heterogeneidade simétrica ($M_h$, coberturas comparáveis `max <= 2*min`): usa `Chao2`.
    Chao2LowerBound,
    /// Assimetria entre listas ($M_t$, `max > 2*min`): usa estimador de Chapman sem superestimar via Chao2.
    ChapmanAsymmetricMt,
}

/// Resultado da captura-recaptura com guarda contra listas dependentes ou assimétricas (`DEC-034`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SafeCaptureRecaptureOut {
    pub estimator: CaptureRecaptureEstimator,
    pub observed_union: u64,
    pub unseen_estimate: Option<i64>,
    pub total_estimate: Option<i64>,
    pub asymmetry_warning: bool,
}

/// Wrapper seguro sobre [`chao2_two_list_lower_bound`] (`DEC-034`):
/// recusa listas dependentes ou `n11 == 0`, aplica `Chao2` apenas quando as coberturas são
/// comparáveis (`max(n10, n01) <= 2 * min(n10, n01)` ou ambos 0) e usa Chapman quando há assimetria $M_t$.
pub fn safe_two_list_capture_recapture(
    list_a_only: u64,
    list_b_only: u64,
    both_lists: u64,
    lists_independent: bool,
) -> Result<SafeCaptureRecaptureOut, OperatorError> {
    let observed_union = list_a_only
        .saturating_add(list_b_only)
        .saturating_add(both_lists);
    if !lists_independent || both_lists == 0 {
        return Ok(SafeCaptureRecaptureOut {
            estimator: CaptureRecaptureEstimator::RefusedDependentOrZeroOverlap,
            observed_union,
            unseen_estimate: None,
            total_estimate: None,
            asymmetry_warning: false,
        });
    }

    let n_a = u128::from(list_a_only).saturating_add(u128::from(both_lists));
    let n_b = u128::from(list_b_only).saturating_add(u128::from(both_lists));
    let min_cov = n_a.min(n_b);
    let max_cov = n_a.max(n_b);
    let comparable_coverage = max_cov <= min_cov.saturating_mul(2);

    let observed_i64 = i64::try_from(observed_union).map_err(|_| OperatorError::Overflow)?;
    if comparable_coverage {
        let chao2_unseen_scaled = chao2_two_list_lower_bound(list_a_only, list_b_only, both_lists)
            .map_err(|err| match err {
                MathError::InvalidDomain(msg) => OperatorError::OutOfRange(msg),
                MathError::Overflow => OperatorError::Overflow,
            })?;
        let unseen = (chao2_unseen_scaled / UNIT).max(0);
        return Ok(SafeCaptureRecaptureOut {
            estimator: CaptureRecaptureEstimator::Chao2LowerBound,
            observed_union,
            unseen_estimate: Some(unseen),
            total_estimate: Some(observed_i64.saturating_add(unseen)),
            asymmetry_warning: false,
        });
    }

    // Assimetria severa (Modelo M_t): estimador de Chapman ((n_a + 1)(n_b + 1))/(n_11 + 1) - 1
    let denom = u128::from(both_lists).saturating_add(1);
    let chapman_num = (n_a + 1)
        .checked_mul(n_b + 1)
        .ok_or(OperatorError::Overflow)?;
    let chapman_total_u128 = chapman_num / denom;
    let total = i64::try_from(chapman_total_u128.saturating_sub(1))
        .map_err(|_| OperatorError::Overflow)?
        .max(observed_i64);
    let unseen = total.saturating_sub(observed_i64);
    Ok(SafeCaptureRecaptureOut {
        estimator: CaptureRecaptureEstimator::ChapmanAsymmetricMt,
        observed_union,
        unseen_estimate: Some(unseen),
        total_estimate: Some(total),
        asymmetry_warning: true,
    })
}

/// Motivo de falha em captura-recaptura / verificação de arquivo (`DEC-034`, `Cap. 45`).
// `evaluate_archive_blind_spot` foi removida em `Wave 4A` (`DEC-079`) por contornar `DEC-034`
// e aplicar `corrected_level` pontual sem caller em produção; manter `safe_two_list_capture_recapture`.
/// Afirmação pré-decisional no Filtro I antes da selagem, respaldada por [`StochFilter1Claim`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Filter1Claim {
    pub fde: FdeState,
    pub consistency: LocalConsistency,
    pub margin_ppm: Option<i64>,
}

impl Filter1Claim {
    #[must_use]
    pub const fn new(
        fde: FdeState,
        consistency: LocalConsistency,
        margin_ppm: Option<i64>,
    ) -> Self {
        Self {
            fde,
            consistency,
            margin_ppm,
        }
    }

    /// Converte para o contêiner canônico `StochFilter1Claim` com semântica de Codd.
    #[must_use]
    pub const fn into_stoch_claim(self) -> StochFilter1Claim {
        let value = match self.margin_ppm {
            Some(m) => CoddValue::Known(m),
            None => CoddValue::ApplicableUnknown,
        };
        StochFilter1Claim::new(value, self.fde, self.consistency)
    }

    /// Reconcilia duas fontes pré-decisionalmente via [`StochFilter1Claim::merge_claim`].
    #[must_use]
    pub const fn merge_claim(self, other: Self) -> Self {
        let merged = self.into_stoch_claim().merge_claim(other.into_stoch_claim());
        let margin_ppm = match (self.margin_ppm, other.margin_ppm) {
            (Some(a), Some(b)) => Some(if a < b { a } else { b }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        Self {
            fde: merged.fde,
            consistency: merged.consistency,
            margin_ppm,
        }
    }

    /// Só pode ser selada diretamente sem mediação se for consistente e determinada (`True` ou `False`).
    #[must_use]
    pub const fn can_seal(self) -> bool {
        self.into_stoch_claim().can_seal()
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
    pub const fn from_core_site(site: core::Site) -> Self {
        match site {
            core::Site::T1 => Self::T1Framing,
            core::Site::T2 => Self::T2Refutation,
            core::Site::T3 => Self::T3ArchiveOmission,
            core::Site::T4 => Self::T4Formalization,
            core::Site::T5 => Self::T5VitalMargin,
            core::Site::T6 => Self::T6Performativity,
            core::Site::T7 => Self::T7IntegralGovernance,
        }
    }

    #[must_use]
    pub const fn to_core_site(self) -> core::Site {
        match self {
            Self::T1Framing => core::Site::T1,
            Self::T2Refutation => core::Site::T2,
            Self::T3ArchiveOmission => core::Site::T3,
            Self::T4Formalization => core::Site::T4,
            Self::T5VitalMargin => core::Site::T5,
            Self::T6Performativity => core::Site::T6,
            Self::T7IntegralGovernance => core::Site::T7,
        }
    }

    #[must_use]
    pub const fn to_missing_slot(self) -> core::MissingSlot {
        match self {
            Self::T1Framing => core::MissingSlot::T1,
            Self::T2Refutation => match core::MissingSlot::new(2) {
                Some(s) => s,
                None => core::MissingSlot::T1,
            },
            Self::T3ArchiveOmission => match core::MissingSlot::new(3) {
                Some(s) => s,
                None => core::MissingSlot::T1,
            },
            Self::T4Formalization => match core::MissingSlot::new(4) {
                Some(s) => s,
                None => core::MissingSlot::T1,
            },
            Self::T5VitalMargin => core::MissingSlot::T5,
            Self::T6Performativity => match core::MissingSlot::new(6) {
                Some(s) => s,
                None => core::MissingSlot::T1,
            },
            Self::T7IntegralGovernance => match core::MissingSlot::new(7) {
                Some(s) => s,
                None => core::MissingSlot::T1,
            },
        }
    }

    #[must_use]
    pub const fn axis(self) -> Axis {
        self.to_core_site().axis()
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
        (self.to_core_site().code() as usize) - 1
    }
}

/// Estado do instrumento de observação nos 7 sítios.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Instrument {
    Incomplete(GuardSite),
    Sealed([i64; 7]),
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

/// Causa de interrupção algedônica imediata por latência vital ou falha de canal/operação irreversível.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HaltCause {
    SurvivalLatency,
    GovernanceCorruption,
    SurvivalAndGovernance,
    IrreversibleProbeRefused,
    LethalOmissionImpasse,
}

impl HaltCause {
    #[must_use]
    pub const fn label_pt(self) -> &'static str {
        match self {
            Self::SurvivalLatency => "Latência de sobrevivência (TTS < TTR)",
            Self::GovernanceCorruption => "Corrupção de canal de governança",
            Self::SurvivalAndGovernance => "Latência de sobrevivência e falha de governança",
            Self::IrreversibleProbeRefused => "Sonda irreversível recusada (proteção de margem vital)",
            Self::LethalOmissionImpasse => "Impasse binário por omissão letal irreversível",
        }
    }
}

/// Os 6 regimes operacionais emitidos exclusivamente pelo operador [`step`] de `capiba-stoch`.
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

impl From<core::Error> for HarnessError {
    fn from(err: core::Error) -> Self {
        match err {
            core::Error::TapeUnsealed => Self::TapeUnsealed,
            core::Error::BoundsInverted | core::Error::BoundaryUnlicensed => Self::BoundsInverted,
            core::Error::ProbeUnderflow => Self::ProbeUnderflow,
            core::Error::AggregateForbidden
            | core::Error::ScaleOverflow
            | core::Error::CapacityNonPositive
            | core::Error::ReserveNegative
            | core::Error::ExtentMissing
            | core::Error::AxisUnguarded
            | core::Error::SitePropositionMismatch
            | core::Error::AbiMismatch => Self::ScaleOverflow,
        }
    }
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
    reversible: bool,
    reopen_sealed: bool,
}

impl SealedState {
    /// Sela um estado assumindo sonda reversível (`reversible = true`).
    pub fn seal(
        tape: ControlTape,
        bounds: Bounds,
        instrument: Instrument,
        thresholds: Thresholds,
        tts_ms: i64,
        ttr_eff_ms: i64,
        gov_channel_ok: bool,
    ) -> Result<Self, HarnessError> {
        Self::seal_with_reversibility(
            tape,
            bounds,
            instrument,
            thresholds,
            tts_ms,
            ttr_eff_ms,
            gov_channel_ok,
            true,
        )
    }

    /// Sela um estado verificando atestação, inversão de limites, escala (`band_width_ppm > 0`), relógios e reversibilidade explícita.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_with_reversibility(
        tape: ControlTape,
        bounds: Bounds,
        instrument: Instrument,
        thresholds: Thresholds,
        tts_ms: i64,
        ttr_eff_ms: i64,
        gov_channel_ok: bool,
        reversible: bool,
    ) -> Result<Self, HarnessError> {
        if !matches!(tape, ControlTape::Attested) {
            return Err(HarnessError::TapeUnsealed);
        }
        if bounds.lower_ppm > bounds.upper_ppm
            || !(0..=HARNESS_SCALE).contains(&bounds.lower_ppm)
            || !(0..=HARNESS_SCALE).contains(&bounds.upper_ppm)
            || !(0..=HARNESS_SCALE).contains(&bounds.capacity_ppm)
        {
            return Err(HarnessError::BoundsInverted);
        }
        if !(0..=HARNESS_SCALE).contains(&thresholds.accept_ppm)
            || !(1..=HARNESS_SCALE).contains(&thresholds.band_width_ppm)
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
            reversible,
            reopen_sealed: false,
        })
    }

    /// Marca reabertura contra-indutiva atestada no quadro (`T1`).
    #[must_use]
    pub const fn with_reopen_sealed(mut self, reopen_sealed: bool) -> Self {
        self.reopen_sealed = reopen_sealed;
        self
    }

    #[must_use]
    pub const fn instrument(&self) -> Instrument {
        self.instrument
    }
}

/// Fração de sonda reversível `a*_MMR = (U - C) / (U - L)` delegada a [`core::probe_fraction`].
pub fn probe_fraction(bounds: Bounds) -> Result<i64, HarnessError> {
    let core_bounds = core::Bounds::new(bounds.lower_ppm, bounds.upper_ppm, 1_000, 0);
    core::probe_fraction(core_bounds, bounds.capacity_ppm).map_err(HarnessError::from)
}

/// Operador canônico `SealedState -> Regime` delegado ao kernel [`core::step`] de `capiba-stoch`.
#[must_use]
pub fn step(state: &SealedState) -> Regime {
    // Shift uniforme (+1) apenas quando capacity_ppm == 0 para satisfazer Capacity > 0 em core::State::seal
    // preservando exatamente toda relação de ordem (L, C, U) e (U - C) / (U - L).
    let shift = i64::from(state.bounds.capacity_ppm == 0);
    let core_bounds = core::Bounds::new(
        state.bounds.lower_ppm + shift,
        state.bounds.upper_ppm + shift,
        1_000,
        0,
    );
    let core_capacity = core::Capacity::new(state.bounds.capacity_ppm + shift, 0, HARNESS_SCALE);

    let (core_instrument, vital_breached, gov_breached) = match state.instrument {
        Instrument::Incomplete(site) => (
            core::Instrument::Incomplete(site.to_missing_slot()),
            false,
            false,
        ),
        Instrument::Sealed(r) => {
            let vital_min = r[3].min(r[4]);
            let gov_min = r[5].min(r[6]);
            (
                core::Instrument::Sealed(core::SevenReadings::new(r)),
                vital_min < state.thresholds.accept_ppm,
                !state.gov_channel_ok || gov_min < state.thresholds.accept_ppm,
            )
        }
    };

    // Preserva exatamente a precedência do kernel `capiba_stoch::core::step`:
    // `!gov_channel_ok` sempre aciona `AlgedonicHalt(GovernanceChannel)` (ou `SurvivalAndGovernance`
    // se `tts_ms < ttr_eff_ms`).
    let params = core::Params::new(
        state.tts_ms.min(core::MAX_ABS),
        state.ttr_eff_ms.min(core::MAX_ABS),
        state.reversible,
        vital_breached,
        gov_breached,
        !state.gov_channel_ok,
        core::Thresholds::new(
            state.thresholds.accept_ppm,
            state.thresholds.band_width_ppm,
        ),
    )
    .with_reopen_sealed(state.reopen_sealed);

    let Ok(core_state) = core::State::seal(
        ControlTape::Attested,
        core_bounds,
        core_capacity,
        core::Guards::new(core_instrument),
        params,
    ) else {
        return Regime::Quarantine(GuardSite::T1Framing);
    };

    match core::step(&core_state) {
        Ok(core::Regime::BufferedAction) => Regime::BufferedAction,
        Ok(core::Regime::ReversibleFractionalProbe { fraction }) => Regime::ReversibleProbe {
            fraction_ppm: fraction,
        },
        Ok(core::Regime::InwardAction { .. }) => Regime::InwardAction,
        Ok(core::Regime::Quarantine { missing }) => {
            Regime::Quarantine(GuardSite::from_core_site(missing.site()))
        }
        Ok(core::Regime::AlgedonicHalt { cause }) => {
            let mapped = match cause {
                core::HaltCause::SurvivalLatency => HaltCause::SurvivalLatency,
                core::HaltCause::GovernanceChannel => HaltCause::GovernanceCorruption,
                core::HaltCause::IrreversibleProbeRefused => HaltCause::IrreversibleProbeRefused,
                core::HaltCause::LethalOmissionImpasse => HaltCause::LethalOmissionImpasse,
                core::HaltCause::SurvivalAndGovernance => HaltCause::SurvivalAndGovernance,
            };
            Regime::AlgedonicHalt(mapped)
        }
        Ok(core::Regime::NoAction) => Regime::NoAction,
        Err(_) => Regime::Quarantine(GuardSite::T1Framing),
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
    CounterInductiveReopen,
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
            Self::CounterInductiveReopen => "counter_inductive_reopen",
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
            Self::CounterInductiveReopen => "Reabertura contra-indutiva bloqueada",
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
    reopen_sealed: bool,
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
        if !(0..=HARNESS_SCALE).contains(&thresholds.accept_ppm)
            || !(0..=HARNESS_SCALE).contains(&thresholds.band_width_ppm)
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
            reopen_sealed: false,
        })
    }

    /// Marca reabertura contra-indutiva atestada (`CounterInductiveReopen`, `T1`).
    #[must_use]
    pub const fn with_reopen_sealed(mut self, reopen_sealed: bool) -> Self {
        self.reopen_sealed = reopen_sealed;
        self
    }
}

/// Predicado de aceitação em 5 estágios não-comutativos delegado a [`core::accept`].
#[must_use]
pub fn accept(transcript: &SealedTranscript) -> Verdict {
    // Estágio 1: checagens preliminares de esqueleto/ferramentas/citações do domínio Capiba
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
    if transcript.reopen_sealed {
        return Verdict::Unparsable(UnparsableReason::CounterInductiveReopen);
    }

    let r = transcript.readings;
    let core_axes = core::AxialReadings::new(
        core::AxisReading::new(r.epi.count, r.epi.weakest),
        core::AxisReading::new(r.vital.count, r.vital.weakest),
        core::AxisReading::new(r.gov.count, r.gov.weakest),
    );

    // Determina eixo/sítio mais fraco caso todas as leituras estejam presentes
    let (fold_ppm, weakest_site, prop) = match (
        r.epi.weakest.value(),
        r.vital.weakest.value(),
        r.gov.weakest.value(),
    ) {
        (Some(e), Some(v), Some(g)) => {
            let mut fold = e;
            let mut site = r.epi.weakest_site;
            let mut prop = core::Proposition::P1Epistemic;
            if v < fold {
                fold = v;
                site = r.vital.weakest_site;
                prop = core::Proposition::P2Vital;
            }
            if g < fold {
                fold = g;
                site = r.gov.weakest_site;
                prop = core::Proposition::P3Governance;
            }
            (Some(fold), Some(site), Some(prop))
        }
        _ => (None, None, None),
    };

    // Preserva estágios não-comutativos 2 (AxialCoverage) e 3 (MarginMissing) antes de tratar
    // `band_width_ppm == 0` para nunca emitir `Interior` indevidamente.
    let core_band_width = if transcript.thresholds.band_width_ppm == 0 {
        if r.epi.count == 0 || r.vital.count == 0 || r.gov.count == 0 {
            return Verdict::Unparsable(UnparsableReason::AxialCoverage);
        }
        let Some(fold) = fold_ppm else {
            return Verdict::Unparsable(UnparsableReason::MarginMissing);
        };
        if fold >= transcript.thresholds.accept_ppm {
            return Verdict::Interior { fold_ppm: fold };
        }
        1
    } else {
        transcript.thresholds.band_width_ppm
    };

    let declared = match (prop, weakest_site) {
        (Some(p), Some(s)) => core::Declared::new(Some(p), Some(s.to_core_site()), Some(0)),
        _ => core::Declared::none(),
    }
    .with_reopen_sealed(transcript.reopen_sealed);

    let sentence = core::Sentence::new(
        ControlTape::Attested,
        core::ContingencyTape::new(0),
        core::Bounds::new(0, HARNESS_SCALE, 1_000, 0),
        core::Capacity::new(1, 0, 0),
        core::Budget::new(
            transcript.budget.limit_ms.min(core::MAX_ABS),
            transcript.budget.elapsed_ms.min(core::MAX_ABS),
        ),
        core_axes,
        declared,
        core::Assessment::new(transcript.thresholds.accept_ppm, core_band_width),
    );

    let Ok(core_tx) = core::Transcript::seal(sentence) else {
        return Verdict::Unparsable(UnparsableReason::Skeleton);
    };

    match core::accept(&core_tx) {
        Ok(core::Verdict::Interior) => Verdict::Interior {
            fold_ppm: fold_ppm.unwrap_or(0),
        },
        Ok(core::Verdict::Boundary { site, margin }) => {
            let gs = GuardSite::from_core_site(site);
            Verdict::Boundary {
                fold_ppm: margin,
                weakest_site: gs,
                weakest_axis: gs.axis(),
            }
        }
        Ok(core::Verdict::Collapse { site, .. }) => {
            let gs = GuardSite::from_core_site(site);
            Verdict::Collapse {
                fold_ppm: fold_ppm.unwrap_or(0),
                weakest_site: gs,
                weakest_axis: gs.axis(),
            }
        }
        Ok(core::Verdict::Unparsable { reason }) => {
            let mapped = match reason {
                core::UnparsableReason::Skeleton => UnparsableReason::Skeleton,
                core::UnparsableReason::CounterInductiveReopen => {
                    UnparsableReason::CounterInductiveReopen
                }
                core::UnparsableReason::AxialCoverage => UnparsableReason::AxialCoverage,
                core::UnparsableReason::MarginMissing => UnparsableReason::MarginMissing,
                core::UnparsableReason::BudgetExceeded => UnparsableReason::BudgetExceeded,
            };
            Verdict::Unparsable(mapped)
        }
        Err(_) => Verdict::Unparsable(UnparsableReason::Skeleton),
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

/// Observação de turno único estritamente separada de ação e de `core::diagnose(&Trajectory)` (`DEC-068`).
#[must_use]
pub const fn observe_turn(regime: Regime, verdict: Verdict) -> Diagnosis {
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
        let official = Filter1Claim::new(
            FdeState::True,
            LocalConsistency::Consistent,
            Some(700_000),
        );
        let field = Filter1Claim::new(
            FdeState::False,
            LocalConsistency::Consistent,
            Some(300_000),
        );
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

        // Canal de governança corrompido com folga de latência -> AlgedonicHalt(GovernanceCorruption)
        let gov_corrupt = SealedState::seal(
            ControlTape::Attested,
            Bounds {
                lower_ppm: 600_000,
                upper_ppm: 900_000,
                capacity_ppm: 300_000,
            },
            sealed_ok,
            th,
            500,
            100,
            false,
        )
        .unwrap();
        assert_eq!(
            step(&gov_corrupt),
            Regime::AlgedonicHalt(HaltCause::GovernanceCorruption)
        );

        // Canal de governança corrompido + latência expirada -> SurvivalAndGovernance
        let gov_and_lat = SealedState::seal(
            ControlTape::Attested,
            Bounds {
                lower_ppm: 600_000,
                upper_ppm: 900_000,
                capacity_ppm: 300_000,
            },
            sealed_ok,
            th,
            50,
            100,
            false,
        )
        .unwrap();
        assert_eq!(
            step(&gov_and_lat),
            Regime::AlgedonicHalt(HaltCause::SurvivalAndGovernance)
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

        // Estágio 2 com band_width == 0 nunca pode bypassar AxialCoverage
        let th_zero_band = Thresholds {
            accept_ppm: 400_000,
            band_width_ppm: 0,
        };
        let missing_axis_readings = AxialReadings::new(
            AxisReading::new(0, Score::Present(800_000), GuardSite::T1Framing),
            readings_interior.vital,
            readings_interior.gov,
        );
        let bypass_tx = SealedTranscript::seal(
            ControlTape::Attested,
            budget_ok,
            missing_axis_readings,
            th_zero_band,
            true,
            0,
        )
        .unwrap();
        assert_eq!(
            accept(&bypass_tx),
            Verdict::Unparsable(UnparsableReason::AxialCoverage)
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
            SealedTranscript::seal(ControlTape::Attested, budget_ok, missing, th, true, 0)
                .unwrap();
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

        let diag = observe_turn(Regime::BufferedAction, accept(&i_tx));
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

    #[test]
    fn seal_rejects_zero_bandwidth_and_maps_irreversible_halt_causes() {
        assert_eq!(
            SealedState::seal(
                ControlTape::Attested,
                Bounds {
                    lower_ppm: 100_000,
                    upper_ppm: 900_000,
                    capacity_ppm: 500_000,
                },
                Instrument::Sealed([800_000; 7]),
                Thresholds {
                    accept_ppm: 600_000,
                    band_width_ppm: 0,
                },
                1000,
                100,
                true,
            ),
            Err(HarnessError::ScaleOverflow)
        );
        let irrev = SealedState::seal_with_reversibility(
            ControlTape::Attested,
            Bounds {
                lower_ppm: 200_000,
                upper_ppm: 800_000,
                capacity_ppm: 500_000,
            },
            Instrument::Sealed([800_000; 7]),
            Thresholds {
                accept_ppm: 500_000,
                band_width_ppm: 50_000,
            },
            10_000,
            100,
            true,
            false,
        )
        .unwrap();
        assert_eq!(
            step(&irrev),
            Regime::AlgedonicHalt(HaltCause::IrreversibleProbeRefused)
        );
    }

    #[test]
    fn dec034_capture_recapture_crdt_and_disclosure_smoke() {

        let mut caps = SpentCapabilities::new();
        assert!(caps.consume([7u8; 32]));
        assert!(!caps.consume([7u8; 32]));

        let cue = Level1Cue {
            regime: RegimeTag::BufferedAction,
            binding_axis: BindingAxisTag::Governance,
            algedonic: false,
            codd_status: CoddStatusTag::Known,
        };
        assert!(Level1Cue::within_throughput_ceiling(1));
        assert_eq!(Level1Cue::unpack(cue.pack()).unwrap(), cue);

        // DEC-034: dependent lists (e.g. PNCP x S3*) must be refused
        let dep = safe_two_list_capture_recapture(50, 0, 10, false).unwrap();
        assert_eq!(dep.estimator, CaptureRecaptureEstimator::RefusedDependentOrZeroOverlap);
        assert_eq!(dep.total_estimate, None);

        // DEC-034: symmetric M_h uses Chao2
        let sym = safe_two_list_capture_recapture(10, 15, 5, true).unwrap();
        assert_eq!(sym.estimator, CaptureRecaptureEstimator::Chao2LowerBound);
        assert!(!sym.asymmetry_warning);
        assert_eq!(sym.total_estimate, Some(61));

        // DEC-034: severe asymmetry M_t refuses Chao2 overestimation and uses Chapman
        let asym = safe_two_list_capture_recapture(100, 2, 5, true).unwrap();
        assert_eq!(asym.estimator, CaptureRecaptureEstimator::ChapmanAsymmetricMt);
        assert!(asym.asymmetry_warning);
        assert_eq!(asym.total_estimate, Some(140));

        // High-overlap lists with tiny exclusive tail (1, 0, both=100) have comparable coverage -> Chao2
        let near_identical = safe_two_list_capture_recapture(1, 0, 100, true).unwrap();
        assert_eq!(near_identical.estimator, CaptureRecaptureEstimator::Chao2LowerBound);
        assert!(!near_identical.asymmetry_warning);

        // Extreme u64 inputs must return clean Overflow instead of u128 multiplication panic
        assert_eq!(
            safe_two_list_capture_recapture(u64::MAX, 0, 1, true),
            Err(OperatorError::Overflow)
        );
    }

    #[test]
    fn dec131_reopen_sealed_routes_to_t1_quarantine_or_channel_halt() {
        let state_clean = SealedState::seal(
            ControlTape::Attested,
            Bounds {
                lower_ppm: 600_000,
                upper_ppm: 900_000,
                capacity_ppm: 300_000,
            },
            Instrument::Sealed([800_000; 7]),
            Thresholds {
                accept_ppm: 500_000,
                band_width_ppm: 50_000,
            },
            10_000,
            100,
            true,
        )
        .unwrap()
        .with_reopen_sealed(true);
        assert_eq!(step(&state_clean), Regime::Quarantine(GuardSite::T1Framing));

        let state_corrupt = SealedState::seal(
            ControlTape::Attested,
            Bounds {
                lower_ppm: 600_000,
                upper_ppm: 900_000,
                capacity_ppm: 300_000,
            },
            Instrument::Sealed([800_000; 7]),
            Thresholds {
                accept_ppm: 500_000,
                band_width_ppm: 50_000,
            },
            10_000,
            100,
            false,
        )
        .unwrap()
        .with_reopen_sealed(true);
        assert_eq!(
            step(&state_corrupt),
            Regime::AlgedonicHalt(HaltCause::GovernanceCorruption)
        );

        let tx_reopen = SealedTranscript::seal(
            ControlTape::Attested,
            Budget {
                limit_ms: 1_000,
                elapsed_ms: 100,
                max_tools: 10,
                used_tools: 1,
            },
            axial_readings_from_sites([Score::Present(800_000); 7]),
            Thresholds {
                accept_ppm: 500_000,
                band_width_ppm: 0,
            },
            true,
            0,
        )
        .unwrap()
        .with_reopen_sealed(true);
        assert_eq!(
            accept(&tx_reopen),
            Verdict::Unparsable(UnparsableReason::CounterInductiveReopen)
        );
    }
}
