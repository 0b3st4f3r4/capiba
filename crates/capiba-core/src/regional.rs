//! Pure `#![no_std]` integer multi-scale aggregation & adaptive algedonic kernel.
//!
//! Zero floating-point arithmetic (`SCALE = 1_000_000`, `i128` accumulators).
//! Preserves Codd 4-state semantics, Manski MNAR tail gating, intra-regional
//! Leontief floor, exact ratio-of-sums, Kish DEFF, Simpson reversal detection,
//! and adaptive `Level1Cue` projection (`<= 10 bits/s`).

use alloc::vec::Vec;
use capiba_stoch::disclosure::{BindingAxisTag, CoddStatusTag, Level1Cue, RegimeTag};
use capiba_stoch::math::epistemic::effective_sample;
use capiba_stoch::math::paraconsistent::FdeState;
use capiba_stoch::math::{CoddValue, ScaleKind, UNIT, integer_root, kish_design_effect};

use crate::policy_params::RegionalPolicyParams;

pub const SCALE: i64 = 1_000_000;
pub const BASE_COLLAPSE_TERRITORY_PPM: i64 = 20_000;
pub const BASE_COLLAPSE_ENTITY_PPM: i64 = 10_000;
pub const POP_EXPOSURE_ENTER_PPM: i64 = 100_000;
pub const POP_EXPOSURE_EXIT_PPM: i64 = 50_000;
pub const HUB_DEPENDENCY_ENTER_PPM: i64 = 250_000;
pub const COVERAGE_KNOWN_FLOOR_PPM: i64 = 800_000;
pub const COVERAGE_TAIL_FLOOR_PPM: i64 = 900_000;
pub const BOUNDARY_FLOOR_PPM: i64 = 450_000;
pub const INTERIOR_FLOOR_PPM: i64 = 750_000;
pub const SIMPSON_THRESHOLD_PPM: i64 = 500_000;
pub const PROVISIONAL_MANIFEST_MARGIN_PPM: i64 = 50_000;
/// Minimum population floor before intersectional rates automatically escalate to RGI/RGInt.
pub const INTERSECTIONAL_MIN_POPULATION: i64 = 5_000;
/// Minimum event count floor before intersectional rates automatically escalate to RGI/RGInt.
pub const INTERSECTIONAL_MIN_EVENTS: i64 = 5;
/// RCL per-capita tier cutoffs in cents/inhabitant (`R$ 3k`, `R$ 5k`, `R$ 8k`).
pub const RCL_TIER_3K_CENTS: i64 = 300_000;
pub const RCL_TIER_5K_CENTS: i64 = 500_000;
pub const RCL_TIER_8K_CENTS: i64 = 800_000;

/// Canonical aggregation mode for territorial rollups (prevents silent clamping or scale distortion).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricAggregationMode {
    /// Exact ratio of summed extensive numerators and denominators across leaves.
    RatioOfSums {
        numerator_key: &'static str,
        denominator_key: &'static str,
        unit_multiplier_ppm: i64,
        clamp_to_unit: bool,
    },
    /// Intensive index weighted by an extensive base key with declared `x10_000` domain scale.
    WeightedIntensiveIndex {
        domain_max_x10000: i64,
        weight_key: &'static str,
        fallback_weight_key: &'static str,
        clamp_to_unit: bool,
    },
    /// Extensive additive total across leaves.
    ExtensiveSum {
        unit_scale_x10000: i64,
        missing_is_measured_zero_if_ingested: bool,
    },
}

const fn eq_ascii_ignore_case(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut i = 0;
    while i < ab.len() {
        if !ab[i].eq_ignore_ascii_case(&bb[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// Canonical aggregation specification for a registered territorial metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricAggregationSpec {
    pub metric_code: &'static str,
    pub scale_kind: ScaleKind,
    pub mode: MetricAggregationMode,
    pub domain_scale_x10k: i64,
    pub clamp_to_unit: bool,
    pub missing_is_measured_zero_if_source_ingested: bool,
}

impl MetricAggregationSpec {
    /// Returns `true` iff this specification's measurement scale permits cardinal aggregation.
    #[must_use]
    pub const fn permits_aggregation(self) -> bool {
        self.scale_kind.permits_arithmetic_mean()
    }

    /// Returns `true` iff simple unweighted arithmetic mean across municipalities is admissible.
    ///
    /// Intensive composite/inequality indices (`indice_gini`, `idhm`) and `Ordinal`/`Nominal`
    /// variables MUST NOT be summarized by unweighted arithmetic mean across heterogeneous territories.
    #[must_use]
    pub const fn permits_simple_arithmetic_mean(self) -> bool {
        if !self.scale_kind.permits_arithmetic_mean() {
            return false;
        }
        !eq_ascii_ignore_case(self.metric_code, "indice_gini")
            && !eq_ascii_ignore_case(self.metric_code, "idhm")
    }
}

/// Canonical catalog of registered territorial rollup metrics.
///
/// Ordinal/nominal metrics (such as `capag_nota_score`) and unregistered codes are
/// intentionally excluded so rollups fail closed instead of silently clamping raw values.
pub const CANONICAL_METRIC_AGGREGATION_SPECS: &[MetricAggregationSpec] = &[
    MetricAggregationSpec {
        metric_code: "saneamento_adequado_pct",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 1_000_000,
            weight_key: "domicilios_ocupados",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 1_000_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "sinisa_agua_atendimento_pop_pct",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 1_000_000,
            weight_key: "populacao_total",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 1_000_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "sinisa_esgoto_atendimento_pop_pct",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 1_000_000,
            weight_key: "populacao_total",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 1_000_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "inep_escolas_esgoto_pct",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 1_000_000,
            weight_key: "inep_escolas_total",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 1_000_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "idhm",
        scale_kind: ScaleKind::IntervalScale,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 10_000,
            weight_key: "populacao_total",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 10_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "indice_gini",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 10_000,
            weight_key: "populacao_total",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 10_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "ideb_anos_iniciais",
        scale_kind: ScaleKind::IntervalScale,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 100_000,
            weight_key: "inep_matriculas_basica",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 100_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "ideb_anos_finais",
        scale_kind: ScaleKind::IntervalScale,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 100_000,
            weight_key: "inep_matriculas_basica",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 100_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "taxa_mortalidade_infantil",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::RatioOfSums {
            numerator_key: "sim_obitos_infantis",
            denominator_key: "sinasc_nascidos_vivos",
            unit_multiplier_ppm: 1_000_000,
            clamp_to_unit: false,
        },
        domain_scale_x10k: 1_000_000,
        clamp_to_unit: false,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "pnae_agricultura_familiar_pct",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::RatioOfSums {
            numerator_key: "pnae_valor_agricultura_familiar_brl",
            denominator_key: "pnae_valor_transferido_brl",
            unit_multiplier_ppm: 1_000_000,
            clamp_to_unit: false,
        },
        domain_scale_x10k: 1_000_000,
        clamp_to_unit: false,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "anatel_sombra_digital_flag",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 10_000,
            weight_key: "populacao_total",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 10_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "populacao_total",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::ExtensiveSum {
            unit_scale_x10000: 10_000,
            missing_is_measured_zero_if_ingested: false,
        },
        domain_scale_x10k: 10_000,
        clamp_to_unit: false,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "mte_lista_suja_empregadores_total",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::ExtensiveSum {
            unit_scale_x10000: 10_000,
            missing_is_measured_zero_if_ingested: true,
        },
        domain_scale_x10k: 10_000,
        clamp_to_unit: false,
        missing_is_measured_zero_if_source_ingested: true,
    },
    MetricAggregationSpec {
        metric_code: "emendas_cgu_pago_brl",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::ExtensiveSum {
            unit_scale_x10000: 10_000,
            missing_is_measured_zero_if_ingested: true,
        },
        domain_scale_x10k: 10_000,
        clamp_to_unit: false,
        missing_is_measured_zero_if_source_ingested: true,
    },
];

/// Looks up the canonical aggregation specification for a metric code.
///
/// Rejects ordinal/nominal metrics (e.g., `capag_nota_score`) and unregistered codes by returning `None`.
#[must_use]
pub fn lookup_metric_aggregation_spec(metric_code: &str) -> Option<MetricAggregationSpec> {
    let trimmed = metric_code.trim();
    if trimmed.is_empty() {
        return None;
    }
    CANONICAL_METRIC_AGGREGATION_SPECS
        .iter()
        .copied()
        .find(|spec| spec.metric_code.eq_ignore_ascii_case(trimmed) && spec.permits_aggregation())
}

/// Typed measurement scale classifier (`Stevens 1946`) for territorial indicator keys.
///
/// Fails closed (`Nominal`/`Ordinal`) on categorical labels, CAPAG ratings, InfoDengue alert
/// levels, biome classes, and unrecognized codes so cardinal DiD and arithmetic means cannot run
/// on non-interval scales.
#[must_use]
pub fn classify_metric_scale_kind(metric_code: &str) -> ScaleKind {
    let trimmed = metric_code.trim();
    if trimmed.is_empty() {
        return ScaleKind::Nominal;
    }
    if let Some(spec) = CANONICAL_METRIC_AGGREGATION_SPECS
        .iter()
        .copied()
        .find(|s| s.metric_code.eq_ignore_ascii_case(trimmed))
    {
        return spec.scale_kind;
    }
    let code = trimmed.to_ascii_lowercase();

    // Nominal labels / identifiers / biomes / jurisdictions
    if matches!(
        code.as_str(),
        "bioma"
            | "bioma_predominante"
            | "uf"
            | "sigla_uf"
            | "codigo_ibge"
            | "ibge_code"
            | "macroregiao"
            | "regiao"
            | "regiao_imediata"
            | "regiao_intermediaria"
            | "municipio"
            | "nome"
            | "cnpj"
    ) || code.starts_with("bioma_")
        || code.ends_with("_bioma")
        || code.ends_with("_uf")
        || code.ends_with("_categoria")
        || code.ends_with("_tipo")
        || code.ends_with("_regime")
        || code.ends_with("_situacao")
        || code.ends_with("_status")
    {
        return ScaleKind::Nominal;
    }

    // Ordinal ratings / alert levels (note: capag_rcl_brl and capag_indicador_* are cardinal Ratios)
    let is_cardinal_capag_submetric = matches!(
        code.as_str(),
        "capag_rcl_brl"
            | "capag_indicador_1_endividamento"
            | "capag_indicador_2_poupanca"
            | "capag_indicador_3_liquidez"
            | "capag_ind1_endividamento"
            | "capag_ind2_poupanca"
            | "capag_ind3_liquidez"
    ) || (code.starts_with("capag_")
        && (code.ends_with("_brl") || code.ends_with("_pct") || code.ends_with("_ratio")));
    if !is_cardinal_capag_submetric
        && (code == "capag"
            || code == "capag_nota"
            || code == "capag_nota_score"
            || code == "nota_capag"
            || code == "capag_rating"
            || code.starts_with("capag_"))
    {
        return ScaleKind::Ordinal;
    }

    if code == "infodengue"
        || code == "infodengue_nivel"
        || code == "infodengue_alerta"
        || code == "infodengue_nivel_alerta"
        || code == "infodengue_flag"
        || code.starts_with("infodengue_nivel")
        || code.starts_with("infodengue_alerta")
        || code.ends_with("_nivel_alerta")
        || code.ends_with("_nivel")
        || code.ends_with("_nota")
        || code.ends_with("_nota_score")
        || code.ends_with("_tier")
        || code.ends_with("_faixa")
        || code.ends_with("_classe")
        || code.ends_with("_classificacao")
        || code.ends_with("_ranking")
        || code.ends_with("_grau")
    {
        return ScaleKind::Ordinal;
    }

    // Interval indices
    if matches!(code.as_str(), "adh_idhm" | "idhm" | "ideb" | "ideb_early" | "ideb_late")
        || code.starts_with("idhm_")
        || code.starts_with("adh_idhm_")
        || code.starts_with("ideb_")
        || code.starts_with("meta_ideb_")
        || code.starts_with("saeb_")
        || code.starts_with("ips_")
        || code.contains("temperatura")
    {
        return ScaleKind::IntervalScale;
    }

    // Cardinal ratios & extensive counts/amounts
    if matches!(
        code.as_str(),
        "adh_gini"
            | "indice_gini"
            | "gini"
            | "income"
            | "sanitation"
            | "infant_mortality"
            | "nascidos_vivos"
            | "sinasc_nascidos_vivos"
            | "registro_civil_nascidos_vivos"
            | "inep_matriculas_basica"
            | "qt_mat_bas"
            | "cnes_leitos_sus"
            | "leitos_sus"
            | "cnes_equipes_esf"
            | "esf_equipes"
            | "equipes_esf"
            | "cnes_carga_horaria_amb_h"
            | "populacao_0_17"
            | "populacao_quilombola"
            | "populacao_indigena"
            | "capag_rcl_brl"
            | "capag_indicador_1_endividamento"
            | "capag_indicador_2_poupanca"
            | "capag_indicador_3_liquidez"
            | "capag_ind1_endividamento"
            | "capag_ind2_poupanca"
            | "capag_ind3_liquidez"
    ) || code.contains("gini")
        || code.starts_with("renda_")
        || code.starts_with("pib_")
        || code.starts_with("rcl_")
        || code.starts_with("saneamento")
        || code.starts_with("esgoto")
        || code.starts_with("agua")
        || code.starts_with("taxa_")
        || code.starts_with("mortalidade")
        || code.starts_with("populacao")
        || code.starts_with("domicilios")
        || code.starts_with("matriculas")
        || code.starts_with("rgf_")
        || code.starts_with("siconfi_")
        || code.starts_with("tesouro_")
        || code.starts_with("transferencias_")
        || code.starts_with("emendas_")
        || code.starts_with("mte_")
        || code.starts_with("tse_")
        || code.ends_with("_pct")
        || code.ends_with("_brl")
        || code.ends_with("_ppm")
        || code.ends_with("_x100")
        || code.ends_with("_x10000")
        || code.ends_with("_total")
        || code.ends_with("_count")
        || code.ends_with("_qtd")
        || code.ends_with("_hhi")
        || code.ends_with("_rate")
        || code.ends_with("_ratio")
    {
        return ScaleKind::Ratio;
    }

    // Fail closed for unclassified metric codes.
    ScaleKind::Nominal
}

/// Validates whether cardinal Difference-in-Differences is admissible for `metric_code`.
///
/// Only `ScaleKind::IntervalScale` and `ScaleKind::Ratio` permit difference operations (`Δ = post - pre`);
/// `Nominal` and `Ordinal` metrics (`capag`, `infodengue`, `bioma`) are vetoed.
pub fn validate_did_metric_scale(metric_code: &str) -> Result<ScaleKind, &'static str> {
    let scale = classify_metric_scale_kind(metric_code);
    if scale.permits_arithmetic_mean() {
        Ok(scale)
    } else {
        Err("DiD cardinal vetado para métrica em escala Nominal/Ordinal ou não-cardinal (ex.: capag, infodengue, bioma)")
    }
}

/// Returns `true` iff a simple unweighted arithmetic mean across municipalities is admissible
/// for `metric_code`.
///
/// Rejects `Nominal`/`Ordinal` scales as well as Gini (`adh_gini`, `indice_gini`) and IDHM
/// (`adh_idhm`, `idhm`), which require population weighting rather than unweighted averages.
#[must_use]
pub fn permits_simple_arithmetic_mean(metric_code: &str) -> bool {
    let scale = classify_metric_scale_kind(metric_code);
    if !scale.permits_arithmetic_mean() {
        return false;
    }
    let code = metric_code.trim().to_ascii_lowercase();
    !code.contains("gini") && !code.contains("idhm")
}

/// Canonical table of Brazilian municipal emancipation/installation years (1989-2025) by 7-digit IBGE code (sorted ascending).
pub const EMANCIPATION_YEAR_BY_IBGE: &[(&str, i64)] = &[
    ("1100072", 1993),
    ("1100262", 1993),
    ("1100379", 1995),
    ("1100403", 1993),
    ("1100452", 1997),
    ("1100502", 1993),
    ("1100601", 1993),
    ("1100700", 1993),
    ("1100809", 1993),
    ("1100908", 1993),
    ("1100924", 1995),
    ("1100940", 1995),
    ("1101005", 1993),
    ("1101104", 1993),
    ("1101203", 1993),
    ("1101302", 1993),
    ("1101401", 1993),
    ("1101435", 1995),
    ("1101450", 1995),
    ("1101468", 1997),
    ("1101476", 1995),
    ("1101484", 1995),
    ("1101492", 1997),
    ("1101500", 1993),
    ("1101559", 1997),
    ("1101609", 1993),
    ("1101708", 1993),
    ("1101757", 1995),
    ("1101807", 1993),
    ("1200013", 1993),
    ("1200138", 1993),
    ("1200179", 1993),
    ("1200252", 1993),
    ("1200328", 1993),
    ("1200351", 1993),
    ("1200393", 1993),
    ("1200427", 1993),
    ("1200435", 1993),
    ("1200807", 1993),
    ("1301159", 1989),
    ("1301654", 1989),
    ("1400027", 1997),
    ("1400175", 1997),
    ("1400233", 1997),
    ("1400282", 1997),
    ("1400456", 1997),
    ("1400472", 1997),
    ("1400704", 1997),
    ("1500131", 1993),
    ("1500347", 1993),
    ("1500859", 1997),
    ("1500958", 1993),
    ("1501253", 1997),
    ("1501451", 1997),
    ("1501576", 1989),
    ("1501725", 1993),
    ("1501758", 1989),
    ("1501782", 1993),
    ("1501956", 1997),
    ("1502152", 1997),
    ("1502756", 1989),
    ("1502764", 1993),
    ("1502772", 1989),
    ("1502855", 1997),
    ("1502939", 1989),
    ("1502954", 1993),
    ("1503044", 1997),
    ("1503077", 1991),
    ("1503093", 1993),
    ("1503457", 1993),
    ("1503754", 1993),
    ("1504059", 1989),
    ("1504422", 1997),
    ("1504455", 1989),
    ("1504752", 2013),
    ("1504950", 1993),
    ("1504976", 1997),
    ("1505031", 1993),
    ("1505064", 1993),
    ("1505437", 1989),
    ("1505486", 1989),
    ("1505494", 1993),
    ("1505536", 1989),
    ("1505551", 1993),
    ("1505635", 1997),
    ("1505650", 1997),
    ("1506112", 1997),
    ("1506195", 1989),
    ("1506351", 1993),
    ("1506559", 1993),
    ("1507151", 1993),
    ("1507458", 1989),
    ("1507466", 1997),
    ("1507474", 1989),
    ("1507755", 1997),
    ("1507953", 1989),
    ("1507961", 1993),
    ("1507979", 1993),
    ("1508035", 1997),
    ("1508050", 1993),
    ("1508084", 1989),
    ("1508126", 1993),
    ("1508159", 1989),
    ("1508357", 1993),
    ("1600055", 1993),
    ("1600154", 1993),
    ("1600212", 1993),
    ("1600238", 1989),
    ("1600253", 1993),
    ("1600279", 1989),
    ("1600535", 1993),
    ("1600550", 1993),
    ("1600709", 1989),
    ("1600808", 1997),
    ("1700251", 1993),
    ("1700301", 1997),
    ("1701051", 1993),
    ("1701101", 1989),
    ("1701309", 1993),
    ("1702158", 1993),
    ("1703057", 1997),
    ("1703073", 1997),
    ("1703107", 1989),
    ("1703206", 1989),
    ("1703305", 1993),
    ("1703602", 1993),
    ("1703800", 1993),
    ("1703826", 1993),
    ("1703842", 1993),
    ("1703867", 1993),
    ("1703883", 1993),
    ("1703891", 1993),
    ("1703909", 1989),
    ("1704105", 1993),
    ("1704600", 1997),
    ("1705102", 1997),
    ("1705557", 1989),
    ("1706258", 1997),
    ("1706506", 1993),
    ("1707108", 1989),
    ("1707405", 1993),
    ("1708254", 1993),
    ("1708304", 1989),
    ("1709807", 1997),
    ("1710904", 1993),
    ("1711506", 1993),
    ("1711803", 1993),
    ("1711902", 1993),
    ("1711951", 1993),
    ("1712009", 1993),
    ("1712157", 1997),
    ("1712454", 1997),
    ("1712504", 1989),
    ("1712702", 1993),
    ("1712801", 1993),
    ("1713700", 1997),
    ("1713809", 1993),
    ("1713957", 1993),
    ("1715002", 1989),
    ("1715150", 1993),
    ("1715259", 1993),
    ("1715507", 1997),
    ("1715705", 1993),
    ("1716307", 1993),
    ("1717206", 1993),
    ("1718006", 1989),
    ("1718303", 1989),
    ("1718451", 1997),
    ("1718501", 1993),
    ("1718550", 1993),
    ("1718659", 1993),
    ("1718709", 1993),
    ("1718808", 1989),
    ("1718840", 1993),
    ("1718865", 1993),
    ("1718881", 1993),
    ("1718899", 1997),
    ("1718907", 1989),
    ("1719004", 1989),
    ("1720002", 1997),
    ("1720101", 1993),
    ("1720150", 1993),
    ("1720200", 1993),
    ("1720259", 1993),
    ("1720499", 1989),
    ("1720853", 1993),
    ("1720937", 1993),
    ("1720978", 1997),
    ("1721000", 1989),
    ("1721257", 1997),
    ("1721307", 1993),
    ("2100154", 1997),
    ("2100436", 1997),
    ("2100477", 1997),
    ("2100550", 1997),
    ("2100832", 1997),
    ("2100873", 1997),
    ("2100956", 1989),
    ("2101251", 1997),
    ("2101350", 1997),
    ("2101731", 1997),
    ("2101772", 1997),
    ("2101939", 1997),
    ("2101970", 1997),
    ("2102036", 1997),
    ("2102077", 1997),
    ("2102150", 1997),
    ("2102325", 1997),
    ("2102358", 1997),
    ("2102374", 1997),
    ("2102556", 1997),
    ("2102754", 1997),
    ("2103125", 1997),
    ("2103158", 1997),
    ("2103174", 1997),
    ("2103257", 1997),
    ("2103554", 1997),
    ("2103752", 1997),
    ("2104073", 1997),
    ("2104081", 1997),
    ("2104099", 1997),
    ("2104552", 1997),
    ("2104628", 1997),
    ("2104651", 1997),
    ("2104677", 1997),
    ("2105153", 1997),
    ("2105351", 1997),
    ("2105427", 1997),
    ("2105450", 1997),
    ("2105476", 1997),
    ("2105658", 1997),
    ("2105922", 1997),
    ("2105948", 1997),
    ("2105963", 1997),
    ("2105989", 1997),
    ("2106326", 1997),
    ("2106359", 1997),
    ("2106375", 1997),
    ("2106631", 1997),
    ("2106672", 1997),
    ("2107258", 1997),
    ("2107357", 1997),
    ("2107456", 1997),
    ("2108058", 1997),
    ("2108256", 1997),
    ("2108454", 1997),
    ("2109056", 1997),
    ("2109239", 1997),
    ("2109270", 1997),
    ("2109452", 1997),
    ("2109551", 1997),
    ("2109759", 1997),
    ("2110039", 1989),
    ("2110237", 1997),
    ("2110278", 1997),
    ("2110658", 1997),
    ("2110856", 1997),
    ("2111029", 1997),
    ("2111052", 1997),
    ("2111078", 1997),
    ("2111250", 1997),
    ("2111532", 1997),
    ("2111573", 1997),
    ("2111631", 1997),
    ("2111672", 1997),
    ("2111722", 1997),
    ("2111748", 1997),
    ("2111763", 1997),
    ("2111789", 1997),
    ("2111953", 1997),
    ("2112233", 1997),
    ("2112274", 1997),
    ("2112456", 1997),
    ("2112852", 1997),
    ("2114007", 1989),
    ("2200053", 1997),
    ("2200277", 1993),
    ("2200459", 1997),
    ("2200954", 2005),
    ("2201051", 1997),
    ("2201150", 1993),
    ("2201176", 1997),
    ("2201556", 1997),
    ("2201572", 1997),
    ("2201739", 1997),
    ("2201770", 1997),
    ("2201919", 1993),
    ("2201929", 1993),
    ("2201945", 1997),
    ("2201960", 1993),
    ("2201988", 1997),
    ("2202026", 1993),
    ("2202059", 1993),
    ("2202075", 1997),
    ("2202083", 1997),
    ("2202091", 1993),
    ("2202117", 1997),
    ("2202133", 1997),
    ("2202174", 1997),
    ("2202251", 1993),
    ("2202455", 1997),
    ("2202539", 1997),
    ("2202554", 1997),
    ("2202653", 1997),
    ("2202711", 1997),
    ("2202729", 1997),
    ("2202737", 1993),
    ("2202752", 1993),
    ("2202778", 1993),
    ("2202851", 1993),
    ("2203230", 1997),
    ("2203255", 1997),
    ("2203271", 1997),
    ("2203453", 1989),
    ("2203750", 1993),
    ("2203859", 1997),
    ("2204154", 1997),
    ("2204352", 1997),
    ("2204550", 1997),
    ("2204659", 1997),
    ("2205151", 1993),
    ("2205250", 1993),
    ("2205276", 1997),
    ("2205359", 1997),
    ("2205458", 1997),
    ("2205516", 1997),
    ("2205524", 1997),
    ("2205532", 1997),
    ("2205540", 1997),
    ("2205557", 1993),
    ("2205565", 1993),
    ("2205573", 1997),
    ("2205581", 1997),
    ("2205599", 1997),
    ("2205854", 1997),
    ("2205953", 1993),
    ("2206050", 1997),
    ("2206357", 1997),
    ("2206654", 1997),
    ("2206670", 1997),
    ("2206696", 1997),
    ("2206720", 2009),
    ("2206753", 1997),
    ("2206951", 1997),
    ("2207108", 1997),
    ("2207355", 1997),
    ("2207553", 1997),
    ("2207751", 1993),
    ("2207777", 1993),
    ("2207793", 2001),
    ("2207850", 1997),
    ("2207934", 1997),
    ("2207959", 1997),
    ("2208551", 1997),
    ("2208650", 1993),
    ("2208858", 1997),
    ("2208874", 1997),
    ("2209153", 1993),
    ("2209351", 1993),
    ("2209377", 1993),
    ("2209450", 1997),
    ("2209559", 1993),
    ("2209658", 1997),
    ("2209757", 1997),
    ("2209856", 1989),
    ("2209872", 1997),
    ("2209955", 1997),
    ("2209971", 1997),
    ("2210052", 1993),
    ("2210359", 1993),
    ("2210375", 1997),
    ("2210383", 1997),
    ("2210391", 1997),
    ("2210623", 1997),
    ("2210631", 1997),
    ("2210656", 1993),
    ("2210938", 1997),
    ("2210953", 1997),
    ("2210979", 1997),
    ("2211357", 1993),
    ("2211506", 1997),
    ("2211605", 1997),
    ("2211704", 1997),
    ("2300150", 1989),
    ("2301257", 1993),
    ("2301950", 1989),
    ("2302057", 1989),
    ("2303659", 1993),
    ("2303931", 1993),
    ("2303956", 1989),
    ("2304236", 1989),
    ("2304269", 1989),
    ("2304277", 1989),
    ("2304285", 1989),
    ("2304459", 1993),
    ("2304657", 1989),
    ("2304954", 1989),
    ("2305233", 1989),
    ("2305266", 1989),
    ("2305332", 1989),
    ("2305654", 1989),
    ("2306256", 1993),
    ("2307254", 1993),
    ("2307635", 1989),
    ("2308377", 1989),
    ("2309458", 1989),
    ("2310852", 1989),
    ("2310951", 1989),
    ("2311231", 1989),
    ("2311959", 1989),
    ("2313252", 1989),
    ("2313559", 1989),
    ("2401651", 1997),
    ("2401859", 1997),
    ("2403756", 1997),
    ("2404853", 1997),
    ("2406155", 2001),
    ("2407252", 1997),
    ("2408953", 1997),
    ("2409332", 1997),
    ("2410256", 1997),
    ("2411056", 1997),
    ("2412559", 1997),
    ("2413359", 1989),
    ("2413557", 1997),
    ("2414159", 1997),
    ("2414456", 1997),
    ("2414753", 1997),
    ("2500536", 1997),
    ("2500577", 1997),
    ("2500734", 1997),
    ("2500775", 1997),
    ("2501153", 1997),
    ("2501351", 1997),
    ("2501534", 1997),
    ("2501575", 1997),
    ("2502052", 1997),
    ("2502151", 1997),
    ("2503555", 1997),
    ("2503753", 1997),
    ("2504033", 1997),
    ("2504074", 1997),
    ("2504157", 1997),
    ("2504355", 1997),
    ("2504850", 1997),
    ("2505238", 1997),
    ("2505279", 1997),
    ("2505352", 1997),
    ("2506251", 1997),
    ("2508554", 1997),
    ("2509057", 1997),
    ("2509156", 1997),
    ("2509339", 2001),
    ("2509370", 1997),
    ("2509396", 1997),
    ("2510659", 1997),
    ("2512036", 1997),
    ("2512077", 1997),
    ("2512721", 1997),
    ("2512747", 1997),
    ("2512754", 1997),
    ("2512762", 1999),
    ("2512788", 1997),
    ("2513158", 1997),
    ("2513356", 1997),
    ("2513653", 1997),
    ("2513851", 2001),
    ("2513927", 1997),
    ("2513943", 1997),
    ("2513968", 1997),
    ("2513984", 1997),
    ("2514453", 1997),
    ("2514552", 1997),
    ("2514651", 1997),
    ("2515930", 1997),
    ("2515971", 1997),
    ("2516151", 1997),
    ("2516755", 1997),
    ("2517209", 1997),
    ("2517407", 1997),
    ("2601052", 1997),
    ("2603926", 1993),
    ("2604155", 1997),
    ("2605152", 1993),
    ("2607950", 1997),
    ("2608057", 1997),
    ("2608255", 1993),
    ("2608453", 1993),
    ("2608750", 1997),
    ("2609154", 1997),
    ("2611533", 1993),
    ("2612455", 1993),
    ("2612471", 1993),
    ("2612554", 1997),
    ("2614857", 1997),
    ("2616183", 1993),
    ("2616506", 1993),
    ("2701357", 1997),
    ("2702553", 1993),
    ("2703759", 2001),
    ("2706422", 1993),
    ("2706448", 1993),
    ("2806404", 1993),
    ("2900355", 1989),
    ("2901957", 1990),
    ("2902054", 1989),
    ("2902658", 1989),
    ("2903276", 2001),
    ("2904050", 1990),
    ("2905156", 1989),
    ("2906899", 1990),
    ("2907558", 1990),
    ("2910727", 1989),
    ("2910776", 1989),
    ("2914653", 1989),
    ("2915353", 1990),
    ("2916856", 1990),
    ("2918456", 1990),
    ("2918753", 1989),
    ("2919058", 1989),
    ("2919553", 2001),
    ("2919926", 1990),
    ("2920452", 1990),
    ("2921054", 1990),
    ("2921450", 1990),
    ("2922052", 1990),
    ("2922250", 1990),
    ("2922730", 1990),
    ("2922854", 1990),
    ("2923050", 1990),
    ("2924678", 1990),
    ("2925253", 1990),
    ("2925758", 1990),
    ("2926657", 1990),
    ("2929370", 1989),
    ("2929750", 1990),
    ("2930154", 1990),
    ("2930774", 1990),
    ("2933174", 1990),
    ("2933257", 1990),
    ("3101631", 1993),
    ("3102050", 1997),
    ("3102852", 1997),
    ("3103751", 1993),
    ("3104452", 1997),
    ("3106655", 1997),
    ("3108255", 1997),
    ("3108552", 1997),
    ("3109253", 1997),
    ("3109451", 1997),
    ("3111150", 1997),
    ("3112059", 1997),
    ("3112653", 1993),
    ("3114550", 1993),
    ("3115359", 1997),
    ("3115458", 1993),
    ("3115474", 1997),
    ("3116159", 1997),
    ("3117836", 1997),
    ("3117876", 1997),
    ("3119955", 1997),
    ("3120151", 1997),
    ("3120839", 1997),
    ("3120870", 1997),
    ("3121258", 1997),
    ("3122355", 1997),
    ("3122454", 1993),
    ("3122470", 1997),
    ("3123528", 1993),
    ("3123858", 1993),
    ("3125952", 1993),
    ("3126752", 1997),
    ("3126950", 1997),
    ("3127073", 1997),
    ("3127339", 1996),
    ("3127354", 1997),
    ("3127370", 1997),
    ("3127388", 1997),
    ("3128253", 1997),
    ("3129657", 1997),
    ("3130051", 1993),
    ("3130556", 1997),
    ("3130655", 1997),
    ("3131158", 1993),
    ("3133758", 1989),
    ("3135050", 1993),
    ("3135076", 1993),
    ("3135357", 1997),
    ("3135456", 1997),
    ("3136520", 1997),
    ("3136553", 1997),
    ("3136579", 1997),
    ("3136652", 1993),
    ("3136959", 1997),
    ("3137536", 1993),
    ("3138351", 1997),
    ("3138625", 1993),
    ("3138658", 1993),
    ("3138674", 1997),
    ("3138682", 1997),
    ("3139250", 1993),
    ("3140159", 1997),
    ("3140530", 1997),
    ("3140555", 1993),
    ("3140852", 1993),
    ("3142254", 1997),
    ("3143153", 1997),
    ("3143450", 1993),
    ("3144359", 1997),
    ("3144375", 1997),
    ("3144656", 1997),
    ("3144672", 1997),
    ("3145059", 1997),
    ("3145356", 1997),
    ("3145372", 1997),
    ("3145455", 1997),
    ("3145851", 1997),
    ("3145877", 1997),
    ("3146255", 1997),
    ("3146552", 1997),
    ("3146750", 1993),
    ("3147956", 1997),
    ("3148756", 1997),
    ("3149150", 1993),
    ("3149952", 1997),
    ("3150158", 1997),
    ("3150539", 1997),
    ("3150570", 1997),
    ("3152131", 1997),
    ("3152170", 1997),
    ("3154150", 1997),
    ("3154457", 1993),
    ("3156452", 1997),
    ("3157252", 1993),
    ("3157278", 1997),
    ("3157336", 1997),
    ("3157377", 1997),
    ("3157658", 1997),
    ("3158953", 1993),
    ("3159357", 1993),
    ("3160454", 1997),
    ("3160959", 1997),
    ("3161056", 1997),
    ("3161650", 1997),
    ("3162252", 1997),
    ("3162450", 1997),
    ("3162559", 1993),
    ("3162575", 1993),
    ("3162658", 1997),
    ("3162922", 1997),
    ("3162948", 1997),
    ("3162955", 1993),
    ("3164431", 1997),
    ("3164472", 1997),
    ("3165537", 1997),
    ("3165552", 1997),
    ("3165560", 1997),
    ("3165578", 1993),
    ("3166956", 1997),
    ("3168051", 1997),
    ("3169059", 1997),
    ("3170057", 1993),
    ("3170438", 1997),
    ("3170479", 1997),
    ("3170529", 1993),
    ("3170578", 1997),
    ("3170651", 1997),
    ("3170750", 1997),
    ("3171030", 1997),
    ("3171071", 1997),
    ("3171154", 1997),
    ("3200136", 1989),
    ("3200169", 1989),
    ("3200359", 1989),
    ("3201159", 1997),
    ("3202256", 2001),
    ("3202553", 1990),
    ("3202652", 1993),
    ("3203130", 1989),
    ("3203163", 1989),
    ("3203320", 1997),
    ("3203346", 1993),
    ("3204252", 1997),
    ("3204559", 1989),
    ("3204658", 1993),
    ("3204955", 1997),
    ("3205010", 1997),
    ("3205036", 1989),
    ("3205069", 1989),
    ("3205150", 1993),
    ("3205176", 1997),
    ("3300159", 1993),
    ("3300225", 1993),
    ("3300233", 1997),
    ("3300456", 1993),
    ("3300936", 1997),
    ("3300951", 1993),
    ("3301157", 1993),
    ("3301850", 1993),
    ("3301876", 1997),
    ("3302254", 1989),
    ("3302270", 1993),
    ("3302452", 1997),
    ("3302858", 2001),
    ("3303856", 1989),
    ("3303955", 1997),
    ("3304110", 1997),
    ("3304128", 1993),
    ("3304144", 1993),
    ("3304524", 1993),
    ("3304755", 1997),
    ("3305133", 1997),
    ("3305158", 1989),
    ("3305554", 1997),
    ("3305752", 1997),
    ("3306156", 1993),
    ("3500758", 1993),
    ("3501152", 1993),
    ("3502754", 1993),
    ("3503158", 1993),
    ("3503356", 1997),
    ("3503950", 1993),
    ("3505351", 1993),
    ("3506359", 1993),
    ("3507159", 1993),
    ("3507456", 1993),
    ("3507753", 1997),
    ("3509254", 1993),
    ("3509452", 1993),
    ("3509957", 1997),
    ("3510153", 1993),
    ("3513850", 1993),
    ("3514924", 1993),
    ("3514957", 1993),
    ("3515129", 1993),
    ("3515152", 1993),
    ("3515194", 1993),
    ("3515350", 1993),
    ("3515657", 1997),
    ("3516853", 1997),
    ("3518859", 1993),
    ("3519055", 1993),
    ("3519071", 1993),
    ("3519253", 1993),
    ("3520426", 1993),
    ("3520442", 1993),
    ("3521150", 1997),
    ("3522158", 1993),
    ("3522653", 1993),
    ("3525854", 1997),
    ("3527256", 1993),
    ("3528858", 1993),
    ("3529658", 1993),
    ("3532058", 1993),
    ("3532157", 1997),
    ("3532827", 1993),
    ("3532843", 1993),
    ("3532868", 1997),
    ("3533254", 1993),
    ("3534757", 1997),
    ("3536257", 1993),
    ("3536570", 1997),
    ("3537156", 1993),
    ("3540259", 1993),
    ("3540754", 1993),
    ("3540853", 1997),
    ("3541059", 1997),
    ("3541653", 1997),
    ("3543238", 1997),
    ("3543253", 1993),
    ("3544251", 1993),
    ("3545159", 1993),
    ("3546256", 1997),
    ("3547650", 1997),
    ("3548054", 1993),
    ("3549250", 1993),
    ("3549953", 1993),
    ("3552551", 1993),
    ("3553658", 1997),
    ("3553856", 1993),
    ("3553955", 1993),
    ("3554656", 1993),
    ("3554755", 1997),
    ("3554953", 1993),
    ("3555356", 1993),
    ("3556354", 1993),
    ("3556958", 1997),
    ("3557154", 1993),
    ("3557303", 1993),
    ("4101051", 1993),
    ("4101150", 1993),
    ("4101655", 1997),
    ("4101853", 1997),
    ("4102752", 1997),
    ("4103024", 1993),
    ("4103040", 1997),
    ("4103156", 1997),
    ("4103222", 1993),
    ("4103370", 1993),
    ("4103479", 1993),
    ("4103958", 1997),
    ("4104253", 1997),
    ("4104428", 1993),
    ("4104659", 1997),
    ("4106456", 1997),
    ("4106555", 1989),
    ("4106571", 1993),
    ("4106852", 1997),
    ("4107124", 1993),
    ("4107520", 1997),
    ("4107538", 1993),
    ("4107546", 1997),
    ("4107553", 1993),
    ("4107652", 1993),
    ("4107736", 1997),
    ("4107850", 1993),
    ("4108452", 1997),
    ("4108551", 1990),
    ("4108650", 1997),
    ("4108957", 1997),
    ("4109658", 1993),
    ("4110052", 1993),
    ("4110078", 1997),
    ("4110656", 1993),
    ("4110953", 1993),
    ("4111258", 1993),
    ("4111555", 1993),
    ("4113254", 1993),
    ("4113429", 1993),
    ("4113452", 1990),
    ("4113734", 1989),
    ("4114351", 1997),
    ("4115358", 1993),
    ("4115457", 1997),
    ("4115739", 1993),
    ("4115754", 1993),
    ("4115853", 1993),
    ("4116950", 1993),
    ("4117057", 1993),
    ("4117214", 1993),
    ("4117271", 1989),
    ("4117297", 1993),
    ("4117453", 1990),
    ("4118451", 1993),
    ("4118857", 1997),
    ("4119152", 1993),
    ("4119251", 1993),
    ("4119657", 1993),
    ("4119954", 1997),
    ("4120150", 1997),
    ("4120333", 1997),
    ("4120655", 1997),
    ("4120853", 1993),
    ("4121257", 1993),
    ("4121356", 1993),
    ("4121752", 1997),
    ("4122156", 1993),
    ("4122172", 1997),
    ("4123824", 1993),
    ("4123857", 1993),
    ("4123956", 1993),
    ("4125555", 1993),
    ("4125753", 1993),
    ("4126272", 1993),
    ("4126355", 2001),
    ("4126652", 1989),
    ("4126678", 1997),
    ("4127882", 1993),
    ("4128534", 1993),
    ("4128625", 1993),
    ("4128633", 1993),
    ("4128658", 1993),
    ("4200051", 1990),
    ("4200556", 1993),
    ("4200754", 1997),
    ("4201273", 1993),
    ("4201653", 1993),
    ("4201950", 1997),
    ("4202057", 1993),
    ("4202073", 1997),
    ("4202081", 1997),
    ("4202099", 1997),
    ("4202131", 1997),
    ("4202156", 1993),
    ("4202438", 1997),
    ("4202453", 1993),
    ("4202537", 1997),
    ("4202578", 1997),
    ("4202859", 1993),
    ("4202875", 1997),
    ("4203154", 1993),
    ("4203253", 1997),
    ("4203956", 1993),
    ("4204152", 1990),
    ("4204178", 1993),
    ("4204194", 1997),
    ("4204251", 1993),
    ("4204350", 1993),
    ("4204459", 1993),
    ("4204756", 1997),
    ("4205159", 1989),
    ("4205175", 1997),
    ("4205191", 1997),
    ("4205357", 1997),
    ("4205431", 1993),
    ("4205456", 1990),
    ("4205555", 1997),
    ("4206652", 1993),
    ("4206751", 1997),
    ("4207577", 1997),
    ("4207650", 1989),
    ("4207684", 1993),
    ("4207858", 1993),
    ("4208450", 1990),
    ("4208955", 1993),
    ("4209151", 1990),
    ("4209177", 1997),
    ("4209458", 1993),
    ("4209854", 1990),
    ("4210035", 1997),
    ("4210050", 1993),
    ("4210852", 1993),
    ("4211058", 1993),
    ("4211256", 1993),
    ("4211454", 1993),
    ("4211652", 1993),
    ("4211850", 1993),
    ("4211876", 1997),
    ("4211892", 1997),
    ("4212056", 1997),
    ("4212239", 1993),
    ("4212254", 1993),
    ("4212270", 1993),
    ("4212650", 2013),
    ("4213153", 1993),
    ("4213351", 1993),
    ("4214151", 1997),
    ("4215059", 1993),
    ("4215075", 1993),
    ("4215356", 1997),
    ("4215455", 1993),
    ("4215554", 1993),
    ("4215653", 1989),
    ("4215679", 1993),
    ("4215687", 1997),
    ("4215695", 1997),
    ("4215752", 1997),
    ("4216057", 1993),
    ("4216255", 1993),
    ("4216354", 1993),
    ("4217154", 1993),
    ("4217253", 1997),
    ("4217550", 1989),
    ("4217758", 1993),
    ("4217956", 1997),
    ("4218350", 1997),
    ("4218756", 1990),
    ("4218954", 1989),
    ("4219150", 1993),
    ("4219176", 1993),
    ("4219853", 1997),
    ("4220000", 2013),
    ("4300034", 2001),
    ("4300471", 1997),
    ("4300570", 1993),
    ("4300646", 1993),
    ("4300851", 1993),
    ("4300877", 1997),
    ("4301073", 2001),
    ("4301636", 1997),
    ("4301750", 1993),
    ("4301859", 1993),
    ("4301875", 1997),
    ("4301925", 1993),
    ("4301958", 1993),
    ("4302055", 1997),
    ("4302154", 1993),
    ("4302220", 2001),
    ("4302238", 2001),
    ("4302253", 1997),
    ("4302378", 1993),
    ("4302584", 2001),
    ("4303558", 1989),
    ("4303673", 1993),
    ("4304358", 1993),
    ("4304614", 2001),
    ("4304622", 2001),
    ("4304655", 2001),
    ("4304671", 1997),
    ("4304689", 1989),
    ("4304697", 1993),
    ("4304713", 1997),
    ("4304853", 1993),
    ("4304952", 1989),
    ("4305116", 1993),
    ("4305124", 1997),
    ("4305371", 1993),
    ("4305439", 1997),
    ("4305447", 1997),
    ("4305587", 1993),
    ("4305835", 2001),
    ("4305850", 1993),
    ("4305871", 1993),
    ("4305934", 2001),
    ("4305975", 1993),
    ("4306072", 1997),
    ("4306130", 2001),
    ("4306320", 1993),
    ("4306379", 1997),
    ("4306429", 1993),
    ("4306551", 1997),
    ("4306759", 1997),
    ("4306767", 1989),
    ("4306924", 1993),
    ("4307450", 1997),
    ("4307559", 1989),
    ("4307815", 1997),
    ("4307831", 1989),
    ("4307864", 1989),
    ("4308078", 1997),
    ("4308250", 1997),
    ("4308433", 2001),
    ("4308656", 1993),
    ("4308854", 1993),
    ("4309126", 1993),
    ("4309159", 1993),
    ("4309258", 1989),
    ("4309555", 1989),
    ("4309571", 1997),
    ("4309654", 1993),
    ("4309951", 1989),
    ("4310330", 1989),
    ("4310413", 1993),
    ("4310439", 1989),
    ("4310462", 1989),
    ("4310538", 1997),
    ("4310553", 1989),
    ("4310579", 1993),
    ("4310652", 2001),
    ("4310850", 1989),
    ("4310876", 2001),
    ("4311122", 1989),
    ("4311130", 1997),
    ("4311239", 2001),
    ("4311254", 1989),
    ("4311270", 1993),
    ("4311429", 1993),
    ("4311627", 1993),
    ("4311643", 1993),
    ("4311718", 1997),
    ("4311734", 1997),
    ("4311759", 1993),
    ("4311775", 1993),
    ("4311791", 1993),
    ("4311981", 1993),
    ("4312054", 1997),
    ("4312138", 1993),
    ("4312153", 1993),
    ("4312179", 2001),
    ("4312252", 1993),
    ("4312377", 1997),
    ("4312385", 1993),
    ("4312427", 1993),
    ("4312443", 1993),
    ("4312476", 1993),
    ("4312617", 1997),
    ("4312625", 1993),
    ("4312674", 1993),
    ("4312757", 1989),
    ("4312955", 1993),
    ("4313011", 1997),
    ("4313086", 1993),
    ("4313334", 1997),
    ("4313359", 1989),
    ("4313375", 1993),
    ("4313391", 1997),
    ("4313425", 1993),
    ("4313441", 1993),
    ("4313466", 2001),
    ("4313490", 1993),
    ("4314027", 1989),
    ("4314035", 1993),
    ("4314068", 1997),
    ("4314076", 1993),
    ("4314134", 2001),
    ("4314159", 1989),
    ("4314175", 2001),
    ("4314423", 1993),
    ("4314456", 1989),
    ("4314464", 2001),
    ("4314472", 1993),
    ("4314498", 1993),
    ("4314548", 2013),
    ("4314753", 1989),
    ("4314779", 1993),
    ("4314787", 1993),
    ("4315057", 1993),
    ("4315073", 1993),
    ("4315131", 1989),
    ("4315149", 1993),
    ("4315172", 1989),
    ("4315313", 2001),
    ("4315321", 1993),
    ("4315453", 1989),
    ("4315552", 1993),
    ("4315958", 2001),
    ("4316428", 1993),
    ("4316477", 1993),
    ("4316733", 2001),
    ("4316758", 1993),
    ("4316956", 1989),
    ("4316972", 2001),
    ("4317251", 1993),
    ("4317558", 1993),
    ("4317756", 1993),
    ("4317954", 1993),
    ("4318051", 1989),
    ("4318424", 1989),
    ("4318432", 1993),
    ("4318440", 1989),
    ("4318457", 1993),
    ("4318465", 1989),
    ("4318481", 1989),
    ("4318499", 1993),
    ("4318614", 2001),
    ("4318622", 1993),
    ("4319125", 1993),
    ("4319158", 1989),
    ("4319356", 1993),
    ("4319364", 2001),
    ("4319372", 1993),
    ("4319711", 1993),
    ("4319737", 1993),
    ("4319752", 1989),
    ("4320230", 1989),
    ("4320321", 1997),
    ("4320354", 1993),
    ("4320453", 1993),
    ("4320552", 1993),
    ("4320578", 1997),
    ("4320651", 1989),
    ("4320677", 1993),
    ("4320859", 1997),
    ("4321329", 1989),
    ("4321436", 1989),
    ("4321469", 2001),
    ("4321477", 1993),
    ("4321493", 1997),
    ("4321626", 1993),
    ("4321634", 1989),
    ("4321667", 1989),
    ("4321832", 1993),
    ("4321956", 1989),
    ("4322152", 1989),
    ("4322186", 1993),
    ("4322251", 1989),
    ("4322327", 1997),
    ("4322343", 1997),
    ("4322350", 1993),
    ("4322376", 1997),
    ("4322525", 1997),
    ("4322533", 1993),
    ("4322541", 1993),
    ("4322558", 1989),
    ("4322855", 1997),
    ("4323309", 1989),
    ("4323358", 1997),
    ("4323457", 1993),
    ("4323507", 1989),
    ("4323606", 1989),
    ("4323705", 1989),
    ("4323754", 1993),
    ("4323770", 2001),
    ("4323804", 1993),
    ("5000252", 1993),
    ("5002951", 1989),
    ("5003488", 1989),
    ("5003900", 2005),
    ("5004809", 1993),
    ("5005152", 1989),
    ("5005251", 1993),
    ("5006002", 1993),
    ("5006259", 1993),
    ("5006275", 2013),
    ("5006358", 1989),
    ("5007554", 1989),
    ("5007935", 1989),
    ("5008404", 1989),
    ("5100359", 1993),
    ("5100607", 1989),
    ("5100805", 1989),
    ("5101837", 2025),
    ("5101852", 2001),
    ("5102637", 1989),
    ("5102678", 1989),
    ("5102686", 1997),
    ("5102694", 1993),
    ("5102793", 1997),
    ("5102850", 1989),
    ("5103056", 1989),
    ("5103254", 2001),
    ("5103353", 1993),
    ("5103361", 2001),
    ("5103379", 1993),
    ("5103437", 2001),
    ("5103700", 1997),
    ("5103858", 1997),
    ("5103957", 1993),
    ("5104526", 2005),
    ("5104542", 2005),
    ("5104906", 1989),
    ("5105176", 1989),
    ("5105234", 1993),
    ("5105259", 1989),
    ("5105606", 1989),
    ("5106158", 1993),
    ("5106174", 2001),
    ("5106182", 1997),
    ("5106190", 2001),
    ("5106224", 1989),
    ("5106240", 1997),
    ("5106265", 1997),
    ("5106315", 2001),
    ("5106455", 1993),
    ("5106653", 1993),
    ("5106851", 1993),
    ("5107065", 1993),
    ("5107180", 1989),
    ("5107198", 1993),
    ("5107248", 1993),
    ("5107263", 1993),
    ("5107297", 1993),
    ("5107354", 1993),
    ("5107404", 1993),
    ("5107578", 2001),
    ("5107743", 2001),
    ("5107768", 2001),
    ("5107792", 2001),
    ("5107875", 1997),
    ("5107883", 2001),
    ("5107925", 1997),
    ("5107941", 1993),
    ("5108006", 1993),
    ("5108303", 1997),
    ("5108352", 2001),
    ("5108808", 1993),
    ("5108857", 1993),
    ("5108907", 1993),
    ("5108956", 1993),
    ("5200050", 1997),
    ("5200159", 1989),
    ("5200175", 1989),
    ("5200258", 1997),
    ("5200555", 1993),
    ("5200829", 1997),
    ("5201454", 1993),
    ("5203559", 1989),
    ("5203575", 1997),
    ("5203939", 1993),
    ("5203962", 1993),
    ("5204557", 1993),
    ("5204854", 2001),
    ("5204953", 1989),
    ("5205059", 1993),
    ("5205455", 1989),
    ("5205471", 1993),
    ("5205497", 1993),
    ("5205513", 1993),
    ("5205521", 1989),
    ("5207352", 1989),
    ("5207535", 1989),
    ("5208152", 2001),
    ("5209150", 1989),
    ("5209291", 1993),
    ("5209457", 1989),
    ("5209937", 1993),
    ("5210158", 2001),
    ("5210562", 1989),
    ("5212055", 1993),
    ("5212253", 2001),
    ("5213053", 1989),
    ("5213756", 1989),
    ("5213772", 1993),
    ("5213855", 1989),
    ("5214879", 1993),
    ("5215231", 1997),
    ("5215256", 1989),
    ("5215652", 1989),
    ("5216452", 1993),
    ("5218052", 1997),
    ("5218391", 1993),
    ("5218789", 1989),
    ("5219258", 1989),
    ("5219456", 1997),
    ("5219712", 1993),
    ("5219738", 1993),
    ("5220058", 1989),
    ("5220157", 1989),
    ("5220264", 1989),
    ("5220280", 1997),
    ("5220454", 1989),
    ("5220686", 1989),
    ("5221080", 1989),
    ("5221197", 1993),
    ("5221452", 1989),
    ("5221577", 1993),
    ("5221858", 1997),
    ("5222203", 1993),
    ("5222302", 1997),
];

/// Returns the municipal emancipation/installation year (1989-2025) for IBGE municipalities
/// created after the 1988 Constitution, using binary search over the sorted canonical table.
#[must_use]
pub fn emancipation_year_for_ibge(ibge_code: &str) -> Option<i64> {
    let code = ibge_code.trim();
    EMANCIPATION_YEAR_BY_IBGE
        .binary_search_by_key(&code, |&(ibge, _)| ibge)
        .ok()
        .map(|idx| EMANCIPATION_YEAR_BY_IBGE[idx].1)
}

/// Returns `true` when `valid_year` precedes the official emancipation year of `ibge_code`.
#[must_use]
pub fn is_pre_emancipation_for_ibge(ibge_code: &str, valid_year: i64) -> bool {
    emancipation_year_for_ibge(ibge_code).is_some_and(|year| valid_year < year)
}

/// Returns `CoddStatusTag::NotAskable` whenever `valid_year` precedes the official emancipation
/// year of `ibge_code`, and `CoddStatusTag::Known` otherwise.
#[must_use]
pub fn historical_ibge_codd_status(ibge_code: &str, valid_year: i64) -> CoddStatusTag {
    if is_pre_emancipation_for_ibge(ibge_code, valid_year) {
        CoddStatusTag::NotAskable
    } else {
        CoddStatusTag::Known
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionalScopeKind {
    Municipality,
    ImmediateRegion,
    IntermediateRegion,
    State,
    Macroregion,
    Country,
    TransversalMesh,
    ConcessionOrEntity,
}

impl RegionalScopeKind {
    #[must_use]
    pub const fn default_p0_ppm(self) -> i64 {
        match self {
            Self::ConcessionOrEntity => BASE_COLLAPSE_ENTITY_PPM,
            _ => BASE_COLLAPSE_TERRITORY_PPM,
        }
    }

    #[must_use]
    pub const fn default_p0_ppm_with_params(self, params: &RegionalPolicyParams) -> i64 {
        match self {
            Self::ConcessionOrEntity => params.base_collapse_entity_ppm,
            _ => params.base_collapse_territory_ppm,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildMetricObservation {
    pub child_index: usize,
    pub population: i64,
    pub num: CoddValue,
    pub den: CoddValue,
    pub vital_collapsed: bool,
    pub epistemic_stressed: bool,
    pub leontief_floor_ppm: CoddValue,
    pub fde: FdeState,
    pub lpa2v_mu: i64,
    pub lpa2v_lambda: i64,
    pub is_pre_emancipation: bool,
    pub external_hub_dependency_ppm: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerritorialAggregateEnvelope {
    pub n_total: i64,
    pub n_known: i64,
    pub n_applicable_unknown: i64,
    pub n_inapplicable: i64,
    pub n_not_askable: i64,
    pub eligible_universe: i64,
    pub coverage_ppm: i64,
    pub num_sum_i128: i128,
    pub den_sum_i128: i128,
    pub ratio_ppm: CoddValue,
    pub p10_ppm: CoddValue,
    pub p50_ppm: CoddValue,
    pub p90_ppm: CoddValue,
    pub min_ppm: CoddValue,
    pub max_ppm: CoddValue,
    pub worst_child_index: Option<usize>,
    pub best_child_index: Option<usize>,
    pub tail_mnar_saturated: bool,
    pub intra_regional_leontief_floor_ppm: CoddValue,
    pub binding_child_index: Option<usize>,
    pub gini_intra_ppm: CoddValue,
    pub kish_deff_ppm: i64,
    pub n_eff: i64,
    pub simpson_reversal_alert: bool,
    pub coverage_regression_alert: bool,
    pub fde: FdeState,
    pub lpa2v_mu: i64,
    pub lpa2v_lambda: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveAlgedonicInput {
    pub scope: RegionalScopeKind,
    pub p0_ppm: i64,
    pub prev_algedonic: bool,
    pub hysteresis_streak_epochs: i64,
    pub algedonic_rgi_cluster: bool,
    pub algedonic_uf_count: i64,
    pub corporate_contagion_verified: bool,
    pub overdetermined_units: i64,
    pub binding_axis: BindingAxisTag,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveAlgedonicDecision {
    pub k_enter: i64,
    pub k_exit: i64,
    pub k_vit: i64,
    pub s_pop_ppm_lower: i64,
    pub algedonic_global: bool,
    pub algedonic_interior: bool,
    pub algedonic_hub_contagion: bool,
    pub algedonic: bool,
    pub next_hysteresis_streak_epochs: i64,
    pub codd_status: CoddStatusTag,
    pub regime: RegimeTag,
    pub level1_cue: Level1Cue,
}

#[inline]
const fn div_ceil_pos(num: i128, den: i128) -> i128 {
    if num <= 0 {
        0
    } else {
        (num + den - 1) / den
    }
}

/// Sublinear integer entry threshold `K_enter(N_elig)` (`3-sigma` above `p0`).
#[must_use]
pub fn compute_k_enter(n_elig: i64, p0_ppm: i64) -> i64 {
    if n_elig <= 0 {
        return 0;
    }
    if n_elig == 1 {
        return 1;
    }
    let scale = i128::from(SCALE);
    let n = i128::from(n_elig);
    let p0 = i128::from(p0_ppm.clamp(1, SCALE - 1));
    let mu_ppm = n * p0;
    let var_scaled = n * p0 * (scale - p0);
    let sigma_ppm = integer_root(var_scaled).unwrap_or(0);
    let k = div_ceil_pos(mu_ppm + 3 * sigma_ppm, scale);
    i64::try_from(k).unwrap_or(i64::MAX).max(2)
}

/// Hysteresis exit threshold `K_exit(N_elig)` (`1-sigma` above `p0`, `>= 1` for `n >= 2`).
#[must_use]
pub fn compute_k_exit(n_elig: i64, p0_ppm: i64, k_enter: i64) -> i64 {
    if n_elig <= 1 {
        return 0;
    }
    let scale = i128::from(SCALE);
    let n = i128::from(n_elig);
    let p0 = i128::from(p0_ppm.clamp(1, SCALE - 1));
    let mu_ppm = n * p0;
    let var_scaled = n * p0 * (scale - p0);
    let sigma_ppm = integer_root(var_scaled).unwrap_or(0);
    let raw_exit = (mu_ppm + sigma_ppm) / scale;
    let clamped = i64::try_from(raw_exit).unwrap_or(0).max(1);
    clamped.min(k_enter.saturating_sub(1).max(0))
}

#[must_use]
fn exact_quantile_sorted(sorted: &[i64], num_pct: i64, den_pct: i64) -> CoddValue {
    if sorted.is_empty() {
        return CoddValue::ApplicableUnknown;
    }
    let idx = ((sorted.len() - 1) as i128 * i128::from(num_pct)) / i128::from(den_pct);
    let idx = usize::try_from(idx).unwrap_or(0).min(sorted.len() - 1);
    CoddValue::Known(sorted[idx])
}

/// Computes exact integer Gini across non-negative child values in `0..=SCALE`.
#[must_use]
fn compute_gini_intra_ppm(sorted_nonneg: &[i64]) -> CoddValue {
    let n = sorted_nonneg.len();
    if n < 2 {
        return CoddValue::Known(0);
    }
    let total: i128 = sorted_nonneg.iter().map(|&v| i128::from(v.max(0))).sum();
    if total <= 0 {
        return CoddValue::Known(0);
    }
    let n_i128 = n as i128;
    let mut weighted: i128 = 0;
    for (idx, &val) in sorted_nonneg.iter().enumerate() {
        let rank_coeff = 2 * (idx as i128 + 1) - n_i128 - 1;
        weighted += rank_coeff * i128::from(val.max(0));
    }
    let gini = (weighted * i128::from(SCALE)) / (n_i128 * total);
    CoddValue::Known(i64::try_from(gini).unwrap_or(SCALE).clamp(0, SCALE))
}

#[inline]
const fn is_eligible_observation(obs: &ChildMetricObservation) -> bool {
    if obs.is_pre_emancipation {
        return false;
    }
    match (obs.num, obs.den) {
        (CoddValue::NotAskable, _)
        | (_, CoddValue::NotAskable)
        | (CoddValue::Inapplicable, _)
        | (_, CoddValue::Inapplicable) => false,
        (CoddValue::Known(_), CoddValue::Known(d)) if d <= 0 => false,
        _ => true,
    }
}

/// Aggregates child observations directly from atomic leaves without float arithmetic.
#[must_use]
pub fn compute_territorial_aggregate_envelope(
    children: &[ChildMetricObservation],
    prev_coverage_ppm: Option<i64>,
) -> TerritorialAggregateEnvelope {
    compute_territorial_aggregate_envelope_with_params(
        children,
        prev_coverage_ppm,
        &RegionalPolicyParams::default(),
    )
}

/// Versioned-policy variant of [`compute_territorial_aggregate_envelope`].
#[must_use]
pub fn compute_territorial_aggregate_envelope_with_params(
    children: &[ChildMetricObservation],
    prev_coverage_ppm: Option<i64>,
    params: &RegionalPolicyParams,
) -> TerritorialAggregateEnvelope {
    let n_total = i64::try_from(children.len()).unwrap_or(i64::MAX);
    let mut n_known: i64 = 0;
    let mut n_applicable_unknown: i64 = 0;
    let mut n_inapplicable: i64 = 0;
    let mut n_not_askable: i64 = 0;

    let mut num_sum: i128 = 0;
    let mut den_sum: i128 = 0;
    let mut child_ratios: Vec<(i64, usize)> = Vec::new();
    let mut pop_weights: Vec<i64> = Vec::new();

    let mut leontief_floor: Option<(i64, usize)> = None;
    let mut fde = FdeState::Neither;
    let mut lpa_mu_sum: i128 = 0;
    let mut lpa_lam_sum: i128 = 0;
    let mut lpa_count: i128 = 0;

    for obs in children {
        if obs.is_pre_emancipation {
            n_not_askable += 1;
            continue;
        }
        match (obs.num, obs.den) {
            (CoddValue::NotAskable, _) | (_, CoddValue::NotAskable) => {
                n_not_askable += 1;
            }
            (CoddValue::Inapplicable, _) | (_, CoddValue::Inapplicable) => {
                n_inapplicable += 1;
            }
            (CoddValue::Known(n_val), CoddValue::Known(d_val)) if d_val > 0 => {
                n_known += 1;
                num_sum += i128::from(n_val);
                den_sum += i128::from(d_val);
                let ratio_i128 = (i128::from(n_val) * i128::from(SCALE)) / i128::from(d_val);
                let ratio_ppm = i64::try_from(ratio_i128).unwrap_or(SCALE).clamp(0, SCALE);
                child_ratios.push((ratio_ppm, obs.child_index));
                if obs.population > 0 {
                    pop_weights.push(obs.population);
                }
                fde = fde.info_join(obs.fde);
                lpa_mu_sum += i128::from(obs.lpa2v_mu.clamp(0, UNIT));
                lpa_lam_sum += i128::from(obs.lpa2v_lambda.clamp(0, UNIT));
                lpa_count += 1;
            }
            (CoddValue::Known(_), CoddValue::Known(_)) => {
                // Known denominator == 0 makes ratio structurally inapplicable
                n_inapplicable += 1;
            }
            _ => {
                // Blackout rule: eligible ApplicableUnknown children still participate in
                // paraconsistent FDE info-join and LPA2v evidence accumulation.
                n_applicable_unknown += 1;
                fde = fde.info_join(obs.fde);
                lpa_mu_sum += i128::from(obs.lpa2v_mu.clamp(0, UNIT));
                lpa_lam_sum += i128::from(obs.lpa2v_lambda.clamp(0, UNIT));
                lpa_count += 1;
            }
        }

        if let CoddValue::Known(floor_val) = obs.leontief_floor_ppm {
            match leontief_floor {
                Some((cur, _)) if cur <= floor_val => {}
                _ => leontief_floor = Some((floor_val, obs.child_index)),
            }
        }
    }

    let eligible_universe = (n_total - n_inapplicable - n_not_askable).max(0);
    let coverage_ppm = if eligible_universe > 0 {
        let cov = (i128::from(n_known) * i128::from(SCALE)) / i128::from(eligible_universe);
        i64::try_from(cov).unwrap_or(SCALE).clamp(0, SCALE)
    } else {
        0
    };

    let ratio_ppm = if n_known > 0 && den_sum > 0 {
        let r = (num_sum * i128::from(SCALE)) / den_sum;
        CoddValue::Known(i64::try_from(r).unwrap_or(SCALE).clamp(0, SCALE))
    } else if eligible_universe == 0 {
        CoddValue::NotAskable
    } else {
        CoddValue::ApplicableUnknown
    };

    // Manski MNAR tail gate: >10% ApplicableUnknown in eligible universe
    let tail_mnar_saturated =
        eligible_universe > 0 && i128::from(n_applicable_unknown) * 10 > i128::from(eligible_universe);

    child_ratios.sort_by_key(|&(r, idx)| (r, idx));
    let sorted_vals: Vec<i64> = child_ratios.iter().map(|&(r, _)| r).collect();
    let p50_ppm = exact_quantile_sorted(&sorted_vals, 50, 100);
    let (p10_ppm, p90_ppm) = if tail_mnar_saturated {
        (CoddValue::ApplicableUnknown, CoddValue::ApplicableUnknown)
    } else {
        (
            exact_quantile_sorted(&sorted_vals, 10, 100),
            exact_quantile_sorted(&sorted_vals, 90, 100),
        )
    };
    let (min_ppm, worst_child_index) = child_ratios
        .first()
        .map_or((CoddValue::ApplicableUnknown, None), |&(v, idx)| {
            (CoddValue::Known(v), Some(idx))
        });
    let (max_ppm, best_child_index) = child_ratios
        .last()
        .map_or((CoddValue::ApplicableUnknown, None), |&(v, idx)| {
            (CoddValue::Known(v), Some(idx))
        });

    let gini_intra_ppm = if sorted_vals.is_empty() {
        CoddValue::ApplicableUnknown
    } else {
        compute_gini_intra_ppm(&sorted_vals)
    };

    let kish_deff_ppm = if pop_weights.is_empty() {
        UNIT
    } else {
        kish_design_effect(&pop_weights).unwrap_or(UNIT)
    };
    let n_eff = effective_sample(n_known.max(0), kish_deff_ppm).unwrap_or(n_known.max(0));

    let simpson_reversal_alert = match (ratio_ppm, p50_ppm) {
        (CoddValue::Known(w), CoddValue::Known(med)) => {
            (w < params.simpson_threshold_ppm) != (med < params.simpson_threshold_ppm)
        }
        _ => false,
    };

    // Trigger coverage regression alert on BOTH step thresholds: 90% (MNAR tail gate) and 80% (Codd Known floor).
    let coverage_regression_alert = eligible_universe > 0
        && prev_coverage_ppm.is_some_and(|prev| {
            (prev >= params.coverage_tail_floor_ppm && coverage_ppm < params.coverage_tail_floor_ppm)
                || (prev >= params.coverage_known_floor_ppm
                    && coverage_ppm < params.coverage_known_floor_ppm)
        });

    let (intra_regional_leontief_floor_ppm, binding_child_index) = match leontief_floor {
        Some((v, idx)) => (CoddValue::Known(v), Some(idx)),
        None => (CoddValue::ApplicableUnknown, None),
    };

    let (lpa2v_mu, lpa2v_lambda) = if lpa_count > 0 {
        (
            i64::try_from(lpa_mu_sum / lpa_count).unwrap_or(0),
            i64::try_from(lpa_lam_sum / lpa_count).unwrap_or(0),
        )
    } else {
        (0, 0)
    };

    TerritorialAggregateEnvelope {
        n_total,
        n_known,
        n_applicable_unknown,
        n_inapplicable,
        n_not_askable,
        eligible_universe,
        coverage_ppm,
        num_sum_i128: num_sum,
        den_sum_i128: den_sum,
        ratio_ppm,
        p10_ppm,
        p50_ppm,
        p90_ppm,
        min_ppm,
        max_ppm,
        worst_child_index,
        best_child_index,
        tail_mnar_saturated,
        intra_regional_leontief_floor_ppm,
        binding_child_index,
        gini_intra_ppm,
        kish_deff_ppm,
        n_eff,
        simpson_reversal_alert,
        coverage_regression_alert,
        fde,
        lpa2v_mu,
        lpa2v_lambda,
    }
}

/// Evaluates adaptive multi-scale algedonic triggers and projects an 8-bit `Level1Cue`.
#[must_use]
pub fn evaluate_adaptive_algedonic(
    children: &[ChildMetricObservation],
    envelope: &TerritorialAggregateEnvelope,
    input: &AdaptiveAlgedonicInput,
) -> AdaptiveAlgedonicDecision {
    evaluate_adaptive_algedonic_with_params(
        children,
        envelope,
        input,
        &RegionalPolicyParams::default(),
    )
}

/// Versioned-policy variant of [`evaluate_adaptive_algedonic`].
#[must_use]
pub fn evaluate_adaptive_algedonic_with_params(
    children: &[ChildMetricObservation],
    envelope: &TerritorialAggregateEnvelope,
    input: &AdaptiveAlgedonicInput,
    params: &RegionalPolicyParams,
) -> AdaptiveAlgedonicDecision {
    let n_elig = envelope.eligible_universe;
    let p0 = if input.p0_ppm > 0 {
        input.p0_ppm
    } else {
        input.scope.default_p0_ppm_with_params(params)
    };

    let k_enter = compute_k_enter(n_elig, p0);
    let k_exit = compute_k_exit(n_elig, p0, k_enter);

    let mut k_vit: i64 = 0;
    let mut pop_elig: i128 = 0;
    let mut pop_vit: i128 = 0;
    let mut hub_contagion = false;
    let mut observed_overdetermined: i64 = 0;

    for obs in children {
        if !is_eligible_observation(obs) {
            continue;
        }
        let w = i128::from(obs.population.max(0));
        pop_elig += w;
        if obs.fde == FdeState::Both {
            observed_overdetermined += 1;
        }
        // Blackout rule: eligible children (including ApplicableUnknown) always propagate
        // vital collapse and hub contagion so omitting official data cannot silence an alarm.
            if obs.vital_collapsed {
                k_vit += 1;
                pop_vit += w;
                if obs.external_hub_dependency_ppm >= params.hub_dependency_enter_ppm {
                    hub_contagion = true;
                }
            }
    }

    let s_pop_ppm_lower = if pop_elig > 0 {
        let ratio = (pop_vit * i128::from(SCALE)) / pop_elig;
        i64::try_from(ratio).unwrap_or(SCALE).clamp(0, SCALE)
    } else {
        0
    };

    // Primate-pole decoupling (exclude hubs > 25% of Pop_elig)
    let mut n_interior: i64 = 0;
    let mut k_vit_interior: i64 = 0;
    let mut pop_interior: i128 = 0;
    let mut pop_vit_interior: i128 = 0;
    let mut has_primate = false;

    if n_elig >= 2 && pop_elig > 0 {
        for obs in children {
            if !is_eligible_observation(obs) {
                continue;
            }
            let w = i128::from(obs.population.max(0));
            if w * 4 > pop_elig {
                has_primate = true;
            } else {
                n_interior += 1;
                pop_interior += w;
                if obs.vital_collapsed {
                    k_vit_interior += 1;
                    pop_vit_interior += w;
                }
            }
        }
    }

    let algedonic_interior = if has_primate && n_interior > 0 {
        let k_enter_int = compute_k_enter(n_interior, p0);
        let s_pop_int = if pop_interior > 0 {
            let r = (pop_vit_interior * i128::from(SCALE)) / pop_interior;
            i64::try_from(r).unwrap_or(SCALE).clamp(0, SCALE)
        } else {
            0
        };
        k_vit_interior >= k_enter_int || s_pop_int >= params.pop_exposure_enter_ppm
    } else {
        false
    };

    let unit_trigger = n_elig > 0 && k_vit >= k_enter;
    let pop_trigger = s_pop_ppm_lower >= params.pop_exposure_enter_ppm;
    let corp_trigger =
        matches!(input.scope, RegionalScopeKind::ConcessionOrEntity) && k_vit >= 1 && input.corporate_contagion_verified;

    let algedonic_global = unit_trigger || pop_trigger || corp_trigger;

    let raw_enter = match input.scope {
        RegionalScopeKind::Country => algedonic_global || input.algedonic_uf_count >= 2,
        RegionalScopeKind::State | RegionalScopeKind::Macroregion => {
            algedonic_global || algedonic_interior || input.algedonic_rgi_cluster
        }
        RegionalScopeKind::ImmediateRegion
        | RegionalScopeKind::IntermediateRegion
        | RegionalScopeKind::TransversalMesh => algedonic_global || hub_contagion,
        RegionalScopeKind::Municipality | RegionalScopeKind::ConcessionOrEntity => algedonic_global,
    };

    let all_below_exit = k_vit <= k_exit
        && s_pop_ppm_lower <= params.pop_exposure_exit_ppm
        && !hub_contagion
        && !algedonic_interior
        && !input.algedonic_rgi_cluster
        && !corp_trigger;

    let (algedonic, next_hysteresis_streak_epochs) = if raw_enter {
        (true, 0)
    } else if input.prev_algedonic {
        if all_below_exit {
            let next_streak = input.hysteresis_streak_epochs.saturating_add(1);
            if next_streak >= 1 {
                (false, next_streak)
            } else {
                (true, next_streak)
            }
        } else {
            (true, 0)
        }
    } else {
        (false, 0)
    };

    // Decoupled from `tail_mnar_saturated` (90%): `coverage >= 800_000` stays `Known`,
    // while `tail_mnar_saturated` only suppresses `p10_ppm`/`p90_ppm` and elevates at most
    // to `ReversibleFractionalProbe` without dropping to `Quarantine`.
    let codd_status = if n_elig == 0 {
        CoddStatusTag::NotAskable
    } else if envelope.coverage_ppm >= params.coverage_known_floor_ppm {
        CoddStatusTag::Known
    } else {
        CoddStatusTag::ApplicableUnknown
    };

    let manski_lower_bound_breached =
        (n_elig > 0 && k_vit >= k_enter) || s_pop_ppm_lower >= params.pop_exposure_enter_ppm;

    let effective_overdetermined = input.overdetermined_units.max(observed_overdetermined);
    let overdetermined = effective_overdetermined >= k_enter.max(1);

    // Strict precedence: Quarantine > AlgedonicHalt under low coverage unless Manski lower bound breached
    let regime = if n_elig >= 2 && codd_status != CoddStatusTag::Known {
        if manski_lower_bound_breached && algedonic {
            RegimeTag::AlgedonicHalt
        } else {
            RegimeTag::Quarantine
        }
    } else if algedonic {
        RegimeTag::AlgedonicHalt
    } else if codd_status != CoddStatusTag::Known || overdetermined {
        RegimeTag::Quarantine
    } else {
        let floor_low = matches!(
            envelope.intra_regional_leontief_floor_ppm,
            CoddValue::Known(v) if v < params.boundary_floor_ppm
        );
        let p10_low = matches!(envelope.p10_ppm, CoddValue::Known(v) if v < params.boundary_floor_ppm);
        let p10_mid = matches!(envelope.p10_ppm, CoddValue::Known(v) if v < params.interior_floor_ppm);
        if floor_low || p10_low {
            RegimeTag::InwardAction
        } else if p10_mid || envelope.simpson_reversal_alert || envelope.tail_mnar_saturated {
            RegimeTag::ReversibleFractionalProbe
        } else {
            RegimeTag::NoAction
        }
    };

    let final_algedonic = algedonic && regime == RegimeTag::AlgedonicHalt;
    let level1_cue = Level1Cue {
        regime,
        binding_axis: input.binding_axis,
        algedonic: final_algedonic,
        codd_status,
    };

    AdaptiveAlgedonicDecision {
        k_enter,
        k_exit,
        k_vit,
        s_pop_ppm_lower,
        algedonic_global,
        algedonic_interior,
        algedonic_hub_contagion: hub_contagion,
        algedonic: final_algedonic,
        next_hysteresis_streak_epochs,
        codd_status,
        regime,
        level1_cue,
    }
}

/// Scale at which an intersectional `(num, den)` pool satisfied the privacy & stability gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IntersectionalScaleLevel {
    Municipality,
    ImmediateRegion,
    IntermediateRegion,
    SuppressedInsufficientPool,
}

impl IntersectionalScaleLevel {
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Municipality => "municipality",
            Self::ImmediateRegion => "immediate_region",
            Self::IntermediateRegion => "intermediate_region",
            Self::SuppressedInsufficientPool => "suppressed_insufficient_pool",
        }
    }
}

/// Raw integer numerator/denominator and universe size for a demographic or spatial stratum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntersectionalGroupPool {
    pub population: i64,
    pub event_count: i64,
    pub num: i64,
    pub den: i64,
}

impl IntersectionalGroupPool {
    #[must_use]
    pub const fn meets_privacy_and_stability_gate(self) -> bool {
        self.population >= INTERSECTIONAL_MIN_POPULATION
            && self.event_count >= INTERSECTIONAL_MIN_EVENTS
            && self.den > 0
            && self.num >= 0
    }

    #[must_use]
    pub const fn meets_privacy_and_stability_gate_with_params(
        self,
        params: &RegionalPolicyParams,
    ) -> bool {
        let min_pop = if params.intersectional_min_population >= INTERSECTIONAL_MIN_POPULATION {
            params.intersectional_min_population
        } else {
            INTERSECTIONAL_MIN_POPULATION
        };
        let min_ev = if params.intersectional_min_events >= INTERSECTIONAL_MIN_EVENTS {
            params.intersectional_min_events
        } else {
            INTERSECTIONAL_MIN_EVENTS
        };
        self.population >= min_pop
            && self.event_count >= min_ev
            && self.den > 0
            && self.num >= 0
    }
}

/// Stratum input with municipal observation and optional RGI / RGInt escalation pools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntersectionalStratumInput {
    pub municipal: IntersectionalGroupPool,
    pub rgi: Option<IntersectionalGroupPool>,
    pub rgint: Option<IntersectionalGroupPool>,
}

/// Summary of intersectional equity and intraurban sanitation gaps (`+0` DAG edges).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntersectionalEquitySummary {
    pub intersectional_floor_ppm: CoddValue,
    pub equity_gap_ppm: CoddValue,
    pub resolved_scale: IntersectionalScaleLevel,
    pub escalated_strata_count: usize,
    pub suppressed_strata_count: usize,
    pub intra_mun_sanitation_gap_ppm: CoddValue,
    pub favela_sanitation_gap_ppm: CoddValue,
}

/// Automatically escalates `(num, den)` from Municipality -> RGI -> RGInt when `< 5_000` hab or `< 5` events.
#[must_use]
pub const fn resolve_intersectional_pool(
    municipal: IntersectionalGroupPool,
    rgi: Option<IntersectionalGroupPool>,
    rgint: Option<IntersectionalGroupPool>,
) -> (Option<IntersectionalGroupPool>, IntersectionalScaleLevel) {
    if municipal.meets_privacy_and_stability_gate() {
        return (Some(municipal), IntersectionalScaleLevel::Municipality);
    }
    if let Some(rgi_pool) = rgi
        && rgi_pool.meets_privacy_and_stability_gate()
    {
        return (Some(rgi_pool), IntersectionalScaleLevel::ImmediateRegion);
    }
    if let Some(rgint_pool) = rgint
        && rgint_pool.meets_privacy_and_stability_gate()
    {
        return (Some(rgint_pool), IntersectionalScaleLevel::IntermediateRegion);
    }
    (None, IntersectionalScaleLevel::SuppressedInsufficientPool)
}

/// Versioned-policy variant of [`resolve_intersectional_pool`].
#[must_use]
pub const fn resolve_intersectional_pool_with_params(
    municipal: IntersectionalGroupPool,
    rgi: Option<IntersectionalGroupPool>,
    rgint: Option<IntersectionalGroupPool>,
    params: &RegionalPolicyParams,
) -> (Option<IntersectionalGroupPool>, IntersectionalScaleLevel) {
    if municipal.meets_privacy_and_stability_gate_with_params(params) {
        return (Some(municipal), IntersectionalScaleLevel::Municipality);
    }
    if let Some(rgi_pool) = rgi
        && rgi_pool.meets_privacy_and_stability_gate_with_params(params)
    {
        return (Some(rgi_pool), IntersectionalScaleLevel::ImmediateRegion);
    }
    if let Some(rgint_pool) = rgint
        && rgint_pool.meets_privacy_and_stability_gate_with_params(params)
    {
        return (Some(rgint_pool), IntersectionalScaleLevel::IntermediateRegion);
    }
    (None, IntersectionalScaleLevel::SuppressedInsufficientPool)
}

/// Computes non-negative sanitation gap (`higher - lower`) in `ppm` preserving Codd 4-state semantics.
#[must_use]
pub const fn compute_sanitation_gap_ppm(higher_ppm: CoddValue, lower_ppm: CoddValue) -> CoddValue {
    match (higher_ppm, lower_ppm) {
        (CoddValue::NotAskable, _) | (_, CoddValue::NotAskable) => CoddValue::NotAskable,
        (CoddValue::Inapplicable, _) | (_, CoddValue::Inapplicable) => CoddValue::Inapplicable,
        (CoddValue::Known(hi), CoddValue::Known(lo)) => {
            let diff = hi.saturating_sub(lo);
            if diff > 0 {
                CoddValue::Known(diff)
            } else {
                CoddValue::Known(0)
            }
        }
        _ => CoddValue::ApplicableUnknown,
    }
}

/// Computes [`IntersectionalEquitySummary`] across demographic/spatial strata with automatic
/// RGI/RGInt escalation when `< 5_000` hab or `< 5` events at municipal level.
#[must_use]
pub fn compute_intersectional_equity_summary(
    strata: &[IntersectionalStratumInput],
    intra_mun_sanitation_gap_ppm: CoddValue,
    favela_sanitation_gap_ppm: CoddValue,
) -> IntersectionalEquitySummary {
    compute_intersectional_equity_summary_with_params(
        strata,
        intra_mun_sanitation_gap_ppm,
        favela_sanitation_gap_ppm,
        &RegionalPolicyParams::default(),
    )
}

/// Versioned-policy variant of [`compute_intersectional_equity_summary`].
#[must_use]
pub fn compute_intersectional_equity_summary_with_params(
    strata: &[IntersectionalStratumInput],
    intra_mun_sanitation_gap_ppm: CoddValue,
    favela_sanitation_gap_ppm: CoddValue,
    params: &RegionalPolicyParams,
) -> IntersectionalEquitySummary {
    let mut min_ratio: Option<i64> = None;
    let mut max_ratio: Option<i64> = None;
    let mut resolved_count: usize = 0;
    let mut escalated_strata_count: usize = 0;
    let mut suppressed_strata_count: usize = 0;
    let mut highest_scale = IntersectionalScaleLevel::Municipality;

    for stratum in strata {
        let (pool_opt, scale) = resolve_intersectional_pool_with_params(
            stratum.municipal,
            stratum.rgi,
            stratum.rgint,
            params,
        );
        if scale > highest_scale {
            highest_scale = scale;
        }
        match pool_opt {
            Some(pool) => {
                if scale != IntersectionalScaleLevel::Municipality {
                    escalated_strata_count += 1;
                }
                let ratio_i128 =
                    (i128::from(pool.num) * i128::from(SCALE)) / i128::from(pool.den);
                let ratio_ppm = i64::try_from(ratio_i128).unwrap_or(SCALE).clamp(0, SCALE);
                resolved_count += 1;
                min_ratio = Some(match min_ratio {
                    Some(cur) if cur <= ratio_ppm => cur,
                    _ => ratio_ppm,
                });
                max_ratio = Some(match max_ratio {
                    Some(cur) if cur >= ratio_ppm => cur,
                    _ => ratio_ppm,
                });
            }
            None => {
                suppressed_strata_count += 1;
            }
        }
    }

    let resolved_scale = if strata.is_empty() || resolved_count == 0 {
        IntersectionalScaleLevel::SuppressedInsufficientPool
    } else {
        highest_scale
    };

    let intersectional_floor_ppm = match min_ratio {
        Some(v) => CoddValue::Known(v),
        None => CoddValue::ApplicableUnknown,
    };

    let equity_gap_ppm = if strata.len() < 2 {
        CoddValue::Inapplicable
    } else if resolved_count >= 2 {
        match (max_ratio, min_ratio) {
            (Some(hi), Some(lo)) => CoddValue::Known(hi.saturating_sub(lo)),
            _ => CoddValue::ApplicableUnknown,
        }
    } else {
        CoddValue::ApplicableUnknown
    };

    IntersectionalEquitySummary {
        intersectional_floor_ppm,
        equity_gap_ppm,
        resolved_scale,
        escalated_strata_count,
        suppressed_strata_count,
        intra_mun_sanitation_gap_ppm,
        favela_sanitation_gap_ppm,
    }
}

/// Standardized IBGE municipal population-size tier for DiD stratification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PopulationSizeTier {
    Under20k,
    From20kTo100k,
    From100kTo500k,
    Over500k,
}

impl PopulationSizeTier {
    #[must_use]
    pub const fn classify(population: i64) -> Option<Self> {
        if population <= 0 {
            return None;
        }
        if population < 20_000 {
            Some(Self::Under20k)
        } else if population < 100_000 {
            Some(Self::From20kTo100k)
        } else if population < 500_000 {
            Some(Self::From100kTo500k)
        } else {
            Some(Self::Over500k)
        }
    }

    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Under20k => "<20k",
            Self::From20kTo100k => "20k-100k",
            Self::From100kTo500k => "100k-500k",
            Self::Over500k => ">500k",
        }
    }
}

/// Standardized municipal RCL per-capita tier (in cents/inhabitant) for DiD stratification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RclPerCapitaTier {
    Under3kBrl,
    From3kTo5kBrl,
    From5kTo8kBrl,
    Over8kBrl,
}

impl RclPerCapitaTier {
    #[must_use]
    pub const fn classify(rcl_per_capita_cents: i64) -> Option<Self> {
        if rcl_per_capita_cents < 0 {
            return None;
        }
        if rcl_per_capita_cents < RCL_TIER_3K_CENTS {
            Some(Self::Under3kBrl)
        } else if rcl_per_capita_cents < RCL_TIER_5K_CENTS {
            Some(Self::From3kTo5kBrl)
        } else if rcl_per_capita_cents < RCL_TIER_8K_CENTS {
            Some(Self::From5kTo8kBrl)
        } else {
            Some(Self::Over8kBrl)
        }
    }

    #[must_use]
    pub const fn classify_with_params(
        rcl_per_capita_cents: i64,
        params: &RegionalPolicyParams,
    ) -> Option<Self> {
        if rcl_per_capita_cents < 0 {
            return None;
        }
        if rcl_per_capita_cents < params.rcl_tier_3k_cents {
            Some(Self::Under3kBrl)
        } else if rcl_per_capita_cents < params.rcl_tier_5k_cents {
            Some(Self::From3kTo5kBrl)
        } else if rcl_per_capita_cents < params.rcl_tier_8k_cents {
            Some(Self::From5kTo8kBrl)
        } else {
            Some(Self::Over8kBrl)
        }
    }

    #[must_use]
    pub fn from_totals(rcl_cents: i64, population: i64) -> Option<Self> {
        if rcl_cents < 0 || population <= 0 {
            return None;
        }
        let per_cap = i64::try_from(i128::from(rcl_cents) / i128::from(population)).ok()?;
        Self::classify(per_cap)
    }

    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Under3kBrl => "<3k_brl",
            Self::From3kTo5kBrl => "3k-5k_brl",
            Self::From5kTo8kBrl => "5k-8k_brl",
            Self::Over8kBrl => ">8k_brl",
        }
    }
}

/// Joint stratification key `(population_size_tier, rcl_per_capita_tier)` for DiD peer matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DidStratumKey {
    pub population_size_tier: PopulationSizeTier,
    pub rcl_per_capita_tier: RclPerCapitaTier,
}

impl DidStratumKey {
    #[must_use]
    pub fn from_population_and_rcl(population: i64, rcl_cents: i64) -> Option<Self> {
        Some(Self {
            population_size_tier: PopulationSizeTier::classify(population)?,
            rcl_per_capita_tier: RclPerCapitaTier::from_totals(rcl_cents, population)?,
        })
    }
}

/// Pre/post observation for a treated or control municipality in pure integer `ppm` (`SCALE = 1_000_000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DidUnitObservation {
    pub population: i64,
    pub rcl_cents: i64,
    pub pre_ppm: CoddValue,
    pub post_ppm: CoddValue,
}

impl DidUnitObservation {
    #[must_use]
    pub fn stratum(&self) -> Option<DidStratumKey> {
        DidStratumKey::from_population_and_rcl(self.population, self.rcl_cents)
    }

    /// Constructs a [`DidUnitObservation`] from raw pre/post `(num, den)` counts scaled to `SCALE = 1_000_000` in `i128`.
    #[must_use]
    pub fn from_ratios(
        population: i64,
        rcl_cents: i64,
        pre_num: CoddValue,
        pre_den: CoddValue,
        post_num: CoddValue,
        post_den: CoddValue,
    ) -> Self {
        let scale_pair = |num: CoddValue, den: CoddValue| -> CoddValue {
            match (num, den) {
                (CoddValue::NotAskable, _) | (_, CoddValue::NotAskable) => CoddValue::NotAskable,
                (CoddValue::Inapplicable, _) | (_, CoddValue::Inapplicable) => {
                    CoddValue::Inapplicable
                }
                (CoddValue::Known(n), CoddValue::Known(d)) if d > 0 => {
                    let scaled = (i128::from(n) * i128::from(SCALE)) / i128::from(d);
                    CoddValue::Known(i64::try_from(scaled).unwrap_or(i64::MAX))
                }
                (CoddValue::Known(_), CoddValue::Known(_)) => CoddValue::Inapplicable,
                _ => CoddValue::ApplicableUnknown,
            }
        };
        Self {
            population,
            rcl_cents,
            pre_ppm: scale_pair(pre_num, pre_den),
            post_ppm: scale_pair(post_num, post_den),
        }
    }
}

/// Three comparison levels for stratified Difference-in-Differences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DidComparisonLevel {
    Regional,
    State,
    National,
}

impl DidComparisonLevel {
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Regional => "regional",
            Self::State => "state",
            Self::National => "national",
        }
    }
}

/// Integer `i128` Difference-in-Differences outcome for one comparison level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DidLevelResult {
    pub level: DidComparisonLevel,
    pub stratum: Option<DidStratumKey>,
    pub control_peers_count: usize,
    pub target_delta_ppm: CoddValue,
    pub control_delta_ppm: CoddValue,
    pub did_estimate_ppm: CoddValue,
    pub did_weighted_estimate_ppm: CoddValue,
    pub standard_error_ppm: CoddValue,
}

/// Three-level (`Regional`, `State`, `National`) stratified DiD output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreeLevelDidResult {
    pub stratum: Option<DidStratumKey>,
    pub regional: DidLevelResult,
    pub state: DidLevelResult,
    pub national: DidLevelResult,
}

/// Pure `i128` ATT and classical control-group standard error `SE = sqrt(sum((d_i - mean)^2) / (n * (n - 1)))`
/// for a treated delta and non-empty slice of matched control deltas.
///
/// Returns `(att, Some(se))` when `control_deltas.len() >= 2`, `(att, None)` when `len == 1`, and
/// `None` when `control_deltas.is_empty()`.
#[must_use]
pub fn compute_did_att_and_se_i128(
    treated_delta: i128,
    control_deltas: &[i128],
) -> Option<(i128, Option<i64>)> {
    let n = control_deltas.len();
    if n == 0 {
        return None;
    }
    let n_i128 = n as i128;
    let sum: i128 = control_deltas
        .iter()
        .copied()
        .fold(0i128, i128::saturating_add);
    let mean = sum / n_i128;
    let att = treated_delta.saturating_sub(mean);
    if n < 2 {
        return Some((att, None));
    }
    let mut ss_resid: u128 = 0;
    for &d in control_deltas {
        let diff = d.abs_diff(mean);
        ss_resid = ss_resid.saturating_add(diff.saturating_mul(diff));
    }
    let denom = (n as u128).saturating_mul((n - 1) as u128);
    let var_of_mean = ss_resid / denom;
    let se_i64 = i128::try_from(var_of_mean)
        .ok()
        .and_then(|v| integer_root(v).ok())
        .and_then(|root| i64::try_from(root).ok())
        .unwrap_or(i64::MAX);
    Some((att, Some(se_i64)))
}

/// Computes single-level Difference-in-Differences in `i128` (`SCALE = 1_000_000`),
/// strictly matching peers on `(population_size_tier, rcl_per_capita_tier)`.
#[must_use]
pub fn compute_level_stratified_did(
    level: DidComparisonLevel,
    target: &DidUnitObservation,
    peers: &[DidUnitObservation],
    min_peers: usize,
) -> DidLevelResult {
    let stratum = target.stratum();
    let target_delta_i128 = match (target.pre_ppm, target.post_ppm) {
        (CoddValue::Known(pre), CoddValue::Known(post)) => {
            Some(i128::from(post).saturating_sub(i128::from(pre)))
        }
        _ => None,
    };
    let target_delta_ppm = target_delta_i128
        .and_then(|d| i64::try_from(d).ok())
        .map_or(CoddValue::ApplicableUnknown, CoddValue::Known);

    let (Some(target_stratum), Some(target_d)) = (stratum, target_delta_i128) else {
        return DidLevelResult {
            level,
            stratum,
            control_peers_count: 0,
            target_delta_ppm,
            control_delta_ppm: CoddValue::ApplicableUnknown,
            did_estimate_ppm: CoddValue::ApplicableUnknown,
            did_weighted_estimate_ppm: CoddValue::ApplicableUnknown,
            standard_error_ppm: CoddValue::ApplicableUnknown,
        };
    };

    let mut count: usize = 0;
    let mut delta_sum: i128 = 0;
    let mut w_sum: i128 = 0;
    let mut w_delta_sum: i128 = 0;
    let mut matched_deltas: Vec<i128> = Vec::new();

    for peer in peers {
        if peer.stratum() != Some(target_stratum) {
            continue;
        }
        if let (CoddValue::Known(pre), CoddValue::Known(post)) = (peer.pre_ppm, peer.post_ppm) {
            let d = i128::from(post).saturating_sub(i128::from(pre));
            count += 1;
            delta_sum = delta_sum.saturating_add(d);
            matched_deltas.push(d);
            let w = i128::from(peer.population.max(0));
            w_sum = w_sum.saturating_add(w);
            w_delta_sum = w_delta_sum.saturating_add(w.saturating_mul(d));
        }
    }

    let min_required = min_peers.max(1);
    if count < min_required {
        return DidLevelResult {
            level,
            stratum: Some(target_stratum),
            control_peers_count: count,
            target_delta_ppm,
            control_delta_ppm: CoddValue::ApplicableUnknown,
            did_estimate_ppm: CoddValue::ApplicableUnknown,
            did_weighted_estimate_ppm: CoddValue::ApplicableUnknown,
            standard_error_ppm: CoddValue::ApplicableUnknown,
        };
    }

    let count_i128 = count as i128;
    let control_delta_i128 = delta_sum / count_i128;
    let did_unweighted_i128 =
        (target_d.saturating_mul(count_i128).saturating_sub(delta_sum)) / count_i128;
    let did_weighted_i128 = if w_sum > 0 {
        (target_d.saturating_mul(w_sum).saturating_sub(w_delta_sum)) / w_sum
    } else {
        did_unweighted_i128
    };
    let standard_error_ppm = compute_did_att_and_se_i128(target_d, &matched_deltas)
        .and_then(|(_, se)| se)
        .map_or(CoddValue::ApplicableUnknown, CoddValue::Known);

    DidLevelResult {
        level,
        stratum: Some(target_stratum),
        control_peers_count: count,
        target_delta_ppm,
        control_delta_ppm: i64::try_from(control_delta_i128)
            .map_or(CoddValue::ApplicableUnknown, CoddValue::Known),
        did_estimate_ppm: i64::try_from(did_unweighted_i128)
            .map_or(CoddValue::ApplicableUnknown, CoddValue::Known),
        did_weighted_estimate_ppm: i64::try_from(did_weighted_i128)
            .map_or(CoddValue::ApplicableUnknown, CoddValue::Known),
        standard_error_ppm,
    }
}

/// Computes 3-level (`Regional`, `State`, `National`) Difference-in-Differences in `i128`
/// (`SCALE = 1_000_000`) stratified by `(population_size_tier, rcl_per_capita_tier)`.
#[must_use]
pub fn compute_three_level_stratified_did(
    target: &DidUnitObservation,
    regional_peers: &[DidUnitObservation],
    state_peers: &[DidUnitObservation],
    national_peers: &[DidUnitObservation],
    min_peers: usize,
) -> ThreeLevelDidResult {
    let stratum = target.stratum();
    ThreeLevelDidResult {
        stratum,
        regional: compute_level_stratified_did(
            DidComparisonLevel::Regional,
            target,
            regional_peers,
            min_peers,
        ),
        state: compute_level_stratified_did(
            DidComparisonLevel::State,
            target,
            state_peers,
            min_peers,
        ),
        national: compute_level_stratified_did(
            DidComparisonLevel::National,
            target,
            national_peers,
            min_peers,
        ),
    }
}

/// Scale-guarded 3-level DiD entry point enforcing `ScaleKind::IntervalScale | ScaleKind::Ratio`.
pub fn compute_three_level_stratified_did_for_scale(
    scale_kind: ScaleKind,
    target: &DidUnitObservation,
    regional_peers: &[DidUnitObservation],
    state_peers: &[DidUnitObservation],
    national_peers: &[DidUnitObservation],
    min_peers: usize,
) -> Result<ThreeLevelDidResult, &'static str> {
    if !scale_kind.permits_arithmetic_mean() {
        return Err("DiD cardinal vetado para escala Nominal ou Ordinal");
    }
    Ok(compute_three_level_stratified_did(
        target,
        regional_peers,
        state_peers,
        national_peers,
        min_peers,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_obs(
        idx: usize,
        pop: i64,
        known: bool,
        num: i64,
        den: i64,
        vital_collapsed: bool,
    ) -> ChildMetricObservation {
        ChildMetricObservation {
            child_index: idx,
            population: pop,
            num: if known {
                CoddValue::Known(num)
            } else {
                CoddValue::ApplicableUnknown
            },
            den: if known {
                CoddValue::Known(den)
            } else {
                CoddValue::ApplicableUnknown
            },
            vital_collapsed,
            epistemic_stressed: false,
            leontief_floor_ppm: if known {
                CoddValue::Known((num * SCALE) / den.max(1))
            } else {
                CoddValue::ApplicableUnknown
            },
            fde: if known {
                FdeState::True
            } else {
                FdeState::Neither
            },
            lpa2v_mu: if known { 800_000 } else { 0 },
            lpa2v_lambda: if known { 100_000 } else { 0 },
            is_pre_emancipation: false,
            external_hub_dependency_ppm: 0,
        }
    }

    #[test]
    fn adaptive_thresholds_match_all_8_validated_cases() {
        let cases = [
            (1, BASE_COLLAPSE_TERRITORY_PPM, 1, 0),
            (6, BASE_COLLAPSE_ENTITY_PPM, 2, 1),
            (15, BASE_COLLAPSE_TERRITORY_PPM, 2, 1),
            (80, BASE_COLLAPSE_ENTITY_PPM, 4, 1),
            (185, BASE_COLLAPSE_TERRITORY_PPM, 10, 5),
            (853, BASE_COLLAPSE_TERRITORY_PPM, 30, 21),
            (1794, BASE_COLLAPSE_TERRITORY_PPM, 54, 41),
            (5571, BASE_COLLAPSE_TERRITORY_PPM, 143, 121),
        ];
        for (n, p0, expected_enter, expected_exit) in cases {
            let enter = compute_k_enter(n, p0);
            let exit = compute_k_exit(n, p0, enter);
            assert_eq!(enter, expected_enter, "k_enter mismatch for n={n}, p0={p0}");
            assert_eq!(exit, expected_exit, "k_exit mismatch for n={n}, p0={p0}");
        }
    }

    #[test]
    fn pe_counterexample_low_coverage_stays_in_quarantine() {
        // PE = 185 eligible municipalities, only 10 measured, 2 collapsed
        let mut children = Vec::with_capacity(185);
        for i in 0..185 {
            let known = i < 10;
            let collapsed = i < 2;
            children.push(make_obs(i, 50_000, known, if collapsed { 200 } else { 800 }, 1000, collapsed));
        }
        let env = compute_territorial_aggregate_envelope(&children, Some(900_000));
        assert!(env.tail_mnar_saturated);
        assert!(env.coverage_regression_alert);
        assert_eq!(env.coverage_ppm, (10 * SCALE) / 185);

        let decision = evaluate_adaptive_algedonic(
            &children,
            &env,
            &AdaptiveAlgedonicInput {
                scope: RegionalScopeKind::State,
                p0_ppm: BASE_COLLAPSE_TERRITORY_PPM,
                prev_algedonic: false,
                hysteresis_streak_epochs: 0,
                algedonic_rgi_cluster: false,
                algedonic_uf_count: 0,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );
        assert_eq!(decision.k_enter, 10);
        assert_eq!(decision.k_vit, 2);
        assert!(!decision.algedonic);
        assert_eq!(decision.regime, RegimeTag::Quarantine);
        assert_eq!(decision.codd_status, CoddStatusTag::ApplicableUnknown);
    }

    #[test]
    fn primate_capital_does_not_hide_interior_collapse() {
        // 15 municipalities: #0 is a primate capital (>25% pop) that is healthy,
        // while 2 interior municipalities collapse.
        let mut children = Vec::with_capacity(15);
        children.push(make_obs(0, 1_000_000, true, 900, 1000, false));
        for i in 1..15 {
            let collapsed = i <= 2;
            children.push(make_obs(i, 30_000, true, if collapsed { 200 } else { 850 }, 1000, collapsed));
        }
        let env = compute_territorial_aggregate_envelope(&children, None);
        let decision = evaluate_adaptive_algedonic(
            &children,
            &env,
            &AdaptiveAlgedonicInput {
                scope: RegionalScopeKind::State,
                p0_ppm: BASE_COLLAPSE_TERRITORY_PPM,
                prev_algedonic: false,
                hysteresis_streak_epochs: 0,
                algedonic_rgi_cluster: false,
                algedonic_uf_count: 0,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );
        assert!(decision.algedonic_interior);
        assert!(decision.algedonic);
        assert_eq!(decision.regime, RegimeTag::AlgedonicHalt);
    }

    #[test]
    fn pre_emancipation_excluded_from_eligible_universe() {
        let mut obs0 = make_obs(0, 10_000, false, 0, 0, false);
        obs0.is_pre_emancipation = true;
        let obs1 = make_obs(1, 20_000, true, 800, 1000, false);
        let env = compute_territorial_aggregate_envelope(&[obs0, obs1], None);
        assert_eq!(env.n_total, 2);
        assert_eq!(env.n_not_askable, 1);
        assert_eq!(env.eligible_universe, 1);
        assert_eq!(env.coverage_ppm, SCALE);
        assert!(!env.tail_mnar_saturated);
    }

    #[test]
    fn hysteresis_prevents_chattering_between_exit_and_enter() {
        // 15 equal municipalities -> k_enter=2, k_exit=1, but 1/15 = 66_666 ppm > 50_000 exit band,
        // so prev_algedonic=true stays latched without chattering.
        let mut children = Vec::with_capacity(15);
        for i in 0..15 {
            let collapsed = i == 0;
            children.push(make_obs(i, 20_000, true, if collapsed { 200 } else { 850 }, 1000, collapsed));
        }
        let env = compute_territorial_aggregate_envelope(&children, None);
        let d_hold = evaluate_adaptive_algedonic(
            &children,
            &env,
            &AdaptiveAlgedonicInput {
                scope: RegionalScopeKind::ImmediateRegion,
                p0_ppm: BASE_COLLAPSE_TERRITORY_PPM,
                prev_algedonic: true,
                hysteresis_streak_epochs: 0,
                algedonic_rgi_cluster: false,
                algedonic_uf_count: 0,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );
        assert!(d_hold.algedonic);
        assert_eq!(d_hold.next_hysteresis_streak_epochs, 0);

        // When the single collapsed municipality also falls below 50_000 ppm pop share, exit completes.
        children[0].population = 10_000;
        let env_exit = compute_territorial_aggregate_envelope(&children, None);
        let d_exit = evaluate_adaptive_algedonic(
            &children,
            &env_exit,
            &AdaptiveAlgedonicInput {
                scope: RegionalScopeKind::ImmediateRegion,
                p0_ppm: BASE_COLLAPSE_TERRITORY_PPM,
                prev_algedonic: true,
                hysteresis_streak_epochs: 0,
                algedonic_rgi_cluster: false,
                algedonic_uf_count: 0,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );
        assert!(!d_exit.algedonic);
        assert_eq!(d_exit.next_hysteresis_streak_epochs, 1);
    }

    #[test]
    fn coverage_80_to_90_decoupled_from_quarantine_and_regression_fires_on_both_steps() {
        // 20 eligible municipalities, 17 known (85% = 850_000 ppm):
        // coverage >= 800_000 -> codd_status = Known, tail_mnar_saturated = true (>10% missing),
        // p10/p90 suppressed to ApplicableUnknown, regime = ReversibleFractionalProbe (NOT Quarantine).
        let mut children = Vec::with_capacity(20);
        for i in 0..20 {
            children.push(make_obs(i, 20_000, i < 17, 850, 1000, false));
        }

        // Regression across 90% step (95% -> 85%) fires coverage_regression_alert.
        let env_from_95 = compute_territorial_aggregate_envelope(&children, Some(950_000));
        assert_eq!(env_from_95.coverage_ppm, 850_000);
        assert!(env_from_95.tail_mnar_saturated);
        assert!(env_from_95.coverage_regression_alert);
        assert_eq!(env_from_95.ratio_ppm, CoddValue::Known(850_000));
        assert_eq!(env_from_95.p50_ppm, CoddValue::Known(850_000));
        assert_eq!(env_from_95.p10_ppm, CoddValue::ApplicableUnknown);
        assert_eq!(env_from_95.p90_ppm, CoddValue::ApplicableUnknown);

        // Staying inside [80%, 90%) without crossing either step does not alert.
        let env_within_band = compute_territorial_aggregate_envelope(&children, Some(880_000));
        assert!(!env_within_band.coverage_regression_alert);

        let decision_85 = evaluate_adaptive_algedonic(
            &children,
            &env_from_95,
            &AdaptiveAlgedonicInput {
                scope: RegionalScopeKind::ImmediateRegion,
                p0_ppm: BASE_COLLAPSE_TERRITORY_PPM,
                prev_algedonic: false,
                hysteresis_streak_epochs: 0,
                algedonic_rgi_cluster: false,
                algedonic_uf_count: 0,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );
        assert_eq!(decision_85.codd_status, CoddStatusTag::Known);
        assert_eq!(decision_85.regime, RegimeTag::ReversibleFractionalProbe);

        // Regression across 80% step (85% -> 75%) fires alert and drops to Quarantine.
        let mut children_75 = Vec::with_capacity(20);
        for i in 0..20 {
            children_75.push(make_obs(i, 20_000, i < 15, 850, 1000, false));
        }
        let env_75 = compute_territorial_aggregate_envelope(&children_75, Some(850_000));
        assert_eq!(env_75.coverage_ppm, 750_000);
        assert!(env_75.tail_mnar_saturated);
        assert!(env_75.coverage_regression_alert);
        let decision_75 = evaluate_adaptive_algedonic(
            &children_75,
            &env_75,
            &AdaptiveAlgedonicInput {
                scope: RegionalScopeKind::ImmediateRegion,
                p0_ppm: BASE_COLLAPSE_TERRITORY_PPM,
                prev_algedonic: false,
                hysteresis_streak_epochs: 0,
                algedonic_rgi_cluster: false,
                algedonic_uf_count: 0,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );
        assert_eq!(decision_75.codd_status, CoddStatusTag::ApplicableUnknown);
        assert_eq!(decision_75.regime, RegimeTag::Quarantine);
    }

    #[test]
    fn blackout_applicable_unknown_propagates_fde_lpa2v_vital_collapse_interior_and_hub_contagion() {
        // 15 eligible municipalities: #0 is a healthy primate capital (>25% pop),
        // #1 and #2 are interior municipalities in statistical blackout (`ApplicableUnknown`)
        // experiencing vital collapse + FdeState::Both + external hub dependency.
        // Plus #15 is pre-emancipation and #16 is Inapplicable (must stay excluded).
        let mut children = Vec::with_capacity(17);
        children.push(make_obs(0, 1_000_000, true, 900, 1000, false));
        for i in 1..15 {
            if i <= 2 {
                let mut blackout = make_obs(i, 30_000, false, 0, 0, true);
                blackout.fde = FdeState::Both;
                blackout.lpa2v_mu = 0;
                blackout.lpa2v_lambda = UNIT;
                blackout.external_hub_dependency_ppm = HUB_DEPENDENCY_ENTER_PPM;
                children.push(blackout);
            } else {
                children.push(make_obs(i, 30_000, true, 850, 1000, false));
            }
        }
        let mut pre_emanc = make_obs(15, 500_000, false, 0, 0, true);
        pre_emanc.is_pre_emancipation = true;
        pre_emanc.fde = FdeState::Both;
        children.push(pre_emanc);

        let mut inapp = make_obs(16, 500_000, false, 0, 0, true);
        inapp.num = CoddValue::Inapplicable;
        inapp.den = CoddValue::Inapplicable;
        inapp.fde = FdeState::Both;
        children.push(inapp);

        let env = compute_territorial_aggregate_envelope(&children, None);
        assert_eq!(env.eligible_universe, 15);
        assert_eq!(env.n_known, 13);
        assert_eq!(env.n_applicable_unknown, 2);
        assert_eq!(env.n_not_askable, 1);
        assert_eq!(env.n_inapplicable, 1);
        assert_eq!(env.fde, FdeState::Both);
        // 13 known (mu=800k, lam=100k) + 2 blackout (mu=0, lam=1_000k) over 15 eligible
        assert_eq!(env.lpa2v_mu, (13 * 800_000) / 15);
        assert_eq!(env.lpa2v_lambda, (13 * 100_000 + 2 * UNIT) / 15);

        let decision = evaluate_adaptive_algedonic(
            &children,
            &env,
            &AdaptiveAlgedonicInput {
                scope: RegionalScopeKind::State,
                p0_ppm: BASE_COLLAPSE_TERRITORY_PPM,
                prev_algedonic: false,
                hysteresis_streak_epochs: 0,
                algedonic_rgi_cluster: false,
                algedonic_uf_count: 0,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );
        assert_eq!(decision.k_vit, 2);
        assert!(decision.s_pop_ppm_lower > 0);
        assert!(decision.algedonic_interior);
        assert!(decision.algedonic_hub_contagion);
        assert!(decision.algedonic);
        assert_eq!(decision.regime, RegimeTag::AlgedonicHalt);
    }

    #[test]
    fn metric_aggregation_spec_catalog_and_emancipation_years_are_canonical() {
        let saneamento = lookup_metric_aggregation_spec("saneamento_adequado_pct").expect("saneamento");
        assert_eq!(saneamento.domain_scale_x10k, 1_000_000);
        assert!(matches!(
            saneamento.mode,
            MetricAggregationMode::WeightedIntensiveIndex {
                domain_max_x10000: 1_000_000,
                weight_key: "domicilios_ocupados",
                ..
            }
        ));

        for code in [
            "sinisa_agua_atendimento_pop_pct",
            "sinisa_esgoto_atendimento_pop_pct",
            "inep_escolas_esgoto_pct",
        ] {
            let spec = lookup_metric_aggregation_spec(code).expect(code);
            assert_eq!(spec.domain_scale_x10k, 1_000_000);
            assert!(spec.clamp_to_unit);
            assert!(spec.permits_aggregation());
        }

        for code in ["idhm", "indice_gini"] {
            let spec = lookup_metric_aggregation_spec(code).expect(code);
            assert_eq!(spec.domain_scale_x10k, 10_000);
            assert!(matches!(
                spec.mode,
                MetricAggregationMode::WeightedIntensiveIndex {
                    domain_max_x10000: 10_000,
                    ..
                }
            ));
        }

        for code in ["ideb_anos_iniciais", "ideb_anos_finais"] {
            let spec = lookup_metric_aggregation_spec(code).expect(code);
            assert_eq!(spec.domain_scale_x10k, 100_000);
            assert!(matches!(
                spec.mode,
                MetricAggregationMode::WeightedIntensiveIndex {
                    domain_max_x10000: 100_000,
                    weight_key: "inep_matriculas_basica",
                    ..
                }
            ));
        }

        let mort = lookup_metric_aggregation_spec("taxa_mortalidade_infantil").expect("mort");
        assert!(!mort.clamp_to_unit);
        assert!(matches!(
            mort.mode,
            MetricAggregationMode::RatioOfSums {
                numerator_key: "sim_obitos_infantis",
                denominator_key: "sinasc_nascidos_vivos",
                clamp_to_unit: false,
                ..
            }
        ));

        let pnae = lookup_metric_aggregation_spec("pnae_agricultura_familiar_pct").expect("pnae");
        assert!(!pnae.clamp_to_unit);
        assert!(matches!(
            pnae.mode,
            MetricAggregationMode::RatioOfSums {
                clamp_to_unit: false,
                ..
            }
        ));

        let sombra = lookup_metric_aggregation_spec("anatel_sombra_digital_flag").expect("sombra");
        assert!(sombra.clamp_to_unit);
        assert!(matches!(
            sombra.mode,
            MetricAggregationMode::WeightedIntensiveIndex {
                domain_max_x10000: 10_000,
                weight_key: "populacao_total",
                clamp_to_unit: true,
                ..
            }
        ));

        let pop = lookup_metric_aggregation_spec("populacao_total").expect("pop");
        assert!(!pop.missing_is_measured_zero_if_source_ingested);
        assert!(matches!(pop.mode, MetricAggregationMode::ExtensiveSum { .. }));

        let mte = lookup_metric_aggregation_spec("mte_lista_suja_empregadores_total").expect("mte");
        assert!(mte.missing_is_measured_zero_if_source_ingested);
        assert!(matches!(
            mte.mode,
            MetricAggregationMode::ExtensiveSum {
                missing_is_measured_zero_if_ingested: true,
                ..
            }
        ));

        let emendas = lookup_metric_aggregation_spec("emendas_cgu_pago_brl").expect("emendas");
        assert!(emendas.missing_is_measured_zero_if_source_ingested);

        // Ordinal and unknown metrics must be rejected
        assert!(lookup_metric_aggregation_spec("capag_nota_score").is_none());
        assert!(lookup_metric_aggregation_spec("cobertura_esgotamento").is_none());
        assert!(lookup_metric_aggregation_spec("metric_desconhecida").is_none());
        assert!(lookup_metric_aggregation_spec("").is_none());

        // Canonical emancipation years
        assert_eq!(emancipation_year_for_ibge("5101837"), Some(2025));
        assert!(is_pre_emancipation_for_ibge("5101837", 2024));
        assert!(!is_pre_emancipation_for_ibge("5101837", 2025));
        assert_eq!(
            historical_ibge_codd_status("5101837", 2024),
            CoddStatusTag::NotAskable
        );
        assert_eq!(
            historical_ibge_codd_status("5101837", 2025),
            CoddStatusTag::Known
        );
        for code_2013 in ["1504752", "5006275", "4212650", "4314548", "4220000"] {
            assert_eq!(emancipation_year_for_ibge(code_2013), Some(2013));
            assert!(is_pre_emancipation_for_ibge(code_2013, 2012));
            assert!(!is_pre_emancipation_for_ibge(code_2013, 2013));
            assert_eq!(
                historical_ibge_codd_status(code_2013, 2012),
                CoddStatusTag::NotAskable
            );
            assert_eq!(
                historical_ibge_codd_status(code_2013, 2013),
                CoddStatusTag::Known
            );
        }
        assert_eq!(emancipation_year_for_ibge("2611606"), None);
        assert_eq!(
            historical_ibge_codd_status("2611606", 2010),
            CoddStatusTag::Known
        );
    }

    #[test]
    fn intersectional_equity_escalates_below_5k_pop_or_5_events_to_rgi_and_rgint() {
        // Municipality has >= 5_000 hab & >= 5 events in stratum 0,
        // but < 5 events in stratum 1 -> stratum 1 escalates to RGI.
        let strata = [
            IntersectionalStratumInput {
                municipal: IntersectionalGroupPool {
                    population: 50_000,
                    event_count: 100,
                    num: 80,
                    den: 100,
                },
                rgi: None,
                rgint: None,
            },
            IntersectionalStratumInput {
                municipal: IntersectionalGroupPool {
                    population: 8_000,
                    event_count: 3, // < 5 events -> must escalate!
                    num: 1,
                    den: 3,
                },
                rgi: Some(IntersectionalGroupPool {
                    population: 40_000,
                    event_count: 20,
                    num: 10,
                    den: 20, // 500_000 ppm
                }),
                rgint: None,
            },
        ];

        let intra_gap = compute_sanitation_gap_ppm(
            CoddValue::Known(920_000),
            CoddValue::Known(610_000),
        );
        let favela_gap = compute_sanitation_gap_ppm(
            CoddValue::Known(880_000),
            CoddValue::Known(430_000),
        );

        let summary = compute_intersectional_equity_summary(&strata, intra_gap, favela_gap);
        assert_eq!(summary.resolved_scale, IntersectionalScaleLevel::ImmediateRegion);
        assert_eq!(summary.escalated_strata_count, 1);
        assert_eq!(summary.suppressed_strata_count, 0);
        assert_eq!(summary.intersectional_floor_ppm, CoddValue::Known(500_000));
        assert_eq!(summary.equity_gap_ppm, CoddValue::Known(300_000));
        assert_eq!(summary.intra_mun_sanitation_gap_ppm, CoddValue::Known(310_000));
        assert_eq!(summary.favela_sanitation_gap_ppm, CoddValue::Known(450_000));

        // When municipal population < 5_000 and RGI also < 5_000, escalates all the way to RGInt.
        let small_mun = [IntersectionalStratumInput {
            municipal: IntersectionalGroupPool {
                population: 3_200,
                event_count: 12,
                num: 6,
                den: 12,
            },
            rgi: Some(IntersectionalGroupPool {
                population: 4_800,
                event_count: 18,
                num: 9,
                den: 18,
            }),
            rgint: Some(IntersectionalGroupPool {
                population: 120_000,
                event_count: 200,
                num: 150,
                den: 200,
            }),
        }];
        let rgint_summary = compute_intersectional_equity_summary(
            &small_mun,
            CoddValue::ApplicableUnknown,
            CoddValue::Inapplicable,
        );
        assert_eq!(rgint_summary.resolved_scale, IntersectionalScaleLevel::IntermediateRegion);
        assert_eq!(rgint_summary.escalated_strata_count, 1);
        assert_eq!(rgint_summary.intersectional_floor_ppm, CoddValue::Known(750_000));
        assert_eq!(rgint_summary.equity_gap_ppm, CoddValue::Inapplicable);

        // If neither RGI nor RGInt meets thresholds, suppress cleanly (ApplicableUnknown).
        let suppressed_mun = [IntersectionalStratumInput {
            municipal: IntersectionalGroupPool {
                population: 2_000,
                event_count: 2,
                num: 1,
                den: 2,
            },
            rgi: None,
            rgint: None,
        }];
        let sup_summary = compute_intersectional_equity_summary(
            &suppressed_mun,
            CoddValue::ApplicableUnknown,
            CoddValue::ApplicableUnknown,
        );
        assert_eq!(
            sup_summary.resolved_scale,
            IntersectionalScaleLevel::SuppressedInsufficientPool
        );
        assert_eq!(sup_summary.suppressed_strata_count, 1);
        assert_eq!(sup_summary.intersectional_floor_ppm, CoddValue::ApplicableUnknown);
    }

    #[test]
    fn three_level_stratified_did_uses_i128_and_strict_pop_rcl_tiers() {
        // Target: pop 40k (20k-100k), RCL/hab R$ 4.000 (3k-5k_brl).
        // Pre=500_000, Post=650_000 -> target delta = +150_000 ppm.
        let target = DidUnitObservation {
            population: 40_000,
            rcl_cents: 40_000 * 400_000,
            pre_ppm: CoddValue::Known(500_000),
            post_ppm: CoddValue::Known(650_000),
        };
        let expected_stratum = Some(DidStratumKey {
            population_size_tier: PopulationSizeTier::From20kTo100k,
            rcl_per_capita_tier: RclPerCapitaTier::From3kTo5kBrl,
        });
        assert_eq!(target.stratum(), expected_stratum);

        // Matching peers vs mismatched peers (different pop tier or different RCL tier).
        let same_stratum_p1 = DidUnitObservation {
            population: 30_000,
            rcl_cents: 30_000 * 350_000,
            pre_ppm: CoddValue::Known(500_000),
            post_ppm: CoddValue::Known(550_000), // +50_000
        };
        let same_stratum_p2 = DidUnitObservation {
            population: 60_000,
            rcl_cents: 60_000 * 450_000,
            pre_ppm: CoddValue::Known(520_000),
            post_ppm: CoddValue::Known(540_000), // +20_000
        };
        let diff_rcl_peer = DidUnitObservation {
            population: 50_000,
            rcl_cents: 50_000 * 900_000, // >8k_brl (mismatched!)
            pre_ppm: CoddValue::Known(400_000),
            post_ppm: CoddValue::Known(900_000),
        };
        let diff_pop_peer = DidUnitObservation {
            population: 200_000, // 100k-500k (mismatched!)
            rcl_cents: 200_000 * 400_000,
            pre_ppm: CoddValue::Known(400_000),
            post_ppm: CoddValue::Known(800_000),
        };
        let incomplete_peer = DidUnitObservation {
            population: 50_000,
            rcl_cents: 50_000 * 400_000,
            pre_ppm: CoddValue::Known(500_000),
            post_ppm: CoddValue::ApplicableUnknown,
        };

        let regional = [same_stratum_p1, diff_rcl_peer];
        let state = [same_stratum_p1, same_stratum_p2, diff_pop_peer, incomplete_peer];
        let national = [
            same_stratum_p1,
            same_stratum_p2,
            DidUnitObservation::from_ratios(
                50_000,
                50_000 * 400_000,
                CoddValue::Known(400),
                CoddValue::Known(1000),
                CoddValue::Known(480),
                CoddValue::Known(1000), // +80_000
            ),
        ];

        // With min_peers = 2: regional has only 1 matching peer -> ApplicableUnknown; state & national compute!
        let res = compute_three_level_stratified_did(&target, &regional, &state, &national, 2);
        assert_eq!(res.stratum, expected_stratum);
        assert_eq!(res.regional.control_peers_count, 1);
        assert_eq!(res.regional.did_estimate_ppm, CoddValue::ApplicableUnknown);

        // State: peers = {+50k (pop 30k), +20k (pop 60k)}
        // unweighted control delta = (50_000 + 20_000)/2 = 35_000 -> DiD = 150_000 - 35_000 = 115_000
        // weighted control delta = (30k*50k + 60k*20k)/90k = 2_700M/90k = 30_000 -> DiD = 120_000
        assert_eq!(res.state.control_peers_count, 2);
        assert_eq!(res.state.target_delta_ppm, CoddValue::Known(150_000));
        assert_eq!(res.state.control_delta_ppm, CoddValue::Known(35_000));
        assert_eq!(res.state.did_estimate_ppm, CoddValue::Known(115_000));
        assert_eq!(res.state.did_weighted_estimate_ppm, CoddValue::Known(120_000));

        // National: peers = {+50k, +20k, +80k} -> unweighted ctrl = 50_000 -> DiD = 100_000
        assert_eq!(res.national.control_peers_count, 3);
        assert_eq!(res.national.control_delta_ppm, CoddValue::Known(50_000));
        assert_eq!(res.national.did_estimate_ppm, CoddValue::Known(100_000));
        // National SE = sqrt((0^2 + 30k^2 + 30k^2) / (3 * 2)) = sqrt(300_000_000) = 17_320
        assert_eq!(res.national.standard_error_ppm, CoddValue::Known(17_320));
    }

    #[test]
    fn scale_kind_gate_vetoes_ordinal_nominal_did_and_simple_mean_of_gini_idhm() {
        assert_eq!(classify_metric_scale_kind("capag"), ScaleKind::Ordinal);
        assert_eq!(classify_metric_scale_kind("capag_nota_score"), ScaleKind::Ordinal);
        assert_eq!(classify_metric_scale_kind("infodengue"), ScaleKind::Ordinal);
        assert_eq!(classify_metric_scale_kind("infodengue_nivel_alerta"), ScaleKind::Ordinal);
        assert_eq!(classify_metric_scale_kind("bioma"), ScaleKind::Nominal);
        assert!(validate_did_metric_scale("capag").is_err());
        assert!(validate_did_metric_scale("infodengue").is_err());
        assert!(validate_did_metric_scale("bioma").is_err());

        assert!(validate_did_metric_scale("saneamento_adequado_pct").is_ok());
        assert!(validate_did_metric_scale("ideb_anos_iniciais").is_ok());
        assert!(validate_did_metric_scale("adh_gini").is_ok());
        assert!(validate_did_metric_scale("adh_idhm").is_ok());

        // Simple unweighted arithmetic mean MUST be vetoed for Gini and IDHM as well as Ordinal/Nominal
        assert!(!permits_simple_arithmetic_mean("indice_gini"));
        assert!(!permits_simple_arithmetic_mean("adh_gini"));
        assert!(!permits_simple_arithmetic_mean("idhm"));
        assert!(!permits_simple_arithmetic_mean("adh_idhm"));
        assert!(!permits_simple_arithmetic_mean("capag"));
        assert!(!permits_simple_arithmetic_mean("infodengue"));
        assert!(!permits_simple_arithmetic_mean("bioma"));
        assert!(permits_simple_arithmetic_mean("saneamento_adequado_pct"));
        assert!(permits_simple_arithmetic_mean("ideb_anos_iniciais"));

        let gini_spec = lookup_metric_aggregation_spec("indice_gini").expect("gini spec");
        assert!(gini_spec.permits_aggregation());
        assert!(!gini_spec.permits_simple_arithmetic_mean());
        let idhm_spec = lookup_metric_aggregation_spec("idhm").expect("idhm spec");
        assert!(idhm_spec.permits_aggregation());
        assert!(!idhm_spec.permits_simple_arithmetic_mean());

        let obs = DidUnitObservation {
            population: 50_000,
            rcl_cents: 50_000 * 400_000,
            pre_ppm: CoddValue::Known(1),
            post_ppm: CoddValue::Known(2),
        };
        assert!(compute_three_level_stratified_did_for_scale(
            ScaleKind::Ordinal,
            &obs,
            &[],
            &[],
            &[],
            1
        )
        .is_err());
        assert!(compute_three_level_stratified_did_for_scale(
            ScaleKind::Nominal,
            &obs,
            &[],
            &[],
            &[],
            1
        )
        .is_err());
    }

    #[test]
    fn emancipation_catalog_covers_1989_to_2025_cohorts() {
        assert!(EMANCIPATION_YEAR_BY_IBGE.len() >= 1_300);
        // Spot-check across major post-1988 emancipation waves
        assert_eq!(emancipation_year_for_ibge("5101837"), Some(2025)); // Boa Esperança do Norte (MT)
        assert_eq!(emancipation_year_for_ibge("1504752"), Some(2013)); // Mojuí dos Campos (PA)
        assert_eq!(emancipation_year_for_ibge("4319125"), Some(1993));
        assert_eq!(emancipation_year_for_ibge("1100452"), Some(1997));
        assert_eq!(emancipation_year_for_ibge("2207793"), Some(2001));
        assert_eq!(emancipation_year_for_ibge("2200954"), Some(2005));
        assert_eq!(emancipation_year_for_ibge("2206720"), Some(2009));
        assert_eq!(emancipation_year_for_ibge("1721000"), Some(1989)); // Palmas (TO)
        assert_eq!(historical_ibge_codd_status("1721000", 1988), CoddStatusTag::NotAskable);
        assert_eq!(historical_ibge_codd_status("1721000", 1989), CoddStatusTag::Known);
        assert_eq!(historical_ibge_codd_status("5101837", 2024), CoddStatusTag::NotAskable);
        assert_eq!(historical_ibge_codd_status("5101837", 2025), CoddStatusTag::Known);
    }
}
