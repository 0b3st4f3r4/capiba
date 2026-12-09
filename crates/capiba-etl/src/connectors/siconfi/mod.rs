//! Official SICONFI / National Treasury connector (Axis A — LOA budget execution via DCA Annex I-E,
//! multi-year RREO Annexes 01/02/07 for 2019–2025 with `budget_basis='loa_authorized'`, RGF Annexes 01/05,
//! delivery audit via `/tt/extrato_entregas`, Constitutional/FUNDEB transfers via CKAN + `tabmun.csv`,
//! and municipal CNPJ catalog via `/tt/entes`).

mod dca;
mod extrato;
mod persist;
mod rreo_rgf_parse;
mod rreo_rgf_sync;
mod treasury_transfers;
#[cfg(all(test, feature = "sqlite"))]
mod tests;

use capiba_core::cpf::normalize_pt_ascii;
use serde_json::Value;

use crate::common::parse_decimal_to_cents;

pub(super) const SICONFI_DCA_BASE: &str = "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/dca";
pub const SICONFI_RREO_BASE: &str = "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/rreo";
pub const SICONFI_RGF_BASE: &str = "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/rgf";
pub const SICONFI_ENTES_URL: &str = "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/entes";
pub const SICONFI_EXTRATO_ENTREGAS_URL: &str =
    "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/extrato_entregas";

pub const DEFAULT_RREO_YEARS: &[i64] = &[2019, 2020, 2021, 2022, 2023, 2024, 2025];

/// Unified mapping of Capiba's LOA functions (including MOG 16 Habitação, 17 Saneamento, 27 Desporto/Lazer):
/// `(DCA prefix, normalized RREO-02 name, policy_domain_code, loa_function_code)`.
pub(super) const LOA_FUNCTION_MAPPING: &[(&str, &str, &str, &str)] = &[
    ("12 - ", "educacao", "educacao", "12"),
    ("10 - ", "saude", "saude", "10"),
    ("08 - ", "assistencia social", "assistencia_social", "08"),
    ("14 - ", "direitos da cidadania", "infancia_juventude", "14"),
    ("13 - ", "cultura", "cultura_esporte_lazer", "13"),
    ("27 - ", "desporto e lazer", "cultura_esporte_lazer", "27"),
    ("15 - ", "urbanismo", "infraestrutura_saneamento_habitacao", "15"),
    ("16 - ", "habitacao", "infraestrutura_saneamento_habitacao", "16"),
    ("17 - ", "saneamento", "infraestrutura_saneamento_habitacao", "17"),
    ("06 - ", "seguranca publica", "seguranca_ordem_publica", "06"),
    ("18 - ", "gestao ambiental", "meio_ambiente_defesa_civil", "18"),
    ("26 - ", "transporte", "mobilidade_transporte", "26"),
    ("04 - ", "administracao", "orcamento_integridade_administracao", "04"),
];

pub use dca::{
    SiconfiBatchReport, SiconfiDcaAbMetrics, SiconfiLoaRow, fetch_siconfi_loa,
    get_siconfi_municipal_cnpj, get_siconfi_municipal_cnpj_map, sync_siconfi_batch_db,
    sync_siconfi_batch_with_options_db,
};
#[allow(unused_imports)]
pub(crate) use dca::{parse_siconfi_dca_ab_metrics, parse_siconfi_dca_rows};

pub use extrato::SiconfiExtratoSummary;
#[allow(unused_imports)]
pub(crate) use extrato::parse_siconfi_extrato_entregas;

pub use persist::{
    persist_siconfi_dca_ab_indicators_db, persist_siconfi_extrato_indicators_db,
    persist_siconfi_loa_rows_db, persist_siconfi_rgf_05_indicators_db,
    persist_siconfi_rgf_indicators_db, persist_siconfi_rreo_01_indicators_db,
    persist_siconfi_rreo_07_indicators_db, persist_siconfi_rreo_rows_db,
    persist_siconfi_rreo_subfunc_indicators_db,
};

pub use rreo_rgf_parse::{
    SiconfiRgf05Metrics, SiconfiRgfMetrics, SiconfiRreo01Summary, SiconfiRreo02SubfuncMetrics,
    SiconfiRreo07Summary, SiconfiRreoLoaRow,
};
#[allow(unused_imports)]
pub(crate) use rreo_rgf_parse::{
    parse_siconfi_rgf_05_metrics, parse_siconfi_rgf_metrics, parse_siconfi_rreo_01_summary,
    parse_siconfi_rreo_02_rows, parse_siconfi_rreo_02_subfunctions, parse_siconfi_rreo_07_summary,
};

pub use rreo_rgf_sync::{
    RreoYearBundle, SiconfiRreoBatchReport, sync_siconfi_rreo_batch_db,
    sync_siconfi_rreo_batch_with_options_db,
};

pub use treasury_transfers::{
    AnnualTransferPoint, FUNDEB_FALLBACK_URL, FPM_FALLBACK_URL, MonthlyTransferPoint,
    TABMUN_FALLBACK_URL, TESOURO_CKAN_PACKAGE_SHOW, TRANSF_MENSAL_FALLBACK_URL, TabmunLookup,
    TesouroTransfersReport, sync_tesouro_transferencias_db,
};
#[allow(unused_imports)]
pub(crate) use treasury_transfers::{
    parse_tabmun_csv, parse_tesouro_annual_matrix_csv, parse_tesouro_transferencia_mensal_csv,
    select_ckan_resource_url,
};

/// Returns `true` when the IBGE code belongs to the Federal District (`5300108` / prefix `53`),
/// a hybrid federative entity without a municipal sphere (CF/88 art. 32).
pub fn is_distrito_federal_ibge(ibge_code: &str) -> bool {
    let trimmed = ibge_code.trim();
    trimmed == "5300108" || (trimmed.len() == 7 && trimmed.starts_with("53"))
}

pub(super) fn current_utc_year() -> i64 {
    use chrono::Datelike;
    i64::from(chrono::Utc::now().year())
}

pub(super) fn normalize_siconfi_header(s: &str) -> String {
    let pre: String = s
        .chars()
        .map(|c| match c {
            'º' | '°' => 'o',
            'ª' => 'a',
            _ => c,
        })
        .collect();
    normalize_pt_ascii(&pre)
}

/// Parses a JSON value into exact integer cents (`i128`), prioritizing exact strings and
/// integers before falling back to formatted `f64`.
pub(super) fn json_value_to_cents(val: Option<&Value>) -> Option<i128> {
    let v = val?;
    if let Some(s) = v.as_str() {
        return parse_decimal_to_cents(s);
    }
    if let Some(n) = v.as_i64() {
        return i128::from(n).checked_mul(100);
    }
    if let Some(n) = v.as_u64() {
        return i128::from(n).checked_mul(100);
    }
    if v.is_number() {
        let raw = v.to_string();
        if let Some(cents) = parse_decimal_to_cents(&raw) {
            return Some(cents);
        }
    }
    if let Some(f) = v.as_f64()
        && f.is_finite()
    {
        return parse_decimal_to_cents(&format!("{f:.2}"));
    }
    None
}

/// Parses a SICONFI JSON numeric or Brazilian-formatted string field as `f64`.
pub(super) fn parse_siconfi_f64(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64().filter(|x| x.is_finite()),
        Value::String(s) => parse_pt_brl_float(s),
        _ => None,
    }
}

/// Parses a Brazilian-formatted decimal string (e.g. `"1.234,56"` or `"1234.56"`) into `f64`.
pub(super) fn parse_pt_brl_float(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if s.is_empty() || s == "-" || s.eq_ignore_ascii_case("n.d.") {
        return None;
    }
    let clean = s.replace(' ', "");
    let normalized = if clean.contains(',') && clean.contains('.') {
        clean.replace('.', "").replace(',', ".")
    } else if clean.contains(',') {
        clean.replace(',', ".")
    } else {
        clean
    };
    normalized.parse::<f64>().ok().filter(|x| x.is_finite())
}

/// Returns `true` if `instituicao` names a municipal executive-branch institution (excluding
/// city councils and pension funds / RPPS).
pub(super) fn is_executive_siconfi_institution(instituicao: &str) -> bool {
    let norm = normalize_pt_ascii(instituicao);
    if norm.is_empty() {
        return false;
    }
    if norm.contains("camara")
        || norm.contains("vereador")
        || norm.contains("legislativ")
        || norm.contains("previdencia")
        || norm.contains("rpps")
        || norm.contains("iprev")
        || norm.contains("regime proprio")
    {
        return false;
    }
    norm.contains("prefeitura")
        || norm.contains("municipio")
        || norm.contains("executivo")
        || norm.contains("governo")
        || norm.contains("administracao direta")
}
