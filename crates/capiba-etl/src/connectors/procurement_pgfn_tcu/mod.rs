//! Procurement and fiscal enforcement connectors — Compras.gov.br (Law 14.133), PGFN Active Tax Debt
//! (SIDA PJ-only), TCU Consolidated Clearances (TCU/CNJ/CEIS/CNEP), and TransfereGov TED/Fund-to-Fund.

use serde_json::Value;

use crate::common::parse_decimal_to_cents;

mod compras_gov;
mod pgfn_debt;
mod tcu_certificates;
#[cfg(all(test, feature = "sqlite"))]
mod tests;
mod transferegov_extra;

pub(super) use crate::connectors::axis_c_common::INDICATOR_UPSERT_SQL;

pub(super) fn parse_flex_number(raw: Option<&str>) -> Option<f64> {
    let s = raw?.trim();
    if s.is_empty() || s == "-" || s.eq_ignore_ascii_case("null") {
        return None;
    }
    let clean = s.replace(' ', "");
    if clean.contains(',') && clean.contains('.') {
        clean.replace('.', "").replace(',', ".").parse::<f64>().ok()
    } else if clean.contains(',') {
        clean.replace(',', ".").parse::<f64>().ok()
    } else {
        clean.parse::<f64>().ok()
    }
    .filter(|v| v.is_finite())
}

pub(super) fn parse_json_f64(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64().filter(|x| x.is_finite()),
        Value::String(s) => parse_flex_number(Some(s)),
        _ => None,
    }
}

pub(super) fn json_brl_to_cents(v: Option<&Value>) -> Option<i128> {
    match v? {
        Value::String(s) => parse_decimal_to_cents(s),
        Value::Number(n) => parse_decimal_to_cents(&n.to_string()),
        _ => None,
    }
}

pub use compras_gov::{
    COMPRAS_GOV_PNCP_14133_URL, ComprasGovItem, ComprasGovPageParsed, ComprasGovSyncReport,
    persist_compras_gov_contracts_db, sync_compras_gov_14133_db,
};
#[allow(unused_imports)]
pub(crate) use compras_gov::{
    compras_gov_effective_value_cents, is_compras_gov_dispensa, is_compras_gov_inexigibilidade,
    parse_compras_gov_14133_page,
};

pub use pgfn_debt::{
    PGFN_SIDA_ZIP_URL, PgfnContractorAgg, PgfnMunAgg, PgfnStreamStats, PgfnSyncReport,
    persist_pgfn_stats_db, sync_pgfn_divida_ativa_db,
};
#[allow(unused_imports)]
pub(crate) use pgfn_debt::{
    PgfnColMap, parse_pgfn_vintage, process_pgfn_csv_line_with_roots, stream_pgfn_zip_into_stats,
};

pub use tcu_certificates::{
    TCU_CERTIDOES_BASE_URL, TcuCertidaoFinding, TcuCertidoesSyncReport, sync_tcu_certidoes_db,
};
#[allow(unused_imports)]
pub(crate) use tcu_certificates::{is_tcu_situacao_consta, parse_tcu_certidoes_response};

pub use transferegov_extra::{
    TRANSFEREGOV_FUNDOAFUNDO_PROGRAMA_URL, TRANSFEREGOV_TED_BENEFICIARIO_URL,
    TransfereGovExtraAgg, TransfereGovExtraSyncReport, sync_transferegov_extra_db,
};
#[allow(unused_imports)]
pub(crate) use transferegov_extra::{parse_fundoafundo_programas, parse_ted_beneficiarios};
