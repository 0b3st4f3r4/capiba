//! Subnational State & Municipal Audit Courts capture-recapture connectors (Axis A, Zero-PII):
//! TCE-PE, TCE-SP, TCE-RS (LicitaCon ZIP), TCE-CE (SIM), and TCM-BA.

mod tce_ce;
mod tce_pe;
mod tce_rs;
mod tce_sp;
mod tcm_ba;
#[cfg(all(test, feature = "sqlite"))]
mod tests;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use tce_ce::{TCE_CE_LICITACOES_URL, TCE_CE_MUNICIPIOS_URL, sync_tce_ce_db};
pub use tce_pe::{TCE_PE_CONTRATOS_BASE, TCE_PE_MUNICIPIOS_URL, sync_tce_pe_db};
pub use tce_rs::{TCE_RS_CONTRATO_YEAR_BASE, sync_tce_rs_db};
pub use tce_sp::{TCE_SP_DESPESAS_BASE, TCE_SP_MUNICIPIOS_URL, sync_tce_sp_db};
pub use tcm_ba::{TCM_BA_API_BASE, sync_tcm_ba_db};

#[cfg(all(test, feature = "sqlite"))]
pub(crate) use tce_ce::{
    parse_tce_ce_licitacoes, parse_tce_ce_municipios, should_mark_tce_ce_page_truncated,
};
#[cfg(all(test, feature = "sqlite"))]
pub(crate) use tce_pe::{
    MunAggregate, parse_tce_pe_contracts_by_mun, parse_tce_pe_municipios,
    tce_pe_provenance_status,
};
#[cfg(all(test, feature = "sqlite"))]
pub(crate) use tce_rs::{
    RsOrgaoResolution, TceRsMunAggregate, TceRsMunYearAggMap, parse_tce_rs_contract_dates,
    persist_tce_rs_aggregates_db, resolve_rs_municipality_tid, stream_tce_rs_contrato_zip,
};
#[cfg(all(test, feature = "sqlite"))]
pub(crate) use tce_sp::{parse_tce_sp_despesas, parse_tce_sp_municipios};
#[cfg(all(test, feature = "sqlite"))]
pub(crate) use tcm_ba::{
    parse_tcm_ba_despesas, parse_tcm_ba_entity_map, parse_tcm_ba_licitacoes,
    tcm_ba_slice_status,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TceCapturaBatchReport {
    pub tribunal: String,
    pub year: i64,
    pub status: String,
    pub municipalities_checked: usize,
    pub municipalities_ingested: usize,
    pub indicators_upserted: usize,
    pub total_records_read: usize,
    pub detail: String,
}

pub(super) use crate::connectors::axis_c_common::INDICATOR_UPSERT_SQL;

pub(super) fn parse_flex_brl(raw: Option<&Value>) -> Option<f64> {
    match raw? {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return None;
            }
            let clean = t.replace(' ', "");
            if clean.contains(',') && clean.contains('.') {
                clean.replace('.', "").replace(',', ".").parse::<f64>().ok()
            } else if clean.contains(',') {
                clean.replace(',', ".").parse::<f64>().ok()
            } else {
                clean.parse::<f64>().ok()
            }
        }
        _ => None,
    }
}
