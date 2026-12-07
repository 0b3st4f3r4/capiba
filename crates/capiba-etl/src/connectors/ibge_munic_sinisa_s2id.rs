//! Compatibility facade preserving all legacy imports from `ibge_munic_sinisa_s2id`
//! while delegating to the domain-split Axis C modules (`ibge_munic`, `s2id_disasters`,
//! `sinisa_sanitation`, `salic_culture`, `isp_rj_security`) and `crate::common::xlsx`.

pub use crate::connectors::ibge_munic::{
    IBGE_MUNIC_2023_URL, IBGE_MUNIC_2024_URL, MunicSyncReport, sync_ibge_munic_db,
};
pub use crate::connectors::isp_rj_security::{ISP_RJ_CSV_URL, IspRjSyncReport, sync_isp_rj_db};
pub use crate::connectors::s2id_disasters::{S2ID_ATLAS_CSV_URL, S2idSyncReport, sync_atlas_s2id_db};
pub use crate::connectors::salic_culture::{SALIC_PROJETOS_URL, SalicSyncReport, sync_salic_db};
pub use crate::connectors::sinisa_sanitation::{
    SINISA_ESGOTO_ZIP_URL, SINISA_GESTAO_XLSX_URL, SINISA_RESULTADOS_ZIP_FALLBACK_URL,
    SINISA_RESULTADOS_ZIP_URL, SinisaSyncReport, sync_sinisa_2023_db,
};

#[allow(unused_imports)]
pub(crate) use crate::common::xlsx::{
    read_xlsx_named_sheets_from_bytes, read_xlsx_named_sheets_from_path,
    read_xlsx_named_sheets_from_reader,
};
#[allow(unused_imports)]
pub(crate) use crate::connectors::ibge_munic::{
    MunicAnswer, MunicCouncilQualitySpec, MunicPoint, MunicVarSpec, parse_munic_council_quality,
    parse_munic_recursos_humanos, parse_munic_sheets, persist_munic_points_db,
};
#[allow(unused_imports)]
pub(crate) use crate::connectors::isp_rj_security::{
    IspRjMunYearAgg, persist_isp_rj_agg_db, stream_parse_isp_rj_csv,
};
#[allow(unused_imports)]
pub(crate) use crate::connectors::s2id_disasters::{
    S2idMunYearAgg, persist_s2id_agg_db, stream_parse_s2id_csv,
};
#[allow(unused_imports)]
pub(crate) use crate::connectors::salic_culture::{
    SalicMunYearAgg, compute_salic_is_truncated, parse_salic_page_into_agg,
    persist_salic_agg_db,
};
#[allow(unused_imports)]
pub(crate) use crate::connectors::sinisa_sanitation::{
    SinisaPoint, parse_sinisa_gestao_sheet, parse_sinisa_numeric_sheet, persist_sinisa_points_db,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_facade_reexports_valid_urls_and_salic_truncation_helper() {
        for url in [
            IBGE_MUNIC_2023_URL,
            IBGE_MUNIC_2024_URL,
            SINISA_GESTAO_XLSX_URL,
            SINISA_RESULTADOS_ZIP_URL,
            S2ID_ATLAS_CSV_URL,
            SALIC_PROJETOS_URL,
            ISP_RJ_CSV_URL,
        ] {
            assert!(url.starts_with("https://"), "expected https URL, got {url}");
        }

        assert!(compute_salic_is_truncated(10, 100, Some(25), false));
        assert!(!compute_salic_is_truncated(25, 100, Some(25), false));
        assert!(compute_salic_is_truncated(10, 100, Some(10), true));
    }
}
