//! IBGE MUNIC 2023/2024 URLs, report types, and indicator/council specifications.

use serde::{Deserialize, Serialize};

pub const IBGE_MUNIC_2024_URL: &str =
    "https://ftp.ibge.gov.br/Perfil_Municipios/2024/Base_de_Dados/Base_MUNIC_2024_20251107.xlsx";
pub const IBGE_MUNIC_2023_URL: &str =
    "https://ftp.ibge.gov.br/Perfil_Municipios/2023/Base_de_Dados/Base_MUNIC_2023.xlsx";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MunicSyncReport {
    pub status: String,
    pub sheets_read: Vec<String>,
    pub municipalities_updated: usize,
    pub indicators_upserted: usize,
    pub payload_sha256: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct MunicVarSpec {
    pub col_key: &'static str,
    pub metric_key: &'static str,
    pub is_structure_kind: bool,
}

pub(crate) const MUNIC_2024_SPECS: &[(&str, &[MunicVarSpec])] = &[
    (
        "Governanca",
        &[
            MunicVarSpec { col_key: "mgov01", metric_key: "munic_lei_acesso_informacao", is_structure_kind: false },
            MunicVarSpec { col_key: "mgov09", metric_key: "munic_controle_interno", is_structure_kind: false },
            MunicVarSpec { col_key: "mgov36", metric_key: "munic_lgpd_regulamentacao", is_structure_kind: false },
        ],
    ),
    (
        "Informática e comunicação",
        &[
            MunicVarSpec { col_key: "mtic06", metric_key: "munic_estrutura_tic", is_structure_kind: false },
            MunicVarSpec { col_key: "mtic12a4", metric_key: "munic_diario_oficial_site", is_structure_kind: false },
            MunicVarSpec { col_key: "mtic12b1", metric_key: "munic_ouvidoria_online", is_structure_kind: false },
            MunicVarSpec { col_key: "mtic271", metric_key: "munic_portal_transparencia", is_structure_kind: false },
            MunicVarSpec { col_key: "mtic272", metric_key: "munic_portal_dados_abertos", is_structure_kind: false },
        ],
    ),
    (
        "Transporte e mobilidade urbana",
        &[
            MunicVarSpec { col_key: "mtra01", metric_key: "munic_orgao_transporte", is_structure_kind: true },
            MunicVarSpec { col_key: "mtra07", metric_key: "munic_plano_transporte", is_structure_kind: false },
            MunicVarSpec { col_key: "mtra10", metric_key: "munic_conselho_transporte", is_structure_kind: false },
            MunicVarSpec { col_key: "mtra16", metric_key: "munic_fundo_transporte", is_structure_kind: false },
        ],
    ),
    (
        "Habitacao",
        &[
            MunicVarSpec { col_key: "mhab01", metric_key: "munic_orgao_habitacao", is_structure_kind: true },
            MunicVarSpec { col_key: "mhab07", metric_key: "munic_plano_habitacao", is_structure_kind: false },
            MunicVarSpec { col_key: "mhab10", metric_key: "munic_conselho_habitacao", is_structure_kind: false },
        ],
    ),
];

pub(crate) const MUNIC_2023_SPECS: &[(&str, &[MunicVarSpec])] = &[
    (
        "Direitos Humanos",
        &[
            MunicVarSpec { col_key: "mdhu01", metric_key: "munic_orgao_direitos_humanos", is_structure_kind: true },
            MunicVarSpec { col_key: "mdhu12", metric_key: "munic_conselho_direitos_humanos", is_structure_kind: false },
            MunicVarSpec { col_key: "mdhu18", metric_key: "munic_conselho_crianca_adolescente", is_structure_kind: false },
            MunicVarSpec { col_key: "mdhu24", metric_key: "munic_conselho_idoso", is_structure_kind: false },
            MunicVarSpec { col_key: "mdhu30", metric_key: "munic_conselho_pcd", is_structure_kind: false },
        ],
    ),
    (
        "Primeira Infância",
        &[
            MunicVarSpec { col_key: "mpri01", metric_key: "munic_plano_primeira_infancia", is_structure_kind: false },
            MunicVarSpec { col_key: "mpri02", metric_key: "munic_comite_primeira_infancia", is_structure_kind: false },
            MunicVarSpec { col_key: "mpri05", metric_key: "munic_programa_primeira_infancia", is_structure_kind: false },
        ],
    ),
    (
        "Assistência Social",
        &[
            MunicVarSpec { col_key: "mass01", metric_key: "munic_orgao_assistencia_social", is_structure_kind: true },
            MunicVarSpec { col_key: "mass11", metric_key: "munic_plano_assistencia_social", is_structure_kind: false },
            MunicVarSpec { col_key: "mass16", metric_key: "munic_conselho_assistencia_social", is_structure_kind: false },
            MunicVarSpec { col_key: "mass22", metric_key: "munic_fundo_assistencia_social", is_structure_kind: false },
        ],
    ),
    (
        "Segurança Alimentar",
        &[
            MunicVarSpec { col_key: "msan01", metric_key: "munic_orgao_seguranca_alimentar", is_structure_kind: true },
            MunicVarSpec { col_key: "msan04", metric_key: "munic_lei_seguranca_alimentar", is_structure_kind: false },
            MunicVarSpec { col_key: "msan05", metric_key: "munic_conselho_seguranca_alimentar", is_structure_kind: false },
        ],
    ),
    (
        "Segurança Pública",
        &[
            MunicVarSpec { col_key: "mseg01", metric_key: "munic_orgao_seguranca_publica", is_structure_kind: true },
            MunicVarSpec { col_key: "mseg07", metric_key: "munic_conselho_seguranca_publica", is_structure_kind: false },
        ],
    ),
];

#[derive(Debug, Clone, Copy)]
pub(crate) struct MunicCouncilQualitySpec {
    pub sheet_name: &'static str,
    pub delib_col_key: Option<&'static str>,
    pub meetings_col_key: Option<&'static str>,
}

pub(crate) const MUNIC_2024_COUNCIL_QUALITY_SPECS: &[MunicCouncilQualitySpec] = &[
    MunicCouncilQualitySpec {
        sheet_name: "Governanca",
        delib_col_key: Some("mgov272"),
        meetings_col_key: Some("mgov28"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Habitacao",
        delib_col_key: Some("mhab112"),
        meetings_col_key: Some("mhab12"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Transporte e mobilidade urbana",
        delib_col_key: Some("mtra112"),
        meetings_col_key: Some("mtra12"),
    },
];

pub(crate) const MUNIC_2023_COUNCIL_QUALITY_SPECS: &[MunicCouncilQualitySpec] = &[
    MunicCouncilQualitySpec {
        sheet_name: "Direitos Humanos",
        delib_col_key: Some("mdhu132"),
        meetings_col_key: Some("mdhu14"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Direitos Humanos",
        delib_col_key: Some("mdhu192"),
        meetings_col_key: Some("mdhu20"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Direitos Humanos",
        delib_col_key: Some("mdhu252"),
        meetings_col_key: Some("mdhu26"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Direitos Humanos",
        delib_col_key: Some("mdhu312"),
        meetings_col_key: Some("mdhu32"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Direitos Humanos",
        delib_col_key: Some("mdhu372"),
        meetings_col_key: Some("mdhu38"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Direitos Humanos",
        delib_col_key: Some("mdhu432"),
        meetings_col_key: Some("mdhu44"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Direitos Humanos",
        delib_col_key: Some("mdhu492"),
        meetings_col_key: Some("mdhu50"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Segurança Alimentar",
        delib_col_key: Some("msan062"),
        meetings_col_key: Some("msan07"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Segurança Pública",
        delib_col_key: Some("mseg082"),
        meetings_col_key: Some("mseg09"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Assistência Social",
        delib_col_key: None,
        meetings_col_key: Some("mass17"),
    },
    MunicCouncilQualitySpec {
        sheet_name: "Primeira Infância",
        delib_col_key: None,
        meetings_col_key: Some("mpri04"),
    },
];
