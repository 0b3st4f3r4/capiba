//! Seed de Execução Orçamentária (LOA Recife) e Contratos Públicos / Contratadas (CNPJ)
//! com valores 100% em centavos inteiros (`i64`) e FKs exatas (`sec-educ-recife`, `sesau-recife`,
//! `sdsdh-recife`, `secult-recife`, `see-pe`).

use crate::offline_fixture::territory_seed::FacilitySeed;

pub const LOA_SOURCE_NAME: &str = "LOA Recife / Portal da Transparência (Referência Piloto)";
pub const LOA_SOURCE_URL: &str = "https://transparencia.recife.pe.gov.br";
pub const CONTRACTS_SOURCE_NAME: &str =
    "PNCP / Transparência Recife / TCE-PE Tome Conta (Referência Piloto)";
pub const CONTRACTS_SOURCE_URL: &str = "https://pncp.gov.br";

pub struct LoaSeed {
    pub territory_id: &'static str,
    pub authority_unit_id: &'static str,
    pub policy_domain_code: &'static str,
    pub fiscal_year: i64,
    pub loa_function_code: &'static str,
    pub authorized_cents: i64,
    pub committed_cents: i64,
    pub liquidated_cents: i64,
    pub paid_cents: i64,
}

pub fn build_recife_loa_execution() -> Vec<LoaSeed> {
    vec![
        LoaSeed {
            territory_id: "br-pe-recife",
            authority_unit_id: "sec-educ-recife",
            policy_domain_code: "educacao",
            fiscal_year: 2025,
            loa_function_code: "12",
            authorized_cents: 165_000_000_000,
            committed_cents: 154_000_000_000,
            liquidated_cents: 146_000_000_000,
            paid_cents: 141_500_000_000,
        },
        LoaSeed {
            territory_id: "br-pe-recife",
            authority_unit_id: "sesau-recife",
            policy_domain_code: "saude",
            fiscal_year: 2025,
            loa_function_code: "10",
            authorized_cents: 182_000_000_000,
            committed_cents: 170_500_000_000,
            liquidated_cents: 162_000_000_000,
            paid_cents: 158_200_000_000,
        },
        LoaSeed {
            territory_id: "br-pe-recife",
            authority_unit_id: "sdsdh-recife",
            policy_domain_code: "assistencia_social",
            fiscal_year: 2025,
            loa_function_code: "08",
            authorized_cents: 24_500_000_000,
            committed_cents: 21_200_000_000,
            liquidated_cents: 19_800_000_000,
            paid_cents: 18_900_000_000,
        },
        LoaSeed {
            territory_id: "br-pe-recife",
            authority_unit_id: "sdsdh-recife",
            policy_domain_code: "infancia_juventude",
            fiscal_year: 2025,
            loa_function_code: "14",
            authorized_cents: 9_800_000_000,
            committed_cents: 8_100_000_000,
            liquidated_cents: 7_400_000_000,
            paid_cents: 7_100_000_000,
        },
        LoaSeed {
            territory_id: "br-pe-recife",
            authority_unit_id: "secult-recife",
            policy_domain_code: "cultura_esporte_lazer",
            fiscal_year: 2025,
            loa_function_code: "13",
            authorized_cents: 19_400_000_000,
            committed_cents: 17_800_000_000,
            liquidated_cents: 16_900_000_000,
            paid_cents: 16_100_000_000,
        },
    ]
}

pub struct ContractorSeed {
    pub id: &'static str,
    pub cnpj: &'static str,
    pub legal_name: &'static str,
    pub trade_name: &'static str,
    pub entity_kind: &'static str,
}

pub struct ContractSeed {
    pub id: &'static str,
    pub contract_number: &'static str,
    pub contractor_id: &'static str,
    pub authority_unit_id: &'static str,
    pub territory_id: &'static str,
    pub policy_domain_code: &'static str,
    pub object_summary: &'static str,
    pub initial_value_cents: i64,
    pub amendments_value_cents: i64,
    pub paid_value_cents: i64,
    pub start_date: &'static str,
    pub end_date: &'static str,
    pub facility_ids: Vec<&'static str>,
}

pub fn build_recife_contractors_and_contracts(
    facilities: &[FacilitySeed],
) -> (Vec<ContractorSeed>, Vec<ContractSeed>) {
    let mun_schools: Vec<&'static str> = facilities
        .iter()
        .filter(|f| {
            matches!(f.facility_type, "school" | "daycare") && f.managing_sphere == "municipal"
        })
        .map(|f| f.id)
        .collect();
    let state_schools: Vec<&'static str> = facilities
        .iter()
        .filter(|f| f.facility_type == "school" && f.managing_sphere == "state")
        .map(|f| f.id)
        .collect();
    let ubs_caps: Vec<&'static str> = facilities
        .iter()
        .filter(|f| matches!(f.facility_type, "ubs" | "caps"))
        .map(|f| f.id)
        .collect();
    let cras_creas: Vec<&'static str> = facilities
        .iter()
        .filter(|f| matches!(f.facility_type, "cras" | "creas"))
        .map(|f| f.id)
        .collect();
    let cultural: Vec<&'static str> = facilities
        .iter()
        .filter(|f| f.facility_type == "cultural_space")
        .map(|f| f.id)
        .collect();

    let contractors = vec![
        ContractorSeed {
            id: "contr-merenda-nordeste",
            cnpj: "12.345.678/0001-95",
            legal_name: "Alimentação Escolar Capibaribe Ltda (Referência Piloto)",
            trade_name: "Alimentação Escolar Capibaribe",
            entity_kind: "empresa_privada",
        },
        ContractorSeed {
            id: "contr-manutencao-rede-pe",
            cnpj: "23.456.789/0001-12",
            legal_name: "Engenharia e Manutenção Predial Pernambucana S/A (Referência Piloto)",
            trade_name: "Manutenção Predial PE",
            entity_kind: "empresa_privada",
        },
        ContractorSeed {
            id: "contr-os-saude-recife",
            cnpj: "34.567.890/0001-44",
            legal_name: "Instituto Social de Atenção Básica e Saúde Mental (Referência Piloto)",
            trade_name: "Instituto Atenção Básica PE",
            entity_kind: "os_oscip",
        },
        ContractorSeed {
            id: "contr-apoio-suas",
            cnpj: "45.678.901/0001-76",
            legal_name: "Cooperativa de Logística e Apoio Socioassistencial (Referência Piloto)",
            trade_name: "Coop Apoio SUAS Recife",
            entity_kind: "cooperativa",
        },
        ContractorSeed {
            id: "contr-gestao-cultura",
            cnpj: "56.789.012/0001-08",
            legal_name: "Consórcio Equipamentos Culturais e Manutenção (Referência Piloto)",
            trade_name: "Consórcio Cultura Recife",
            entity_kind: "consorcio",
        },
    ];

    let contracts = vec![
        ContractSeed {
            id: "ct-rec-edu-merenda-2025",
            contract_number: "CT-SEMED-041/2025",
            contractor_id: "contr-merenda-nordeste",
            authority_unit_id: "sec-educ-recife",
            territory_id: "br-pe-recife",
            policy_domain_code: "educacao",
            object_summary: "Fornecimento contínuo de gêneros alimentícios e merenda escolar para creches e escolas municipais.",
            initial_value_cents: 1_850_000_000,
            amendments_value_cents: 370_000_000,
            paid_value_cents: 1_820_000_000,
            start_date: "2025-02-01",
            end_date: "2026-12-31",
            facility_ids: mun_schools,
        },
        ContractSeed {
            id: "ct-pe-see-manutencao-2025",
            contract_number: "CT-SEE-PE-118/2025",
            contractor_id: "contr-manutencao-rede-pe",
            authority_unit_id: "see-pe",
            territory_id: "br-pe",
            policy_domain_code: "educacao",
            object_summary: "Manutenção predial, climatização e rede elétrica em Escolas de Referência (EREMs) no Recife.",
            initial_value_cents: 1_240_000_000,
            amendments_value_cents: 248_000_000,
            paid_value_cents: 1_190_000_000,
            start_date: "2025-03-01",
            end_date: "2026-12-31",
            facility_ids: state_schools,
        },
        ContractSeed {
            id: "ct-rec-saude-ubs-2025",
            contract_number: "CG-SESAU-019/2025",
            contractor_id: "contr-os-saude-recife",
            authority_unit_id: "sesau-recife",
            territory_id: "br-pe-recife",
            policy_domain_code: "saude",
            object_summary: "Apoio técnico, insumos e manutenção operacional para UBS e centros CAPS/CAPSi nas RPAs.",
            initial_value_cents: 2_900_000_000,
            amendments_value_cents: 290_000_000,
            paid_value_cents: 2_450_000_000,
            start_date: "2025-01-15",
            end_date: "2026-12-31",
            facility_ids: ubs_caps,
        },
        ContractSeed {
            id: "ct-rec-suas-apoio-2025",
            contract_number: "CT-SDSDH-008/2025",
            contractor_id: "contr-apoio-suas",
            authority_unit_id: "sdsdh-recife",
            territory_id: "br-pe-recife",
            policy_domain_code: "assistencia_social",
            object_summary: "Apoio logístico, acessibilidade e conservação predial dos CRAS e CREAS municipais.",
            initial_value_cents: 620_000_000,
            amendments_value_cents: 0,
            paid_value_cents: 410_000_000,
            start_date: "2025-04-01",
            end_date: "2026-12-31",
            facility_ids: cras_creas,
        },
        ContractSeed {
            id: "ct-rec-cultura-compaz-2025",
            contract_number: "CT-SECULT-052/2025",
            contractor_id: "contr-gestao-cultura",
            authority_unit_id: "secult-recife",
            territory_id: "br-pe-recife",
            policy_domain_code: "cultura_esporte_lazer",
            object_summary: "Operação técnica e manutenção de equipamentos culturais e centros comunitários Compaz.",
            initial_value_cents: 940_000_000,
            amendments_value_cents: 94_000_000,
            paid_value_cents: 780_000_000,
            start_date: "2025-02-15",
            end_date: "2026-12-31",
            facility_ids: cultural,
        },
    ];

    (contractors, contracts)
}
