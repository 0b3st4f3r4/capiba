use std::path::Path;
use std::time::Duration;

use capiba_store::db::{init_schema, open_connection};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::CivicSqlDb;
use chrono::NaiveDate;
use serde_json::Value;

use crate::common::neighborhood_match::slugify;
use crate::common::provenance::OfficialFetchOutcome;
use crate::connectors::qsa::{QsaCompanyResult, persist_qsa_company_result};

use super::parse::is_pncp_art_75_viii_emergencial;
use super::persist::{persist_city_pncp_contracts_db, reconcile_tce_pncp_capture_recapture_db};
use super::*;

#[test]
fn validates_pncp_365_day_window_limits() {
    // Historical root cause of HTTP 422 (731 days between 2024-01-01 and 2025-12-31)
    let err = validate_pncp_window("20240101", "20251231").unwrap_err();
    assert!(err.contains("365"));

    // Full leap year (366 inclusive days) must be rejected for safety
    assert!(validate_pncp_window("20240101", "20241231").is_err());

    // Valid 365 inclusive day window (non-leap year and leap-adjusted)
    assert_eq!(validate_pncp_window("20250101", "20251231"), Ok(365));
    assert_eq!(validate_pncp_window("20240102", "20241231"), Ok(365));
    assert_eq!(validate_pncp_window("20260101", "20261203"), Ok(337));

    // Inverted window must fail
    assert!(validate_pncp_window("20251231", "20250101").is_err());
}

#[test]
fn builds_leap_safe_windows_for_three_years() {
    let today = NaiveDate::from_ymd_opt(2026, 12, 3).expect("valid date");
    let wins = build_valid_pncp_windows(today);
    assert_eq!(wins.len(), 5);
    assert_eq!(wins[0].fiscal_year, 2026);
    assert_eq!(wins[0].start_yyyymmdd, "20260101");
    assert_eq!(wins[0].end_yyyymmdd, "20261203");
    // Closed historical years in 2 exact semesters without clipping Jan 1–6
    assert_eq!(wins[1].fiscal_year, 2025);
    assert_eq!(wins[1].start_yyyymmdd, "20250101");
    assert_eq!(wins[1].end_yyyymmdd, "20250630");
    assert_eq!(wins[2].fiscal_year, 2025);
    assert_eq!(wins[2].start_yyyymmdd, "20250701");
    assert_eq!(wins[2].end_yyyymmdd, "20251231");
    assert_eq!(wins[3].fiscal_year, 2024);
    assert_eq!(wins[3].start_yyyymmdd, "20240101");
    assert_eq!(wins[3].end_yyyymmdd, "20240630");
    assert_eq!(wins[4].fiscal_year, 2024);
    assert_eq!(wins[4].start_yyyymmdd, "20240701");
    assert_eq!(wins[4].end_yyyymmdd, "20241231");

    for w in &wins {
        let days = validate_pncp_window(&w.start_yyyymmdd, &w.end_yyyymmdd).expect("valid");
        assert!(days <= PNCP_DEFAULT_WINDOW_DAYS);
        assert!(days <= PNCP_MAX_INCLUSIVE_DAYS);
    }

    // Current year above 360 days (e.g., Dec 31 of leap year) splits via split_pncp_window_in_half
    let leap_end = NaiveDate::from_ymd_opt(2024, 12, 31).expect("leap end");
    let leap_wins = build_valid_pncp_windows(leap_end);
    assert_eq!(leap_wins[0].start_yyyymmdd, "20240101");
    assert_eq!(leap_wins.iter().filter(|w| w.fiscal_year == 2024).count(), 3);
    for w in &leap_wins {
        let days = validate_pncp_window(&w.start_yyyymmdd, &w.end_yyyymmdd).expect("valid");
        assert!(days <= PNCP_DEFAULT_WINDOW_DAYS);
    }
}

#[test]
fn parses_real_pncp_contract_payload_and_cents() {
    let sample_payload = br#"{
        "data": [
            {
                "anoContrato": 2026,
                "sequencialContrato": 254,
                "numeroControlePNCP": "10565000000192-2-000254/2026",
                "numeroContratoEmpenho": "1501.0016",
                "niFornecedor": "00000000000191",
                "nomeRazaoSocialFornecedor": "BANCO DO BRASIL S.A",
                "objetoContrato": "CONTRATACAO DE SERVICOS TECNICOS ESPECIALIZADOS EM TECNOLOGIA BANCARIA PARA ARRECADACAO MUNICIPAL",
                "valorInicial": 1385280.00,
                "valorGlobal": 1500000.55,
                "valorAcumulado": null,
                "dataAssinatura": "2026-11-03",
                "dataVigenciaInicio": "2026-11-03",
                "dataVigenciaFim": "2031-11-02",
                "orgaoEntidade": {
                    "cnpj": "10565000000192",
                    "razaoSocial": "MUNICIPIO DO RECIFE",
                    "esferaId": "M"
                },
                "unidadeOrgao": {
                    "codigoIbge": "2611606",
                    "nomeUnidade": "SECRETARIA DE FINANCAS"
                }
            },
            {
                "anoContrato": 2026,
                "sequencialContrato": 99,
                "numeroControlePNCP": "99999999000199-2-000099/2026",
                "numeroContratoEmpenho": "99/2026",
                "niFornecedor": "12345678000195",
                "nomeRazaoSocialFornecedor": "OUTRA CIDADE LTDA",
                "objetoContrato": "FORNECIMENTO DE MERENDA ESCOLAR",
                "valorInicial": 1000.0,
                "valorGlobal": 1000.0,
                "dataVigenciaInicio": "2026-02-01",
                "orgaoEntidade": {
                    "cnpj": "99999999000199",
                    "razaoSocial": "MUNICIPIO DE OUTRO LOCAL"
                },
                "unidadeOrgao": {
                    "codigoIbge": "2927408",
                    "nomeUnidade": "SECRETARIA DE EDUCACAO"
                }
            }
        ],
        "totalRegistros": 2
    }"#;

    let parsed = parse_pncp_contracts_payload(sample_payload, Some("2611606")).expect("parse");
    // Contract from another IBGE (Salvador 2927408) must be filtered out of Recife (2611606).
    assert_eq!(parsed.len(), 1);
    let c = &parsed[0];
    assert_eq!(c.pncp_id, "10565000000192-2-000254/2026");
    assert_eq!(c.supplier_cnpj, "00000000000191");
    assert_eq!(c.initial_value_cents, 138_528_000);
    assert_eq!(c.global_value_cents, 150_000_055);
    assert_eq!(c.amendments_value_cents, 11_472_055);
    assert_eq!(c.policy_domain_code, "orcamento_integridade_administracao");
    assert_eq!(
        c.source_url,
        "https://pncp.gov.br/app/contratos/10565000000192/2026/254"
    );
}

#[test]
fn classifies_loa_policy_domains_from_object_and_unit() {
    assert_eq!(
        classify_policy_domain("Aquisicao de merenda escolar para creches", None),
        "educacao"
    );
    assert_eq!(
        classify_policy_domain("Fornecimento de insumos basicos", Some("FUNDO MUNICIPAL DE SAUDE")),
        "saude"
    );
    assert_eq!(
        classify_policy_domain("Reforma de sede do Conselho Tutelar RPA 3", None),
        "infancia_juventude"
    );
    assert_eq!(
        classify_policy_domain("Pavimentacao asfaltica e drenagem de vias", None),
        "infraestrutura_saneamento_habitacao"
    );
    assert_eq!(
        classify_policy_domain("Coleta de residuos solidos e limpeza urbana", None),
        "meio_ambiente_defesa_civil"
    );
    assert_eq!(
        classify_policy_domain("Locacao de sistema contabil", Some("SECRETARIA DE FINANCAS")),
        "orcamento_integridade_administracao"
    );
    // Regressions Cap. 86 Guard T1 (substring / word-boundary collisions and object > unit priority)
    for admin_trap in [
        "Substituicao de divisórias administrativas",
        "Manutencao de subestacao eletrica predial",
        "Subsidio para tarifa administrativa",
        "Impermeabilizacao de subsolo do anexo",
        "Ocupacao de espaco de protocolo",
        "Desocupacao de sala administrativa",
        "Lavagem de roupas e uniformes de portaria",
        "Plano de gestao sustentavel de papel",
        "Suspensao temporaria de contrato de locacao",
        "Atendimento a suas necessidades administrativas",
        "Cobranca administrativa de taxas diversas",
        "Compra de dobradica e fechadura para almoxarifado",
        "Manobra financeira de prestacao de contas",
        "Terceirizacao de mao de obra de apoio administrativo",
        "Servico de guarda de documentos em arquivo central",
        "Salvaguarda de acervo digital contabil",
    ] {
        assert_eq!(
            classify_policy_domain(admin_trap, Some("SECRETARIA DE FINANCAS")),
            "orcamento_integridade_administracao",
            "falso positivo em domínio vital para: {admin_trap}"
        );
    }
    assert_eq!(
        classify_policy_domain("Reforma do Hospital da Criança", None),
        "saude"
    );
    assert_eq!(
        classify_policy_domain("Aquisicao de merenda escolar", Some("FUNDO MUNICIPAL DE SAUDE")),
        "educacao"
    );
    assert_eq!(
        classify_policy_domain("Obra de pavimentacao de via urbana", None),
        "infraestrutura_saneamento_habitacao"
    );
    assert_eq!(
        classify_policy_domain("Uniformes da Guarda Municipal", None),
        "seguranca_ordem_publica"
    );
}

#[test]
fn persists_contracts_and_qsa_idempotently_without_breaking_fks() {
    let tmp = std::env::temp_dir().join(format!("capiba-pncp-qsa-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let db = tmp.join("test.db");
    let stat = tmp.join("static");
    crate::run_offline_fixture(&db, &stat).expect("seed fixture");

    let sample = vec![RealPncpContract {
        pncp_id: String::from("10565000000192-2-000254/2026"),
        contract_number: String::from("1501.0016"),
        orgao_cnpj: String::from("10565000000192"),
        orgao_name: String::from("MUNICIPIO DO RECIFE"),
        unidade_name: Some(String::from("SECRETARIA DE SAUDE")),
        unidade_ibge: Some(String::from("2611606")),
        supplier_cnpj: String::from("57423612000104"),
        supplier_name: String::from("RLIMP SERVICOS LTDA"),
        supplier_kind: String::from("empresa_privada"),
        object_summary: String::from("Servico de limpeza hospitalar em UBS e UPA"),
        policy_domain_code: String::from("saude"),
        initial_value_cents: 50_000_000,
        global_value_cents: 55_000_000,
        amendments_value_cents: 5_000_000,
        start_date: String::from("2026-01-10"),
        end_date: Some(String::from("2027-01-09")),
        fiscal_year: 2026,
        modalidade: Some(String::from("Pregão Eletrônico")),
        amparo_legal_codigo: None,
        amparo_legal_nome: None,
        art_75_viii_emergencial: false,
        valor_estimado_cents: Some(52_000_000),
        valor_homologado_cents: Some(50_000_000),
        source_url: String::from("https://pncp.gov.br/app/contratos/10565000000192/2026/254"),
    }];

    let mut conn = open_connection(&db).expect("open");
    let now = utc_now_iso();
    {
        let tx = conn.transaction().expect("tx1");
        let (c1, ct1) =
            persist_city_pncp_contracts(&tx, "br-pe-recife", &sample, PNCP_CONTRACTS_BASE, &now)
                .expect("persist 1");
        assert_eq!(c1, 1);
        assert_eq!(ct1, 1);
        tx.commit().expect("commit 1");
    }
    // Second run must perform ON CONFLICT DO UPDATE without duplicating or breaking FKs
    {
        let tx = conn.transaction().expect("tx2");
        let (c2, ct2) =
            persist_city_pncp_contracts(&tx, "br-pe-recife", &sample, PNCP_CONTRACTS_BASE, &now)
                .expect("persist 2");
        assert_eq!(c2, 1);
        assert_eq!(ct2, 1);
        tx.commit().expect("commit 2");
    }

    let expected_ct_id = format!("pncp-ct-{}", slugify(&sample[0].pncp_id));
    let (auth_id, init_c, amend_c): (String, i64, i64) = conn
        .query_row(
            "SELECT authority_unit_id, initial_value_cents, amendments_value_cents
             FROM public_contracts
             WHERE id = ?1",
            [&expected_ct_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("query contract");
    assert_eq!(auth_id, "sesau-recife");
    assert_eq!(init_c, 50_000_000);
    assert_eq!(amend_c, 5_000_000);

    // Test idempotent QSA persistence (no duplicate partner on re-run)
    let qsa = QsaCompanyResult {
        cnpj_digits: String::from("57423612000104"),
        razao_social: Some(String::from("RLIMP SERVICOS LTDA")),
        natureza_juridica: Some(String::from("206-2 - Sociedade Empresária Limitada")),
        codigo_natureza_juridica: Some(2062),
        data_inicio_atividade: Some(String::from("2024-09-25")),
        partners: vec![crate::fase2::QsaPartner {
            nome_socio: String::from("RAFAEL FERRAZ CUNHA FERREIRA"),
            doc_masked: Some(String::from("***987048**")),
            qualificacao: Some(String::from("Sócio-Administrador")),
            data_entrada: Some(String::from("2024-09-25")),
        }],
        source_url: String::from("https://brasilapi.com.br/api/cnpj/v1/57423612000104"),
        payload_sha256: String::from("abc123"),
    };
    let cid = "pncp-forn-57423612000104";
    let ins1 = persist_qsa_company_result(&conn, cid, &qsa).expect("qsa 1");
    let ins2 = persist_qsa_company_result(&conn, cid, &qsa).expect("qsa 2");
    assert_eq!(ins1, 1);
    assert_eq!(ins2, 0);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn offline_sync_records_source_unavailable_without_synthetic_data() {
    let tmp = std::env::temp_dir().join(format!(
        "capiba-pncp-qsa-offline-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let db = tmp.join("test.db");
    let stat = tmp.join("static");
    crate::run_offline_fixture(&db, &stat).expect("seed fixture");

    let report = sync_pncp_and_qsa(&db, false, Some("PE"), 3)
        .await
        .expect("offline sync");
    assert_eq!(report.municipalities_checked, 1);
    assert_eq!(report.municipalities_ingested, 0);
    assert_eq!(report.municipalities_unavailable, 1);
    assert_eq!(report.contracts_upserted, 0);
    assert_eq!(report.qsa_partners_inserted, 0);

    let conn = open_connection(&db).expect("open");
    let pncp_status: String = conn
        .query_row(
            "SELECT status FROM territory_data_provenance
             WHERE territory_id = 'br-pe-recife' AND source_code = 'pncp_contracts'",
            [],
            |r| r.get(0),
        )
        .expect("pncp provenance");
    assert_eq!(pncp_status, "source_unavailable");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn pncp_empty_windows_distinguish_unavailable_measured_zero_and_legal_omission() {
    let empty_3 = vec![
        (2026, String::from("https://pncp.gov.br/2026"), String::from("h1"), true),
        (2025, String::from("https://pncp.gov.br/2025"), String::from("h2"), true),
        (2024, String::from("https://pncp.gov.br/2024"), String::from("h3"), true),
    ];

    // 1. HTTP 422/429/timeout on any window -> SourceUnavailable (never omission!)
    let err_out = classify_pncp_empty_windows(
        "10565000000192",
        Some(500_000.0),
        3,
        &empty_3[..2],
        true,
        "https://pncp.gov.br/2024",
        "API PNCP respondeu HTTP 429",
    );
    assert!(matches!(
        err_out,
        OfficialFetchOutcome::SourceUnavailable { .. }
    ));

    // 2. Municipality <= 20k hab (Law 14.133/2021 art. 176) -> Inapplicable (Codd I-mark)
    let small_mun = classify_pncp_empty_windows(
        "10565000000192",
        Some(12_000.0),
        3,
        &empty_3,
        false,
        "https://pncp.gov.br/2026",
        "ok",
    );
    assert!(matches!(small_mun, OfficialFetchOutcome::Inapplicable { .. }));

    // 3. HTTP 204 without JSON totalRegistros=0 confirmation -> SourceUnavailable (Codd A-mark)
    let http_204 = vec![
        (2026, String::from("https://pncp.gov.br/2026"), String::from("h1"), false),
        (2025, String::from("https://pncp.gov.br/2025"), String::from("h2"), true),
        (2024, String::from("https://pncp.gov.br/2024"), String::from("h3"), true),
    ];
    let no_json = classify_pncp_empty_windows(
        "10565000000192",
        Some(150_000.0),
        3,
        &http_204,
        false,
        "https://pncp.gov.br/2026",
        "ok",
    );
    assert!(matches!(no_json, OfficialFetchOutcome::SourceUnavailable { .. }));

    // 4. All 3 windows explicit HTTP 200 JSON with 0 contracts in > 20k entity -> EntityOmissionVerified
    let omission = classify_pncp_empty_windows(
        "10565000000192",
        Some(150_000.0),
        3,
        &empty_3,
        false,
        "https://pncp.gov.br/2026",
        "ok",
    );
    assert!(matches!(
        omission,
        OfficialFetchOutcome::EntityOmissionVerified { .. }
    ));
}

#[test]
fn parses_and_persists_suppression_amendments_without_negative_db_column() {
    let payload = br#"{
        "data": [
            {
                "anoContrato": 2026,
                "sequencialContrato": 300,
                "numeroControlePNCP": "10565000000192-2-000300/2026",
                "numeroContratoEmpenho": "300/2026",
                "niFornecedor": "57423612000104",
                "nomeRazaoSocialFornecedor": "RLIMP SERVICOS LTDA",
                "objetoContrato": "Limpeza hospitalar com supressao",
                "valorInicial": 100000.00,
                "valorGlobal": 80000.00,
                "valorAcumulado": null,
                "dataVigenciaInicio": "2026-01-03",
                "orgaoEntidade": {"cnpj": "10565000000192", "razaoSocial": "MUNICIPIO DO RECIFE"},
                "unidadeOrgao": {"codigoIbge": "2611606", "nomeUnidade": "SECRETARIA DE SAUDE"}
            }
        ],
        "totalRegistros": 1
    }"#;
    let parsed = parse_pncp_contracts_payload(payload, Some("2611606")).expect("parse");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].initial_value_cents, 10_000_000);
    assert_eq!(parsed[0].global_value_cents, 8_000_000);
    assert_eq!(parsed[0].amendments_value_cents, 0);

    let tmp = std::env::temp_dir().join(format!("capiba-pncp-supp-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let db = tmp.join("test.db");
    let stat = tmp.join("static");
    crate::run_offline_fixture(&db, &stat).expect("seed fixture");

    let mut conn = open_connection(&db).expect("open");
    let now = utc_now_iso();
    {
        let tx = conn.transaction().expect("tx");
        persist_city_pncp_contracts(&tx, "br-pe-recife", &parsed, PNCP_CONTRACTS_BASE, &now)
            .expect("persist");
        tx.commit().expect("commit");
    }
    let expected_ct_id = format!("pncp-ct-{}", slugify(&parsed[0].pncp_id));
    let (amend_col, meta_raw): (i64, String) = conn
        .query_row(
            "SELECT amendments_value_cents, metadata_json FROM public_contracts WHERE id = ?1",
            [&expected_ct_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("query");
    assert_eq!(amend_col, 0);
    let meta: Value = serde_json::from_str(&meta_raw).unwrap();
    assert_eq!(meta["valor_global_cents"].as_i64(), Some(8_000_000));
    assert_eq!(meta["net_amendments_cents"].as_i64(), Some(-2_000_000));
    assert_eq!(meta["suppression_cents"].as_i64(), Some(2_000_000));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn normalizes_cnpj_orgao_and_clamps_and_splits_windows() {
    assert_eq!(
        normalize_cnpj_14("10.565.000/0001-92").as_deref(),
        Some("10565000000192")
    );
    assert_eq!(
        normalize_cnpj_14("565000000192").as_deref(),
        Some("00565000000192")
    );
    assert_eq!(normalize_cnpj_14(""), None);
    assert_eq!(normalize_cnpj_14("123456789012345"), None);

    let today = NaiveDate::from_ymd_opt(2026, 6, 15).expect("date");
    let future_win = PncpDateWindow {
        fiscal_year: 2026,
        start_yyyymmdd: String::from("20260101"),
        end_yyyymmdd: String::from("20261231"),
    };
    let clamped = clamp_pncp_window(&future_win, today).expect("clamp");
    assert_eq!(clamped.end_yyyymmdd, "20260615");

    let full_win = PncpDateWindow {
        fiscal_year: 2025,
        start_yyyymmdd: String::from("20250106"),
        end_yyyymmdd: String::from("20251231"),
    };
    let halves = split_pncp_window_half(&full_win, today).expect("split");
    assert_eq!(halves.len(), 2);
    for h in &halves {
        let days = validate_pncp_window(&h.start_yyyymmdd, &h.end_yyyymmdd).expect("valid half");
        assert!(days <= PNCP_HALF_WINDOW_DAYS);
    }
}

#[test]
fn parses_retry_after_and_computes_exponential_backoff() {
    assert_eq!(parse_retry_after_ms(Some("4")), Some(4_000));
    assert_eq!(parse_retry_after_ms(Some("999")), Some(PNCP_MAX_RETRY_DELAY_MS));
    assert_eq!(parse_retry_after_ms(None), None);

    // Exponential backoff without Retry-After: 500 -> 1000 -> 2000
    assert_eq!(compute_429_backoff_ms(0, None, 500), 500);
    assert_eq!(compute_429_backoff_ms(1, None, 500), 1_000);
    assert_eq!(compute_429_backoff_ms(2, None, 500), 2_000);
    // When Retry-After exceeds exponential backoff, honor Retry-After
    assert_eq!(compute_429_backoff_ms(0, Some("3"), 500), 3_000);
}

#[tokio::test]
async fn retries_429_splits_422_half_windows_and_paginates_all_pages() {
    let today = NaiveDate::from_ymd_opt(2026, 6, 15).expect("date");
    let mut seen_urls: Vec<String> = Vec::new();
    let mut recorded_sleeps: Vec<Duration> = Vec::new();
    let mut first_call = true;

    let make_page_json = |page: usize, total_pages: usize| -> Vec<u8> {
        serde_json::json!({
            "data": [{
                "anoContrato": 2026,
                "sequencialContrato": page,
                "numeroControlePNCP": format!("10565000000192-2-{page:06}/2026"),
                "numeroContratoEmpenho": format!("{page}/2026"),
                "niFornecedor": "57423612000104",
                "nomeRazaoSocialFornecedor": "EMPRESA TESTE LTDA",
                "objetoContrato": "Fornecimento de merenda escolar",
                "valorInicial": 1000.0,
                "valorGlobal": 1000.0,
                "dataVigenciaInicio": "2026-02-01",
                "orgaoEntidade": {"cnpj": "10565000000192", "razaoSocial": "MUNICIPIO TESTE"},
                "unidadeOrgao": {"codigoIbge": "2611606", "nomeUnidade": "SECRETARIA DE EDUCACAO"}
            }],
            "totalRegistros": 140,
            "totalPaginas": total_pages
        })
        .to_string()
        .into_bytes()
    };

    let outcome = collect_pncp_windows_with_transport(
        "2611606",
        "10.565.000/0001-92",
        Some(500_000.0),
        today,
        |url| {
            seen_urls.push(url.clone());
            let is_first = first_call;
            first_call = false;
            async move {
                // 1st attempt on main window: HTTP 429 with Retry-After: 2
                if is_first {
                    return Ok(PncpHttpResponse {
                        status: 429,
                        retry_after: Some(String::from("2")),
                        body: Vec::new(),
                    });
                }
                // 2nd attempt on large window (tamanhoPagina=50): HTTP 422 -> trigger <= 180d split + tamanhoPagina=20
                if url.contains("tamanhoPagina=50") {
                    return Ok(PncpHttpResponse {
                        status: 422,
                        retry_after: None,
                        body: b"janela invalida".to_vec(),
                    });
                }
                // Sub-windows with tamanhoPagina=20: first sub-window has totalPaginas=8
                if url.contains("dataInicial=20260101") {
                    let pagina = url
                        .split("pagina=")
                        .nth(1)
                        .and_then(|s| s.split('&').next())
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(1);
                    return Ok(PncpHttpResponse {
                        status: 200,
                        retry_after: None,
                        body: make_page_json(pagina, 8),
                    });
                }
                // Second sub-window returns 0 records
                Ok(PncpHttpResponse {
                    status: 200,
                    retry_after: None,
                    body: br#"{"data":[],"totalRegistros":0,"totalPaginas":1}"#.to_vec(),
                })
            }
        },
        |d| {
            recorded_sleeps.push(d);
            async {}
        },
        PncpRetryPolicy {
            max_429_retries: 2,
            base_backoff_ms: 500,
        },
    )
    .await;

    assert_eq!(recorded_sleeps, vec![Duration::from_millis(2_000)]);
    assert!(seen_urls.iter().all(|u| u.contains("cnpjOrgao=10565000000192")));
    assert!(seen_urls.iter().any(|u| u.contains("tamanhoPagina=20")));
    // Full pagination without silent 5-page truncation (all 8 pages ingested)
    assert!(seen_urls.iter().any(|u| u.contains("pagina=8&tamanhoPagina=20")));
    assert!(!seen_urls.iter().any(|u| u.contains("pagina=9")));

    match outcome {
        OfficialFetchOutcome::Ingested { items, .. } => {
            assert_eq!(items.len(), 8);
        }
        other => panic!("expected Ingested with 8 paginated items, got {other:?}"),
    }
}

#[test]
fn pncp_extracts_amparo_legal_and_flags_art_75_viii_emergencial() {
    let payload = r#"{
        "data": [{
            "numeroControlePNCP": "10565000000192-2-000900/2025",
            "numeroContratoEmpenho": "900/2025",
            "anoContrato": 2025,
            "sequencialContrato": 900,
            "objetoContrato": "Fornecimento emergencial de insumos de defesa civil",
            "niFornecedor": "57423612000104",
            "nomeRazaoSocialFornecedor": "EMPRESA EMERGENCIAL LTDA",
            "valorInicial": 250000.0,
            "valorGlobal": 250000.0,
            "dataVigenciaInicio": "2025-05-01",
            "orgaoEntidade": {"cnpj": "10565000000192", "razaoSocial": "MUNICIPIO DO RECIFE"},
            "unidadeOrgao": {"nomeUnidade": "DEFESA CIVIL", "codigoIbge": "2611606"},
            "modalidadeNome": "Dispensa",
            "amparoLegal": {"codigo": 38, "nome": "Lei 14.133/2021, Art. 75, VIII - Emergência ou Calamidade Pública"}
        }]
    }"#
    .as_bytes();
    let parsed = parse_pncp_contracts_payload(payload, None).expect("parse");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].amparo_legal_codigo, Some(38));
    assert!(parsed[0].art_75_viii_emergencial);
    assert!(!is_pncp_art_75_viii_emergencial(
        Some(19),
        Some("Lei 14.133/2021, Art. 75, II")
    ));
}

#[test]
fn pncp_omits_spurious_zero_paid_value_and_runs_tce_capture_recapture() {
    let conn = open_connection(Path::new(":memory:")).expect("mem");
    init_schema(&conn).expect("schema");
    let now = utc_now_iso();
    conn.execute_batch(&format!(
        "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
         ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
         ('br-pe', 'br', 'state', 'Pernambuco', '26', '{now}'),
         ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}');
         INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, active, created_at) VALUES
         ('exec-br-pe-recife', 'Prefeitura Recife', 'executive', 'executive_head', 'municipal', 1, '{now}');
         INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
         ('exec-br-pe-recife', 'br-pe-recife', 'primary');
         INSERT OR IGNORE INTO policy_domains (code, popular_label, loa_function_code) VALUES
         ('saude', 'Saúde', '10');
         INSERT INTO contractors (id, cnpj, legal_name, source_name, metadata_json, created_at) VALUES
         ('ctr-tce-only', '99887766000155', 'Fornecedor TCE Only', 'TCE-PE', '{{}}', '{now}');
         INSERT INTO public_contracts (
            id, contract_number, contractor_id, authority_unit_id, territory_id,
            policy_domain_code, object_summary, initial_value_cents, start_date, source_name,
            metadata_json, updated_at
         ) VALUES (
            'ct-tce-1', 'TCE-001/2025', 'ctr-tce-only', 'exec-br-pe-recife', 'br-pe-recife',
            'saude', 'Contrato exclusivo TCE', 100000, '2025-01-15', 'TCE-PE Contratos', '{{}}', '{now}'
         );"
    ))
    .expect("seed");

    let db = CivicSqlDb::from_sqlite_connection(conn);
    let pncp_rows = vec![
        RealPncpContract {
            pncp_id: String::from("10565000000192-2-000001/2025"),
            contract_number: String::from("TCE-001/2025"),
            orgao_cnpj: String::from("10565000000192"),
            orgao_name: String::from("Recife"),
            unidade_name: Some(String::from("SMS Recife")),
            unidade_ibge: Some(String::from("2611606")),
            supplier_cnpj: String::from("99887766000155"),
            supplier_name: String::from("Fornecedor TCE Only"),
            supplier_kind: String::from("empresa_privada"),
            object_summary: String::from("Contrato em ambas as listas (overlap)"),
            policy_domain_code: String::from("saude"),
            initial_value_cents: 100_000,
            global_value_cents: 100_000,
            amendments_value_cents: 0,
            start_date: String::from("2025-02-01"),
            end_date: None,
            fiscal_year: 2025,
            modalidade: Some(String::from("Pregão")),
            amparo_legal_codigo: None,
            amparo_legal_nome: None,
            art_75_viii_emergencial: false,
            valor_estimado_cents: None,
            valor_homologado_cents: None,
            source_url: String::from("https://pncp.gov.br"),
        },
        RealPncpContract {
            pncp_id: String::from("10565000000192-2-000002/2025"),
            contract_number: String::from("PNCP-002/2025"),
            orgao_cnpj: String::from("10565000000192"),
            orgao_name: String::from("Recife"),
            unidade_name: Some(String::from("SMS Recife")),
            unidade_ibge: Some(String::from("2611606")),
            supplier_cnpj: String::from("57423612000104"),
            supplier_name: String::from("Fornecedor PNCP Only"),
            supplier_kind: String::from("empresa_privada"),
            object_summary: String::from("Contrato exclusivo PNCP"),
            policy_domain_code: String::from("saude"),
            initial_value_cents: 250_000,
            global_value_cents: 250_000,
            amendments_value_cents: 0,
            start_date: String::from("2025-03-01"),
            end_date: None,
            fiscal_year: 2025,
            modalidade: Some(String::from("Dispensa")),
            amparo_legal_codigo: None,
            amparo_legal_nome: None,
            art_75_viii_emergencial: false,
            valor_estimado_cents: None,
            valor_homologado_cents: None,
            source_url: String::from("https://pncp.gov.br"),
        },
        RealPncpContract {
            pncp_id: String::from("10565000000192-2-000003/2025"),
            contract_number: String::from("PNCP-003/2025"),
            orgao_cnpj: String::from("10565000000192"),
            orgao_name: String::from("Recife"),
            unidade_name: Some(String::from("SMS Recife")),
            unidade_ibge: Some(String::from("2611606")),
            supplier_cnpj: String::from("11222333000181"),
            supplier_name: String::from("Fornecedor PNCP 2"),
            supplier_kind: String::from("empresa_privada"),
            object_summary: String::from("Contrato exclusivo PNCP 2"),
            policy_domain_code: String::from("saude"),
            initial_value_cents: 300_000,
            global_value_cents: 300_000,
            amendments_value_cents: 0,
            start_date: String::from("2025-04-01"),
            end_date: None,
            fiscal_year: 2025,
            modalidade: Some(String::from("Pregão")),
            amparo_legal_codigo: None,
            amparo_legal_nome: None,
            art_75_viii_emergencial: false,
            valor_estimado_cents: None,
            valor_homologado_cents: None,
            source_url: String::from("https://pncp.gov.br"),
        },
    ];

    db.in_transaction(|tx| {
        persist_city_pncp_contracts_db(tx, "br-pe-recife", &pncp_rows, "https://pncp.gov.br", &now)?;
        let cr = reconcile_tce_pncp_capture_recapture_db(tx, "br-pe-recife", &now)?;
        assert!(cr.is_some());
        Ok(())
    })
    .expect("persist + capture recapture");

    let meta_raw: String = db
        .query_opt(
            "SELECT metadata_json FROM public_contracts WHERE contract_number = 'PNCP-002/2025'",
            &[],
        )
        .unwrap()
        .map(|r| r.get_string(0).unwrap())
        .expect("contract row");
    let meta_json: Value = serde_json::from_str(&meta_raw).unwrap();
    assert!(meta_json["paid_value_cents"].is_null());
    assert_eq!(meta_json["paid_value_codd_tag"], "applicable_unknown");
    assert_eq!(
        meta_json["paid_value_disbursement_state"],
        "unknown_source_omitted"
    );

    let cr_total_x10000: i64 = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = 'br-pe-recife' AND metric_key = 'tce_pncp_capture_recapture_total'",
            &[],
        )
        .unwrap()
        .expect("capture recapture total indicator")
        .get_i64(0)
        .unwrap();
    assert!(cr_total_x10000 >= 30_000);
}
