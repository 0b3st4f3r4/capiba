use std::path::Path;

use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::CivicSqlDb;

use crate::common::provenance::OfficialFetchOutcome;

use super::persist::{select_siconfi_municipality_targets, upsert_indicator_with_meta_db};
use super::*;

#[tokio::test]
async fn distrito_federal_returns_inapplicable_without_omission() {
    assert!(is_distrito_federal_ibge("5300108"));
    assert!(!is_distrito_federal_ibge("2611606"));

    let out = fetch_siconfi_loa("5300108", false).await;
    assert!(
        matches!(out, OfficialFetchOutcome::Inapplicable { .. }),
        "DF municipal DCA must be Inapplicable, got {out:?}"
    );

    let mun_offline = fetch_siconfi_loa("2611606", false).await;
    assert!(matches!(
        mun_offline,
        OfficialFetchOutcome::SourceUnavailable { .. }
    ));
}

#[test]
fn parses_siconfi_dca_payload_empty_vs_populated() {
    let empty_rows = parse_siconfi_dca_rows(br#"{"items":[]}"#, 2023).expect("empty parse");
    assert!(empty_rows.is_empty());

    let populated = r#"{
        "items": [
            {"conta": "12 - Educação", "coluna": "Despesas Empenhadas", "valor": 1000.50},
            {"conta": "12 - Educação", "coluna": "Despesas Liquidadas", "valor": 900.25},
            {"conta": "12 - Educação", "coluna": "Despesas Pagas", "valor": 850.00}
        ]
    }"#
    .as_bytes();
    let rows = parse_siconfi_dca_rows(populated, 2023).expect("populated parse");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].policy_domain_code, "educacao");
    assert_eq!(rows[0].committed_cents, 100_050);
    assert_eq!(rows[0].liquidated_cents, 90_025);
    assert_eq!(rows[0].paid_cents, 85_000);
}

#[test]
fn parses_rreo_01_02_and_rgf_with_provisional_flag() {
    let rreo_02 = r#"{
        "items": [
            {"rotulo": "Total das Despesas Exceto Intra-Orçamentárias", "conta": "Educação", "coluna": "DOTAÇÃO ATUALIZADA (a)", "valor": 2000000.00},
            {"rotulo": "Total das Despesas Exceto Intra-Orçamentárias", "conta": "Educação", "coluna": "DESPESAS EMPENHADAS ATÉ O BIMESTRE (b)", "valor": 1800000.00},
            {"rotulo": "Total das Despesas Exceto Intra-Orçamentárias", "conta": "Educação", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 1700000.00},
            {"rotulo": "Total das Despesas Intra-Orçamentárias", "conta": "Educação", "coluna": "DOTAÇÃO ATUALIZADA (a)", "valor": 999999.00},
            {"rotulo": "Total das Despesas Exceto Intra-Orçamentárias", "conta": "Saúde", "coluna": "DOTAÇÃO ATUALIZADA (a)", "valor": 1500000.00},
            {"rotulo": "Total das Despesas Exceto Intra-Orçamentárias", "conta": "Saúde", "coluna": "DESPESAS EMPENHADAS ATÉ O BIMESTRE (b)", "valor": 1400000.00}
        ]
    }"#.as_bytes();

    let rows_b6 = parse_siconfi_rreo_02_rows(rreo_02, 2024, 6, 2026).expect("rreo02 b6");
    assert_eq!(rows_b6.len(), 2);
    assert_eq!(rows_b6[0].policy_domain_code, "educacao");
    assert_eq!(rows_b6[0].authorized_cents, 200_000_000);
    assert_eq!(rows_b6[0].committed_cents, 180_000_000);
    assert_eq!(rows_b6[0].liquidated_cents, 170_000_000);
    assert_eq!(rows_b6[0].reference_period, "2024-B6");
    assert!(!rows_b6[0].is_provisional);

    let rows_b4 = parse_siconfi_rreo_02_rows(rreo_02, 2026, 4, 2026).expect("rreo02 b4");
    assert_eq!(rows_b4[0].reference_period, "2026-B4");
    assert!(rows_b4[0].is_provisional);

    let rreo_01 = r#"{
        "items": [
            {"cod_conta": "ReceitasExcetoIntraOrcamentarias", "coluna": "PREVISÃO ATUALIZADA (a)", "valor": 9400000.0},
            {"cod_conta": "ReceitasExcetoIntraOrcamentarias", "coluna": "Até o Bimestre (c)", "valor": 9000000.0},
            {"cod_conta": "DespesasExcetoIntraOrcamentarias", "coluna": "DOTAÇÃO ATUALIZADA (e)", "valor": 9700000.0},
            {"cod_conta": "DespesasExcetoIntraOrcamentarias", "coluna": "DESPESAS PAGAS ATÉ O BIMESTRE (j)", "valor": 8500000.0}
        ]
    }"#.as_bytes();
    let s1 = parse_siconfi_rreo_01_summary(rreo_01, 2024, 6, 2026)
        .expect("rreo01")
        .expect("some summary");
    assert_eq!(s1.receita_realizada_brl, Some(9_000_000.0));
    assert_eq!(s1.despesa_paga_brl, Some(8_500_000.0));

    let rgf = r#"{
        "items": [
            {"cod_conta": "DespesaComPessoalTotal", "coluna": "% sobre a RCL Ajustada", "valor": 43.4},
            {"cod_conta": "DividaConsolidadaLiquidaDemonstrativoSimplificado", "coluna": "% SOBRE A RCL AJUSTADA", "valor": 35.89}
        ]
    }"#.as_bytes();
    let m_rgf = parse_siconfi_rgf_metrics(rgf, 2024, 3, "Q", 2026)
        .expect("rgf")
        .expect("some rgf");
    assert_eq!(m_rgf.despesa_pessoal_rcl_pct, Some(43.4));
    assert_eq!(m_rgf.dcl_rcl_pct, Some(35.89));
    assert_eq!(m_rgf.reference_period, "2024-Q3");
    assert!(!m_rgf.is_provisional);
}

#[test]
fn parses_rreo_02_subfunctions_cleanly() {
    let payload = r#"{
        "items": [
            {"rotulo": "Despesas (Exceto Intra-Orçamentárias)", "conta": "Atenção Básica", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 120500000.50},
            {"rotulo": "Despesas (Exceto Intra-Orçamentárias)", "conta": "302 - Assistência Hospitalar e Ambulatorial", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 85400000.00},
            {"rotulo": "Despesas (Exceto Intra-Orçamentárias)", "conta": "Educação Infantil", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 95000000.00},
            {"rotulo": "Despesas (Exceto Intra-Orçamentárias)", "conta": "Ensino Fundamental", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 210000000.00},
            {"rotulo": "Despesas (Exceto Intra-Orçamentárias)", "conta": "Saneamento Básico Rural", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 0.0},
            {"rotulo": "Despesas (Exceto Intra-Orçamentárias)", "conta": "Saneamento Básico Urbano", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 41000000.25},
            {"rotulo": "Despesas (Intra-Orçamentárias)", "conta": "Atenção Básica", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 999999999.0}
        ]
    }"#
    .as_bytes();
    let sf = parse_siconfi_rreo_02_subfunctions(payload, 2024, 6, 2025)
        .expect("parse subfuncs")
        .expect("some subfuncs");
    assert_eq!(sf.subfunc_301_atencao_basica_brl, Some(120500000.50));
    assert_eq!(sf.subfunc_302_assist_hospitalar_brl, Some(85400000.00));
    assert_eq!(sf.subfunc_365_educacao_infantil_brl, Some(95000000.00));
    assert_eq!(sf.subfunc_361_ensino_fundamental_brl, Some(210000000.00));
    assert_eq!(sf.subfunc_511_saneamento_rural_brl, Some(0.0));
    assert_eq!(sf.subfunc_512_saneamento_urbano_brl, Some(41000000.25));
    assert!(!sf.is_provisional);
    assert_eq!(sf.reference_period, "2024-B6");
}

#[test]
fn rreo_replaces_dca_without_double_counting_and_persists_transfers() {
    let tmp = std::env::temp_dir().join(format!("capiba-siconfi-rreo-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let db_path = tmp.join("test.db");
    let stat_path = tmp.join("static");
    crate::run_offline_fixture(&db_path, &stat_path).expect("seed fixture");

    let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
    let now = utc_now_iso();

    // 1. Seed DCA for 2024 educacao with paid_cents = 80_000_000
    db.in_transaction(|tx| {
        persist_siconfi_loa_rows_db(
            tx,
            "br-pe-recife",
            &[SiconfiLoaRow {
                policy_domain_code: "educacao",
                loa_function_code: "12",
                fiscal_year: 2024,
                authorized_cents: 90_000_000,
                committed_cents: 90_000_000,
                liquidated_cents: 85_000_000,
                paid_cents: 80_000_000,
            }],
            "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/dca",
            &now,
        )
    })
    .expect("persist dca");

    // 2. RREO-02 2024 for educacao must replace DCA, preserve paid_cents, and record loa_authorized
    db.in_transaction(|tx| {
        persist_siconfi_rreo_rows_db(
            tx,
            "br-pe-recife",
            &[SiconfiRreoLoaRow {
                policy_domain_code: "educacao",
                loa_function_code: "12",
                fiscal_year: 2024,
                authorized_cents: 120_000_000,
                committed_cents: 100_000_000,
                liquidated_cents: 95_000_000,
                reference_period: String::from("2024-B6"),
                is_provisional: false,
            }],
            "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/rreo",
            &now,
        )
    })
    .expect("persist rreo");

    let row = db
        .query_opt(
            "SELECT COUNT(*), COALESCE(SUM(authorized_cents), 0), COALESCE(SUM(paid_cents), 0), MAX(budget_basis), MAX(reference_period)
             FROM budget_execution_loa
             WHERE territory_id = 'br-pe-recife' AND policy_domain_code = 'educacao' AND fiscal_year = 2024",
            &[],
        )
        .expect("query loa")
        .expect("row");
    assert_eq!(row.get_i64(0).unwrap(), 1, "must not double count DCA + RREO");
    assert_eq!(row.get_i64(1).unwrap(), 120_000_000);
    assert_eq!(row.get_i64(2).unwrap(), 80_000_000);
    assert_eq!(row.get_opt_string(3).unwrap().as_deref(), Some("loa_authorized"));
    assert_eq!(row.get_opt_string(4).unwrap().as_deref(), Some("2024-B6"));

    // 3. Parse tabmun + fundeb + transferenciamensalmunicipios
    let tabmun = parse_tabmun_csv(b"2531;10565000000192;RECIFE                                       ;PE;2611606\n");
    let fundeb = parse_tesouro_annual_matrix_csv(
        "COD_MUN;Município;UF;Município - UF;Mês;2024;2025\n\
         2531;Recife;PE;Recife - PE;1; 10.000.000,50 ; 11.000.000,00 \n\
         2531;Recife;PE;Recife - PE;2; 5.000.000,25 ;  \n".as_bytes(),
        &tabmun,
        &[2024, 2025],
        2026,
    );
    assert_eq!(fundeb.len(), 2);
    assert!((fundeb[0].total_brl - 15_000_000.75).abs() < 0.01);
    assert_eq!(fundeb[0].reference_period, "2024-M02");
    assert!(fundeb[0].is_provisional);

    let mensal = parse_tesouro_transferencia_mensal_csv(
        "Município;UF;ANO;Mês;1º Decêndio;2º Decêndio;3º Decêndio;Item transferência;Transferência;\n\
         Recife;PE;2026;09;1000.00;2000.00;3000.00;FPM;FPM;\n\
         Recife;PE;2026;09;500.00;500.00;0.00;FPM;FUNDEB;\n".as_bytes(),
        &tabmun,
    );
    assert_eq!(mensal.len(), 1);
    assert!((mensal[0].total_brl - 7000.0).abs() < 0.01);
    assert!((mensal[0].fpm_brl - 6000.0).abs() < 0.01);
    assert!((mensal[0].fundeb_brl - 1000.0).abs() < 0.01);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn parses_extrato_entregas_and_selects_all_municipalities() {
    let payload = r#"{
        "items": [
            {"exercicio":2024,"cod_ibge":2611606,"instituicao":"Câmara de Vereadores de Recife - PE","entregavel":"Relatório de Gestão Fiscal","periodo":3,"periodicidade":"Q","data_status":"2026-01-10T00:00:00Z"},
            {"exercicio":2024,"cod_ibge":2611606,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"Relatório de Gestão Fiscal","periodo":2,"periodicidade":"Q","data_status":"2025-09-30T12:00:00Z"},
            {"exercicio":2024,"cod_ibge":2611606,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"Relatório Resumido de Execução Orçamentária","periodo":5,"periodicidade":"B","data_status":"2025-11-28T10:15:00Z"},
            {"exercicio":2024,"cod_ibge":2611606,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"Balanço Anual (DCA)","periodo":1,"periodicidade":"A","data_status":"2025-04-30"}
        ]
    }"#.as_bytes();
    let sum = parse_siconfi_extrato_entregas(payload).expect("extrato");
    assert!(sum.has_dca);
    assert_eq!(sum.latest_rreo_period, Some(5));
    assert_eq!(sum.latest_rgf_period, Some((String::from("Q"), 2)));
    assert_eq!(sum.latest_published_at.as_deref(), Some("2025-11-28"));

    let dca_ab_json = r#"{
        "items": [
            {"cod_conta":"1.1.1.0.00.00.00","conta":"Caixa e Equivalentes de Caixa","coluna":"Saldo do Exercício","valor":512345678.90},
            {"cod_conta":"1.1.0.0.00.00.00","conta":"Ativo Circulante","coluna":"Saldo do Exercício","valor":"900000000.25"},
            {"cod_conta":"2.1.0.0.00.00.00","conta":"Passivo Circulante","coluna":"Saldo do Exercício","valor":310000000.10}
        ]
    }"#.as_bytes();
    let ab = parse_siconfi_dca_ab_metrics(dca_ab_json, 2024)
        .expect("ab ok")
        .expect("ab some");
    assert_eq!(ab.caixa_equivalentes_cents, Some(51_234_567_890));
    assert_eq!(ab.ativo_circulante_cents, Some(90_000_000_025));
    assert_eq!(ab.passivo_circulante_cents, Some(31_000_000_010));

    let camara_only = r#"{
        "items": [
            {"exercicio":2024,"cod_ibge":2611606,"instituicao":"Câmara de Vereadores de Recife - PE","entregavel":"Relatório de Gestão Fiscal","periodo":3,"periodicidade":"Q"}
        ]
    }"#.as_bytes();
    let sum2 = parse_siconfi_extrato_entregas(camara_only).expect("camara only");
    assert!(!sum2.has_dca);
    assert_eq!(sum2.latest_rreo_period, None);
    assert_eq!(sum2.latest_rgf_period, None);

    let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                    ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                    ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z'),
                    ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
             VALUES ('pref-recife', 'Prefeitura', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO authority_territories (authority_unit_id, territory_id)
             VALUES ('pref-recife', 'br-pe-recife')",
            &[],
        )?;
        Ok(())
    })
    .expect("seed");

    let active_only = select_siconfi_municipality_targets(&db, None, None, false).expect("active");
    assert_eq!(active_only.len(), 1);
    assert_eq!(active_only[0].0, "br-pe-recife");

    let all_muns = select_siconfi_municipality_targets(&db, None, None, true).expect("all");
    assert_eq!(all_muns.len(), 2);

    let limited = select_siconfi_municipality_targets(&db, None, Some(1), true).expect("limited");
    assert_eq!(limited.len(), 1);
}

#[test]
fn rreo_preserves_paid_cents_across_updates_distinguishes_b1_b5_vs_b6_and_emits_rreo01_paid() {
    let tmp = std::env::temp_dir().join(format!("capiba-siconfi-dec066-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let db_path = tmp.join("test.db");
    let stat_path = tmp.join("static");
    crate::run_offline_fixture(&db_path, &stat_path).expect("seed fixture");

    let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
    let now = utc_now_iso();

    // 1. Seed DCA-I-E 2024 with paid_cents = 80_000_000 (is_provisional = 0)
    db.in_transaction(|tx| {
        persist_siconfi_loa_rows_db(
            tx,
            "br-pe-recife",
            &[SiconfiLoaRow {
                policy_domain_code: "saude",
                loa_function_code: "10",
                fiscal_year: 2024,
                authorized_cents: 90_000_000,
                committed_cents: 90_000_000,
                liquidated_cents: 85_000_000,
                paid_cents: 80_000_000,
            }],
            "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/dca",
            &now,
        )
    })
    .expect("persist dca");

    let dca_prov: i64 = db
        .query_opt(
            "SELECT is_provisional FROM budget_execution_loa
             WHERE territory_id = 'br-pe-recife' AND policy_domain_code = 'saude' AND fiscal_year = 2024",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_i64(0)
        .unwrap();
    assert_eq!(dca_prov, 0);

    // 2. RREO-02 2024-B5 (provisional) replaces DCA preserving paid_cents = 80_000_000
    db.in_transaction(|tx| {
        persist_siconfi_rreo_rows_db(
            tx,
            "br-pe-recife",
            &[SiconfiRreoLoaRow {
                policy_domain_code: "saude",
                loa_function_code: "10",
                fiscal_year: 2024,
                authorized_cents: 110_000_000,
                committed_cents: 100_000_000,
                liquidated_cents: 95_000_000,
                reference_period: String::from("2024-B5"),
                is_provisional: true,
            }],
            "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/rreo",
            &now,
        )
    })
    .expect("persist b5");

    let b5_row = db
        .query_opt(
            "SELECT paid_cents, is_provisional, reference_period FROM budget_execution_loa
             WHERE territory_id = 'br-pe-recife' AND policy_domain_code = 'saude' AND fiscal_year = 2024",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(b5_row.get_i64(0).unwrap(), 80_000_000);
    assert_eq!(b5_row.get_i64(1).unwrap(), 1);
    assert_eq!(b5_row.get_opt_string(2).unwrap().as_deref(), Some("2024-B5"));

    // 3. Re-running with 2024-B6 (closed) must preserve paid_cents = 80_000_000 (even without dca_committed)
    // and update is_provisional = 0!
    db.in_transaction(|tx| {
        persist_siconfi_rreo_rows_db(
            tx,
            "br-pe-recife",
            &[SiconfiRreoLoaRow {
                policy_domain_code: "saude",
                loa_function_code: "10",
                fiscal_year: 2024,
                authorized_cents: 120_000_000,
                committed_cents: 105_000_000,
                liquidated_cents: 98_000_000,
                reference_period: String::from("2024-B6"),
                is_provisional: false,
            }],
            "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/rreo",
            &now,
        )?;
        let s1 = SiconfiRreo01Summary {
            fiscal_year: 2024,
            reference_period: String::from("2024-B6"),
            is_provisional: false,
            receita_prevista_atualizada_brl: Some(9_400_000.0),
            receita_realizada_brl: Some(9_000_000.0),
            despesa_dotacao_atualizada_brl: Some(9_700_000.0),
            despesa_empenhada_brl: Some(9_200_000.0),
            despesa_liquidada_brl: Some(8_800_000.0),
            despesa_paga_brl: Some(8_500_000.0),
        };
        persist_siconfi_rreo_01_indicators_db(
            tx,
            "br-pe-recife",
            &s1,
            "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/rreo",
            &now,
        )?;
        Ok(())
    })
    .expect("persist b6 + rreo01");

    let b6_row = db
        .query_opt(
            "SELECT authorized_cents, paid_cents, is_provisional, reference_period FROM budget_execution_loa
             WHERE territory_id = 'br-pe-recife' AND policy_domain_code = 'saude' AND fiscal_year = 2024",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(b6_row.get_i64(0).unwrap(), 120_000_000);
    assert_eq!(b6_row.get_i64(1).unwrap(), 80_000_000);
    assert_eq!(b6_row.get_i64(2).unwrap(), 0);
    assert_eq!(b6_row.get_opt_string(3).unwrap().as_deref(), Some("2024-B6"));

    let rreo01_paid: i64 = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = 'br-pe-recife' AND metric_key = 'siconfi_rreo_despesa_paga_brl' AND reference_year = 2024",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_i64(0)
        .unwrap();
    assert_eq!(rreo01_paid, 85_000_000_000);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn siconfi_dca_rejects_prior_balance_preserves_exact_cents_rgf_filters_exec_and_extrato_tracks_rectifications() {
    // 1. json_value_to_cents prioritizes exact string/integer before f64, and parse_siconfi_dca_rows uses json_value_to_cents
    assert_eq!(
        json_value_to_cents(Some(&serde_json::json!("999999999999.99"))),
        Some(99_999_999_999_999)
    );
    assert_eq!(
        json_value_to_cents(Some(&serde_json::json!(999_999_999_999_i64))),
        Some(99_999_999_999_900)
    );
    let dca_rows = parse_siconfi_dca_rows(
        br#"{"items":[{"conta":"12 - Educacao","coluna":"Despesas Empenhadas","valor":"123456789012.34"}]}"#,
        2024,
    )
    .expect("dca string valor");
    assert_eq!(dca_rows.len(), 1);
    assert_eq!(dca_rows[0].committed_cents, 12_345_678_901_234);

    // 2. parse_siconfi_dca_ab_metrics rejects "Saldo do Exercício Anterior" in conta/cod_conta/coluna/rotulo
    let dca_ab = r#"{
        "items": [
            {"cod_conta":"1.1.1.0.00.00.00","conta":"Caixa e Equivalentes de Caixa","coluna":"Saldo do Exercício Anterior","valor":999999999.00},
            {"cod_conta":"1.1.1.0.00.00.00","conta":"Saldo do Exercício Anterior - Caixa e Equivalentes","coluna":"Saldo do Exercício","valor":888888888.00},
            {"cod_conta":"1.1.1.0.00.00.00","conta":"Caixa e Equivalentes de Caixa","coluna":"Saldo do Exercício","valor":"500000.25"}
        ]
    }"#
    .as_bytes();
    let ab = parse_siconfi_dca_ab_metrics(dca_ab, 2024)
        .expect("ab ok")
        .expect("ab some");
    assert_eq!(ab.caixa_equivalentes_cents, Some(50_000_025));

    // 3. parse_siconfi_rgf_metrics rejects co_poder != "E" and non-executive institutions when populated,
    //    while keeping acceptance when fields are omitted in synthetic fixtures.
    let rgf_mixed = r#"{
        "items": [
            {"co_poder":"L","instituicao":"Câmara Municipal","cod_conta":"DespesaComPessoalTotal","coluna":"% sobre a RCL Ajustada","valor":4.5},
            {"co_poder":"E","instituicao":"Instituto de Previdência Municipal (RPPS)","cod_conta":"DividaConsolidadaLiquidaDemonstrativoSimplificado","coluna":"% SOBRE A RCL AJUSTADA","valor":99.0},
            {"co_poder":"E","instituicao":"Prefeitura Municipal de Recife - PE","cod_conta":"DespesaComPessoalTotal","coluna":"% sobre a RCL Ajustada","valor":44.2}
        ]
    }"#
    .as_bytes();
    let m_rgf = parse_siconfi_rgf_metrics(rgf_mixed, 2024, 3, "Q", 2026)
        .expect("rgf ok")
        .expect("rgf some");
    assert_eq!(m_rgf.despesa_pessoal_rcl_pct, Some(44.2));

    // 4. Regression Cap. 90 T5: real STN header with 'º' (U+00BA) + stringified value
    let rgf_ordinal = r#"{
        "items": [
            {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"DespesaComPessoalTotal","coluna":"Até o 3º Quadrimestre","valor":"120000000.00"},
            {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"ReceitaCorrenteLiquidaAjustada","coluna":"Valor","valor":"300000000.00"},
            {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"DividaConsolidadaLiquida","coluna":"Até o 3º Quadrimestre","valor":"90000000.00"},
            {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"ReceitaCorrenteLiquidaAjustadaParaCalculoDosLimitesDeEndividamento","coluna":"Até o 3º Quadrimestre","valor":"300000000.00"}
        ]
    }"#.as_bytes();
    let m_ord = parse_siconfi_rgf_metrics(rgf_ordinal, 2024, 3, "Q", 2026)
        .expect("rgf ord")
        .expect("some rgf ord");
    assert!((m_ord.despesa_pessoal_rcl_pct.unwrap() - 40.0).abs() < 1e-6);
    assert!((m_ord.dcl_rcl_pct.unwrap() - 30.0).abs() < 1e-6);

    // 5. DCA-Anexo I-AB in live STN format (column "31/12/2024", cod_conta "P1.1.1.0.0.00.00")
    let dca_ab_live = r#"{
        "items": [
            {"cod_conta":"P1.1.1.0.0.00.00","conta":"1.1.1.0.0.00.00 - Caixa e Equivalentes de Caixa","coluna":"31/12/2023","valor":111.00},
            {"cod_conta":"P1.1.1.0.0.00.00","conta":"1.1.1.0.0.00.00 - Caixa e Equivalentes de Caixa","coluna":"31/12/2024","valor":802570332.31},
            {"cod_conta":"P1.1.0.0.0.00.00","conta":"1.1.0.0.0.00.00 - Ativo Circulante","coluna":"31/12/2024","valor":4986386745.71},
            {"cod_conta":"P2.1.0.0.0.00.00","conta":"2.1.0.0.0.00.00 - Passivo Circulante","coluna":"31/12/2024","valor":1234567890.12}
        ]
    }"#.as_bytes();
    let ab_live = parse_siconfi_dca_ab_metrics(dca_ab_live, 2024)
        .expect("ab live ok")
        .expect("ab live some");
    assert_eq!(ab_live.caixa_equivalentes_cents, Some(80_257_033_231));
    assert_eq!(ab_live.ativo_circulante_cents, Some(498_638_674_571));
    assert_eq!(ab_live.passivo_circulante_cents, Some(123_456_789_012));
    assert_eq!(m_rgf.dcl_rcl_pct, None);

    // 6. parse_siconfi_extrato_entregas detects rectifications via status_relatorio ("RE"/"Retificado") and multiple deliveries
    let ext_payload = br#"{
        "items": [
            {"exercicio":2024,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"RREO","periodo":6,"periodicidade":"B","tipo_relatorio":"P","status_relatorio":"HO","data_status":"2025-02-05"},
            {"exercicio":2024,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"RREO","periodo":6,"periodicidade":"B","tipo_relatorio":"P","status_relatorio":"RE","data_status":"2025-02-15"},
            {"exercicio":2024,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"RGF","periodo":3,"periodicidade":"Q","tipo_relatorio":"S","status_relatorio":"HO","data_status":"2025-01-25"},
            {"exercicio":2024,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"RGF","periodo":3,"periodicidade":"Q","tipo_relatorio":"S","status_relatorio":"HO","data_status":"2025-01-29"},
            {"exercicio":2024,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"DCA","periodo":1,"periodicidade":"A","status_relatorio":"Retificado","data_status":"2025-05-10"}
        ]
    }"#;
    let ext = parse_siconfi_extrato_entregas(ext_payload).expect("ext");
    assert_eq!(ext.retificacoes_count, 3); // 1 RREO-B6 + 1 RGF-Q3 + 1 DCA
    // DCA 2024 legal deadline = 2025-04-30; delivered 2025-05-10 -> 10 days (RREO B6 deadline 2025-01-30, delivered 2025-02-05 -> 6 days; RGF Q3 on time)
    assert_eq!(ext.max_atraso_entrega_dias, Some(10));

    let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                    ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                    ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        persist_siconfi_extrato_indicators_db(
            tx,
            "br-pe-recife",
            2024,
            &ext,
            SICONFI_EXTRATO_ENTREGAS_URL,
            "2026-01-01T00:00:00Z",
        )?;
        Ok(())
    })
    .expect("persist ext");

    let ret_val: i64 = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-recife' AND metric_key = 'siconfi_retificacoes_count'",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_i64(0)
        .unwrap();
    let atr_val: i64 = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-recife' AND metric_key = 'siconfi_atraso_entrega_dias'",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_i64(0)
        .unwrap();
    assert_eq!(ret_val, 30_000);
    assert_eq!(atr_val, 100_000);
}

#[test]
fn parses_and_persists_rreo_07_and_rgf_05_exact_cents_and_provisional() {
    // 1. RREO Anexo 07 with string and float values + TOTAL (III) selection without double counting
    let rreo07_json = br#"{
        "items": [
            {"cod_conta":"RestosAPagarProcessadosENaoProcessadosLiquidadosAPagar","conta":"PODER EXECUTIVO","coluna":"Saldo e = (a+ b) - (c + d)","valor":31493408.01},
            {"cod_conta":"RestosAPagarProcessadosENaoProcessadosLiquidadosAPagar","conta":"PODER LEGISLATIVO","coluna":"Saldo e = (a+ b) - (c + d)","valor":100000.00},
            {"cod_conta":"RestosAPagarProcessadosENaoProcessadosLiquidadosAPagar","conta":"TOTAL (III) = (I + II)","coluna":"Saldo e = (a+ b) - (c + d)","valor":"31593408.01"},
            {"cod_conta":"RestosAPagarNaoProcessadosAPagar","conta":"PODER EXECUTIVO","coluna":"Saldo k = (f + g) - (i + j)","valor":1223559.65},
            {"cod_conta":"RestosAPagarNaoProcessadosAPagar","conta":"TOTAL (III) = (I + II)","coluna":"Saldo k = (f + g) - (i + j)","valor":1374779.44}
        ]
    }"#;
    let s7 = parse_siconfi_rreo_07_summary(rreo07_json, 2024, 6, 2026)
        .expect("rreo07")
        .expect("some rreo07");
    assert_eq!(s7.rp_proc_pagar_cents, Some(3_159_340_801));
    assert_eq!(s7.rp_nao_proc_pagar_cents, Some(137_477_944));
    assert!(!s7.is_provisional);
    assert_eq!(s7.reference_period, "2024-B6");

    // RREO Anexo 07 where payable balances are 0 and omitted by API (only inscribed/paid rows present)
    let rreo07_zero = br#"{
        "items": [
            {"cod_conta":"RestosAPagarProcessadosENaoProcessadosLiquidadosPagos","conta":"TOTAL (III) = (I + II)","valor":1000.00},
            {"cod_conta":"RestosAPagarNaoProcessadosPagos","conta":"TOTAL (III) = (I + II)","valor":500.00}
        ]
    }"#;
    let s7_z = parse_siconfi_rreo_07_summary(rreo07_zero, 2026, 2, 2026)
        .expect("rreo07 zero")
        .expect("some rreo07 zero");
    assert_eq!(s7_z.rp_proc_pagar_cents, Some(0));
    assert_eq!(s7_z.rp_nao_proc_pagar_cents, Some(0));
    assert!(s7_z.is_provisional);

    // 2. RGF Anexo 05 with negative cash insufficiency (LRF art. 42) and co_poder=E filter
    let rgf05_json = r#"{
        "items": [
            {"co_poder":"L","instituicao":"Câmara Municipal","cod_conta":"DisponibilidadeDeCaixaBruta","conta":"TOTAL (IV) = (I + II + III)","valor":999999.00},
            {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"DisponibilidadeDeCaixaBruta","conta":"Recursos Não Vinculados de Impostos","valor":-2000.00},
            {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"DisponibilidadeDeCaixaBruta","conta":"TOTAL (IV) = (I + II + III)","valor":76700735.34},
            {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"RestosAPagarLiquidadosENaoPagosDeExerciciosAnteriores","conta":"TOTAL (IV) = (I + II + III)","valor":3105866.87},
            {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"RestosAPagarLiquidadosENaoPagosDoExercicio","conta":"TOTAL (IV) = (I + II + III)","valor":62475115.17},
            {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"DemaisObrigacoesFinanceiras","conta":"TOTAL (IV) = (I + II + III)","valor":20663884.46},
            {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"RestosAPagarEmpenhadosENaoLiquidadosDoExercicio","conta":"TOTAL (IV) = (I + II + III)","valor":3432024.66},
            {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"DisponibilidadeDeCaixaLiquidaAposRP","conta":"TOTAL (IV) = (I + II + III)","valor":-12976155.82}
        ]
    }"#
    .as_bytes();
    let m05 = parse_siconfi_rgf_05_metrics(rgf05_json, 2026, 2, "Q", 2026)
        .expect("rgf05")
        .expect("some rgf05");
    assert_eq!(m05.caixa_bruta_cents, Some(7_670_073_534));
    assert_eq!(m05.obrigacoes_fin_cents, Some(8_967_689_116));
    assert_eq!(m05.caixa_liquida_cents, Some(-1_297_615_582));
    assert!(m05.is_provisional);
    assert_eq!(m05.reference_period, "2026-Q2");

    // Empty payload returns Ok(None) gracefully
    assert_eq!(
        parse_siconfi_rreo_07_summary(br#"{"items":[]}"#, 2024, 6, 2026).unwrap(),
        None
    );
    assert_eq!(
        parse_siconfi_rgf_05_metrics(br#"{"items":[]}"#, 2024, 3, "Q", 2026).unwrap(),
        None
    );

    let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                    ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                    ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        let c7 = persist_siconfi_rreo_07_indicators_db(
            tx,
            "br-pe-olinda",
            &s7,
            SICONFI_RREO_BASE,
            "2026-01-01T00:00:00Z",
        )?;
        let c5 = persist_siconfi_rgf_05_indicators_db(
            tx,
            "br-pe-olinda",
            &m05,
            SICONFI_RGF_BASE,
            "2026-01-01T00:00:00Z",
        )?;
        assert_eq!(c7, 2);
        assert_eq!(c5, 3);
        Ok(())
    })
    .expect("persist rreo07 rgf05");

    let proc_x10000: i64 = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-olinda' AND metric_key = 'siconfi_rreo07_rp_proc_pagar_brl'",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_i64(0)
        .unwrap();
    assert_eq!(proc_x10000, 315_934_080_100);

    let liq_row = db
        .query_opt(
            "SELECT metric_value_x10000, is_provisional, reference_period FROM territory_indicators WHERE territory_id = 'br-pe-olinda' AND metric_key = 'siconfi_rgf05_caixa_liquida_brl'",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(liq_row.get_i64(0).unwrap(), -129_761_558_200);
    assert_eq!(liq_row.get_i64(1).unwrap(), 1);
    assert_eq!(liq_row.get_string(2).unwrap(), "2026-Q2");
}

#[test]
fn indicator_with_meta_upsert_updates_unit_on_conflict() {
    let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                    ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                    ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        upsert_indicator_with_meta_db(
            tx,
            "br-pe-recife",
            "test_siconfi_unit",
            10.0,
            "old_unit",
            2024,
            "SICONFI Test",
            SICONFI_RREO_BASE,
            true,
            "2024-B1",
            "2026-01-01T00:00:00Z",
        )?;
        upsert_indicator_with_meta_db(
            tx,
            "br-pe-recife",
            "test_siconfi_unit",
            20.0,
            "BRL",
            2024,
            "SICONFI Test",
            SICONFI_RREO_BASE,
            false,
            "2024-B6",
            "2026-01-02T00:00:00Z",
        )?;
        Ok(())
    })
    .expect("upsert conflict");

    let row = db
        .query_opt(
            "SELECT metric_value_x10000, unit, is_provisional, reference_period
             FROM territory_indicators
             WHERE territory_id = 'br-pe-recife' AND metric_key = 'test_siconfi_unit'",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(row.get_i64(0).unwrap(), 200_000);
    assert_eq!(row.get_string(1).unwrap(), "BRL");
    assert_eq!(row.get_i64(2).unwrap(), 0);
    assert_eq!(row.get_string(3).unwrap(), "2024-B6");
}

#[test]
fn siconfi_maps_mog_16_17_27_without_overwrite_and_avoids_false_zero_in_rreo07() {
    // 1. MOG 15 + 16 + 17 -> infraestrutura_saneamento_habitacao e MOG 13 + 27 -> cultura_esporte_lazer
    let rreo02_payload = r#"{
        "items": [
            {"conta": "15 - Urbanismo", "coluna": "DESPESAS EMPENHADAS ATÉ O BIMESTRE", "valor": 100.0},
            {"conta": "16 - Habitação", "coluna": "DESPESAS EMPENHADAS ATÉ O BIMESTRE", "valor": 200.0},
            {"conta": "17 - Saneamento", "coluna": "DESPESAS EMPENHADAS ATÉ O BIMESTRE", "valor": 300.0},
            {"conta": "13 - Cultura", "coluna": "DESPESAS EMPENHADAS ATÉ O BIMESTRE", "valor": 50.0},
            {"conta": "27 - Desporto e Lazer", "coluna": "DESPESAS EMPENHADAS ATÉ O BIMESTRE", "valor": 75.0}
        ]
    }"#
    .as_bytes();
    let rows = parse_siconfi_rreo_02_rows(rreo02_payload, 2024, 6, 2026).expect("rreo02");
    let infra = rows
        .iter()
        .find(|r| r.policy_domain_code == "infraestrutura_saneamento_habitacao")
        .expect("MOG 15+16+17 merged");
    assert_eq!(infra.committed_cents, 60_000);
    let cultura = rows
        .iter()
        .find(|r| r.policy_domain_code == "cultura_esporte_lazer")
        .expect("MOG 13+27 merged");
    assert_eq!(cultura.committed_cents, 12_500);

    // 2. RREO-07 sem rótulo "conta" reconhecido -> None; e com Pagos presente + APagar valor null -> None (Codd), nunca 0 falso
    let missing_label_all = r#"{
        "items": [
            {"cod_conta": "RestosAPagarProcessadosENaoProcessadosLiquidadosAPagar", "conta": "", "valor": null},
            {"cod_conta": "RestosAPagarNaoProcessadosAPagar", "conta": "DESCONHECIDO", "valor": 0}
        ]
    }"#
    .as_bytes();
    assert_eq!(
        parse_siconfi_rreo_07_summary(missing_label_all, 2024, 6, 2026).expect("parse"),
        None
    );

    let missing_apagar_with_section = r#"{
        "items": [
            {"cod_conta": "RestosAPagarProcessadosENaoProcessadosPagos", "conta": "TOTAL (III) = (I + II)", "valor": 5000.0},
            {"cod_conta": "RestosAPagarProcessadosENaoProcessadosLiquidadosAPagar", "conta": "TOTAL (III) = (I + II)", "valor": null},
            {"cod_conta": "RestosAPagarNaoProcessadosPagos", "conta": "TOTAL (III) = (I + II)", "valor": 2000.0},
            {"cod_conta": "RestosAPagarNaoProcessadosAPagar", "conta": "", "valor": 0}
        ]
    }"#
    .as_bytes();
    assert_eq!(
        parse_siconfi_rreo_07_summary(missing_apagar_with_section, 2024, 6, 2026).expect("parse"),
        None
    );

    let one_valid_one_missing = r#"{
        "items": [
            {"cod_conta": "RestosAPagarProcessadosENaoProcessadosPagos", "conta": "TOTAL (III) = (I + II)", "valor": 5000.0},
            {"cod_conta": "RestosAPagarProcessadosENaoProcessadosLiquidadosAPagar", "conta": "", "valor": 0},
            {"cod_conta": "RestosAPagarNaoProcessadosAPagar", "conta": "TOTAL (III) = (I + II)", "valor": 123.45}
        ]
    }"#
    .as_bytes();
    let summary_missing =
        parse_siconfi_rreo_07_summary(one_valid_one_missing, 2024, 6, 2026)
            .expect("parse")
            .expect("partial summary");
    assert_eq!(summary_missing.rp_proc_pagar_cents, None);
    assert_eq!(summary_missing.rp_nao_proc_pagar_cents, Some(12_345));
}
