//! Unit tests for Compras.gov.br, PGFN SIDA, TCU Certidões, and TransfereGov Extra connectors.

use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::path::Path;

use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use serde_json::Value;

use crate::common::neighborhood_match::slugify;
use crate::common::{checked_cents_to_x10000, cnpj_root_8};

use super::compras_gov::infer_domain_brief;
use super::pgfn_debt::build_pgfn_col_map;
use super::*;

#[test]
fn parses_compras_gov_14133_filters_excluded_and_other_ibge() {
    let payload = r#"{
        "resultado": [
            {
                "numeroControlePNCP": "45857439000173-1-000011/2025",
                "anoCompraPncp": 2025,
                "orgaoEntidadeCnpj": "45857439000173",
                "unidadeOrgaoCodigoIbge": 2611606,
                "codigoModalidade": 6,
                "modalidadeNome": "Dispensa",
                "objetoCompra": "AQUISIÇÃO DE MERENDA ESCOLAR",
                "valorTotalEstimado": 4583.4,
                "valorTotalHomologado": 4500.0,
                "dataPublicacaoPncp": "2025-01-02T08:29:46",
                "contratacaoExcluida": false
            },
            {
                "numeroControlePNCP": "99999999000199-1-000001/2025",
                "anoCompraPncp": 2025,
                "unidadeOrgaoCodigoIbge": 2611606,
                "codigoModalidade": 6,
                "contratacaoExcluida": true
            },
            {
                "numeroControlePNCP": "11111111000111-1-000002/2025",
                "anoCompraPncp": 2025,
                "unidadeOrgaoCodigoIbge": 3550308,
                "codigoModalidade": 6,
                "contratacaoExcluida": false
            }
        ],
        "totalRegistros": 3,
        "totalPaginas": 1,
        "paginasRestantes": 0
    }"#
    .as_bytes();

    let parsed = parse_compras_gov_14133_page(payload, Some("2611606"), 2025).expect("parse");
    assert_eq!(parsed.items.len(), 1);
    assert_eq!(
        parsed.items[0].numero_controle_pncp,
        "45857439000173-1-000011/2025"
    );
    assert_eq!(parsed.items[0].codigo_modalidade, Some(6));
    assert!((parsed.items[0].valor_homologado_brl - 4500.0).abs() < 0.01);
}

#[test]
fn pgfn_streaming_enforces_pj_only_zero_pii_and_semi_join() {
    let tmp_dir = std::env::temp_dir().join(format!("capiba-pgfn-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("mkdir");
    let zip_path = tmp_dir.join("sida_test.zip");

    let csv_data = "\
CPF_CNPJ;TIPO_PESSOA;TIPO_DEVEDOR;NOME_DEVEDOR;UF_DEVEDOR;MUNICIPIO_DEVEDOR;NUMERO_INSCRICAO;SITUACAO_INSCRICAO;VALOR_CONSOLIDADO\n\
***.123.456-**;Pessoa física;Principal;JOAO PESSOA FISICA;PE;RECIFE;1111;ATIVA;99999.00\n\
12345678901;F;Principal;MARIA CPF;PE;RECIFE;2222;ATIVA;50000.00\n\
12.345.678/0001-99;Pessoa jurídica;Principal;EMPRESA TESTE LTDA;PE;RECIFE;3333;ATIVA EM COBRANCA;15000.50\n\
12.345.678/0001-99;J;Corresponsável;EMPRESA TESTE LTDA;PE;RECIFE;3333;ATIVA EM COBRANCA;15000.50\n\
98.765.432/0001-10;J;Principal;OUTRA EMPRESA SA;PE;RECIFE;4444;PARCELADA;5000.00\n";

    {
        let f = File::create(&zip_path).expect("create zip");
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("sida_pe.csv", opts).expect("start");
        zw.write_all(csv_data.as_bytes()).expect("write");
        zw.finish().expect("finish");
    }

    let known: HashSet<String> = [String::from("12345678000199")].into_iter().collect();
    let stats = stream_pgfn_zip_into_stats(&zip_path, &known).expect("stream");
    assert_eq!(stats.total_rows_scanned, 5);
    assert_eq!(stats.pf_rows_discarded, 2);
    assert_eq!(stats.pj_rows_accepted, 3);
    assert_eq!(stats.pj_total_consolidado_cents, 2_000_050);

    let ctr_hit = stats
        .by_contractor_cnpj
        .get("12345678000199")
        .expect("semi-join");
    assert_eq!(ctr_hit.principal_inscricoes_count, 1);
    assert_eq!(ctr_hit.corresponsavel_inscricoes_count, 0);
    assert_eq!(ctr_hit.principal_consolidado_cents, 1_500_050);
    assert_eq!(ctr_hit.effective_consolidado_cents(), 1_500_050);
    assert_eq!(ctr_hit.debt_role(), "principal");
    assert!(!stats.by_contractor_cnpj.contains_key("98765432000110"));

    let mun_agg = stats
        .by_uf_mun
        .get(&(String::from("PE"), String::from("recife")))
        .expect("recife agg");
    assert_eq!(mun_agg.inscricoes_count, 2);
    assert_eq!(mun_agg.total_consolidado_cents, 2_000_050);

    // Validate persistence in in-memory SQLite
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
        tx.execute(
            "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
             VALUES ('ctr-1', '12.345.678/0001-99', 'Empresa Teste LTDA', 'PNCP', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        Ok(())
    })
    .expect("seed");

    let rep = persist_pgfn_stats_db(&db, &stats, "sha_pgfn", PGFN_SIDA_ZIP_URL, &zip_path)
        .expect("persist");
    assert_eq!(rep.matched_contractors, 1);
    let meta: String = db
        .query_opt("SELECT metadata_json FROM contractors WHERE id = 'ctr-1'", &[])
        .unwrap()
        .unwrap()
        .get_string(0)
        .unwrap();
    assert!(meta.contains("pgfn_divida_ativa"));
    assert!(meta.contains("pgfn_sanctions"));
    assert!(!meta.contains("JOAO PESSOA FISICA"));
    assert!(!meta.contains("12345678901"));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn parses_tcu_certidoes_and_transferegov_extra() {
    let tcu_json = r#"{
        "certidoes": [
            {"emissor": "TCU", "tipo": "Inidôneos", "situacao": "CONSTA", "descricao": "Licitantes Inidôneos"},
            {"emissor": "CNJ", "tipo": "CNIA", "situacao": "NADA_CONSTA", "descricao": "Improbidade"},
            {"emissor": "Portal da Transparência", "tipo": "CEIS", "situacao": "SISTEMA_INDISPONIVEL", "descricao": "CEIS"}
        ]
    }"#
    .as_bytes();
    let findings = parse_tcu_certidoes_response(tcu_json).expect("tcu");
    assert_eq!(findings.len(), 3);
    assert!(findings[0].is_consta);
    assert_eq!(findings[0].issuer, "TCU");
    assert!(!findings[1].is_consta);
    assert_eq!(findings[1].issuer, "CNJ");
    assert!(!findings[2].is_consta);
    assert_eq!(findings[2].issuer, "CGU");

    let mut agg = TransfereGovExtraAgg::default();
    parse_fundoafundo_programas(
        br#"[{"id_programa":1,"ano_programa":2024},{"id_programa":2,"ano_programa":2024}]"#,
        &mut agg,
    )
    .expect("faf");
    parse_ted_beneficiarios(
        br#"[{"tx_codigo_siorg":"470","vl_valor_beneficiario":800000},{"tx_codigo_siorg":"429","vl_valor_beneficiario":1200000.5}]"#,
        &mut agg,
    )
    .expect("ted");
    assert_eq!(agg.fundoafundo_total, 2);
    assert_eq!(agg.ted_beneficiarios_count, 2);
    assert!((agg.ted_valor_total_brl - 2_000_000.5).abs() < 0.01);
}

#[test]
fn pgfn_exact_trillion_cents_no_fp64_drift_and_cnpj_root8_match() {
    let cmap = build_pgfn_col_map(
        "CPF_CNPJ;TIPO_PESSOA;TIPO_DEVEDOR;UF_DEVEDOR;MUNICIPIO_DEVEDOR;NUMERO_INSCRICAO;SITUACAO_INSCRICAO;VALOR_CONSOLIDADO",
    )
    .expect("cmap");
    let known_cnpjs: HashSet<String> = [String::from("12345678000199")].into_iter().collect();
    let known_roots: HashSet<String> = known_cnpjs.iter().filter_map(|c| cnpj_root_8(c)).collect();
    let mut stats = PgfnStreamStats::default();
    // Branch 0002-80 (same root 12345678) with value above 2^53 / 10_000 (BRL 2.839 trillion)
    process_pgfn_csv_line_with_roots(
        "12.345.678/0002-80;J;Principal;PE;RECIFE;9988;ATIVA;2839942197752,51",
        cmap,
        &known_cnpjs,
        &known_roots,
        &mut stats,
    );
    assert_eq!(stats.pj_total_consolidado_cents, 283_994_219_775_251);
    assert_eq!(
        checked_cents_to_x10000(stats.pj_total_consolidado_cents),
        Some(28_399_421_977_525_100)
    );
    assert!(!stats.by_contractor_cnpj.contains_key("12345678000199"));
    assert!(stats.by_contractor_root8.contains_key("12345678"));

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
        tx.execute(
            "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
             VALUES ('ctr-matriz', '12.345.678/0001-99', 'Empresa Matriz LTDA', 'PNCP', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        Ok(())
    })
    .expect("seed");

    let rep = persist_pgfn_stats_db(
        &db,
        &stats,
        "sha_root8",
        PGFN_SIDA_ZIP_URL,
        Path::new("/tmp/fake.zip"),
    )
    .expect("persist");
    assert_eq!(rep.matched_contractors, 1);

    let val_x10000: i64 = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br' AND metric_key = 'pgfn_pj_divida_consolidada_total_brl'",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_i64(0)
        .unwrap();
    assert_eq!(val_x10000, 28_399_421_977_525_100);

    let meta: String = db
        .query_opt(
            "SELECT metadata_json FROM contractors WHERE id = 'ctr-matriz'",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_string(0)
        .unwrap();
    assert!(meta.contains("\"cnpj_root_8\":\"12345678\""));
    assert!(meta.contains("\"match_scope\":\"cnpj_root_8\""));
    assert!(meta.contains("\"pgfn_group_root8_exposure\""));
    assert!(!meta.contains("\"pgfn_sanctions\""));
    assert!(!meta.contains("\"pgfn_divida_ativa\""));
}

#[test]
fn pgfn_vintage_parser_and_corresponsavel_only_segregation_work() {
    assert_eq!(
        parse_pgfn_vintage(
            "https://dadosabertos.pgfn.gov.br/2025_trimestre_02/Dados_abertos_Sistema_SIDA.zip",
            Path::new("/tmp/Dados_abertos_Sistema_SIDA.zip")
        ),
        (2025, String::from("2025-Q2"))
    );
    assert_eq!(
        parse_pgfn_vintage(
            "https://dadosabertos.pgfn.gov.br/Dados.zip",
            Path::new("data/raw/pgfn/2026_trimestre_03/Dados_abertos_Sistema_SIDA.zip")
        ),
        (2026, String::from("2026-Q3"))
    );

    let cmap = build_pgfn_col_map(
        "CPF_CNPJ;TIPO_PESSOA;TIPO_DEVEDOR;UF_DEVEDOR;MUNICIPIO_DEVEDOR;NUMERO_INSCRICAO;SITUACAO_INSCRICAO;VALOR_CONSOLIDADO",
    )
    .expect("cmap");
    let known_cnpjs: HashSet<String> = [String::from("55555555000155")].into_iter().collect();
    let known_roots: HashSet<String> = known_cnpjs.iter().filter_map(|c| cnpj_root_8(c)).collect();
    let mut stats = PgfnStreamStats::default();
    // Duplicate corresponsável row must not double-count
    process_pgfn_csv_line_with_roots(
        "55.555.555/0001-55;J;Corresponsável;PE;RECIFE;7777;ATIVA;9000.00",
        cmap,
        &known_cnpjs,
        &known_roots,
        &mut stats,
    );
    process_pgfn_csv_line_with_roots(
        "55.555.555/0001-55;J;Corresponsável;PE;RECIFE;7777;ATIVA;9000.00",
        cmap,
        &known_cnpjs,
        &known_roots,
        &mut stats,
    );
    let hit = stats
        .by_contractor_cnpj
        .get("55555555000155")
        .expect("corresp");
    assert_eq!(hit.principal_inscricoes_count, 0);
    assert_eq!(hit.corresponsavel_inscricoes_count, 1);
    assert_eq!(hit.corresponsavel_consolidado_cents, 900_000);
    assert_eq!(hit.debt_role(), "corresponsavel_only");
}

#[test]
fn pgfn_parses_data_inscricao_iso_and_clears_stale_sanctions_on_root8_only() {
    let cmap = build_pgfn_col_map(
        "CPF_CNPJ;TIPO_PESSOA;TIPO_DEVEDOR;UF_DEVEDOR;MUNICIPIO_DEVEDOR;NUMERO_INSCRICAO;SITUACAO_INSCRICAO;DATA_INSCRICAO;VALOR_CONSOLIDADO",
    )
    .expect("cmap");
    let known_cnpjs: HashSet<String> = [
        String::from("12345678000199"),
        String::from("98765432000110"),
    ]
    .into_iter()
    .collect();
    let known_roots: HashSet<String> = known_cnpjs.iter().filter_map(|c| cnpj_root_8(c)).collect();
    let mut stats = PgfnStreamStats::default();
    // Exact match with BR DATA_INSCRICAO
    process_pgfn_csv_line_with_roots(
        "12.345.678/0001-99;J;Principal;PE;RECIFE;1001;ATIVA;15/03/2023;1000.00",
        cmap,
        &known_cnpjs,
        &known_roots,
        &mut stats,
    );
    // Root-8 only match (branch 0002-00)
    process_pgfn_csv_line_with_roots(
        "98.765.432/0002-00;J;Principal;PE;RECIFE;2002;ATIVA;20/05/2024;2500.00",
        cmap,
        &known_cnpjs,
        &known_roots,
        &mut stats,
    );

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
        tx.execute(
            "INSERT INTO contractors (id, cnpj, legal_name, source_name, metadata_json, created_at)
             VALUES ('ctr-exact', '12345678000199', 'Exata Ltda', 'PNCP', '{}', '2026-01-01T00:00:00Z'),
                    ('ctr-root8', '98765432000110', 'Matriz Limpa SA', 'PNCP', '{\"pgfn_sanctions\":[{\"code\":\"STALE\"}],\"pgfn_divida_ativa\":{\"inscricoes_count\":1}}', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        Ok(())
    })
    .expect("seed");

    persist_pgfn_stats_db(
        &db,
        &stats,
        "sha_dates",
        PGFN_SIDA_ZIP_URL,
        Path::new("/tmp/2026_trimestre_03_sida.zip"),
    )
    .expect("persist");

    let exact_meta: Value = serde_json::from_str(
        &db.query_opt(
            "SELECT metadata_json FROM contractors WHERE id = 'ctr-exact'",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_string(0)
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        exact_meta["pgfn_sanctions"][0]["start_date"].as_str(),
        Some("2023-03-15")
    );
    assert_eq!(
        exact_meta["pgfn_sanctions"][0]["data_inscricao"].as_str(),
        Some("2023-03-15")
    );

    let root8_meta: Value = serde_json::from_str(
        &db.query_opt(
            "SELECT metadata_json FROM contractors WHERE id = 'ctr-root8'",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_string(0)
        .unwrap(),
    )
    .unwrap();
    assert!(root8_meta.get("pgfn_sanctions").is_none());
    assert!(root8_meta.get("pgfn_divida_ativa").is_none());
    assert_eq!(
        root8_meta["pgfn_group_root8_exposure"]["data_inscricao"].as_str(),
        Some("2024-05-20")
    );
    assert_eq!(
        root8_meta["pgfn_group_root8_exposure"]["match_scope"].as_str(),
        Some("cnpj_root_8")
    );
}

#[test]
fn compras_gov_persists_only_homologated_and_unifies_canonical_pncp_id() {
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
        tx.execute(
            "INSERT INTO policy_domains (code, popular_label, loa_function_code)
             VALUES ('educacao', 'Educacao', '12') ON CONFLICT DO NOTHING",
            &[],
        )?;
        tx.execute(
            "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, active, created_at)
             VALUES ('pref-recife', 'Prefeitura', 'executive', 'executive_head', 'municipal', 1, '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO authority_territories (authority_unit_id, territory_id)
             VALUES ('pref-recife', 'br-pe-recife')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
             VALUES ('pncp-forn-12345678000199', '12345678000199', 'Fornecedor A Ltda', 'PNCP (API Oficial)', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        // Existing PNCP contract with the same numero_controle_pncp
        let existing_pncp_id = format!("pncp-ct-{}", slugify("45857439000173-1-000011/2025"));
        tx.execute(
            "INSERT INTO public_contracts (
                id, contract_number, contractor_id, authority_unit_id, territory_id,
                policy_domain_code, object_summary, initial_value_cents,
                amendments_value_cents, paid_value_cents, start_date, status, source_name, metadata_json, updated_at
             ) VALUES (
                ?1, 'CT-11/2025', 'pncp-forn-12345678000199',
                'pref-recife', 'br-pe-recife', 'educacao', 'Merenda', 450000, 50000, 0,
                '2025-01-05', 'active', 'PNCP — Portal Nacional de Contratações Públicas (Oficial)',
                '{\"valor_global_cents\":500000}', '2026-01-01T00:00:00Z'
             )",
            &[SqlParam::from(&existing_pncp_id)],
        )?;
        Ok(())
    })
    .expect("seed");

    let payload = br#"{
        "resultado": [
            {
                "numeroControlePNCP": "45857439000173-1-000011/2025",
                "anoCompraPncp": 2025,
                "orgaoEntidadeCnpj": "45857439000173",
                "unidadeOrgaoCodigoIbge": 2611606,
                "codigoModalidade": 6,
                "modalidadeNome": "Dispensa",
                "objetoCompra": "AQUISICAO DE MERENDA ESCOLAR",
                "valorTotalEstimado": 4800.00,
                "valorTotalHomologado": 4500.00,
                "dataPublicacaoPncp": "2025-01-02T08:29:46",
                "niFornecedor": "12345678000199",
                "nomeRazaoSocialFornecedor": "Fornecedor A Ltda",
                "contratacaoExcluida": false
            },
            {
                "numeroControlePNCP": "45857439000173-1-000022/2025",
                "anoCompraPncp": 2025,
                "orgaoEntidadeCnpj": "45857439000173",
                "unidadeOrgaoCodigoIbge": 2611606,
                "codigoModalidade": 6,
                "modalidadeNome": "Pregao",
                "objetoCompra": "EDITAL APENAS ESTIMADO",
                "valorTotalEstimado": 99000.00,
                "valorTotalHomologado": 0.0,
                "dataPublicacaoPncp": "2025-02-01T08:00:00",
                "niFornecedor": "12345678000199",
                "nomeRazaoSocialFornecedor": "Fornecedor A Ltda",
                "contratacaoExcluida": false
            },
            {
                "numeroControlePNCP": "45857439000173-1-000033/2025",
                "anoCompraPncp": 2025,
                "orgaoEntidadeCnpj": "45857439000173",
                "unidadeOrgaoCodigoIbge": 2611606,
                "codigoModalidade": 6,
                "modalidadeNome": "Dispensa",
                "objetoCompra": "SERVICO HOMOLOGADO NOVO",
                "valorTotalEstimado": 15000.00,
                "valorTotalHomologado": 12345.67,
                "dataPublicacaoPncp": "2025-03-10T10:00:00",
                "niFornecedor": "12345678000199",
                "nomeRazaoSocialFornecedor": "Fornecedor A Ltda",
                "contratacaoExcluida": false
            }
        ]
    }"#;
    let parsed = parse_compras_gov_14133_page(payload, Some("2611606"), 2025).expect("parse");
    assert_eq!(parsed.items.len(), 3);

    let upserted = db
        .in_transaction(|tx| {
            persist_compras_gov_contracts_db(
                tx,
                "br-pe-recife",
                &parsed.items,
                "Compras.gov.br — Dados Abertos PNCP Lei 14.133/2021",
                COMPRAS_GOV_PNCP_14133_URL,
                "2026-12-06T00:00:00Z",
            )
        })
        .expect("persist");
    // Only 2 items have valor_homologado > 0; estimate-only notice is skipped in public_contracts.
    assert_eq!(upserted, 2);

    let total_rows: i64 = db
        .query_opt("SELECT COUNT(*) FROM public_contracts", &[])
        .unwrap()
        .unwrap()
        .get_i64(0)
        .unwrap();
    assert_eq!(
        total_rows, 2,
        "must not duplicate existing pncp-ct-* or persist estimate-only"
    );

    let new_ct_id = format!("pncp-ct-{}", slugify("45857439000173-1-000033/2025"));
    let new_row = db
        .query_opt(
            "SELECT id, initial_value_cents, status, metadata_json
             FROM public_contracts
             WHERE id = ?1",
            &[SqlParam::from(&new_ct_id)],
        )
        .unwrap()
        .expect("new canonical contract");
    assert_eq!(new_row.get_i64(1).unwrap(), 1_234_567);
    assert_eq!(new_row.get_string(2).unwrap(), "active");
    let meta: Value = serde_json::from_str(&new_row.get_string(3).unwrap()).unwrap();
    assert_eq!(meta["contract_stage"].as_str(), Some("signed_contract"));
    assert!((meta["valor_estimado_brl"].as_f64().unwrap() - 15000.0).abs() < 0.01);

    let existing_pncp_id = format!("pncp-ct-{}", slugify("45857439000173-1-000011/2025"));
    let pncp_row_meta: Value = serde_json::from_str(
        &db.query_opt(
            "SELECT metadata_json FROM public_contracts WHERE id = ?1",
            &[SqlParam::from(&existing_pncp_id)],
        )
        .unwrap()
        .unwrap()
        .get_string(0)
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        pncp_row_meta["valor_global_cents"].as_i64(),
        Some(500_000)
    );
    assert_eq!(
        pncp_row_meta["contract_stage"].as_str(),
        Some("signed_contract")
    );
}

#[test]
fn pncp_14133_dispensa_classifier_rejects_pregao_6_and_uses_pncp_8_fallback() {
    let mk = |codigo: Option<i64>, nome: &str| ComprasGovItem {
        numero_controle_pncp: String::from("1-1-1/2025"),
        unidade_ibge: Some(String::from("2611606")),
        codigo_modalidade: codigo,
        modalidade_nome: String::from(nome),
        objeto_compra: String::from("Objeto"),
        valor_estimado_brl: 100.0,
        valor_estimado_cents: Some(10_000),
        valor_homologado_brl: 100.0,
        valor_homologado_cents: None,
        valor_homologado_cents_i128: None,
        data_publicacao: String::from("2025-01-10"),
        year: 2025,
        orgao_cnpj: String::from("10565000000192"),
        supplier_cnpj: None,
        supplier_name: None,
    };
    assert!(!is_compras_gov_dispensa(&mk(
        Some(6),
        "Pregão - Eletrônico"
    )));
    assert!(!is_compras_gov_dispensa(&mk(Some(6), "")));
    assert!(is_compras_gov_dispensa(&mk(Some(8), "")));
    assert!(is_compras_gov_dispensa(&mk(
        Some(8),
        "Dispensa de Licitação"
    )));
    assert!(is_compras_gov_dispensa(&mk(None, "Dispensa")));
    assert!(!is_compras_gov_dispensa(&mk(Some(9), "Inexigibilidade")));
}

#[test]
fn compras_gov_handles_i64_overflow_and_word_boundary_domains() {
    let huge_payload = br#"{
        "resultado": [{
            "numeroControlePNCP": "12345678000199-1-000001/2025",
            "anoCompraPncp": 2025,
            "orgaoEntidadeCnpj": "12345678000199",
            "unidadeOrgaoCodigoIbge": 2611606,
            "codigoModalidade": 8,
            "modalidadeNome": "Dispensa",
            "objetoCompra": "Terceirizacao de mao de obra administrativa",
            "valorTotalEstimado": 1000.00,
            "valorTotalHomologado": "99999999999999999999.00",
            "dataPublicacaoPncp": "2025-01-10T08:00:00",
            "contratacaoExcluida": false
        }]
    }"#;
    let parsed =
        parse_compras_gov_14133_page(huge_payload, Some("2611606"), 2025).expect("parse");
    assert_eq!(parsed.items.len(), 1);
    assert_eq!(parsed.items[0].valor_homologado_cents, None);
    assert_eq!(
        infer_domain_brief(&parsed.items[0].objeto_compra),
        "orcamento_integridade_administracao"
    );
    assert_eq!(
        infer_domain_brief("Atendimento as suas necessidades administrativas"),
        "orcamento_integridade_administracao"
    );
    assert_eq!(
        infer_domain_brief("Manobra operacional de transporte coletivo"),
        "mobilidade_transporte"
    );
}

#[test]
fn compras_gov_fallback_dedup_key_and_inexigibilidade_values_in_i128() {
    let payload = br#"{
        "resultado": [
            {
                "numeroControlePNCP": "",
                "anoCompraPncp": 2025,
                "sequencialCompraPncp": 42,
                "orgaoEntidadeCnpj": "10565000000192",
                "unidadeOrgaoCodigoIbge": 2611606,
                "codigoModalidade": 9,
                "modalidadeNome": "Inexigibilidade",
                "objetoCompra": "Contratacao artistica",
                "valorTotalEstimado": 250000.50,
                "valorTotalHomologado": 240000.25,
                "contratacaoExcluida": false
            },
            {
                "numeroControlePNCP": "10565000000192-1-000043/2025",
                "anoCompraPncp": 2025,
                "orgaoEntidadeCnpj": "10565000000192",
                "unidadeOrgaoCodigoIbge": 2611606,
                "codigoModalidade": 8,
                "modalidadeNome": "Dispensa",
                "objetoCompra": "Aquisicao emergencial",
                "valorTotalEstimado": 100000.00,
                "valorTotalHomologado": 0.0,
                "contratacaoExcluida": false
            }
        ]
    }"#;
    let parsed = parse_compras_gov_14133_page(payload, Some("2611606"), 2025).expect("parse");
    assert_eq!(parsed.items.len(), 2);
    assert_eq!(
        parsed.items[0].numero_controle_pncp,
        "fallback:10565000000192/2025/42"
    );
    assert!(is_compras_gov_inexigibilidade(&parsed.items[0]));
    assert_eq!(
        compras_gov_effective_value_cents(&parsed.items[0]),
        24_000_025
    );
    assert!(is_compras_gov_dispensa(&parsed.items[1]));
    assert_eq!(
        compras_gov_effective_value_cents(&parsed.items[1]),
        10_000_000
    );
}

#[test]
fn indicator_upsert_updates_unit_on_conflict() {
    let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            super::INDICATOR_UPSERT_SQL,
            &[
                SqlParam::from("br"),
                SqlParam::from("pgfn_pj_inscricoes_total"),
                SqlParam::Int(10_000),
                SqlParam::from("registros"),
                SqlParam::Int(2026),
                SqlParam::from("PGFN Test"),
                SqlParam::from("https://dadosabertos.pgfn.gov.br/"),
                SqlParam::Int(0),
                SqlParam::from("2026-Q3"),
                SqlParam::from("2026-01-01T00:00:00Z"),
            ],
        )?;
        tx.execute(
            super::INDICATOR_UPSERT_SQL,
            &[
                SqlParam::from("br"),
                SqlParam::from("pgfn_pj_inscricoes_total"),
                SqlParam::Int(20_000),
                SqlParam::from("inscricoes"),
                SqlParam::Int(2026),
                SqlParam::from("PGFN Test"),
                SqlParam::from("https://dadosabertos.pgfn.gov.br/"),
                SqlParam::Int(0),
                SqlParam::from("2026-Q3"),
                SqlParam::from("2026-01-02T00:00:00Z"),
            ],
        )?;
        Ok(())
    })
    .expect("upsert");

    let row = db
        .query_opt(
            "SELECT metric_value_x10000, unit FROM territory_indicators WHERE territory_id = 'br' AND metric_key = 'pgfn_pj_inscricoes_total'",
            &[],
        )
        .unwrap()
        .expect("indicator row");
    assert_eq!(row.get_i64(0).unwrap(), 20_000);
    assert_eq!(row.get_string(1).unwrap(), "inscricoes");
}
