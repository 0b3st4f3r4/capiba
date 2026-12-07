//! Unit tests for the state and municipal audit courts capture-recapture connectors.

use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::path::Path;

use capiba_store::sql_db::{CivicSqlDb, SqlParam};

use crate::common::hash::sha256_hex;

use super::*;

#[test]
fn parses_tce_pe_latin1_contracts_and_tce_sp_despesas() {
    let pe_mun_json = r#"{"resposta":{"conteudo":[
        {"CODIGOIBGE":"2611606","UNIDADEFEDERATIVA":"PE","MUNICIPIO":"Recife"},
        {"CODIGOIBGE":"2609600","UNIDADEFEDERATIVA":"PE","MUNICIPIO":"Olinda"}
    ]}}"#
    .as_bytes();
    let pe_muns = parse_tce_pe_municipios(pe_mun_json);
    assert_eq!(pe_muns.get("2611606").map(String::as_str), Some("Recife"));

    let mut pe_contracts = Vec::new();
    pe_contracts.extend_from_slice(br#"{"resposta":{"conteudo":[{"AnoContrato":"2024","Municipio":"Recife","Objeto":"SERVI"#);
    pe_contracts.push(0xC7);
    pe_contracts.extend_from_slice(br#"OS","Valor":"15000.50"},{"AnoContrato":"2024","Municipio":"Recife","Valor":"5000.00"},{"AnoContrato":"2023","Municipio":"Recife","Valor":"99999.00"}]}}"#);
    let (by_mun, raw_len, truncated) = parse_tce_pe_contracts_by_mun(&pe_contracts, 2024);
    assert_eq!(raw_len, 3);
    assert!(!truncated);
    let rec = by_mun.get("recife").expect("recife");
    assert_eq!(rec.count, 2);
    assert!((rec.total_brl - 20_000.50).abs() < 0.01);

    let sp_muns = parse_tce_sp_municipios(
        br#"[{"municipio":"campinas","municipio_extenso":"Campinas"}]"#,
    );
    assert_eq!(sp_muns.get("campinas").map(String::as_str), Some("campinas"));

    let sp_desp = r#"[
        {"evento":"Empenhado","vl_despesa":"10000,50"},
        {"evento":"Reforço","vl_despesa":"1000,00"},
        {"evento":"Anulação","vl_despesa":"500,50"},
        {"evento":"Valor Liquidado","vl_despesa":"9000,00"},
        {"evento":"Valor Pago","vl_despesa":"9000,00"}
    ]"#
    .as_bytes();
    let (sp_cnt, sp_cents) = parse_tce_sp_despesas(sp_desp).expect("parse tce sp");
    assert_eq!(sp_cnt, 1);
    assert_eq!(sp_cents, 1_050_000);

    assert!(parse_tce_sp_despesas(b"{not-json").is_err());
    let sp_variantes = r#"[
        {"evento":"Empenhado","vl_despesa":"100,00"},
        {"evento":"Reforço de Empenho","vl_despesa":"50,25"},
        {"evento":"Anulação de Empenho","vl_despesa":"200,50"}
    ]"#
    .as_bytes();
    let (cnt_v, cents_v) = parse_tce_sp_despesas(sp_variantes).expect("parse variantes");
    assert_eq!(cnt_v, 1);
    assert_eq!(cents_v, -5_025);

    let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, created_at)
             VALUES ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00Z'),
                    ('br-sp', 'br', 'state', 'São Paulo', '2026-01-01T00:00:00Z'),
                    ('br-sp-recife', 'br-sp', 'municipality', 'Teste', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            INDICATOR_UPSERT_SQL,
            &[
                SqlParam::from("br-sp-recife"),
                SqlParam::from("tce_sp_despesas_qtd"),
                SqlParam::Int(10_000),
                SqlParam::from("empenhos"),
                SqlParam::Int(2025),
                SqlParam::from("TCE-SP"),
                SqlParam::from("https://tce"),
                SqlParam::Int(0),
                SqlParam::from("2025"),
                SqlParam::from("2026-01-01T00:00:00Z"),
            ],
        )?;
        tx.execute(
            INDICATOR_UPSERT_SQL,
            &[
                SqlParam::from("br-sp-recife"),
                SqlParam::from("tce_sp_despesas_qtd"),
                SqlParam::Int(20_000),
                SqlParam::from("qtd_empenhos"),
                SqlParam::Int(2025),
                SqlParam::from("TCE-SP"),
                SqlParam::from("https://tce"),
                SqlParam::Int(1),
                SqlParam::from("2025"),
                SqlParam::from("2026-01-02T00:00:00Z"),
            ],
        )?;
        Ok(())
    })
    .expect("upsert");
    let row = db
        .query_opt(
            "SELECT is_provisional, unit FROM territory_indicators WHERE territory_id = 'br-sp-recife' AND metric_key = 'tce_sp_despesas_qtd'",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(row.get_i64(0).unwrap(), 1);
    assert_eq!(row.get_string(1).unwrap(), "qtd_empenhos");
}

#[test]
fn parses_tce_rs_streaming_tce_ce_and_tcm_ba_zero_pii() {
    let tmp_dir = std::env::temp_dir().join(format!("capiba-tce-rs-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("mkdir");
    let zip_path = tmp_dir.join("2024.csv.zip");
    let csv_content = "\
CD_ORGAO,NM_ORGAO,NR_LICITACAO,ANO_LICITACAO,CD_TIPO_MODALIDADE,NR_CONTRATO,ANO_CONTRATO,TP_INSTRUMENTO,NR_PROCESSO,ANO_PROCESSO,TP_DOCUMENTO,NR_DOCUMENTO,DT_INICIO_VIGENCIA,DT_FINAL_VIGENCIA,VL_CONTRATO\n\
54001,PM DE PORTO ALEGRE,1,2024,PRD,1,2024,C,01,2024,J,07203215000159,2024-03-01,2024-12-31,12500.50\n\
54002,CM DE PARAI,2,2024,PRI,2,2024,C,02,2024,F,12345678901,2024-04-01,2024-12-31,3500.00\n";
    {
        let f = File::create(&zip_path).expect("zip");
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("contrato.csv", zip::write::SimpleFileOptions::default())
            .expect("start");
        zw.write_all(csv_content.as_bytes()).expect("write");
        zw.finish().expect("finish");
    }
    let mut rs_map = HashMap::new();
    rs_map.insert(String::from("porto alegre"), String::from("br-rs-porto-alegre"));
    rs_map.insert(String::from("parai"), String::from("br-rs-parai"));
    let (rs_agg, rs_read) = stream_tce_rs_contrato_zip(&zip_path, &rs_map, 2024).expect("rs");
    assert_eq!(rs_read, 2);
    assert_eq!(
        rs_agg
            .get(&(String::from("br-rs-porto-alegre"), 2024))
            .map(|a| (a.count, a.total_cents, a.valid_iso_dates)),
        Some((1, 1_250_050, 1))
    );
    assert_eq!(
        rs_agg
            .get(&(String::from("br-rs-parai"), 2024))
            .map(|a| (a.count, a.total_cents)),
        Some((1, 350_000))
    );
    assert_eq!(
        parse_tce_rs_contract_dates(Some("01/03/2024"), Some("2024-12-31T00:00:00Z")),
        (Some(String::from("2024-03-01")), Some(String::from("2024-12-31")))
    );

    let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                    ('br-rs', 'br', 'state', 'Rio Grande do Sul', '43', '2026-01-01T00:00:00Z'),
                    ('br-rs-parai', 'br-rs', 'municipality', 'Paraí', '4314001', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        Ok(())
    })
    .expect("seed");
    let mut multi_aggs = TceRsMunYearAggMap::new();
    multi_aggs.insert(
        (String::from("br-rs-parai"), 2024),
        TceRsMunAggregate { count: 2, total_cents: 100_050, valid_iso_dates: 2 },
    );
    multi_aggs.insert(
        (String::from("br-rs-parai"), 2026),
        TceRsMunAggregate { count: 3, total_cents: 250_025, valid_iso_dates: 3 },
    );
    persist_tce_rs_aggregates_db(
        &db,
        &multi_aggs,
        &sha256_hex(b"rs-multi"),
        2,
        2026,
        TCE_RS_CONTRATO_YEAR_BASE,
    )
    .expect("persist rs");
    let prov = db
        .query_rows(
            "SELECT reference_year, reference_period, records_count, detail FROM territory_data_provenance WHERE territory_id = 'br-rs-parai' AND source_code = 'tce_rs_contratos'",
            &[],
        )
        .expect("prov");
    assert_eq!(prov[0].get_i64(0).unwrap(), 2026);
    assert_eq!(prov[0].get_string(1).unwrap(), "2024..2026");
    assert_eq!(prov[0].get_i64(2).unwrap(), 5);
    let notes = prov[0].get_string(3).unwrap();
    assert!(notes.contains("2024=2 (R$ 1000.50)"));
    assert!(notes.contains("2026=3 (R$ 2500.25)"));

    let _ = std::fs::remove_dir_all(&tmp_dir);

    let ce_muns = parse_tce_ce_municipios(
        br#"{"rsp":{"_content":[{"codigo_municipio":"002","nome_municipio":"ABAIARA","geoibgeId":"2300101"}]}}"#,
    );
    assert_eq!(ce_muns.get("2300101").map(String::as_str), Some("002"));
    let (ce_cnt, ce_brl, _) = parse_tce_ce_licitacoes(
        br#"{"rsp":{"_content":[{"numero_licitacao":"DL-1","cpf_gestor":"00011122233","valor_orcado_estimado":"26000.50"}]}}"#,
    )
    .expect("ce lic");
    assert_eq!(ce_cnt, 1);
    assert!((ce_brl - 26_000.50).abs() < 0.01);

    let ba_ents = parse_tcm_ba_entity_map(
        br#"[{"nm_mun":"SALVADOR","cd_sappe":"334"}]"#,
        Some(r#"[{"idUnidadeJurisdicionada":1,"nm_Unidade":"Prefeitura Municipal de ABAÍRA"}]"#.as_bytes()),
    );
    assert_eq!(ba_ents.get("salvador").map(String::as_str), Some("334"));
    assert_eq!(ba_ents.get("abaira").map(String::as_str), Some("1"));
    let (ba_lic_cnt, ba_lic_val) =
        parse_tcm_ba_licitacoes(br#"[{"cdUnidade":334,"vlProcessoAquisicao":1002229.78}]"#)
            .expect("ba lic");
    assert_eq!(ba_lic_cnt, 1);
    assert!((ba_lic_val - 1_002_229.78).abs() < 0.01);
    let (ba_emp_cnt, ba_emp_val) = parse_tcm_ba_despesas(
        br#"[{"empenho":"1020001","credor":"PESSOA FISICA","valor":10494.0}]"#,
    )
    .expect("ba emp");
    assert_eq!(ba_emp_cnt, 1);
    assert!((ba_emp_val - 10_494.0).abs() < 0.01);
}

#[test]
fn tce_rs_resolves_autarquias_fundos_rpps_and_tce_ce_truncates_partial_pages() {
    let mut rs_map = HashMap::new();
    rs_map.insert(String::from("porto alegre"), String::from("br-rs-porto-alegre"));
    rs_map.insert(String::from("caxias do sul"), String::from("br-rs-caxias-do-sul"));
    rs_map.insert(String::from("novo hamburgo"), String::from("br-rs-novo-hamburgo"));
    rs_map.insert(String::from("sapucaia do sul"), String::from("br-rs-sapucaia-do-sul"));
    let mut sorted: Vec<String> = rs_map.keys().cloned().collect();
    sorted.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    assert_eq!(
        resolve_rs_municipality_tid(
            "DMAE - DEP. MUNICIPAL DE ÁGUA E ESGOTOS - PORTO ALEGRE",
            &rs_map,
            &sorted,
        ),
        RsOrgaoResolution::Municipality("br-rs-porto-alegre")
    );
    assert_eq!(
        resolve_rs_municipality_tid(
            "SAMAE - SERVIÇO AUTÔN. MUN. DE ÁGUA E ESGOTO - CX.SUL",
            &rs_map,
            &sorted,
        ),
        RsOrgaoResolution::Municipality("br-rs-caxias-do-sul")
    );
    assert_eq!(
        resolve_rs_municipality_tid(
            "IPASEM - INST. DE PREV. E ASSIST. DOS SERV. MUNIC. DE N. HAMBURGO",
            &rs_map,
            &sorted,
        ),
        RsOrgaoResolution::Municipality("br-rs-novo-hamburgo")
    );
    assert_eq!(
        resolve_rs_municipality_tid(
            "FSSS - FUNDAÇÃO DE SAUDE SAPUCAIA DO SUL",
            &rs_map,
            &sorted,
        ),
        RsOrgaoResolution::Municipality("br-rs-sapucaia-do-sul")
    );
    assert_eq!(
        resolve_rs_municipality_tid("SES - SECRETARIA DA SAÚDE DO RS", &rs_map, &sorted),
        RsOrgaoResolution::StateOrConsortium
    );
    assert_eq!(
        resolve_rs_municipality_tid("CI-CS - CONS. INTERM. - CI - CENTRO SUL", &rs_map, &sorted),
        RsOrgaoResolution::StateOrConsortium
    );
    assert!(!should_mark_tce_ce_page_truncated(0));
    assert!(should_mark_tce_ce_page_truncated(1));
}

#[test]
fn tce_pe_and_tcm_ba_block_measured_zero_when_truncated_and_keep_empty_ano_contrato() {
    let pe_payload = br#"{"resposta":{"conteudo":[{"Municipio":"SAO CAITANO","Valor":"1500,50"}]}}"#;
    let (by_mun, raw_len, trunc) = parse_tce_pe_contracts_by_mun(pe_payload, 2025);
    assert_eq!(raw_len, 1);
    assert!(!trunc);
    assert_eq!(by_mun.get("sao caitano").map(|a| a.count), Some(1));

    let trunc_zero = MunAggregate {
        count: 0,
        total_brl: 0.0,
        truncated: true,
    };
    assert_eq!(tce_pe_provenance_status(&trunc_zero), "source_unavailable");
    assert_eq!(
        tce_pe_provenance_status(&MunAggregate::default()),
        "measured_zero"
    );

    assert_eq!(tcm_ba_slice_status(0, 15), ("source_unavailable", true));
    assert_eq!(tcm_ba_slice_status(4, 3), ("ingested", true));
    assert_eq!(tcm_ba_slice_status(0, 0), ("measured_zero", false));
}
