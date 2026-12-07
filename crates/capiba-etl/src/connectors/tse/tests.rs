//! Unit tests for the multi-cycle TSE connector.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use capiba_store::capital_repo::evaluate_qsa_risk_alerts;
use capiba_store::db::open_connection;
use capiba_store::sql_db::CivicSqlDb;
use zip::write::SimpleFileOptions;

use crate::common::csv::{
    decode_cp1252_line as decode_tse_line, digits_only,
    parse_csv_line_semicolon as parse_tse_csv_line,
};
use crate::common::hash::sha256_file as sha256_file_streaming;
use crate::connectors::inep::import_inep_schools_csv;

use super::accounts::repair_tse_polluted_contract_updated_at_tx;
use super::candidates_votes::is_elected_status;
use super::*;

fn write_test_zip(zip_path: &Path, entries: &[(&str, &[u8])]) {
    let f = File::create(zip_path).expect("create zip");
    let mut zw = zip::ZipWriter::new(f);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for &(name, data) in entries {
        zw.start_file(name, opts).expect("start zip entry");
        zw.write_all(data).expect("write zip entry");
    }
    zw.finish().expect("finish zip");
}

/// Converts a Unicode string to Windows-1252 / Latin-1 bytes (to test real TSE CSVs).
fn encode_latin1_test(s: &str) -> Vec<u8> {
    s.chars()
        .map(|c| match c {
            '\u{2013}' => 0x96, // CP1252 en-dash
            c if (c as u32) <= 0xFF => c as u8,
            _ => b'?',
        })
        .collect()
}

#[test]
fn temporal_classification_covers_2022_2024_2026_and_senator_8yr_term() {
    let dec_2026 = "2026-12-03";

    // 2022 cycle in December 2026
    let gov22 = classify_mandate_cycle(2022, "GOVERNADOR", dec_2026);
    assert_eq!(gov22.term_start, "2023-01-01");
    assert_eq!(gov22.term_end, "2026-12-31");
    assert_eq!(gov22.term_status, "in_office");
    assert_eq!(gov22.status, "active");

    let dep22 = classify_mandate_cycle(2022, "DEPUTADO FEDERAL", dec_2026);
    assert_eq!(dep22.term_start, "2023-02-01");
    assert_eq!(dep22.term_end, "2027-01-31");
    assert_eq!(dep22.term_status, "in_office");
    assert_eq!(dep22.status, "active");

    // Senator elected in 2022 serves an 8-year term until 2031-01-31
    let sen22 = classify_mandate_cycle(2022, "SENADOR", dec_2026);
    assert_eq!(sen22.term_start, "2023-02-01");
    assert_eq!(sen22.term_end, "2031-01-31");
    assert_eq!(sen22.term_status, "in_office");
    assert_eq!(sen22.status, "active");

    // On 2027-02-15: 2022 Governor & Deputy ended, while 2022 Senator remains in_office
    let feb_2027 = "2027-02-15";
    assert_eq!(
        classify_mandate_cycle(2022, "GOVERNADOR", feb_2027).term_status,
        "ended"
    );
    assert_eq!(
        classify_mandate_cycle(2022, "GOVERNADOR", feb_2027).status,
        "ended"
    );
    assert_eq!(
        classify_mandate_cycle(2022, "DEPUTADO FEDERAL", feb_2027).term_status,
        "ended"
    );
    assert_eq!(
        classify_mandate_cycle(2022, "SENADOR", feb_2027).term_status,
        "in_office"
    );
    assert_eq!(
        classify_mandate_cycle(2022, "SENADOR", feb_2027).status,
        "active"
    );

    // 2024 cycle: Mayors, Vice-Mayors, and City Councilors 2025-2028
    let pref24 = classify_mandate_cycle(2024, "PREFEITO", dec_2026);
    assert_eq!(pref24.term_start, "2025-01-01");
    assert_eq!(pref24.term_end, "2028-12-31");
    assert_eq!(pref24.term_status, "in_office");
    assert_eq!(pref24.status, "active");

    // 2026 cycle in December 2026: transition to 2027 inauguration (status = 'suspended' before taking office)
    let pres26 = classify_mandate_cycle(2026, "PRESIDENTE", dec_2026);
    assert_eq!(pres26.term_start, "2027-01-01");
    assert_eq!(pres26.term_end, "2030-12-31");
    assert_eq!(pres26.term_status, "elected_transition_2027");
    assert_eq!(pres26.status, "suspended");

    let sen26 = classify_mandate_cycle(2026, "SENADOR", dec_2026);
    assert_eq!(sen26.term_start, "2027-02-01");
    assert_eq!(sen26.term_end, "2035-01-31");
    assert_eq!(sen26.term_status, "elected_transition_2027");
    assert_eq!(sen26.status, "suspended");

    // After inauguration on 2027-02-15, 2026 cycle becomes in_office and active
    let pres26_office = classify_mandate_cycle(2026, "PRESIDENTE", feb_2027);
    assert_eq!(pres26_office.term_status, "in_office");
    assert_eq!(pres26_office.status, "active");
    let sen26_office = classify_mandate_cycle(2026, "SENADOR", feb_2027);
    assert_eq!(sen26_office.term_status, "in_office");
    assert_eq!(sen26_office.status, "active");
}

#[test]
fn latin1_windows1252_decoding_and_csv_parsing() {
    let latin1 = encode_latin1_test(
        "\"2024\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170001\";\"JOÃO AÇÃO – CENTRO\";\"PSB\";\"ELEITO POR MÉDIA\"\r\n",
    );
    let decoded = decode_tse_line(&latin1);
    let cols = parse_tse_csv_line(&decoded);
    assert_eq!(cols.len(), 8);
    assert_eq!(cols[5], "JOÃO AÇÃO – CENTRO");
    assert!(is_elected_status(&cols[7]));
    assert!(!is_elected_status("NÃO ELEITO"));
    assert!(!is_elected_status("SUPLENTE"));
}

#[tokio::test]
async fn sync_tse_cycles_from_cached_zips_ingests_2022_2024_2026_and_votes() {
    let tmp = std::env::temp_dir().join(format!("capiba-tse-cycles-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let cache_dir = tmp.join("raw/tse");
    fs::create_dir_all(&cache_dir).expect("mkdir cache");
    let db = tmp.join("test.db");
    let stat = tmp.join("static");
    crate::run_offline_fixture(&db, &stat).expect("seed fixture");

    // 1) 2022 ZIP (Latin-1): Governor, Senator (8 yrs), Fed Deputy, Alternate, Non-elected skipped
    let cand_2022 = encode_latin1_test(
        "\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NM_URNA_CANDIDATO\";\"NM_CANDIDATO\";\"SG_PARTIDO\";\"DS_SIT_TOT_TURNO\"\n\
         \"2022\";\"PE\";\"PERNAMBUCO\";\"GOVERNADOR\";\"170001600001\";\"RAQUEL LYRA\";\"RAQUEL TEIXEIRA LYRA LUCENA\";\"PSDB\";\"ELEITO\"\n\
         \"2022\";\"PE\";\"PERNAMBUCO\";\"SENADOR\";\"170001600002\";\"TERESA LEITÃO\";\"MARIA TERESA LEITÃO DE MELO\";\"PT\";\"ELEITO\"\n\
         \"2022\";\"PE\";\"PERNAMBUCO\";\"1º SUPLENTE\";\"170001600003\";\"SUPLENTE IGNORADO\";\"SUPLENTE IGNORADO\";\"PT\";\"ELEITO\"\n\
         \"2022\";\"PE\";\"PERNAMBUCO\";\"DEPUTADO FEDERAL\";\"170001600004\";\"PEDRO CAMPOS\";\"PEDRO HENRIQUE DE ANDRADE LIMA CAMPOS\";\"PSB\";\"ELEITO POR QP\"\n\
         \"2022\";\"PE\";\"PERNAMBUCO\";\"DEPUTADO ESTADUAL\";\"170001600005\";\"CANDIDATO NAO ELEITO\";\"CANDIDATO NAO ELEITO\";\"PL\";\"NÃO ELEITO\"\n",
    );
    write_test_zip(
        &cache_dir.join("consulta_cand_2022.zip"),
        &[("consulta_cand_2022_PE.csv", &cand_2022)],
    );

    // 2022 votes with 2 zones in Recife + 1st & 2nd round for Governor (must keep only 2nd round)
    let votes_2022 = encode_latin1_test(
        "\"ANO_ELEICAO\";\"NR_TURNO\";\"SG_UF\";\"NM_MUNICIPIO\";\"NR_ZONA\";\"CD_CARGO\";\"SQ_CANDIDATO\";\"QT_VOTOS_NOMINAIS_VALIDOS\"\n\
         \"2022\";\"1\";\"PE\";\"RECIFE\";\"1\";\"3\";\"170001600001\";\"100000\"\n\
         \"2022\";\"2\";\"PE\";\"RECIFE\";\"1\";\"3\";\"170001600001\";\"180000\"\n\
         \"2022\";\"2\";\"PE\";\"RECIFE\";\"2\";\"3\";\"170001600001\";\"120000\"\n\
         \"2022\";\"2\";\"PE\";\"RECIFE\";\"1\";\"3\";\"999999999999\";\"200000\"\n\
         \"2022\";\"1\";\"PE\";\"RECIFE\";\"1\";\"6\";\"170001600004\";\"45000\"\n\
         \"2022\";\"1\";\"PE\";\"RECIFE\";\"2\";\"6\";\"170001600004\";\"35000\"\n",
    );
    write_test_zip(
        &cache_dir.join("votacao_candidato_munzona_2022.zip"),
        &[("votacao_candidato_munzona_2022_PE.csv", &votes_2022)],
    );

    // 2) 2024 ZIP (Latin-1): Mayor, Vice-Mayor, City Councilor
    let cand_2024 = encode_latin1_test(
        "\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NM_URNA_CANDIDATO\";\"NM_CANDIDATO\";\"SG_PARTIDO\";\"DS_SIT_TOT_TURNO\"\n\
         \"2024\";\"PE\";\"RECIFE\";\"PREFEITO\";\"170002400001\";\"JOÃO CAMPOS\";\"JOÃO HENRIQUE DE ANDRADE LIMA CAMPOS\";\"PSB\";\"ELEITO\"\n\
         \"2024\";\"PE\";\"RECIFE\";\"VICE-PREFEITO\";\"170002400002\";\"VICTOR MARQUES\";\"VICTOR MARQUES ALVES\";\"PCdoB\";\"ELEITO\"\n\
         \"2024\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170002400003\";\"MARIA CONCEIÇÃO REAL\";\"MARIA CONCEIÇÃO SILVA\";\"PSB\";\"ELEITO POR MÉDIA\"\n",
    );
    write_test_zip(
        &cache_dir.join("consulta_cand_2024.zip"),
        &[("consulta_cand_2024_PE.csv", &cand_2024)],
    );

    // 3) 2026 ZIP (UTF-8 with BOM): _BR.csv (President) + _PE.csv (Senator 2/3) — 2027 inauguration
    let cand_2026_br = "\u{feff}\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NM_URNA_CANDIDATO\";\"NM_CANDIDATO\";\"SG_PARTIDO\";\"DS_SIT_TOT_TURNO\"\n\
         \"2026\";\"BR\";\"BRASIL\";\"PRESIDENTE\";\"280002600001\";\"PRESIDENCIA ELEITA 2026\";\"PRESIDENCIA ELEITA 2026\";\"PT\";\"ELEITO\"\n"
        .as_bytes();
    let cand_2026_pe = "\u{feff}\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NM_URNA_CANDIDATO\";\"NM_CANDIDATO\";\"SG_PARTIDO\";\"DS_SIT_TOT_TURNO\"\n\
         \"2026\";\"PE\";\"PERNAMBUCO\";\"SENADOR\";\"170002600002\";\"SENADORA TRANSICAO 2027\";\"SENADORA TRANSICAO 2027\";\"PSB\";\"ELEITO\"\n"
        .as_bytes();
    write_test_zip(
        &cache_dir.join("consulta_cand_2026.zip"),
        &[
            ("consulta_cand_2026_BR.csv", cand_2026_br),
            ("consulta_cand_2026_PE.csv", cand_2026_pe),
        ],
    );

    let report = sync_tse_cycles(&db, &cache_dir, &[2022, 2024, 2026], Some("PE"), false)
        .await
        .expect("sync tse cycles offline from cached zips");

    assert_eq!(report.cycles.len(), 3);
    assert_eq!(report.cycles[0].year, 2022);
    assert_eq!(report.cycles[0].status, "ingested");
    assert_eq!(report.cycles[0].mandates_upserted, 4);
    assert_eq!(report.cycles[0].votes_upserted, 2);
    assert!(report.cycles[0]
        .cand_sha256
        .as_ref()
        .is_some_and(|h| h.len() == 64));

    assert_eq!(report.cycles[1].year, 2024);
    assert_eq!(report.cycles[1].status, "ingested");
    assert_eq!(report.cycles[1].mandates_upserted, 3);

    assert_eq!(report.cycles[2].year, 2026);
    assert_eq!(report.cycles[2].status, "ingested");
    assert_eq!(report.cycles[2].mandates_upserted, 2);

    let conn = open_connection(&db).expect("open db");

    // Confirm aggregated 2nd-round votes (180k + 120k = 300k, without adding 1st round 100k)
    let (gov_votes, gov_share_ppm): (i64, i64) = conn
        .query_row(
            "SELECT nominal_votes, vote_share_ppm FROM mandate_territory_votes
             WHERE mandate_id = 'mand-tse-2022-170001600001' AND territory_id = 'br-pe-recife' AND election_year = 2022",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("gov votes");
    assert_eq!(gov_votes, 300_000);
    assert_eq!(gov_share_ppm, 600_000);

    // Confirm 2022 Senator until 2031-01-31
    let (sen22_end, sen22_ts): (String, String) = conn
        .query_row(
            "SELECT term_end, term_status FROM mandates WHERE id = 'mand-tse-2022-170001600002'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("sen 2022");
    assert_eq!(sen22_end, "2031-01-31");
    assert_eq!(sen22_ts, "in_office");

    // Confirm 2026 Senator-elect as elected_transition_2027 (in 2026) with status = 'suspended'
    let (sen26_end, sen26_status, sen26_ts): (String, String, String) = conn
        .query_row(
            "SELECT term_end, status, term_status FROM mandates WHERE id = 'mand-tse-2026-170002600002'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("sen 2026");
    assert_eq!(sen26_end, "2035-01-31");
    if current_reference_date_ymd().as_str() < "2027-02-01" {
        assert_eq!(sen26_status, "suspended");
        assert_eq!(sen26_ts, "elected_transition_2027");
    } else {
        assert_eq!(sen26_status, "active");
        assert_eq!(sen26_ts, "in_office");
    }

    // Confirm provenance recorded for all 3 official source_codes
    for (tid, sc) in [
        ("br-pe", "tse_eleicoes_2022_est_fed"),
        ("br-pe-recife", "tse_eleicoes_2024_municipal"),
        ("br-pe", "tse_eleicoes_2026_est_fed"),
    ] {
        let (st, hash): (String, Option<String>) = conn
            .query_row(
                "SELECT status, payload_sha256 FROM territory_data_provenance
                 WHERE territory_id = ?1 AND source_code = ?2",
                rusqlite::params![tid, sc],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("provenance row");
        assert_eq!(st, "ingested");
        assert!(hash.is_some_and(|h| h.len() == 64));
    }

    // Confirm QSA cross-reference against 2026 cycle mandate (elected_transition_2027)
    conn.execute(
        "INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
         VALUES ('contr-merenda-nordeste', 'SENADORA TRANSICAO 2027', 'hash-sen26', 'Sócio-Administrador', 2026, 'RFB')",
        [],
    )
    .expect("insert qsa");
    let alerts = evaluate_qsa_risk_alerts(&conn, None).expect("qsa alerts");
    assert!(alerts.iter().any(|a| {
        a.alert_kind == "potential_mandate_homonymy_review"
            && a.partner_name == "SENADORA TRANSICAO 2027"
    }));

    // Idempotency: re-running over the same cache does not duplicate or violate FKs
    let report2 = sync_tse_cycles(&db, &cache_dir, &[2022, 2024, 2026], Some("PE"), false)
        .await
        .expect("second sync idempotent");
    assert_eq!(report2.cycles[0].mandates_upserted, 4);

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn missing_cache_offline_records_connector_pending_honestly() {
    let tmp = std::env::temp_dir().join(format!("capiba-tse-pending-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let cache_dir = tmp.join("raw/tse");
    let db = tmp.join("test.db");
    let stat = tmp.join("static");
    crate::run_offline_fixture(&db, &stat).expect("seed fixture");

    let report = sync_tse_cycles(&db, &cache_dir, &[2026], Some("PE"), false)
        .await
        .expect("offline sync");
    assert_eq!(report.cycles.len(), 1);
    assert_eq!(report.cycles[0].status, "connector_pending");
    assert_eq!(report.cycles[0].mandates_upserted, 0);

    let conn = open_connection(&db).expect("open db");
    let st: String = conn
        .query_row(
            "SELECT status FROM territory_data_provenance
             WHERE territory_id = 'br-pe' AND source_code = 'tse_eleicoes_2026_est_fed'",
            [],
            |r| r.get(0),
        )
        .expect("prov 2026");
    assert_eq!(st, "connector_pending");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn batch_importers_and_qsa_alerts_work_deterministically() {
    let tmp = std::env::temp_dir().join(format!("capiba-fase2-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let db = tmp.join("test.db");
    let stat = tmp.join("static");
    crate::run_offline_fixture(&db, &stat).expect("seed fixture");

    // 1. Test official TSE CSV importer (semicolon-delimited format)
    let tse_csv = tmp.join("consulta_cand_2024_PE.csv");
    std::fs::write(
        &tse_csv,
        "\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NM_URNA_CANDIDATO\";\"SG_PARTIDO\";\"DS_SIT_TOT_TURNO\"\n\
         \"2024\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170001999001\";\"MARIA TESTE REAL\";\"PSB\";\"ELEITO POR QP\"\n\
         \"2024\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170001999002\";\"NAO ELEITO EXEMPLO\";\"PL\";\"NÃO ELEITO\"\n",
    )
    .expect("write tse");
    let tse_rep = import_tse_candidates_csv(&db, &tse_csv).expect("import tse");
    assert_eq!(tse_rep.rows_read, 2);
    assert_eq!(tse_rep.rows_imported, 1);

    // 2. Test official INEP CSV importer (skips private schools TP_DEPENDENCIA=4)
    let inep_csv = tmp.join("microdados_ed_basica_2024.csv");
    std::fs::write(
        &inep_csv,
        "CO_ENTIDADE;NO_ENTIDADE;CO_MUNICIPIO;TP_DEPENDENCIA;TP_SITUACAO_FUNCIONAMENTO;DS_ENDERECO;NO_BAIRRO;IN_COMUM_CRECHE\n\
         26199901;ESCOLA MUNICIPAL EXEMPLO INEP;2611606;3;1;RUA DA AURORA;BOA VISTA;0\n\
         26199902;COLEGIO PRIVADO IGNORADO;2611606;4;1;AV BOA VIAGEM;BOA VIAGEM;0\n",
    )
    .expect("write inep");
    let inep_rep = import_inep_schools_csv(&db, &inep_csv).expect("import inep");
    assert_eq!(inep_rep.rows_read, 2);
    assert_eq!(inep_rep.rows_imported, 1);

    // 3. Test deterministic QSA alerts (shared partner + potential mandate homonymy)
    let conn = open_connection(&db).expect("open");
    conn.execute(
        "INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
         VALUES ('contr-merenda-nordeste', 'MARIA TESTE REAL', 'hash-maria-01', 'Sócio-Administrador', 2026, 'RFB')",
        [],
    )
    .expect("ins qsa 1");
    conn.execute(
        "INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
         VALUES ('contr-manutencao-rede-pe', 'MARIA TESTE REAL', 'hash-maria-01', 'Sócio', 2026, 'RFB')",
        [],
    )
    .expect("ins qsa 2");

    let alerts = evaluate_qsa_risk_alerts(&conn, None).expect("qsa alerts");
    assert!(alerts
        .iter()
        .any(|a| a.alert_kind == "shared_partner_across_contractors"));
    assert!(alerts
        .iter()
        .any(|a| a.alert_kind == "potential_mandate_homonymy_review"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn builds_tse_mirror_fallback_urls_cleanly() {
    assert!(build_tse_mirror_urls(None, "consulta_cand", 2024).is_empty());
    assert!(build_tse_mirror_urls(Some("   "), "consulta_cand", 2024).is_empty());
    assert_eq!(
        build_tse_mirror_urls(
            Some("https://mirror.capiba.org/tse/"),
            "votacao_candidato_munzona",
            2024
        ),
        vec![
            "https://mirror.capiba.org/tse/votacao_candidato_munzona_2024.zip",
            "https://mirror.capiba.org/tse/votacao_candidato_munzona/votacao_candidato_munzona_2024.zip",
        ]
    );
}

#[test]
fn sync_tse_dump_verifies_sha256_ingests_votes_ppm_and_rejects_mismatch() {
    let tmp = std::env::temp_dir().join(format!(
        "capiba-tse-dump-verified-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("mkdir");
    let db = tmp.join("test.db");
    let stat = tmp.join("static");
    crate::run_offline_fixture(&db, &stat).expect("seed fixture");

    let cand_zip = tmp.join("consulta_cand_2024.zip");
    let votes_zip = tmp.join("votacao_candidato_munzona_2024.zip");

    let cand_csv = encode_latin1_test(
        "\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NM_URNA_CANDIDATO\";\"NM_CANDIDATO\";\"SG_PARTIDO\";\"DS_SIT_TOT_TURNO\"\n\
         \"2024\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170009900001\";\"ANA VERIFICADA\";\"ANA VERIFICADA SILVA\";\"PSOL\";\"ELEITO POR QP\"\n\
         \"2024\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170009900002\";\"CARLOS VERIFICADO\";\"CARLOS VERIFICADO LIMA\";\"PT\";\"ELEITO POR MEDIA\"\n",
    );
    write_test_zip(&cand_zip, &[("consulta_cand_2024_PE.csv", &cand_csv)]);

    let votes_csv = encode_latin1_test(
        "\"ANO_ELEICAO\";\"NR_TURNO\";\"SG_UF\";\"NM_MUNICIPIO\";\"NR_ZONA\";\"CD_CARGO\";\"SQ_CANDIDATO\";\"QT_VOTOS_NOMINAIS_VALIDOS\"\n\
         \"2024\";\"1\";\"PE\";\"RECIFE\";\"1\";\"13\";\"170009900001\";\"30000\"\n\
         \"2024\";\"1\";\"PE\";\"RECIFE\";\"2\";\"13\";\"170009900001\";\"10000\"\n\
         \"2024\";\"1\";\"PE\";\"RECIFE\";\"1\";\"13\";\"170009900002\";\"60000\"\n",
    );
    write_test_zip(
        &votes_zip,
        &[("votacao_candidato_munzona_2024_PE.csv", &votes_csv)],
    );

    let cand_sha = sha256_file_streaming(&cand_zip).expect("cand sha");
    let votes_sha = sha256_file_streaming(&votes_zip).expect("votes sha");
    let bad_sha = "0".repeat(64);

    // 1. Hash mismatch on cand-zip must abort BEFORE touching the DB
    let err_cand = sync_tse_dump(
        &db,
        &TseDumpSyncInput {
            cand_zip: Some(&cand_zip),
            votes_zip: Some(&votes_zip),
            accounts_zip: None,
            year: 2024,
            expected_cand_sha256: Some(&bad_sha),
            expected_votes_sha256: Some(&votes_sha),
            expected_accounts_sha256: None,
            uf_filter: None,
        },
    )
    .expect_err("cand hash mismatch must abort");
    assert!(err_cand.to_string().contains("SHA-256 mismatch"));

    // 2. Hash mismatch on votes-zip must abort BEFORE inserting mandates from cand-zip
    let err_votes = sync_tse_dump(
        &db,
        &TseDumpSyncInput {
            cand_zip: Some(&cand_zip),
            votes_zip: Some(&votes_zip),
            accounts_zip: None,
            year: 2024,
            expected_cand_sha256: Some(&cand_sha),
            expected_votes_sha256: Some(&bad_sha),
            expected_accounts_sha256: None,
            uf_filter: None,
        },
    )
    .expect_err("votes hash mismatch must abort");
    assert!(err_votes.to_string().contains("SHA-256 mismatch"));

    let conn = open_connection(&db).expect("open db");
    let count_before: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM mandates WHERE id = 'mand-tse-2024-170009900001'",
            [],
            |r| r.get(0),
        )
        .expect("count before");
    assert_eq!(count_before, 0);

    // 3. Valid hashes: ingests mandates, computes vote_share_ppm, writes provenance and audit_ledger
    let rep = sync_tse_dump(
        &db,
        &TseDumpSyncInput {
            cand_zip: Some(&cand_zip),
            votes_zip: Some(&votes_zip),
            accounts_zip: None,
            year: 2024,
            expected_cand_sha256: Some(&cand_sha),
            expected_votes_sha256: Some(&votes_sha),
            expected_accounts_sha256: None,
            uf_filter: None,
        },
    )
    .expect("verified dump ingestion succeeds");

    assert_eq!(rep.year, 2024);
    assert_eq!(rep.cand_sha256.as_deref(), Some(cand_sha.as_str()));
    assert_eq!(rep.votes_sha256.as_deref(), Some(votes_sha.as_str()));
    assert_eq!(rep.mandates_upserted, 2);
    assert_eq!(rep.votes_upserted, 2);
    assert!(rep.ledger_seq > 0);

    let (ana_votes, ana_ppm): (i64, i64) = conn
        .query_row(
            "SELECT nominal_votes, vote_share_ppm FROM mandate_territory_votes
             WHERE mandate_id = 'mand-tse-2024-170009900001'
               AND territory_id = 'br-pe-recife'
               AND election_year = 2024",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("ana votes");
    assert_eq!(ana_votes, 40_000);
    assert_eq!(ana_ppm, 400_000);

    let prov_status: String = conn
        .query_row(
            "SELECT status FROM territory_data_provenance
             WHERE territory_id = 'br-pe-recife' AND source_code = 'tse_eleicoes_2024_municipal'",
            [],
            |r| r.get(0),
        )
        .expect("provenance");
    assert_eq!(prov_status, "ingested");

    let ledger_cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit_ledger WHERE event_type = 'tse_dump_ingested' AND seq = ?1",
            [rep.ledger_seq],
            |r| r.get(0),
        )
        .expect("ledger");
    assert_eq!(ledger_cnt, 1);
    assert!(
        capiba_store::ledger_repo::verify_chain(&conn)
            .expect("verify chain")
            .valid
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn tse_2020_ended_suplentes_and_prestacao_contas_zero_pii_crossref() {
    let tmp = std::env::temp_dir().join(format!(
        "capiba-tse-2020-accounts-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("mkdir");
    let db_path = tmp.join("test.db");
    let stat = tmp.join("static");
    crate::run_offline_fixture(&db_path, &stat).expect("seed fixture");

    let conn = open_connection(&db_path).expect("open db");
    let cnpj_contr: String = conn
        .query_row(
            "SELECT cnpj FROM contractors WHERE id = 'contr-merenda-nordeste'",
            [],
            |r| r.get(0),
        )
        .expect("contractor cnpj");
    let cnpj_digits = digits_only(&cnpj_contr);
    conn.execute(
        "UPDATE public_contracts SET updated_at = '2021-06-01T00:00:00Z' WHERE contractor_id = 'contr-merenda-nordeste'",
        [],
    )
    .expect("set baseline updated_at");

    let cand_2020_zip = tmp.join("consulta_cand_2020.zip");
    let cand_2020_csv = encode_latin1_test(
        "\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NM_URNA_CANDIDATO\";\"NM_CANDIDATO\";\"SG_PARTIDO\";\"DS_SIT_TOT_TURNO\"\n\
         \"2020\";\"PE\";\"RECIFE\";\"PREFEITO\";\"170002000001\";\"PREFEITO 2020\";\"PREFEITO 2020\";\"PSB\";\"ELEITO\"\n\
         \"2020\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170002000002\";\"VEREADOR SUPLENTE 2020\";\"VEREADOR SUPLENTE 2020\";\"PT\";\"SUPLENTE\"\n",
    );
    write_test_zip(&cand_2020_zip, &[("consulta_cand_2020_PE.csv", &cand_2020_csv)]);

    let accounts_2020_zip = tmp.join("prestacao_de_contas_eleitorais_candidatos_2020.zip");
    let rec_csv = encode_latin1_test(&format!(
        "\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NR_CPF_CNPJ_DOADOR\";\"NM_DOADOR_RFB\";\"VR_RECEITA\"\n\
         \"2020\";\"PE\";\"RECIFE\";\"PREFEITO\";\"170002000001\";\"{cnpj_digits}\";\"MERENDA NORDESTE LTDA\";\"50000,00\"\n\
         \"2020\";\"PE\";\"RECIFE\";\"PREFEITO\";\"170002000001\";\"12345678901\";\"JOAO PESSOA FISICA SIGILOSA\";\"1200,00\"\n"
    ));
    let desp_csv = encode_latin1_test(&format!(
        "\"ANO_ELEICAO\";\"SG_UF\";\"NM_UE\";\"DS_CARGO\";\"SQ_CANDIDATO\";\"NR_CPF_CNPJ_FORNECEDOR\";\"NM_FORNECEDOR_RFB\";\"VR_DESPESA_CONTRATADA\"\n\
         \"2020\";\"PE\";\"RECIFE\";\"VEREADOR\";\"170002000002\";\"{cnpj_digits}\";\"MERENDA NORDESTE LTDA\";\"25000,50\"\n"
    ));
    write_test_zip(
        &accounts_2020_zip,
        &[
            ("receitas_candidatos_2020_PE.csv", &rec_csv),
            ("despesas_contratadas_candidatos_2020_PE.csv", &desp_csv),
        ],
    );

    let rep = sync_tse_dump(
        &db_path,
        &TseDumpSyncInput {
            cand_zip: Some(&cand_2020_zip),
            votes_zip: None,
            accounts_zip: Some(&accounts_2020_zip),
            year: 2020,
            expected_cand_sha256: None,
            expected_votes_sha256: None,
            expected_accounts_sha256: None,
            uf_filter: Some("PE"),
        },
    )
    .expect("2020 dump + accounts succeeds");

    assert_eq!(rep.mandates_upserted, 2);
    assert_eq!(rep.pj_donors_matched, 1);
    assert_eq!(rep.pj_suppliers_matched, 1);
    assert_eq!(rep.pf_masked_records, 1);
    assert!(rep.contractors_crossref_updated >= 1);
    assert!(rep.contracts_crossref_updated >= 1);

    // Confirm 2020 mandate is ended with real term_start/term_end and alternate
    let (st20, ts20, start20, end20): (String, String, String, String) = conn
        .query_row(
            "SELECT status, term_status, term_start, term_end FROM mandates WHERE id = 'mand-tse-2020-170002000001'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .expect("mand 2020");
    assert_eq!(st20, "ended");
    assert_eq!(ts20, "ended");
    assert_eq!(start20, "2021-01-01");
    assert_eq!(end20, "2024-12-31");

    let sup_role: String = conn
        .query_row(
            "SELECT role_title FROM mandates WHERE id = 'mand-tse-2020-170002000002'",
            [],
            |r| r.get(0),
        )
        .expect("suplente 2020");
    assert!(sup_role.contains("Suplente"), "got {sup_role}");

    // Confirm Zero-PII cross-reference on contractors and public_contracts
    let contr_meta: String = conn
        .query_row(
            "SELECT metadata_json FROM contractors WHERE id = 'contr-merenda-nordeste'",
            [],
            |r| r.get(0),
        )
        .expect("contr meta");
    assert!(contr_meta.contains("\"tse_campaign_crossref\":true"));
    assert!(contr_meta.contains("\"tse_donations_total_cents\":5000000"));
    assert!(contr_meta.contains("\"tse_supplier_total_cents\":2500050"));
    assert!(
        !contr_meta.contains("12345678901"),
        "Zero-PII: raw CPF must never appear"
    );
    assert!(
        !contr_meta.contains("JOAO PESSOA FISICA SIGILOSA"),
        "Zero-PII: PF civil name must never appear"
    );

    let pc_row = conn
        .query_row(
            "SELECT metadata_json, start_date, updated_at FROM public_contracts WHERE contractor_id = 'contr-merenda-nordeste' LIMIT 1",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
        )
        .expect("pc meta");
    assert!(pc_row.0.contains("\"tse_contractor_campaign_match\":true"));
    assert!(pc_row.0.contains("\"tse_enriched_at\":"));
    // Regression Cap. 92 Guard T7: enrichment does NOT overwrite public_contracts.updated_at
    assert_eq!(
        pc_row.2, "2021-06-01T00:00:00Z",
        "updated_at must not be rewritten with now()"
    );

    // Regression backfill S3*: contract polluted in an earlier run is restored to start_date || T00:00:00Z
    conn.execute(
        "UPDATE public_contracts SET updated_at = '2026-12-06T23:59:59Z' WHERE contractor_id = 'contr-merenda-nordeste'",
        [],
    )
    .expect("simulate polluted updated_at");
    let db_repair = CivicSqlDb::open_sqlite(&db_path).expect("reopen");
    db_repair
        .in_transaction(|tx| {
            let fixed = repair_tse_polluted_contract_updated_at_tx(tx)?;
            assert!(fixed >= 1);
            Ok(())
        })
        .expect("repair");
    let restored_at: String = conn
        .query_row(
            "SELECT updated_at FROM public_contracts WHERE contractor_id = 'contr-merenda-nordeste' LIMIT 1",
            [],
            |r| r.get(0),
        )
        .expect("restored");
    assert_eq!(restored_at, format!("{}T00:00:00Z", pc_row.1));

    let prov_total_recs: i64 = conn
        .query_row(
            "SELECT source_total_records FROM territory_data_provenance
             WHERE territory_id = 'br-pe-recife' AND source_code = 'tse_prestacao_contas_2020'",
            [],
            |r| r.get(0),
        )
        .expect("prov recs");
    assert_eq!(prov_total_recs, 5);
    assert!(prov_total_recs < acc_total_national_lower_check(prov_total_recs, 6));

    let _ = fs::remove_dir_all(&tmp);
}

fn acc_total_national_lower_check(prov_recs: i64, max_expected: i64) -> i64 {
    let _ = prov_recs;
    max_expected
}

#[test]
fn tse_extracts_gender_race_aggregates_and_pj_donor_hhi_without_pii() {
    use super::accounts::compute_hhi_10000;

    // Equal 2 donors -> 50%^2 + 50%^2 = 5_000 HHI; single donor -> 10_000
    assert_eq!(compute_hhi_10000(&[500, 500]), Some(5_000));
    assert_eq!(compute_hhi_10000(&[1_000]), Some(10_000));
    assert_eq!(compute_hhi_10000(&[]), None);

    let tmp = std::env::temp_dir().join(format!("capiba-tse-equity-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("mkdir");
    let db_path = tmp.join("test.db");
    let stat_dir = tmp.join("static");
    crate::run_offline_fixture(&db_path, &stat_dir).expect("seed fixture");

    let csv_path = tmp.join("consulta_cand_2024_PE.csv");
    fs::write(
        &csv_path,
        "ANO_ELEICAO;SG_UF;NM_UE;DS_CARGO;SQ_CANDIDATO;NM_URNA_CANDIDATO;SG_PARTIDO;DS_SIT_TOT_TURNO;DS_GENERO;DS_COR_RACA\n\
         2024;PE;RECIFE;VEREADOR;170001888001;VEREADORA A;PSB;ELEITO POR QP;FEMININO;PRETA\n\
         2024;PE;RECIFE;VEREADOR;170001888002;VEREADORA B;PT;ELEITO POR MEDIA;FEMININO;INDÍGENA\n\
         2024;PE;RECIFE;VEREADOR;170001888003;VEREADOR C;PL;ELEITO;MASCULINO;BRANCA\n\
         2024;PE;RECIFE;VEREADOR;170001888004;VEREADOR D;MDB;ELEITO;MASCULINO;PARDA\n",
    )
    .expect("write tse");
    let rep = import_tse_candidates_csv(&db_path, &csv_path).expect("import cand");
    assert_eq!(rep.rows_imported, 4);

    let conn = open_connection(&db_path).expect("open");
    let women_x10000: i64 = conn
        .query_row(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id='br-pe-recife' AND metric_key='tse_eleitos_mulheres_pct' AND reference_year=2024",
            [],
            |r| r.get(0),
        )
        .expect("women pct");
    let bi_x10000: i64 = conn
        .query_row(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id='br-pe-recife' AND metric_key='tse_eleitos_negros_indigenas_pct' AND reference_year=2024",
            [],
            |r| r.get(0),
        )
        .expect("black/ind pct");
    assert_eq!(women_x10000, 500_000); // 2/4 = 50.0%
    assert_eq!(bi_x10000, 750_000); // 3/4 = 75.0% (PRETA + INDÍGENA + PARDA)

    // Test PJ donor HHI persistence through prestacao_de_contas CSV
    let acc_csv = tmp.join("receitas_candidatos_2024_PE.csv");
    fs::write(
        &acc_csv,
        "ANO_ELEICAO;SG_UF;NM_UE;DS_CARGO;SQ_CANDIDATO;NR_CPF_CNPJ_DOADOR;NM_DOADOR;VR_RECEITA\n\
         2024;PE;RECIFE;VEREADOR;170001888001;12345678000195;EMPRESA ALFA;8000,00\n\
         2024;PE;RECIFE;VEREADOR;170001888002;98765432000188;EMPRESA BETA;2000,00\n",
    )
    .expect("write acc");
    let sql_db = CivicSqlDb::open_sqlite(&db_path).expect("open sql db");
    import_tse_accounts_db(&sql_db, &acc_csv, Some(2024), Some("PE")).expect("import acc");

    let hhi_x10000: i64 = conn
        .query_row(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id='br-pe-recife' AND metric_key='tse_doadores_pj_hhi' AND reference_year=2024",
            [],
            |r| r.get(0),
        )
        .expect("hhi");
    // 80%^2 + 20%^2 = 6400 + 400 = 6800 -> scaled x10000
    assert_eq!(hhi_x10000, 68_000_000);

    let _ = fs::remove_dir_all(&tmp);
}
