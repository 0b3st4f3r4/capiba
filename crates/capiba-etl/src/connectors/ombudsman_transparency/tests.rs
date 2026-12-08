//! Unit tests for `ombudsman_transparency` connectors.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::path::Path;

use capiba_lakehouse::bronze::LocalFsBronzeCas;
use capiba_store::db::{init_schema, open_connection};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde_json::{Value, json};

use super::falabr_lai::lai_p90_response_days;
use super::*;

#[test]
fn falabr_parser_filters_municipal_and_drops_pii() {
    let csv = "\
data registro;data prazo resposta;data resposta;faixa etária;raça/cor;gênero;município manifestante;uf do município manifestante;município manifestação;uf do município manifestação;tipo manifestação;código Órgão siorg;código do Órgão;nome Órgão;município do Órgão;uf do Órgão;assunto;dias para resolução;dias de atraso;formulário;situação;esfera;serviço;outro serviço;demanda atendida;satisfação
01/01/2025;03/02/2025;01/03/2025;40-59 anos;Parda;Feminino;JOÃO PESSOA;PB;UBATUBA;SP;Denúncia;;2722;Prefeitura Municipal;UBATUBA;SP;Saúde;59;10;Denúncia;Concluída;Municipal;;;;
02/01/2025;03/02/2025;;20-39 anos;Branca;Masculino;UBATUBA;SP;UBATUBA;SP;Reclamação;;2722;Prefeitura Municipal;UBATUBA;SP;Educação;11;;Padrão;Em Análise;Municipal;;;;
03/01/2025;03/02/2025;04/01/2025;40-59 anos;Branca;Masculino;RECIFE;PE;RECIFE;PE;Solicitação;304;17;Ministério da Saúde;BRASÍLIA;DF;SUS;1;;Padrão;Concluída;Federal;;;;
";
    let mut cursor = Cursor::new(csv.as_bytes());
    let mut agg = BTreeMap::new();
    let (rows, mun_rows) =
        stream_parse_falabr_csv(&mut cursor, Some(2025), None, &[], &mut agg).expect("parse");

    assert_eq!(rows, 3);
    assert_eq!(mun_rows, 2);
    let key = ((String::from("ubatuba"), String::from("SP")), 2025);
    let stats = agg.get(&key).expect("ubatuba 2025");
    assert_eq!(stats.total, 2);
    assert_eq!(stats.resolved, 1);
    assert_eq!(stats.delayed, 1);
    assert!((stats.sum_resolution_days - 70.0).abs() < 1e-6);
    assert_eq!(stats.count_resolution_days, 2);
}

#[test]
fn querido_diario_validates_official_brazilian_domains() {
    let payload = r#"{
      "cities": [
        {
          "territory_id": "3550308",
          "territory_name": "São Paulo",
          "state_code": "SP",
          "level": "3",
          "availability_date": "2026-11-01",
          "publication_urls": [
            "https://diariooficial.prefeitura.sp.gov.br/",
            "https://gov.br.phishing.example.com/"
          ]
        },
        {
          "territory_id": "1100023",
          "territory_name": "Ariquemes",
          "state_code": "RO",
          "level": "1",
          "publication_urls": [
            "http://www.diariomunicipal.com.br/arom/pesquisar"
          ]
        },
        {
          "territory_id": "1100015",
          "territory_name": "Alta Floresta D'Oeste",
          "state_code": "RO",
          "level": "0"
        }
      ]
    }"#
    .as_bytes();

    let cities = parse_querido_diario_cities(payload).expect("parse qd");
    assert_eq!(cities.len(), 3);
    assert_eq!(cities[0].ibge7, "3550308");
    assert_eq!(cities[0].level, 3);
    assert_eq!(cities[0].total_urls, 2);
    assert_eq!(
        cities[0].official_urls,
        vec!["https://diariooficial.prefeitura.sp.gov.br/"]
    );

    assert_eq!(cities[1].ibge7, "1100023");
    assert_eq!(cities[1].total_urls, 1);
    assert!(cities[1].official_urls.is_empty());

    assert_eq!(cities[2].ibge7, "1100015");
    assert_eq!(cities[2].level, 0);
}

#[test]
fn persist_querido_diario_and_falabr_preserves_runtime_channels() {
    let conn = open_connection(Path::new(":memory:")).expect("mem");
    init_schema(&conn).expect("schema");
    let now = utc_now_iso();
    conn.execute_batch(&format!(
        "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
         ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
         ('br-sp', 'br', 'state', 'São Paulo', '35', '{now}'),
         ('br-sp-ubatuba', 'br-sp', 'municipality', 'Ubatuba', '3555406', '{now}');
         INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, official_channels_json, created_at)
         VALUES ('pref-ubatuba', 'Prefeitura de Ubatuba', 'executive', 'executive_head', 'municipal',
                 '{{\"authority_ed25519_pubkey_hex\":\"cafebabe\"}}', '{now}');
         INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
         VALUES ('pref-ubatuba', 'br-sp-ubatuba', 'primary');"
    ))
    .expect("seed");

    let db = CivicSqlDb::from_sqlite_connection(conn);
    let mut agg = BTreeMap::new();
    agg.insert(
        ((String::from("ubatuba"), String::from("SP")), 2025),
        FalabrMunYearAgg {
            total: 10,
            resolved: 8,
            archived_without_response: 0,
            delayed: 1,
            sum_resolution_days: 150.0,
            count_resolution_days: 10,
        },
    );
    let (m_upd, ind_cnt, yrs) =
        persist_falabr_aggregations_db(&db, &agg, "sha-falabr", FALABR_OUVIDORIA_ZIP_URL)
            .expect("persist falabr");
    assert_eq!(m_upd, 1);
    assert_eq!(ind_cnt, 7);
    assert_eq!(yrs, vec![2025]);

    let qd_cities = vec![QueridoDiarioCity {
        ibge7: String::from("3555406"),
        level: 2,
        total_urls: 2,
        official_urls: vec![String::from("https://portal.ubatuba.sp.gov.br/diario")],
        availability_date: Some(String::from("2026-10-01")),
    }];
    let (qd_m, qd_off, qd_ch, qd_ind) =
        persist_querido_diario_db(&db, &qd_cities, "sha-qd", None).expect("persist qd");
    assert_eq!(qd_m, 1);
    assert_eq!(qd_off, 1);
    assert_eq!(qd_ch, 1);
    assert_eq!(qd_ind, 3);

    let rows = db
        .query_rows(
            "SELECT official_channels_json FROM authority_units WHERE id = 'pref-ubatuba'",
            &[],
        )
        .expect("query ch");
    let ch_json: Value = serde_json::from_str(&rows[0].get_string(0).unwrap()).unwrap();
    assert_eq!(ch_json["authority_ed25519_pubkey_hex"], "cafebabe");
    assert_eq!(
        ch_json["diario_oficial_url"],
        "https://portal.ubatuba.sp.gov.br/diario"
    );
    assert_eq!(ch_json["diario_oficial_dominio_validado"], true);
}

#[test]
fn indicator_upsert_sql_updates_unit_on_conflict() {
    let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    let now = utc_now_iso();
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, ?1)",
            &[SqlParam::from(&now)],
        )?;
        tx.execute(
            INDICATOR_UPSERT_SQL,
            &[
                SqlParam::from("br"),
                SqlParam::from("lai_pedidos_total"),
                SqlParam::Int(10_000),
                SqlParam::from("old_unit"),
                SqlParam::Int(2025),
                SqlParam::from("src"),
                SqlParam::from("https://example.gov.br"),
                SqlParam::Int(0),
                SqlParam::from("2025"),
                SqlParam::from(&now),
            ],
        )?;
        tx.execute(
            INDICATOR_UPSERT_SQL,
            &[
                SqlParam::from("br"),
                SqlParam::from("lai_pedidos_total"),
                SqlParam::Int(20_000),
                SqlParam::from("pedidos"),
                SqlParam::Int(2025),
                SqlParam::from("src"),
                SqlParam::from("https://example.gov.br"),
                SqlParam::Int(0),
                SqlParam::from("2025"),
                SqlParam::from(&now),
            ],
        )?;
        Ok(())
    })
    .unwrap();

    let row = db
        .query_opt(
            "SELECT metric_value_x10000, unit FROM territory_indicators WHERE territory_id='br' AND metric_key='lai_pedidos_total'",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(row.get_i64(0).unwrap(), 20_000);
    assert_eq!(row.get_string(1).unwrap(), "pedidos");
}

#[test]
fn falabr_separates_arquivada_without_response_emits_censorship_and_marks_absent_muns() {
    let csv = "\
data registro;município do Órgão;uf do Órgão;dias para resolução;dias de atraso;situação;esfera
01/01/2025;UBATUBA;SP;10;0;Concluída;Municipal
02/01/2025;UBATUBA;SP;5;0;Arquivada;Municipal
03/01/2025;UBATUBA;SP;;0;Arquivada;Municipal
04/01/2025;UBATUBA;SP;;0;Arquivada - Atendida;Municipal
05/01/2025;UBATUBA;SP;;2;Em Análise;Municipal
06/01/2024;OLINDA;PE;7;0;Concluída;Municipal
";
    let mut cursor = Cursor::new(csv.as_bytes());
    let mut agg = BTreeMap::new();
    let mut adherent = BTreeSet::new();
    let (rows, mun_rows) = stream_parse_falabr_csv_with_adherence(
        &mut cursor,
        Some(2025),
        None,
        &[2025],
        &mut agg,
        Some(&mut adherent),
    )
    .expect("parse");

    assert_eq!(rows, 6);
    assert_eq!(mun_rows, 5);
    assert!(adherent.contains(&(String::from("olinda"), String::from("PE"))));

    let uba = agg
        .get(&((String::from("ubatuba"), String::from("SP")), 2025))
        .expect("uba 2025");
    // Resolved: Concluída (1) + Arquivada with dias_para_resolucao=5 (1) + Arquivada - Atendida (1) = 3
    // Unresolved/open/censored: Arquivada without dias_para_resolucao (1) + Em Análise (1) = 2
    assert_eq!(uba.total, 5);
    assert_eq!(uba.resolved, 3);
    assert_eq!(uba.archived_without_response, 1);

    // Regression: Municipal sphere without valid municipio_do_orgao must NOT fall back to municipio_manifestacao
    let unattr_csv = "\
data registro;município manifestante;uf do município manifestante;município manifestação;uf do município manifestação;município do Órgão;uf do Órgão;dias para resolução;dias de atraso;situação;esfera
01/01/2025;RECIFE;PE;OLINDA;PE;Não informado;;5;0;Concluída;Municipal
02/01/2025;RECIFE;PE;CARUARU;PE;;;5;0;Concluída;Municipal
03/01/2025;RECIFE;PE;OLINDA;PE;GARANHUNS;PE;4;0;Concluída;Municipal
";
    let mut cur_u = Cursor::new(unattr_csv.as_bytes());
    let mut agg_u = BTreeMap::new();
    let mut adh_u = BTreeSet::new();
    let mut unattributed = 0_usize;
    let (rows_u, mun_rows_u) = stream_parse_falabr_csv_with_adherence_and_unattributed(
        &mut cur_u,
        Some(2025),
        None,
        &[2025],
        &mut agg_u,
        Some(&mut adh_u),
        Some(&mut unattributed),
    )
    .expect("parse unattr");
    assert_eq!(rows_u, 3);
    assert_eq!(mun_rows_u, 1);
    assert_eq!(unattributed, 2);
    assert!(!adh_u.contains(&(String::from("olinda"), String::from("PE"))));
    assert!(!adh_u.contains(&(String::from("caruaru"), String::from("PE"))));
    assert!(adh_u.contains(&(String::from("garanhuns"), String::from("PE"))));

    let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    let now = utc_now_iso();
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, ?1),
             ('br-sp', 'br', 'state', 'São Paulo', '35', ?1),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', ?1),
             ('br-sp-ubatuba', 'br-sp', 'municipality', 'Ubatuba', '3555406', ?1),
             ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', ?1),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', ?1)",
            &[SqlParam::from(&now)],
        )?;
        Ok(())
    })
    .expect("seed");

    let (m_upd, ind_cnt, _) = persist_falabr_aggregations_with_scope_db(
        &db,
        &agg,
        &adherent,
        None,
        &[2025],
        true,
        "sha-falabr-2025",
        FALABR_OUVIDORIA_ZIP_URL,
    )
    .expect("persist");
    assert_eq!(m_upd, 1);
    assert_eq!(ind_cnt, 7);

    let abertas = db
        .query_rows(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = 'br-sp-ubatuba' AND metric_key = 'falabr_manifestacoes_abertas'",
            &[],
        )
        .expect("abertas");
    assert_eq!(abertas[0].get_i64(0).unwrap(), 20_000); // 2.0

    let censura = db
        .query_rows(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = 'br-sp-ubatuba' AND metric_key = 'falabr_taxa_censura_pct'",
            &[],
        )
        .expect("censura");
    assert_eq!(censura[0].get_i64(0).unwrap(), 400_000); // 40.0%

    // Olinda was adherent in 2024 but had 0 in 2025 -> measured_zero
    let prov_olinda = db
        .query_rows(
            "SELECT status, records_count FROM territory_data_provenance
             WHERE territory_id = 'br-pe-olinda' AND source_code = 'falabr_cgu_ouvidorias'",
            &[],
        )
        .expect("olinda");
    assert_eq!(prov_olinda[0].get_string(0).unwrap(), "measured_zero");
    assert_eq!(prov_olinda[0].get_i64(1).unwrap(), 0);

    // Recife never appeared in Fala.BR -> inapplicable
    let prov_recife = db
        .query_rows(
            "SELECT status, records_count FROM territory_data_provenance
             WHERE territory_id = 'br-pe-recife' AND source_code = 'falabr_cgu_ouvidorias'",
            &[],
        )
        .expect("recife");
    assert_eq!(prov_recife[0].get_string(0).unwrap(), "inapplicable");
    assert_eq!(prov_recife[0].get_i64(1).unwrap(), 0);
}

#[test]
fn querido_diario_marks_unscraped_cities_connector_pending_and_uses_dynamic_year() {
    let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    let now = utc_now_iso();
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, ?1),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', ?1),
             ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', ?1)",
            &[SqlParam::from(&now)],
        )?;
        Ok(())
    })
    .unwrap();

    let cities = vec![QueridoDiarioCity {
        ibge7: String::from("2609600"),
        level: 0,
        official_urls: Vec::new(),
        total_urls: 0,
        availability_date: Some(String::from("2025-11-15")),
    }];
    persist_querido_diario_db(&db, &cities, "sha-qd-pending", None).expect("persist");

    let prov = db
        .query_opt(
            "SELECT status, reference_year, reference_period FROM territory_data_provenance
             WHERE territory_id = 'br-pe-olinda' AND source_code = 'querido_diario_municipios'",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(prov.get_string(0).unwrap(), "connector_pending");
    assert_eq!(prov.get_i64(1).unwrap(), 2025);
    assert_eq!(prov.get_string(2).unwrap(), "2025-11-15");

    let inicio_cnt: i64 = db
        .query_opt(
            "SELECT COUNT(*) FROM territory_indicators WHERE metric_key = 'querido_diario_inicio_acervo_ano'",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_i64(0)
        .unwrap();
    assert_eq!(inicio_cnt, 0);
}

#[test]
fn falabr_lai_streams_utf16le_zero_pii_and_aggregates_federal_honestly_on_br() {
    let csv_text = "\u{FEFF}IdPedido;ProtocoloPedido;Esfera;OrgaoDestinatario;Situacao;DataRegistro;ResumoSolicitacao;DetalhamentoSolicitacao;PrazoAtendimento;FoiProrrogado;FoiReencaminhado;FormaResposta;OrigemSolicitacao;IdSolicitante;AssuntoPedido;SubAssuntoPedido;Tag;DataResposta;Resposta;Decisao;EspecificacaoDecisao;DetalhamentoDecisao;MotivoNegativaAcesso;PrazoRestricaoAcesso\r\n\
101;23546001;Federal;UFF;Concluída;01/12/2025;\"Resumo\";\"Linha 1\nE-mail: pessoa@exemplo.com CPF 123.456.789-00\";22/12/2025;Não;Não;Sistema;Web;999;Assunto;;Tag;11/12/2025;\"Resposta ok\";Acesso Concedido;Resposta solicitada inserida no Fala.Br;;;\r\n\
102;23546002;Federal;PF;Concluída;01/12/2025;\"Resumo 2\";\"Pedido\";22/12/2025;Não;Não;Sistema;Web;998;Assunto;;Tag;21/12/2025;\"Negado\";Acesso Negado;Informação sigilosa de acordo com legislação específica;;;\r\n\
103;23546003;Federal;DNIT;Concluída;01/12/2025;\"Resumo 3\";\"Pedido\";22/12/2025;Não;Não;Sistema;Web;997;Assunto;;Tag;04/12/2025;\"Parcial\";Acesso Parcialmente Concedido;Parte da informação contém dados pessoais (art. 31 da Lei nº 12527/2011);;;\r\n\
104;23546004;Federal;MEC;Concluída;01/12/2025;\"Resumo 4\";\"Pedido\";22/12/2025;Não;Não;Sistema;Web;996;Assunto;;Tag;06/12/2025;\"Inexistente\";Informação Inexistente; ;;;\r\n";

    let mut utf16_bytes = Vec::with_capacity(csv_text.len() * 2);
    for u in csv_text.encode_utf16() {
        utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }

    let mut mun_agg = BTreeMap::new();
    let mut br_agg = BTreeMap::new();
    let mut adherent = BTreeSet::new();
    let (rows, mun_rows, fed_rows) = stream_parse_falabr_lai_csv(
        Cursor::new(utf16_bytes),
        Some(2025),
        None,
        &[2025, 2026],
        &mut mun_agg,
        &mut br_agg,
        Some(&mut adherent),
    )
    .expect("parse utf16le lai");

    assert_eq!(rows, 4);
    assert_eq!(mun_rows, 0);
    assert_eq!(fed_rows, 4);
    assert!(mun_agg.is_empty());
    let br_2025 = br_agg.get(&2025).expect("br 2025");
    assert_eq!(br_2025.total, 4);
    assert_eq!(br_2025.attended, 2);
    assert_eq!(br_2025.sigilo_denials, 2);
    assert!((br_2025.sum_response_days - 38.0).abs() < 1e-6);

    let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    let now = utc_now_iso();
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, ?1),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', ?1),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', ?1)",
            &[SqlParam::from(&now)],
        )?;
        Ok(())
    })
    .unwrap();

    let (upd, ind_cnt, yrs) = persist_falabr_lai_db(
        &db,
        &mun_agg,
        &br_agg,
        &adherent,
        None,
        &[2025, 2026],
        true,
        "sha-lai-fed",
        FALABR_LAI_BASE_URL,
    )
    .expect("persist federal lai");
    assert_eq!(upd, 1);
    assert_eq!(ind_cnt, 7);
    assert_eq!(yrs, vec![2025]);

    let br_total = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br' AND metric_key = 'lai_pedidos_total'",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_i64(0)
        .unwrap();
    assert_eq!(br_total, 40_000);

    let br_sigilo = db
        .query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br' AND metric_key = 'lai_negativas_sigilo_pct'",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_i64(0)
        .unwrap();
    assert_eq!(br_sigilo, 500_000);

    let mun_prov_cnt: i64 = db
        .query_opt(
            "SELECT COUNT(*) FROM territory_data_provenance WHERE territory_id = 'br-pe-recife' AND source_code = 'falabr_cgu_lai'",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_i64(0)
        .unwrap();
    assert_eq!(mun_prov_cnt, 0);
}

#[test]
fn falabr_lai_municipal_records_inapplicable_vs_measured_zero() {
    let csv_text = "\
Esfera;Município do Órgão;UF do Órgão;DataRegistro;DataResposta;Decisao;EspecificacaoDecisao
Municipal;UBATUBA;SP;01/02/2025;11/02/2025;Acesso Concedido;Resposta solicitada inserida no Fala.Br
Municipal;OLINDA;PE;05/03/2024;07/03/2024;Acesso Negado;Informação sigilosa de acordo com legislação específica
";
    let mut mun_agg = BTreeMap::new();
    let mut br_agg = BTreeMap::new();
    let mut adherent = BTreeSet::new();
    let (rows, mun_rows, fed_rows) = stream_parse_falabr_lai_csv(
        Cursor::new(csv_text.as_bytes()),
        Some(2025),
        None,
        &[2025],
        &mut mun_agg,
        &mut br_agg,
        Some(&mut adherent),
    )
    .expect("parse mun lai");

    assert_eq!(rows, 2);
    assert_eq!(mun_rows, 1);
    assert_eq!(fed_rows, 0);
    assert!(adherent.contains(&(String::from("olinda"), String::from("PE"))));

    let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    let now = utc_now_iso();
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, ?1),
             ('br-sp', 'br', 'state', 'São Paulo', '35', ?1),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', ?1),
             ('br-sp-ubatuba', 'br-sp', 'municipality', 'Ubatuba', '3555406', ?1),
             ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', ?1),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', ?1)",
            &[SqlParam::from(&now)],
        )?;
        Ok(())
    })
    .unwrap();

    persist_falabr_lai_db(
        &db,
        &mun_agg,
        &br_agg,
        &adherent,
        None,
        &[2025],
        true,
        "sha-lai-mun",
        FALABR_LAI_BASE_URL,
    )
    .expect("persist mun lai");

    let olinda_st = db
        .query_opt(
            "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-pe-olinda' AND source_code = 'falabr_cgu_lai'",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_string(0)
        .unwrap();
    assert_eq!(olinda_st, "measured_zero");

    let recife_st = db
        .query_opt(
            "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-pe-recife' AND source_code = 'falabr_cgu_lai'",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_string(0)
        .unwrap();
    assert_eq!(recife_st, "inapplicable");
}

#[tokio::test]
async fn querido_diario_gazettes_archives_to_bronze_with_caps_and_provenance() {
    let dir = std::env::temp_dir().join(format!("capiba_qd_gaz_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cas = LocalFsBronzeCas::new(dir.clone());

    let huge_excerpt = "Contrato administrativo municipal ".repeat(3500);
    let payload = json!({
        "total_gazettes": 42,
        "gazettes": [
            {
                "territory_id": "2611606",
                "date": "2026-05-10",
                "scraped_at": "2026-05-10T12:00:00",
                "edition": "100",
                "is_extra_edition": false,
                "url": "https://data.queridodiario.ok.org.br/2611606/2026-05-10/a.pdf",
                "txt_url": "https://data.queridodiario.ok.org.br/2611606/2026-05-10/a.txt",
                "excerpts": [huge_excerpt]
            },
            {"territory_id": "2611606", "date": "2026-05-09", "url": "https://example.org/2.pdf", "excerpts": ["Extrato 2"]},
            {"territory_id": "2611606", "date": "2026-05-08", "url": "https://example.org/3.pdf", "excerpts": ["Extrato 3"]},
            {"territory_id": "2611606", "date": "2026-05-07", "url": "https://example.org/4.pdf", "excerpts": ["Extrato 4"]},
            {"territory_id": "2611606", "date": "2026-05-06", "url": "https://example.org/5.pdf", "excerpts": ["Extrato 5"]},
            {"territory_id": "2611606", "date": "2026-05-05", "url": "https://example.org/6.pdf", "excerpts": ["Extrato 6"]},
            {"territory_id": "2611606", "date": "2026-05-04", "url": "https://example.org/7.pdf", "excerpts": ["Extrato 7"]}
        ]
    });
    let raw_bytes = serde_json::to_vec(&payload).unwrap();
    let arch = archive_querido_diario_gazettes_to_bronze(&cas, "2611606", &raw_bytes)
        .expect("archive qd");
    assert_eq!(arch.refs.len(), MAX_GAZETTES_PER_MUN);
    assert_eq!(arch.total_gazettes, 42);
    assert_eq!(arch.latest_date.as_deref(), Some("2026-05-10"));
    for r in &arch.refs {
        assert!(r.byte_len as usize <= MAX_BYTES_PER_ITEM);
        assert!(r.relative_path.starts_with("bronze/F/querido_diario_gazettes/"));
        let verified = cas.get_verified_sync(&r.sha256_hex).expect("verified sha256");
        assert_eq!(verified.len() as u64, r.byte_len);
    }

    let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    let now = utc_now_iso();
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, ?1),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', ?1),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', ?1)",
            &[SqlParam::from(&now)],
        )?;
        upsert_data_provenance_with_meta_db(
            tx,
            "br-pe-recife",
            "F",
            "querido_diario_municipios",
            "Querido Diário (OKBR)",
            "ingested",
            Some(2026),
            1,
            Some(QUERIDO_DIARIO_CITIES_URL),
            Some("sha-qd"),
            "aderente",
            &now,
            &ProvenanceMeta::default(),
        )?;
        Ok(())
    })
    .unwrap();

    let off_rep = sync_querido_diario_gazettes_db(&db, &dir, Some("PE"), 10, false)
        .await
        .expect("offline qd gazettes");
    assert_eq!(off_rep.status, "source_unavailable");
    assert_eq!(off_rep.municipalities_checked, 1);
    assert_eq!(off_rep.municipalities_unavailable, 1);

    let prov = db
        .query_opt(
            "SELECT status, axis_code FROM territory_data_provenance WHERE territory_id = 'br-pe-recife' AND source_code = 'querido_diario_gazettes'",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(prov.get_string(0).unwrap(), "source_unavailable");
    assert_eq!(prov.get_string(1).unwrap(), "F");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn streaming_csv_reader_preserves_newlines_and_multibyte_utf8_across_chunk_boundaries() {
    struct FixedChunkReader<'a> {
        data: &'a [u8],
        pos: usize,
        chunk_sizes: &'a [usize],
        step: usize,
    }
    impl<'a> Read for FixedChunkReader<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let want = self.chunk_sizes.get(self.step).copied().unwrap_or(3);
            self.step += 1;
            let n = want.min(buf.len()).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    let csv_utf8 = "\
Esfera;Município do Órgão;UF do Órgão;DataRegistro;DataResposta;Decisao;EspecificacaoDecisao
Municipal;SÃO PAULO;SP;01/02/2025;11/02/2025;Acesso Negado;Informação sigilosa de acordo com legislação específica
Municipal;JABOATÃO DOS GUARARAPES;PE;05/02/2025;07/02/2025;Acesso Concedido;Resposta solicitada inserida no Fala.Br
";
    let bytes = csv_utf8.as_bytes();
    let first_nl = bytes.iter().position(|&b| b == b'\n').unwrap() + 1;
    let sao_pos = csv_utf8.find("SÃO").unwrap() + 2;
    let second_nl = bytes[first_nl..]
        .iter()
        .position(|&b| b == b'\n')
        .unwrap()
        + first_nl
        + 1;
    let chunks = [
        first_nl,
        sao_pos - first_nl,
        second_nl - sao_pos,
        3,
        3,
    ];
    let reader = FixedChunkReader {
        data: bytes,
        pos: 0,
        chunk_sizes: &chunks,
        step: 0,
    };

    let mut mun_agg = BTreeMap::new();
    let mut br_agg = BTreeMap::new();
    let (rows, mun_rows, fed_rows) = stream_parse_falabr_lai_csv(
        reader,
        Some(2025),
        None,
        &[2025],
        &mut mun_agg,
        &mut br_agg,
        None,
    )
    .expect("chunked utf8 parse");

    assert_eq!(rows, 2);
    assert_eq!(mun_rows, 2);
    assert_eq!(fed_rows, 0);
    let sp = mun_agg
        .get(&((String::from("sao paulo"), String::from("SP")), 2025))
        .expect("sao paulo preserved without corrupting UTF-8 or merging lines");
    assert_eq!(sp.total, 1);
    assert_eq!(sp.sigilo_denials, 1);
    let jab = mun_agg
        .get(&((String::from("jaboatao dos guararapes"), String::from("PE")), 2025))
        .expect("jaboatao preserved");
    assert_eq!(jab.total, 1);
    assert_eq!(jab.attended, 1);
}

#[test]
fn falabr_lai_tracks_open_censura_over_30d_and_p90_only_with_quorum_10() {
    let mut csv = String::from(
        "Esfera;Municipio do Orgao;UF do Orgao;Situacao;Data Registro;Data Resposta;Dias para Resolucao;Decisao;Especificacao Decisao\n",
    );
    for d in [2, 4, 6, 8, 10, 12, 15, 20, 35, 45] {
        csv.push_str(&format!(
            "Municipal;Recife;PE;Concluida;01/02/2025;15/02/2025;{d};Acesso Concedido;\n"
        ));
    }
    csv.push_str("Municipal;Recife;PE;Em Tramitacao;01/03/2025;;;;\n");
    csv.push_str("Municipal;Recife;PE;Em Analise;05/03/2025;;;;\n");

    let mut mun_agg = BTreeMap::new();
    let mut br_agg = BTreeMap::new();
    let (rows, mun_rows, _) = stream_parse_falabr_lai_csv(
        csv.as_bytes(),
        Some(2025),
        None,
        &[2025],
        &mut mun_agg,
        &mut br_agg,
        None,
    )
    .expect("parse");
    assert_eq!(rows, 12);
    assert_eq!(mun_rows, 12);
    let rec = mun_agg
        .get(&((String::from("recife"), String::from("PE")), 2025))
        .expect("recife");
    assert_eq!(rec.total, 12);
    assert_eq!(rec.open, 2);
    assert_eq!(rec.over_30d, 2);
    assert_eq!(lai_p90_response_days(&rec.response_days_samples), Some(35.0));
    assert_eq!(lai_p90_response_days(&[1.0, 2.0, 3.0]), None);
}

#[tokio::test]
async fn querido_diario_bronze_gazettes_index_into_public_documents_and_block_pii() {
    use capiba_lakehouse::vector::{
        DeterministicHashEmbedder, EmbeddingPort, HybridRetrievalOutcome,
        HybridVectorLakehousePort, LocalHybridVectorStore, VectorCollection, VectorScopeFilter,
    };

    let dir = std::env::temp_dir().join(format!(
        "capiba_qd_vec_index_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let cas = LocalFsBronzeCas::new(dir.clone());
    let payload = json!({
        "total_gazettes": 2,
        "gazettes": [
            {
                "territory_id": "2611606",
                "date": "2025-04-12",
                "edition": "045",
                "is_extra_edition": false,
                "url": "https://data.queridodiario.ok.org.br/2611606/2025-04-12/ok.pdf",
                "excerpts": [
                    "Prefeitura publica edital emergencial para insumos de hemodialise e merenda escolar."
                ]
            },
            {
                "territory_id": "2611606",
                "date": "2025-04-13",
                "edition": "046",
                "is_extra_edition": false,
                "url": "https://data.queridodiario.ok.org.br/2611606/2025-04-13/pii.pdf",
                "excerpts": [
                    "Nomeacao de servidor portador do CPF 123.456.789-00 e email maria@exemplo.com.br."
                ]
            }
        ]
    });
    let raw_bytes = serde_json::to_vec(&payload).unwrap();
    let arch = archive_querido_diario_gazettes_to_bronze(&cas, "2611606", &raw_bytes)
        .expect("archive qd");
    assert_eq!(arch.refs.len(), 2);

    let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    let now = utc_now_iso();
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, ?1),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', ?1),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', ?1)",
            &[SqlParam::from(&now)],
        )?;
        Ok(())
    })
    .unwrap();

    let emb = DeterministicHashEmbedder::default();
    let indexed = index_qd_gazettes_into_public_documents(&db, &dir, &emb)
        .await
        .expect("index qd");
    assert_eq!(indexed, 1, "PII gazette must be blocked and only clean gazette indexed");

    let store = LocalHybridVectorStore::new(dir.clone());
    let qvecs = emb.embed_batch(&["edital hemodialise merenda"]).await.unwrap();
    let out = store
        .hybrid_search(
            VectorCollection::PublicDocuments,
            emb.spec(),
            "edital hemodialise merenda",
            &qvecs[0],
            &VectorScopeFilter {
                territory_id: Some(String::from("br-pe-recife")),
                uf: Some(String::from("PE")),
                valid_year: Some(2025),
                source_ref_prefix: Some(String::from("qd:2611606:2025-04-12:")),
                ..VectorScopeFilter::default()
            },
            10,
        )
        .await
        .unwrap();
    match out {
        HybridRetrievalOutcome::Hits { hits, .. } => {
            assert_eq!(hits.len(), 1);
            assert!(hits[0].ref_id.starts_with("qd:2611606:2025-04-12:"));
            assert_eq!(hits[0].territory_id.as_deref(), Some("br-pe-recife"));
            assert!(!hits[0].excerpt.contains("123.456.789-00"));
        }
        other => panic!("expected Hits, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}
