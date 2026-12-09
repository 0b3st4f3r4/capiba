//! Unit tests for `cnes` online and bulk connectors.

use std::collections::HashMap;
use std::fs::File;
use std::io::Write;

use capiba_store::db::open_connection;
use capiba_store::sql_db::CivicSqlDb;
use serde_json::{Value, json};

use crate::common::neighborhood_match::BairroIndex;
use crate::common::provenance::OfficialFetchOutcome;
use crate::connectors::test_helpers::setup_axis_b_test_db;

use super::bulk_parse::{
    CnesMunCapacity, classify_cnes_bulk_facility_type, infer_bulk_cnes_sphere, is_valid_cnes_id,
    parse_teams_from_zip,
};
use super::online::MAX_CNES_DETAIL_REQUESTS_PER_CITY;
use super::*;

#[test]
fn empty_cnes_http_200_returns_measured_zero() {
    let empty = br#"{"estabelecimentos":[]}"#;
    let out = parse_cnes_responses(
        &[empty.as_slice()],
        "https://apidadosabertos.saude.gov.br/cnes/estabelecimentos",
    );
    assert!(matches!(out, OfficialFetchOutcome::MeasuredZero { .. }));
}

#[test]
fn parses_cnes_datasus_services_list_and_detail() {
    let list_json = br#"[
        {
            "id": "2611600001",
            "cnes": "0001234",
            "noFantasia": "UBS BOA VISTA",
            "noEmpresarial": "PREFEITURA MUNICIPAL DO RECIFE",
            "natJuridica": "1",
            "atendeSus": "S",
            "coEsferaAdministrativa": "1",
            "gestao": "M"
        },
        {
            "id": "2611609999",
            "cnes": "9999999",
            "noFantasia": "CLINICA PRIVADA EXEMPLO",
            "natJuridica": "2",
            "atendeSus": "N"
        }
    ]"#;
    let mut details = HashMap::new();
    details.insert(
        String::from("2611600001"),
        br#"{
            "coTipoEstabelecimento": "02",
            "dsTpUnidade": "CENTRO DE SAUDE/UNIDADE BASICA",
            "noLogradouro": "RUA DA AURORA",
            "nuEndereco": "100",
            "bairro": "BOA VISTA",
            "nuLatitude": "-8.0605",
            "nuLongitude": "-34.8781"
        }"#
        .to_vec(),
    );
    let out = parse_cnes_services_payload(
        list_json,
        &details,
        "https://cnes.datasus.gov.br/services/estabelecimentos?municipio=261160",
    );
    match out {
        OfficialFetchOutcome::Ingested { items, .. } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].cnes_code, "0001234");
            assert_eq!(items[0].facility_type, "ubs");
            assert_eq!(items[0].managing_sphere, "municipal");
            assert_eq!(items[0].neighborhood.as_deref(), Some("Boa Vista"));
            assert!(items[0].lat.is_some());
        }
        other => panic!("expected Ingested, got {other:?}"),
    }
}

#[test]
fn persist_cnes_allows_null_authority_without_fk_failure_on_inactive_municipality() {
    let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("mem");
    db.init_schema().expect("schema");
    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br-pe-caruaru', NULL, 'municipality', 'Caruaru', '2604106', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        Ok(())
    })
    .expect("seed");

    let b_idx = BairroIndex::load_for_municipalities_db(&db, &["br-pe-caruaru"]).expect("idx");
    let facilities = vec![
        CnesFacility {
            cnes_code: String::from("1112223"),
            name: String::from("UBS Centro"),
            facility_type: "ubs",
            managing_sphere: "municipal",
            address: String::from("Rua Principal"),
            neighborhood: None,
            lat: Some(-8.28),
            lon: Some(-35.97),
        },
        CnesFacility {
            cnes_code: String::from("4445556"),
            name: String::from("Hospital Regional"),
            facility_type: "hospital_or_upa",
            managing_sphere: "state",
            address: String::from("Av Estadual"),
            neighborhood: None,
            lat: Some(-8.29),
            lon: Some(-35.98),
        },
    ];

    let inserted = db
        .in_transaction(|tx| {
            persist_cnes_facilities_db(
                tx,
                "br-pe-caruaru",
                "PE",
                "Caruaru",
                Some(-8.28),
                Some(-35.97),
                &facilities,
                &b_idx,
                "2026-12-05T00:00:00Z",
            )
        })
        .expect("persist without FK failure");
    assert_eq!(inserted, 2);
}

#[tokio::test]
async fn sync_cnes_bulk_parses_estabelecimento_leitos_and_profissionais() {
    let (base, db_path) = setup_axis_b_test_db("cnes_bulk");
    let raw_dir = base.join("raw");
    let cnes_dir = raw_dir.join("cnes");
    std::fs::create_dir_all(&cnes_dir).expect("mkdir");

    let zip_path = cnes_dir.join("BASE_DE_DADOS_CNES_202610.ZIP");
    {
        let f = File::create(&zip_path).expect("zip");
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();

        zw.start_file("tbEstabelecimento202610.csv", opts).unwrap();
        zw.write_all(
            b"CO_UNIDADE;CO_CNES;CO_MUNICIPIO_GESTOR;NO_FANTASIA;NO_RAZAO_SOCIAL;NO_LOGRADOURO;NU_ENDERECO;NO_BAIRRO;TP_UNIDADE;CO_NATUREZA_JUR;CO_ESFERA_ADMINISTRATIVA;TP_GESTAO;NU_LATITUDE;NU_LONGITUDE;CO_MOTIVO_DESAB\n\
              2611600001;0001111;261160;HOSPITAL DA RESTAURACAO;SECRETARIA ESTADUAL DE SAUDE;AV GOV AGAMENON;10;DERBY;05;1023;2;E;-8.05;-34.89;\n\
              2611600002;0002222;261160;UBS BOA VISTA;PREFEITURA DO RECIFE;RUA DA AURORA;50;BOA VISTA;02;1031;1;M;-8.06;-34.88;\n\
              2611600003;0003333;261160;CLINICA PRIVADA X;PRIVADA LTDA;RUA X;1;CENTRO;36;2062;4;M;;;\n",
        )
        .unwrap();

        zw.start_file("rlEstabLeito202610.csv", opts).unwrap();
        zw.write_all(
            b"CO_UNIDADE;TP_LEITO;CO_LEITO;QT_EXIST;QT_SUS\n\
              2611600001;1;01;120;120\n\
              2611600001;3;74;20;20\n",
        )
        .unwrap();

        zw.start_file("tbCargaHorariaSus202610.csv", opts).unwrap();
        zw.write_all(
            b"CO_UNIDADE;CO_PROFISSIONAL_SUS;TP_SUS_NAO_SUS;CO_EQUIPE\n\
              2611600001;PROF1;S;\n\
              2611600001;PROF1;S;\n\
              2611600002;PROF2;S;EQ1\n",
        )
        .unwrap();

        zw.finish().unwrap();
    }

    let db = CivicSqlDb::open_sqlite(&db_path).expect("open");
    let rep = sync_cnes_bulk_db(&db, &raw_dir, Some("PE"), false)
        .await
        .expect("sync bulk");
    assert_eq!(rep.facilities_upserted, 2);
    assert_eq!(rep.total_leitos_sus, 140);
    assert_eq!(rep.total_leitos_uti, 20);

    let conn = open_connection(&db_path).expect("conn");
    let (is_trunc, src_tot, ref_per): (i64, Option<i64>, Option<String>) = conn
        .query_row(
            "SELECT is_truncated, source_total_records, reference_period FROM territory_data_provenance
             WHERE territory_id = 'br-pe-recife' AND source_code = 'cnes_datasus'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("prov");
    assert_eq!(is_trunc, 0);
    assert_eq!(src_tot, Some(2));
    assert_eq!(ref_per.as_deref(), Some("2026-10"));

    let profs: i64 = conn
        .query_row(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = 'br-pe-recife' AND metric_key = 'cnes_profissionais_sus'",
            [],
            |r| r.get(0),
        )
        .expect("profs");
    assert_eq!(profs, 20_000);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cnes_services_accepts_philanthropic_sus_3xxx_and_rejects_private_2xxx() {
    let list_json = br#"[
        {
            "id": "2611600101",
            "cnes": "0003101",
            "noFantasia": "SANTA CASA IMIP",
            "noEmpresarial": "FUNDACAO HOSPITALAR",
            "natJuridica": "3999",
            "atendeSus": "S"
        },
        {
            "id": "2611600102",
            "cnes": "0003102",
            "noFantasia": "HOSPITAL FILANTROPICO SEM SUS",
            "natJuridica": "3069",
            "atendeSus": "N"
        },
        {
            "id": "2611600103",
            "cnes": "0002103",
            "noFantasia": "HOSPITAL PRIVADO LUCRATIVO",
            "natJuridica": "2062",
            "atendeSus": "S"
        }
    ]"#;
    let mut details = HashMap::new();
    details.insert(
        String::from("2611600101"),
        br#"{"coTipoEstabelecimento":"05","dsTpUnidade":"HOSPITAL GERAL"}"#.to_vec(),
    );
    let out = parse_cnes_services_payload(
        list_json,
        &details,
        "https://cnes.datasus.gov.br/services/estabelecimentos?municipio=261160",
    );
    match out {
        OfficialFetchOutcome::Ingested { items, .. } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].cnes_code, "0003101");
            assert_eq!(items[0].managing_sphere, "community_nonprofit");
            assert_eq!(items[0].facility_type, "hospital_or_upa");
        }
        other => panic!("expected Ingested philanthropic SUS, got {other:?}"),
    }
}

#[tokio::test]
async fn cnes_bulk_admits_3xxx_sus_splits_uti_sus_vs_total_and_extracts_carga_and_equip() {
    let (base, db_path) = setup_axis_b_test_db("cnes_bulk_philanthropic_uti");
    let raw_dir = base.join("raw");
    let cnes_dir = raw_dir.join("cnes");
    std::fs::create_dir_all(&cnes_dir).expect("mkdir");

    let zip_path = cnes_dir.join("BASE_DE_DADOS_CNES_202610.ZIP");
    {
        let f = File::create(&zip_path).expect("zip");
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();

        zw.start_file("tbEstabelecimento202610.csv", opts).unwrap();
        zw.write_all(
            b"CO_UNIDADE;CO_CNES;CO_MUNICIPIO_GESTOR;NO_FANTASIA;NO_RAZAO_SOCIAL;NO_LOGRADOURO;NU_ENDERECO;NO_BAIRRO;TP_UNIDADE;CO_NATUREZA_JUR;CO_ESFERA_ADMINISTRATIVA;TP_GESTAO;NU_LATITUDE;NU_LONGITUDE;CO_MOTIVO_DESAB\n\
              2611600001;0001111;261160;HOSPITAL PUBLICO;SECRETARIA ESTADUAL;AV A;10;DERBY;05;1023;2;E;-8.05;-34.89;\n\
              2611600002;0002222;261160;SANTA CASA IMIP;ASSOCIACAO FILANTROPICA;AV B;20;COELHOS;05;3999;4;M;-8.06;-34.88;\n\
              2611600003;0003333;261160;INSTITUICAO SEM SUS;FUNDACAO PRIVADA;AV C;30;CENTRO;05;3069;4;M;;;\n\
              2611600004;0004444;261160;HOSPITAL PRIVADO;EMPRESA SA;AV D;40;BOA VIAGEM;05;2054;1;M;;;\n\
              2611600005;0005555;261160;CONSULTORIO PRIVADO;CLINICA LTDA;AV E;50;CENTRO;22;2062;4;M;;;\n",
        )
        .unwrap();

        zw.start_file("rlEstabLeito202610.csv", opts).unwrap();
        zw.write_all(
            b"CO_UNIDADE;TP_LEITO;CO_LEITO;QT_EXIST;QT_SUS\n\
              2611600001;1;01;50;50\n\
              2611600001;3;74;20;10\n\
              2611600002;3;77;15;12\n\
              2611600002;3;80;10;8\n\
              2611600004;3;74;30;5\n",
        )
        .unwrap();

        zw.start_file("tbCargaHorariaSus202610.csv", opts).unwrap();
        zw.write_all(
            b"CO_UNIDADE;CO_PROFISSIONAL_SUS;TP_SUS_NAO_SUS;CO_EQUIPE;QT_CARGA_HORARIA_AMBULATORIAL;QT_CARGA_HORARIA_HOSPITALAR\n\
              2611600001;PROF1;S;;20;40\n\
              2611600002;PROF2;S;;10;30\n\
              2611600003;PROF3;N;;15;0\n\
              2611600004;PROF4;S;;40;40\n\
              2611600005;PROF5;S;;10;0\n",
        )
        .unwrap();

        zw.start_file("tbEquipamento202610.csv", opts).unwrap();
        zw.write_all(
            b"CO_EQUIPAMENTO;DS_EQUIPAMENTO\n\
              65;RESPIRADOR/VENTILADOR\n\
              03;TOMOGRAFO COMPUTADORIZADO\n\
              83;APARELHO DE HEMODIALISE\n",
        )
        .unwrap();

        zw.start_file("rlEstabEquipamento202610.csv", opts).unwrap();
        zw.write_all(
            b"CO_UNIDADE;CO_EQUIPAMENTO;QT_EXISTENTE;QT_USO;IND_SUS\n\
              2611600001;65;12;10;1\n\
              2611600002;03;2;2;1\n\
              2611600002;83;8;6;1\n\
              2611600002;65;5;4;0\n",
        )
        .unwrap();

        zw.finish().unwrap();
    }

    let db = CivicSqlDb::open_sqlite(&db_path).expect("open");
    let rep = sync_cnes_bulk_db(&db, &raw_dir, Some("PE"), false)
        .await
        .expect("sync bulk");
    assert_eq!(rep.facilities_upserted, 3);
    assert_eq!(rep.private_sus_facilities_ingested, 1);
    assert_eq!(rep.private_2xxx_excluded, 1);
    assert_eq!(rep.total_leitos_sus, 85);
    assert_eq!(rep.total_leitos_uti_sus, 35);
    assert_eq!(rep.total_leitos_uti_total, 75);
    assert_eq!(rep.total_leitos_uti, 35);
    assert!(rep.total_leitos_uti_sus <= rep.total_leitos_sus);

    let conn = open_connection(&db_path).expect("conn");
    let imip_sphere: String = conn
        .query_row(
            "SELECT managing_sphere FROM public_facilities WHERE external_id = '0002222'",
            [],
            |r| r.get(0),
        )
        .expect("imip sphere");
    assert_eq!(imip_sphere, "community_nonprofit");

    let (priv_sphere, priv_meta_raw): (String, String) = conn
        .query_row(
            "SELECT managing_sphere, metadata_json FROM public_facilities WHERE external_id = '0004444'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("0004444");
    assert_eq!(priv_sphere, "community_nonprofit");
    let priv_meta: Value = serde_json::from_str(&priv_meta_raw).unwrap();
    assert_eq!(priv_meta["cnes_sphere_detail"], "private_sus_contracted");
    assert_eq!(priv_meta["private_sus_contracted"], true);

    let detail: String = conn
        .query_row(
            "SELECT detail FROM territory_data_provenance
             WHERE territory_id = 'br-pe-recife' AND source_code = 'cnes_datasus'",
            [],
            |r| r.get(0),
        )
        .expect("prov detail");
    assert!(
        detail.contains("85 leitos SUS (35 UTI SUS; 75 UTI total)"),
        "unexpected provenance detail: {detail}"
    );

    let get_metric = |k: &str| -> i64 {
        conn.query_row(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = 'br-pe-recife' AND metric_key = ?1",
            [k],
            |r| r.get(0),
        )
        .unwrap_or_else(|e| panic!("missing metric {k}: {e}"))
    };
    assert_eq!(get_metric("cnes_leitos_uti_sus"), 350_000);
    assert_eq!(get_metric("cnes_leitos_uti_total"), 750_000);
    assert_eq!(get_metric("cnes_leitos_uti_adulto_sus"), 150_000);
    assert_eq!(get_metric("cnes_leitos_uti_pediatrico_sus"), 120_000);
    assert_eq!(get_metric("cnes_leitos_uti_neonatal_sus"), 80_000);
    assert_eq!(get_metric("cnes_carga_horaria_amb_h"), 700_000);
    assert_eq!(get_metric("cnes_carga_horaria_hosp_h"), 1_100_000);
    assert_eq!(get_metric("cnes_equipamentos_respiradores_sus"), 100_000);
    assert_eq!(get_metric("cnes_equipamentos_tomografos_sus"), 20_000);
    assert_eq!(get_metric("cnes_equipamentos_dialise_sus"), 60_000);

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn cnes_bulk_parses_rl_estab_complementar_with_trimmed_co_tipo_leito_and_3xxx_prescan() {
    let (base, db_path) = setup_axis_b_test_db("cnes_bulk_complementar");
    let raw_dir = base.join("raw");
    let cnes_dir = raw_dir.join("cnes");
    std::fs::create_dir_all(&cnes_dir).expect("mkdir");

    let zip_path = cnes_dir.join("BASE_DE_DADOS_CNES_202610.ZIP");
    {
        let f = File::create(&zip_path).expect("zip");
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();

        zw.start_file("tbEstabelecimento202610.csv", opts).unwrap();
        zw.write_all(
            b"\"CO_UNIDADE\";\"CO_CNES\";\"CO_MUNICIPIO_GESTOR\";\"NO_FANTASIA\";\"NO_RAZAO_SOCIAL\";\"NO_LOGRADOURO\";\"NU_ENDERECO\";\"NO_BAIRRO\";\"TP_UNIDADE\";\"CO_NATUREZA_JUR\";\"CO_ESFERA_ADMINISTRATIVA\";\"TP_GESTAO\";\"NU_LATITUDE\";\"NU_LONGITUDE\";\"CO_MOTIVO_DESAB\"\n\
              \"2611600001\";\"0001111\";\"261160\";\"HOSPITAL PUBLICO\";\"SECRETARIA ESTADUAL\";\"AV A\";\"10\";\"DERBY\";\"05\";\"1023\";\"2\";\"E\";\"-8.05\";\"-34.89\";\"\"\n\
              \"2611600002\";\"0002222\";\"261160\";\"SANTA CASA COMPLEMENTAR\";\"ASSOCIACAO FILANTROPICA\";\"AV B\";\"20\";\"COELHOS\";\"05\";\"3999\";\"4\";\"M\";\"-8.06\";\"-34.88\";\"\"\n\
              \"2611600003\";\"0003333\";\"261160\";\"PRIVADA SEM SUS\";\"EMPRESA LTDA\";\"AV C\";\"30\";\"CENTRO\";\"05\";\"2062\";\"4\";\"M\";\"\";\"\";\"\"\n",
        )
        .unwrap();

        zw.start_file("rlEstabComplementar202610.csv", opts).unwrap();
        zw.write_all(
            b"\"CO_UNIDADE\";\"CO_LEITO\";\"CO_TIPO_LEITO\";\"TP_LEITO\";\"QT_EXIST\";\"QT_CONTR\";\"QT_SUS\"\n\
              \"2611600001\";\"01\";\"1 \";\"\";\"40\";\"0\";\"40\"\n\
              \"2611600001\";\"74\";\"3 \";\"\";\"16\";\"0\";\"10\"\n\
              \"2611600002\";\"77\";\"3 \";\"\";\"12\";\"0\";\"8\"\n\
              \"2611600002\";\"80\";\"3 \";\"\";\"10\";\"0\";\"6\"\n\
              \"2611600002\";\"99\";\"3 \";\"\";\"5\";\"0\";\"4\"\n\
              \"2611600003\";\"74\";\"3 \";\"\";\"20\";\"0\";\"2\"\n",
        )
        .unwrap();

        zw.finish().unwrap();
    }

    let db = CivicSqlDb::open_sqlite(&db_path).expect("open");
    let rep = sync_cnes_bulk_db(&db, &raw_dir, Some("PE"), false)
        .await
        .expect("sync bulk");
    assert_eq!(rep.facilities_upserted, 3);
    assert_eq!(rep.private_sus_facilities_ingested, 1);
    assert_eq!(rep.total_leitos_sus, 70);
    assert_eq!(rep.total_leitos_uti_sus, 30);
    assert_eq!(rep.total_leitos_uti_total, 63);
    assert_eq!(rep.total_leitos_uti, 30);
    assert!(rep.total_leitos_uti_sus <= rep.total_leitos_sus);

    let conn = open_connection(&db_path).expect("conn");
    let get_metric = |k: &str| -> i64 {
        conn.query_row(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = 'br-pe-recife' AND metric_key = ?1",
            [k],
            |r| r.get(0),
        )
        .unwrap_or_else(|e| panic!("missing metric {k}: {e}"))
    };
    assert_eq!(get_metric("cnes_leitos_total"), 1_030_000);
    assert_eq!(get_metric("cnes_leitos_sus"), 700_000);
    assert_eq!(get_metric("cnes_leitos_uti_sus"), 300_000);
    assert_eq!(get_metric("cnes_leitos_uti_total"), 630_000);
    assert_eq!(get_metric("cnes_leitos_uti_adulto_sus"), 120_000);
    assert_eq!(get_metric("cnes_leitos_uti_pediatrico_sus"), 80_000);
    assert_eq!(get_metric("cnes_leitos_uti_neonatal_sus"), 60_000);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cnes_online_flags_truncation_above_250_and_maps_indigenous_and_parto_codes_uniformly() {
    for code in [71, 72, 74] {
        assert_eq!(classify_cnes_unit_type(code, None, "UNIDADE"), Some("ubs"));
        assert_eq!(classify_cnes_bulk_facility_type(code, "UNIDADE"), "ubs");
    }
    for code in [61, 62] {
        assert_eq!(
            classify_cnes_unit_type(code, None, "UNIDADE"),
            Some("hospital_or_upa")
        );
        assert_eq!(
            classify_cnes_bulk_facility_type(code, "UNIDADE"),
            "hospital_or_upa"
        );
    }

    let api_payload = br#"{"estabelecimentos":[
        {"codigo_cnes":"71001","codigo_tipo_unidade":71,"nome_fantasia":"POLO INDIGENA","descricao_esfera_administrativa":"FEDERAL"},
        {"codigo_cnes":"61001","codigo_tipo_unidade":61,"nome_fantasia":"CENTRO PARTO NORMAL","descricao_esfera_administrativa":"MUNICIPAL"},
        {"codigo_cnes":"62001","codigo_tipo_unidade":62,"nome_fantasia":"HOSPITAL DIA","descricao_esfera_administrativa":"ESTADUAL"}
    ]}"#;
    let api_out = parse_cnes_responses(
        &[api_payload.as_slice()],
        "https://apidadosabertos.saude.gov.br/cnes/estabelecimentos",
    );
    match api_out {
        OfficialFetchOutcome::Ingested { items, .. } => {
            assert_eq!(items.len(), 3);
            assert_eq!(items[0].facility_type, "ubs");
            assert_eq!(items[1].facility_type, "hospital_or_upa");
            assert_eq!(items[2].facility_type, "hospital_or_upa");
        }
        other => panic!("expected Ingested, got {other:?}"),
    }

    let mut arr = Vec::new();
    let mut details = HashMap::new();
    for i in 0..255_usize {
        let id = format!("261160{:04}", i + 1);
        let cnes = format!("{:07}", i + 1);
        arr.push(json!({
            "id": id,
            "cnes": cnes,
            "noFantasia": format!("UBS UNIDADE {i}"),
            "natJuridica": "1031",
            "atendeSus": "S",
            "coEsferaAdministrativa": "1"
        }));
        if i < MAX_CNES_DETAIL_REQUESTS_PER_CITY {
            details.insert(
                id,
                serde_json::to_vec(&json!({
                    "coTipoEstabelecimento": if i == 0 { "72" } else { "02" }
                }))
                .unwrap(),
            );
        }
    }
    let list_bytes = serde_json::to_vec(&arr).unwrap();
    let res = parse_cnes_services_payload_with_meta(
        &list_bytes,
        &details,
        "https://cnes.datasus.gov.br/services/estabelecimentos?municipio=261160",
        None,
    );
    assert!(res.is_truncated);
    assert_eq!(res.source_total_records, Some(255));
    assert!(matches!(res.outcome, OfficialFetchOutcome::Ingested { .. }));
}

#[tokio::test]
async fn cnes_bulk_prioritizes_co_municipio_over_gestor_and_flags_tp_gestao_e_divergence() {
    let (base, db_path) = setup_axis_b_test_db("cnes_co_mun_prio");
    let raw_dir = base.join("raw");
    let cnes_dir = raw_dir.join("cnes");
    std::fs::create_dir_all(&cnes_dir).expect("mkdir");

    {
        let conn = open_connection(&db_path).expect("conn");
        conn.execute(
            "UPDATE territories SET centroid_lat = -8.05, centroid_lon = -34.89 WHERE id = 'br-pe-recife'",
            [],
        )
        .expect("upd recife");
        conn.execute(
            "INSERT OR IGNORE INTO territories (id, parent_id, level, name, ibge_code, centroid_lat, centroid_lon, created_at)
             VALUES ('br-pe-caruaru', 'br-pe', 'municipality', 'Caruaru', '2604106', -8.28, -35.97, '2026-01-01T00:00:00Z')",
            [],
        )
        .expect("ins caruaru");
    }

    let zip_path = cnes_dir.join("BASE_DE_DADOS_CNES_202610.ZIP");
    {
        let f = File::create(&zip_path).expect("zip");
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("tbEstabelecimento202610.csv", opts).unwrap();
        zw.write_all(
            b"CO_UNIDADE;CO_CNES;CO_MUNICIPIO;CODUFMUN;CO_MUNICIPIO_GESTOR;NO_FANTASIA;NO_RAZAO_SOCIAL;TP_UNIDADE;CO_NATUREZA_JUR;CO_ESFERA_ADMINISTRATIVA;TP_GESTAO;NU_LATITUDE;NU_LONGITUDE;CO_MOTIVO_DESAB\n\
              2604100001;0009001;260410;;261160;HOSPITAL REGIONAL DO AGRESTE;SES PE;05;1023;2;E;-8.28;-35.97;\n\
              2611600002;0009002;;;261160;HOSPITAL ESTADUAL SEM CO_MUN;SES PE;62;1023;2;E;-8.28;-35.97;\n\
              2604100003;0009003;;260410;261160;POLO BASE INDIGENA;SESAI;71;1015;3;M;-8.29;-35.96;\n",
        )
        .unwrap();
        zw.finish().unwrap();
    }

    let db = CivicSqlDb::open_sqlite(&db_path).expect("open");
    let rep = sync_cnes_bulk_db(&db, &raw_dir, Some("PE"), false)
        .await
        .expect("sync bulk");
    assert_eq!(rep.facilities_upserted, 3);

    let conn = open_connection(&db_path).expect("conn");
    let (tid1, meta1_raw): (String, String) = conn
        .query_row(
            "SELECT territory_id, metadata_json FROM public_facilities WHERE external_id = '0009001'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("0009001");
    assert_eq!(tid1, "br-pe-caruaru");
    let meta1: Value = serde_json::from_str(&meta1_raw).unwrap();
    assert_eq!(meta1["gestor_location_divergence"], true);

    let (tid2, ftype2, meta2_raw): (String, String, String) = conn
        .query_row(
            "SELECT territory_id, facility_type, metadata_json FROM public_facilities WHERE external_id = '0009002'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("0009002");
    assert_eq!(tid2, "br-pe-recife");
    assert_eq!(ftype2, "hospital_or_upa");
    let meta2: Value = serde_json::from_str(&meta2_raw).unwrap();
    assert_eq!(meta2["gestor_location_divergence"], true);
    assert_eq!(meta2["resolved_via_gestor_fallback"], true);

    let (tid3, ftype3): (String, String) = conn
        .query_row(
            "SELECT territory_id, facility_type FROM public_facilities WHERE external_id = '0009003'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("0009003");
    assert_eq!(tid3, "br-pe-caruaru");
    assert_eq!(ftype3, "ubs");

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cnes_private_2xxx_gate_anti_sentinel_and_samu_192() {
    assert_eq!(
        infer_bulk_cnes_sphere(
            "2062",
            "",
            "M",
            "HOSPITAL PRIVADO SUS",
            true,
            false,
            5,
            "hospital_or_upa"
        ),
        Some(("community_nonprofit", true))
    );
    assert_eq!(
        infer_bulk_cnes_sphere(
            "2062",
            "",
            "M",
            "HOSPITAL PRIVADO CARGA",
            false,
            true,
            5,
            "hospital_or_upa"
        ),
        Some(("community_nonprofit", true))
    );
    assert_eq!(
        infer_bulk_cnes_sphere(
            "2062",
            "",
            "M",
            "CONSULTORIO ISOLADO",
            true,
            true,
            22,
            "other"
        ),
        None
    );
    assert_eq!(
        infer_bulk_cnes_sphere(
            "2062",
            "",
            "M",
            "CLINICA PRIVADA SEM SUS",
            false,
            false,
            5,
            "hospital_or_upa"
        ),
        None
    );
    assert_eq!(
        infer_bulk_cnes_sphere("2062", "", "M", "POSTO PRIVADO", true, true, 2, "ubs"),
        None
    );
    assert!(!is_valid_cnes_id(""));
    assert!(!is_valid_cnes_id("0000000"));
    assert!(!is_valid_cnes_id("999999999"));
    assert!(!is_valid_cnes_id("NAO INFORMADO"));
    assert!(is_valid_cnes_id("1234567890"));
}

#[test]
fn cnes_deduplicates_esf_teams_and_skips_deactivated_rows() {
    use std::collections::HashMap;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    let tmp = std::env::temp_dir().join(format!("capiba_cnes_esf_dedup_{}.zip", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    {
        let file = std::fs::File::create(&tmp).unwrap();
        let mut zw = zip::ZipWriter::new(file);
        let opts = SimpleFileOptions::default();
        zw.start_file("tbEquipe202602.csv", opts).unwrap();
        zw.write_all(
            b"CO_UNIDADE;CO_MUNICIPIO;CO_INE;CO_EQUIPE;SEQ_EQUIPE;DT_DESATIVACAO\n\
              U1;261160;0001234567;EQ1;10;\n\
              U1;261160;0001234567;EQ2;11;\n\
              U1;261160;0009999999;EQ9;12;202501\n",
        )
        .unwrap();
        zw.finish().unwrap();
    }

    let f = std::fs::File::open(&tmp).unwrap();
    let mut archive = zip::ZipArchive::new(f).unwrap();
    let mut unit_to_mun = HashMap::new();
    unit_to_mun.insert(String::from("U1"), String::from("br-pe-recife"));
    let mun_by_ibge6 = HashMap::new();
    let mut cap_by_mun = HashMap::new();
    let mut cap = CnesMunCapacity::default();
    // Carga horária provisória inserida antes de tbEquipe deve ser substituída, nunca somada em dobro.
    cap.equipes_hashes.insert(111_u128);
    cap.equipes_hashes.insert(222_u128);
    cap_by_mun.insert(String::from("br-pe-recife"), cap);

    parse_teams_from_zip(
        &mut archive,
        Some(0),
        &unit_to_mun,
        &mun_by_ibge6,
        "test-salt",
        &mut cap_by_mun,
    )
    .expect("parse teams");

    assert_eq!(cap_by_mun["br-pe-recife"].equipes_hashes.len(), 1);
    let _ = std::fs::remove_file(&tmp);
}
