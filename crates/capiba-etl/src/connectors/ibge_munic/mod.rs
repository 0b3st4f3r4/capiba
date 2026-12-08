//! IBGE MUNIC 2023/2024 official institutional capacity connector (Axis C).

mod parse;
mod persist;
mod specs;

pub use persist::sync_ibge_munic_db;
pub use specs::{IBGE_MUNIC_2023_URL, IBGE_MUNIC_2024_URL, MunicSyncReport};

pub(crate) use parse::{
    MunicAnswer, MunicPoint, parse_munic_council_quality, parse_munic_recursos_humanos,
    parse_munic_sheets,
};
pub(crate) use persist::persist_munic_points_db;
pub(crate) use specs::{MunicCouncilQualitySpec, MunicVarSpec};

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{Cursor, Write};
    use std::path::Path;

    use capiba_store::db::{init_schema, open_connection};
    use capiba_store::ledger_repo::utc_now_iso;
    use capiba_store::sql_db::CivicSqlDb;
    use zip::write::SimpleFileOptions;

    use crate::common::xlsx::read_xlsx_named_sheets_from_bytes;

    use super::parse::parse_munic_indicator_value;
    use super::specs::{MUNIC_2024_COUNCIL_QUALITY_SPECS, MUNIC_2024_SPECS};
    use super::*;

    fn build_multi_sheet_xlsx(sheets: &[(&str, &str)], shared: &[&str]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();

            let mut ss_xml = String::from(
                r#"<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">"#,
            );
            for s in shared {
                ss_xml.push_str(&format!("<si><t>{s}</t></si>"));
            }
            ss_xml.push_str("</sst>");
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(ss_xml.as_bytes()).unwrap();

            let mut wb_xml = String::from(
                r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>"#,
            );
            let mut rels_xml = String::from(
                r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
            );
            for (idx, (name, body)) in sheets.iter().enumerate() {
                let n = idx + 1;
                wb_xml.push_str(&format!(r#"<sheet name="{name}" sheetId="{n}" r:id="rId{n}"/>"#));
                rels_xml.push_str(&format!(
                    r#"<Relationship Id="rId{n}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{n}.xml"/>"#
                ));
                zw.start_file(format!("xl/worksheets/sheet{n}.xml"), opts)
                    .unwrap();
                zw.write_all(body.as_bytes()).unwrap();
            }
            wb_xml.push_str("</sheets></workbook>");
            rels_xml.push_str("</Relationships>");

            zw.start_file("xl/workbook.xml", opts).unwrap();
            zw.write_all(wb_xml.as_bytes()).unwrap();
            zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
            zw.write_all(rels_xml.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn multi_sheet_xlsx_parses_munic_headers() {
        let munic_bytes = build_multi_sheet_xlsx(
            &[
                (
                    "Dicionário",
                    r#"<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Ignorar</t></is></c></row></sheetData></worksheet>"#,
                ),
                (
                    "Governanca",
                    r#"<worksheet><sheetData>
                        <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c></row>
                        <row r="2"><c r="A2"><v>2611606</v></c><c r="B2" t="s"><v>3</v></c><c r="C2" t="s"><v>4</v></c></row>
                    </sheetData></worksheet>"#,
                ),
            ],
            &["Cod Munic", "Mgov01", "Mgov09", "Sim", "Não"],
        );
        let sheets = read_xlsx_named_sheets_from_bytes(&munic_bytes, &["Governanca"]).expect("xlsx");
        let (pts, read_names) = parse_munic_sheets(
            &sheets,
            MUNIC_2024_SPECS,
            2024,
            IBGE_MUNIC_2024_URL,
            "munic_capacidade_institucional_2024_pct",
        );
        assert_eq!(read_names, vec!["2024:Governanca"]);
        // 2 item indicators + 3 count indicators; quorum (< 5) omits composite %
        assert_eq!(pts.len(), 5);
        assert!(pts.iter().any(|p| p.metric_key == "munic_lei_acesso_informacao" && (p.value - 1.0).abs() < 1e-6));
        assert!(pts.iter().any(|p| p.metric_key == "munic_controle_interno" && p.value.abs() < 1e-6));
        assert!(pts.iter().any(|p| p.metric_key == "munic_itens_atendidos" && (p.value - 1.0).abs() < 1e-6 && p.unit == "itens"));
        assert!(pts.iter().any(|p| p.metric_key == "munic_itens_em_elaboracao" && p.value.abs() < 1e-6 && p.unit == "itens"));
        assert!(pts.iter().any(|p| p.metric_key == "munic_itens_respondidos" && (p.value - 2.0).abs() < 1e-6 && p.unit == "itens"));
        assert!(!pts.iter().any(|p| p.metric_key == "munic_capacidade_institucional_2024_pct"));
    }

    #[test]
    fn munic_negates_structure_absence_isolates_in_progress_and_enforces_quorum() {
        for neg in [
            "Inexistente",
            "Sem estrutura",
            "Não há",
            "Nenhum",
            "Nenhuma",
            "Não existe",
            "Não possui",
            "Não",
        ] {
            assert_eq!(
                parse_munic_indicator_value(neg, true),
                MunicAnswer::No,
                "structure negation '{neg}' must map to No, never Yes"
            );
        }
        assert_eq!(
            parse_munic_indicator_value("Secretaria exclusiva", true),
            MunicAnswer::Yes
        );
        assert_eq!(
            parse_munic_indicator_value("Setor subordinado a outra secretaria", true),
            MunicAnswer::Yes
        );
        for missing in ["Recusa", "Não informou", "Não sabe", "Não aplicável", "-", ""] {
            assert_eq!(
                parse_munic_indicator_value(missing, true),
                MunicAnswer::Missing,
                "missing token '{missing}' must map to Missing"
            );
        }
        assert_eq!(
            parse_munic_indicator_value("Em elaboração", false),
            MunicAnswer::InProgress
        );

        let mut sheets = BTreeMap::new();
        sheets.insert(
            String::from("Governanca"),
            vec![
                vec![
                    String::from("CodMun"),
                    String::from("mgov01"),
                    String::from("mgov09"),
                    String::from("mgov36"),
                ],
                vec![
                    String::from("2611606"),
                    String::from("Sim"),
                    String::from("Sim"),
                    String::from("Recusa"),
                ],
                vec![
                    String::from("2609600"),
                    String::from("Sim"),
                    String::from("Sim"),
                    String::from("Não informou"),
                ],
            ],
        );
        sheets.insert(
            String::from("Transporte e mobilidade urbana"),
            vec![
                vec![
                    String::from("CodMun"),
                    String::from("mtra01"),
                    String::from("mtra07"),
                    String::from("mtra10"),
                ],
                vec![
                    String::from("2611606"),
                    String::from("Inexistente"),
                    String::from("Em elaboração"),
                    String::from("Não"),
                ],
                vec![
                    String::from("2609600"),
                    String::from("Recusa"),
                    String::from("Não sabe"),
                    String::from("-"),
                ],
            ],
        );

        let (pts, _) = parse_munic_sheets(
            &sheets,
            MUNIC_2024_SPECS,
            2024,
            IBGE_MUNIC_2024_URL,
            "munic_capacidade_institucional_2024_pct",
        );

        assert!(!pts.iter().any(|p| (p.value - 0.5).abs() < 1e-6));

        let a_pts: Vec<&MunicPoint> = pts.iter().filter(|p| p.ibge7 == "2611606").collect();
        assert!(a_pts
            .iter()
            .any(|p| p.metric_key == "munic_orgao_transporte" && p.value.abs() < 1e-6));
        assert!(!a_pts.iter().any(|p| p.metric_key == "munic_plano_transporte"));
        assert!(a_pts.iter().any(|p| {
            p.metric_key == "munic_itens_atendidos" && (p.value - 2.0).abs() < 1e-6 && p.unit == "itens"
        }));
        assert!(a_pts.iter().any(|p| {
            p.metric_key == "munic_itens_em_elaboracao" && (p.value - 1.0).abs() < 1e-6 && p.unit == "itens"
        }));
        assert!(a_pts.iter().any(|p| {
            p.metric_key == "munic_itens_respondidos" && (p.value - 5.0).abs() < 1e-6 && p.unit == "itens"
        }));
        assert!(a_pts.iter().any(|p| {
            p.metric_key == "munic_capacidade_institucional_2024_pct" && (p.value - 40.0).abs() < 1e-6
        }));

        let b_pts: Vec<&MunicPoint> = pts.iter().filter(|p| p.ibge7 == "2609600").collect();
        assert!(b_pts.iter().any(|p| {
            p.metric_key == "munic_itens_atendidos" && (p.value - 2.0).abs() < 1e-6
        }));
        assert!(b_pts.iter().any(|p| {
            p.metric_key == "munic_itens_respondidos" && (p.value - 2.0).abs() < 1e-6
        }));
        assert!(!b_pts
            .iter()
            .any(|p| p.metric_key == "munic_capacidade_institucional_2024_pct"));
    }

    #[test]
    fn munic_normalizes_accented_sheets_and_updates_unit_on_conflict() {
        let mut sheets = BTreeMap::new();
        sheets.insert(
            String::from("Governança"),
            vec![
                vec![String::from("CodMun"), String::from("mgov01")],
                vec![String::from("2611606"), String::from("Sim")],
            ],
        );
        sheets.insert(
            String::from("Habitação"),
            vec![
                vec![String::from("CodMun"), String::from("mhab01")],
                vec![String::from("2611606"), String::from("Secretaria exclusiva")],
            ],
        );
        let (pts, read_names) = parse_munic_sheets(
            &sheets,
            MUNIC_2024_SPECS,
            2024,
            IBGE_MUNIC_2024_URL,
            "munic_capacidade_institucional_2024_pct",
        );
        assert_eq!(read_names, vec!["2024:Governanca", "2024:Habitacao"]);
        assert!(pts.iter().any(|p| p.metric_key == "munic_lei_acesso_informacao"));
        assert!(pts.iter().any(|p| p.metric_key == "munic_orgao_habitacao"));

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}');"
        ))
        .expect("seed");
        let db = CivicSqlDb::from_sqlite_connection(conn);

        persist_munic_points_db(&db, &pts, "sha-munic-trunc", None, true).expect("munic trunc");
        let munic_trunc = db
            .query_opt(
                "SELECT is_truncated FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'ibge_munic_capacidade'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(munic_trunc, 1);

        // Verify ON CONFLICT DO UPDATE updates `unit`
        let updated_pts = vec![MunicPoint {
            ibge7: String::from("2611606"),
            year: 2024,
            metric_key: "munic_lei_acesso_informacao",
            value: 1.0,
            unit: "flag_0_1",
            source_url: IBGE_MUNIC_2024_URL,
        }];
        persist_munic_points_db(&db, &updated_pts, "sha-munic-unit", None, false).expect("unit upd");
        let unit = db
            .query_opt(
                "SELECT unit FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'munic_lei_acesso_informacao' AND reference_year = 2024",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert_eq!(unit, "flag_0_1");
    }

    #[test]
    fn parses_munic_council_deliberative_and_meetings_quality() {
        let mut sheets = BTreeMap::new();
        sheets.insert(
            String::from("Governanca"),
            vec![
                vec![String::from("CodMun"), String::from("mgov272"), String::from("mgov28")],
                vec![String::from("2611606"), String::from("Sim"), String::from("6")],
                vec![String::from("2609600"), String::from("Não"), String::from("0")],
            ],
        );
        sheets.insert(
            String::from("Habitacao"),
            vec![
                vec![String::from("CodMun"), String::from("mhab112"), String::from("mhab12")],
                vec![String::from("2611606"), String::from("Não"), String::from("4.0")],
                vec![String::from("2609600"), String::from("-"), String::from("-")],
            ],
        );
        let pts = parse_munic_council_quality(
            &sheets,
            MUNIC_2024_COUNCIL_QUALITY_SPECS,
            2024,
            IBGE_MUNIC_2024_URL,
        );
        let get = |ibge: &str, key: &str| -> Option<f64> {
            pts.iter()
                .find(|p| p.ibge7 == ibge && p.metric_key == key)
                .map(|p| p.value)
        };
        assert_eq!(get("2611606", "munic_conselhos_deliberativos_count"), Some(1.0));
        assert_eq!(get("2611606", "munic_conselhos_ativos_12m_count"), Some(2.0));
        assert_eq!(get("2611606", "munic_conselhos_reunioes_12m_total"), Some(10.0));
        assert_eq!(get("2609600", "munic_conselhos_deliberativos_count"), Some(0.0));
        assert_eq!(get("2609600", "munic_conselhos_ativos_12m_count"), Some(0.0));
        assert_eq!(get("2609600", "munic_conselhos_reunioes_12m_total"), Some(0.0));
    }

    #[test]
    fn parses_munic_recursos_humanos_2023_and_2024_separating_direta_and_indireta() {
        let mut s24 = BTreeMap::new();
        s24.insert(
            String::from("Recursos humanos"),
            vec![
                vec![
                    String::from("CodMun"),
                    String::from("MREH011"),
                    String::from("MREH012"),
                    String::from("MREH013"),
                    String::from("MREH015"),
                    String::from("MREH016"),
                    String::from("MREH02"),
                    String::from("MREH031"),
                    String::from("MREH032"),
                    String::from("MREH033"),
                    String::from("MREH035"),
                    String::from("MREH036"),
                ],
                vec![
                    String::from("2611606"),
                    String::from("700"),
                    String::from("50"),
                    String::from("150"),
                    String::from("100"),
                    String::from("1000"),
                    String::from("Sim"),
                    String::from("20"),
                    String::from("10"),
                    String::from("5"),
                    String::from("0"),
                    String::from("35"),
                ],
                vec![
                    String::from("2609600"),
                    String::from("500"),
                    String::from("0"),
                    String::from("100"),
                    String::from("100"),
                    String::from("700"),
                    String::from("Não"),
                    String::from("-"),
                    String::from("-"),
                    String::from("-"),
                    String::from("-"),
                    String::from("-"),
                ],
            ],
        );
        let pts24 = parse_munic_recursos_humanos(&s24, 2024, IBGE_MUNIC_2024_URL);
        let get = |ibge: &str, key: &str| -> Option<f64> {
            pts24
                .iter()
                .find(|p| p.ibge7 == ibge && p.metric_key == key)
                .map(|p| p.value)
        };
        assert_eq!(get("2611606", "munic_rh_direta_estatutarios"), Some(700.0));
        assert_eq!(get("2611606", "munic_rh_direta_total"), Some(1000.0));
        assert_eq!(get("2611606", "munic_rh_direta_precarios_pct"), Some(25.0));
        assert_eq!(get("2611606", "munic_rh_indireta_total"), Some(35.0));
        assert_eq!(get("2609600", "munic_rh_indireta_total"), None);
    }
}
