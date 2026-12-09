//! Parsers for IBGE MUNIC 2023/2024 governance, council quality, and human resources sheets.

use std::collections::{BTreeMap, HashMap};

use capiba_core::cpf::normalize_pt_ascii;

use crate::common::csv::normalize_header_key;
use crate::connectors::axis_c_common::parse_ibge7_cell;

use super::specs::{MunicCouncilQualitySpec, MunicVarSpec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MunicAnswer {
    Yes,
    InProgress,
    No,
    Missing,
}

#[derive(Debug, Default, Clone, Copy)]
struct MunicScoreAcc {
    yes: usize,
    in_progress: usize,
    answered: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct MunicPoint {
    pub ibge7: String,
    pub year: i64,
    pub metric_key: &'static str,
    pub value: f64,
    pub unit: &'static str,
    pub source_url: &'static str,
}

#[derive(Debug, Default, Clone, Copy)]
struct MunicCouncilQualityAcc {
    observed: bool,
    deliberativos: usize,
    ativos_12m: usize,
    reunioes_12m: usize,
}

fn find_munic_sheet<'a>(
    sheets: &'a BTreeMap<String, Vec<Vec<String>>>,
    sheet_name: &str,
) -> Option<&'a Vec<Vec<String>>> {
    let wanted_norm = normalize_pt_ascii(sheet_name);
    sheets.get(sheet_name).or_else(|| {
        sheets
            .iter()
            .find(|(k, _)| {
                k.trim().eq_ignore_ascii_case(sheet_name) || normalize_pt_ascii(k) == wanted_norm
            })
            .map(|(_, v)| v)
    })
}

fn find_codmun_header(rows: &[Vec<String>]) -> Option<(usize, HashMap<String, usize>, usize)> {
    let (hdr_idx, headers) = rows.iter().enumerate().find_map(|(idx, row)| {
        let map: HashMap<String, usize> = row
            .iter()
            .enumerate()
            .map(|(c, v)| (normalize_header_key(v), c))
            .collect();
        let has_cod = map.contains_key("codmun") || map.contains_key("cod_munic");
        has_cod.then_some((idx, map))
    })?;
    let i_cod = headers
        .get("codmun")
        .or_else(|| headers.get("cod_munic"))
        .copied()
        .unwrap_or(0);
    Some((hdr_idx, headers, i_cod))
}

pub(crate) fn parse_munic_indicator_value(raw: &str, is_structure_kind: bool) -> MunicAnswer {
    let trimmed = raw.trim();
    // Rejeita caractere de substituição UTF-8/CP1252 (\u{FFFD}) e erros de planilha (#DIV/0!, #N/A, #REF!, #VALUE!)
    if raw.contains('\u{FFFD}') || trimmed.starts_with('#') {
        return MunicAnswer::Missing;
    }
    let norm = normalize_pt_ascii(trimmed);
    if norm.is_empty()
        || norm == "-"
        || norm == "."
        || norm == ".."
        || norm == "..."
        || norm == "x"
        || norm == "null"
        || norm == "na"
        || norm == "n/a"
        || norm == "n/d"
        || norm == "nd"
        || norm == "div/0"
        || norm == "div 0"
        || norm.contains("div/0")
        || norm.contains("erro")
        || norm.contains("recusa")
        || norm.contains("nao informou")
        || norm.contains("nao informado")
        || norm.contains("nao sabe")
        || norm.contains("nao aplicavel")
        || norm.contains("nao se aplica")
        || norm.contains("sem informacao")
        || norm.contains("ignorado")
    {
        return MunicAnswer::Missing;
    }
    if norm.contains("em elaboracao") {
        return MunicAnswer::InProgress;
    }
    if is_structure_kind {
        // Recognize official negation tokens BEFORE scoring a structure as present
        if norm == "nao"
            || norm.starts_with("nao ")
            || norm.contains("nao possui")
            || norm.contains("inexistente")
            || norm.contains("sem estrutura")
            || norm.contains("sem orgao")
            || norm.starts_with("sem ")
            || norm.contains("nao ha")
            || norm.contains("nenhum")
            || norm.contains("nao existe")
            || norm.contains("nao tem")
            || norm == "0"
        {
            return MunicAnswer::No;
        }
        // Só pontua estrutura como presente (Yes) para descritores positivos explícitos
        if norm == "sim"
            || norm.starts_with("sim ")
            || norm == "1"
            || norm.starts_with("possui")
            || norm.starts_with("existe")
            || norm.contains("secretaria")
            || norm.contains("setor")
            || norm.contains("orgao")
            || norm.contains("departamento")
            || norm.contains("coordenadoria")
            || norm.contains("diretoria")
            || norm.contains("superintendencia")
            || norm.contains("gerencia")
            || norm.contains("nucleo")
            || norm.contains("autarquia")
            || norm.contains("fundacao")
            || norm.contains("instituto")
            || norm.contains("agencia")
            || norm.contains("empresa")
            || norm.contains("gabinete")
            || norm.contains("assessoria")
            || norm.contains("divisao")
            || norm.contains("unidade")
            || norm.contains("subordinad")
            || norm.contains("conjunt")
            || norm.contains("exclusiv")
            || norm.contains("vinculad")
            || norm.contains("conselho")
            || norm.contains("comite")
            || norm.contains("ouvidoria")
            || norm.contains("programa")
            || norm.contains("politica")
        {
            return MunicAnswer::Yes;
        }
        return MunicAnswer::Missing;
    }
    if norm == "sim" || norm.starts_with("sim ") || norm.starts_with("possui") || norm == "1" {
        MunicAnswer::Yes
    } else if norm == "nao"
        || norm.starts_with("nao ")
        || norm.contains("nao possui")
        || norm.contains("nao disponibiliza")
        || norm.contains("inexistente")
        || norm.contains("nao ha")
        || norm.contains("nenhum")
        || norm.contains("nao existe")
        || norm == "0"
    {
        MunicAnswer::No
    } else {
        MunicAnswer::Missing
    }
}

pub(crate) fn parse_munic_sheets(
    sheets: &BTreeMap<String, Vec<Vec<String>>>,
    specs: &[(&str, &[MunicVarSpec])],
    year: i64,
    source_url: &'static str,
    composite_metric_key: &'static str,
) -> (Vec<MunicPoint>, Vec<String>) {
    let mut points = Vec::new();
    let mut read_sheets = Vec::new();
    let mut score_acc: BTreeMap<String, MunicScoreAcc> = BTreeMap::new();
    let mut total_mapped_vars = 0_usize;

    for &(sheet_name, var_specs) in specs {
        let Some(rows) = find_munic_sheet(sheets, sheet_name) else {
            continue;
        };
        let Some((hdr_idx, headers, i_cod)) = find_codmun_header(rows) else {
            continue;
        };
        read_sheets.push(format!("{year}:{sheet_name}"));

        let mapped_vars: Vec<(usize, &MunicVarSpec)> = var_specs
            .iter()
            .filter_map(|vs| headers.get(vs.col_key).map(|&col| (col, vs)))
            .collect();
        total_mapped_vars += mapped_vars.len();

        for row in rows.iter().skip(hdr_idx + 1) {
            let Some(ibge7) = row.get(i_cod).and_then(|s| parse_ibge7_cell(s)) else {
                continue;
            };
            for &(col_idx, vs) in &mapped_vars {
                let Some(raw) = row.get(col_idx) else {
                    continue;
                };
                match parse_munic_indicator_value(raw, vs.is_structure_kind) {
                    MunicAnswer::Yes => {
                        points.push(MunicPoint {
                            ibge7: ibge7.clone(),
                            year,
                            metric_key: vs.metric_key,
                            value: 1.0,
                            unit: "indicador_0_1",
                            source_url,
                        });
                        let entry = score_acc.entry(ibge7.clone()).or_default();
                        entry.yes += 1;
                        entry.answered += 1;
                    }
                    MunicAnswer::No => {
                        points.push(MunicPoint {
                            ibge7: ibge7.clone(),
                            year,
                            metric_key: vs.metric_key,
                            value: 0.0,
                            unit: "indicador_0_1",
                            source_url,
                        });
                        let entry = score_acc.entry(ibge7.clone()).or_default();
                        entry.answered += 1;
                    }
                    MunicAnswer::InProgress => {
                        let entry = score_acc.entry(ibge7.clone()).or_default();
                        entry.in_progress += 1;
                        entry.answered += 1;
                    }
                    MunicAnswer::Missing => {}
                }
            }
        }
    }

    for (ibge7, acc) in score_acc {
        if acc.answered > 0 {
            points.push(MunicPoint {
                ibge7: ibge7.clone(),
                year,
                metric_key: "munic_itens_atendidos",
                value: acc.yes as f64,
                unit: "itens",
                source_url,
            });
            points.push(MunicPoint {
                ibge7: ibge7.clone(),
                year,
                metric_key: "munic_itens_em_elaboracao",
                value: acc.in_progress as f64,
                unit: "itens",
                source_url,
            });
            points.push(MunicPoint {
                ibge7: ibge7.clone(),
                year,
                metric_key: "munic_itens_respondidos",
                value: acc.answered as f64,
                unit: "itens",
                source_url,
            });
            if acc.answered >= 5 && acc.answered * 2 >= total_mapped_vars {
                points.push(MunicPoint {
                    ibge7,
                    year,
                    metric_key: composite_metric_key,
                    value: (acc.yes as f64 / acc.answered as f64) * 100.0,
                    unit: "%",
                    source_url,
                });
            }
        }
    }

    (points, read_sheets)
}

fn parse_munic_council_meetings(raw: &str) -> Option<usize> {
    let t = raw.trim();
    if t.is_empty() || t == "-" {
        return None;
    }
    if let Some(dot) = t.find('.') {
        let head = &t[..dot];
        let tail = &t[dot + 1..];
        if (1..=2).contains(&tail.len())
            && tail.bytes().all(|b| b == b'0')
            && let Ok(n) = head.parse::<usize>()
        {
            return (n <= 3660).then_some(n);
        }
    }
    let cleaned = t.replace('.', "");
    if let Ok(n) = cleaned.parse::<usize>() {
        return (n <= 3660).then_some(n);
    }
    None
}

pub(crate) fn parse_munic_council_quality(
    sheets: &BTreeMap<String, Vec<Vec<String>>>,
    specs: &[MunicCouncilQualitySpec],
    year: i64,
    source_url: &'static str,
) -> Vec<MunicPoint> {
    let mut by_sheet: BTreeMap<&str, Vec<&MunicCouncilQualitySpec>> = BTreeMap::new();
    for spec in specs {
        by_sheet.entry(spec.sheet_name).or_default().push(spec);
    }

    let mut by_ibge: BTreeMap<String, MunicCouncilQualityAcc> = BTreeMap::new();
    for (sheet_name, sheet_specs) in by_sheet {
        let Some(rows) = find_munic_sheet(sheets, sheet_name) else {
            continue;
        };
        let Some((hdr_idx, headers, i_cod)) = find_codmun_header(rows) else {
            continue;
        };

        let col_pairs: Vec<(Option<usize>, Option<usize>)> = sheet_specs
            .iter()
            .map(|sp| {
                (
                    sp.delib_col_key.and_then(|k| headers.get(k).copied()),
                    sp.meetings_col_key.and_then(|k| headers.get(k).copied()),
                )
            })
            .collect();

        for row in rows.iter().skip(hdr_idx + 1) {
            let Some(ibge7) = row.get(i_cod).and_then(|s| parse_ibge7_cell(s)) else {
                continue;
            };
            for &(d_col, m_col) in &col_pairs {
                if let Some(dc) = d_col
                    && let Some(raw) = row.get(dc)
                {
                    match parse_munic_indicator_value(raw, false) {
                        MunicAnswer::Yes => {
                            let e = by_ibge.entry(ibge7.clone()).or_default();
                            e.observed = true;
                            e.deliberativos += 1;
                        }
                        MunicAnswer::No => {
                            let e = by_ibge.entry(ibge7.clone()).or_default();
                            e.observed = true;
                        }
                        MunicAnswer::InProgress | MunicAnswer::Missing => {}
                    }
                }
                if let Some(mc) = m_col
                    && let Some(raw) = row.get(mc)
                    && let Some(cnt) = parse_munic_council_meetings(raw)
                {
                    let e = by_ibge.entry(ibge7.clone()).or_default();
                    e.observed = true;
                    if cnt >= 1 {
                        e.ativos_12m += 1;
                    }
                    e.reunioes_12m = e.reunioes_12m.saturating_add(cnt);
                }
            }
        }
    }

    let mut out = Vec::with_capacity(by_ibge.len() * 3);
    for (ibge7, acc) in by_ibge {
        if !acc.observed {
            continue;
        }
        out.push(MunicPoint {
            ibge7: ibge7.clone(),
            year,
            metric_key: "munic_conselhos_deliberativos_count",
            value: acc.deliberativos as f64,
            unit: "conselhos",
            source_url,
        });
        out.push(MunicPoint {
            ibge7: ibge7.clone(),
            year,
            metric_key: "munic_conselhos_ativos_12m_count",
            value: acc.ativos_12m as f64,
            unit: "conselhos",
            source_url,
        });
        out.push(MunicPoint {
            ibge7,
            year,
            metric_key: "munic_conselhos_reunioes_12m_total",
            value: acc.reunioes_12m as f64,
            unit: "reunioes",
            source_url,
        });
    }
    out
}

pub(crate) fn parse_munic_recursos_humanos(
    sheets: &BTreeMap<String, Vec<Vec<String>>>,
    year: i64,
    source_url: &'static str,
) -> Vec<MunicPoint> {
    let Some(rows) = find_munic_sheet(sheets, "Recursos humanos") else {
        return Vec::new();
    };
    let Some((hdr_idx, headers, i_cod)) = find_codmun_header(rows) else {
        return Vec::new();
    };

    let find_col = |keys: &[&str]| keys.iter().find_map(|k| headers.get(*k).copied());
    let (d_cols, i_cols) = if year <= 2023 {
        (
            (
                find_col(&["mreh0111", "mreh011"]),
                find_col(&["mreh0112", "mreh012"]),
                find_col(&["mreh0113", "mreh013"]),
                find_col(&["mreh0115", "mreh015"]),
                find_col(&["mreh0116", "mreh016"]),
            ),
            (
                find_col(&["mreh0311", "mreh031"]),
                find_col(&["mreh0312", "mreh032"]),
                find_col(&["mreh0313", "mreh033"]),
                find_col(&["mreh0315", "mreh035"]),
                find_col(&["mreh0316", "mreh036"]),
            ),
        )
    } else {
        (
            (
                find_col(&["mreh011", "mreh0111"]),
                find_col(&["mreh012", "mreh0112"]),
                find_col(&["mreh013", "mreh0113"]),
                find_col(&["mreh015", "mreh0115"]),
                find_col(&["mreh016", "mreh0116"]),
            ),
            (
                find_col(&["mreh031", "mreh0311"]),
                find_col(&["mreh032", "mreh0312"]),
                find_col(&["mreh033", "mreh0313"]),
                find_col(&["mreh035", "mreh0315"]),
                find_col(&["mreh036", "mreh0316"]),
            ),
        )
    };
    let i_ind_exists = find_col(&["mreh02"]);

    let parse_int_cell = |row: &[String], col: Option<usize>| -> Option<f64> {
        let raw = col.and_then(|i| row.get(i))?.trim();
        if raw.is_empty() || raw == "-" {
            return None;
        }
        let norm = normalize_pt_ascii(raw);
        if norm.contains("recus") || norm.contains("nao inform") || norm.contains("nao aplic") {
            return None;
        }
        let cleaned = raw.replace(',', ".");
        cleaned
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0 && (*v - v.round()).abs() < 1e-4)
            .map(f64::round)
    };

    let mut out = Vec::new();
    for row in rows.iter().skip(hdr_idx + 1) {
        let Some(ibge7) = row.get(i_cod).and_then(|c| parse_ibge7_cell(c)) else {
            continue;
        };
        let d_est = parse_int_cell(row, d_cols.0);
        let d_clt = parse_int_cell(row, d_cols.1);
        let d_com = parse_int_cell(row, d_cols.2);
        let d_sem = parse_int_cell(row, d_cols.3);
        let d_tot = parse_int_cell(row, d_cols.4);

        for (metric_key, val_opt) in [
            ("munic_rh_direta_estatutarios", d_est),
            ("munic_rh_direta_clt", d_clt),
            ("munic_rh_direta_comissionados", d_com),
            ("munic_rh_direta_sem_vinculo", d_sem),
            ("munic_rh_direta_total", d_tot),
        ] {
            if let Some(value) = val_opt {
                out.push(MunicPoint {
                    ibge7: ibge7.clone(),
                    year,
                    metric_key,
                    value,
                    unit: "servidores",
                    source_url,
                });
            }
        }
        if let (Some(com), Some(sem), Some(tot)) = (d_com, d_sem, d_tot)
            && tot > 0.0
        {
            out.push(MunicPoint {
                ibge7: ibge7.clone(),
                year,
                metric_key: "munic_rh_direta_precarios_pct",
                value: ((com + sem) / tot) * 100.0,
                unit: "%",
                source_url,
            });
        }

        let ind_explicit_no = i_ind_exists
            .and_then(|i| row.get(i))
            .map(|s| normalize_pt_ascii(s))
            .is_some_and(|n| n.starts_with("nao"));
        if !ind_explicit_no {
            for (metric_key, col) in [
                ("munic_rh_indireta_estatutarios", i_cols.0),
                ("munic_rh_indireta_clt", i_cols.1),
                ("munic_rh_indireta_comissionados", i_cols.2),
                ("munic_rh_indireta_sem_vinculo", i_cols.3),
                ("munic_rh_indireta_total", i_cols.4),
            ] {
                if let Some(value) = parse_int_cell(row, col) {
                    out.push(MunicPoint {
                        ibge7: ibge7.clone(),
                        year,
                        metric_key,
                        value,
                        unit: "servidores",
                        source_url,
                    });
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_converts_excel_errors_or_replacement_char_into_yes() {
        for bad in ["#DIV/0!", "#N/A", "#VALUE!", "#REF!", "\u{FFFD}", "N\u{FFFD}o possui", "...", "..", "X"] {
            assert_eq!(
                parse_munic_indicator_value(bad, true),
                MunicAnswer::Missing,
                "structure token {bad:?} must be Missing, never Yes"
            );
            assert_eq!(
                parse_munic_indicator_value(bad, false),
                MunicAnswer::Missing,
                "non-structure token {bad:?} must be Missing"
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
        assert_eq!(
            parse_munic_indicator_value("Não possui estrutura", true),
            MunicAnswer::No
        );
    }
}
