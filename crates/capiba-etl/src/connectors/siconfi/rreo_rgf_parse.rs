//! Pure JSON parsers for SICONFI RREO (Annexes 01, 02, 02 subfunctions, 07) and
//! RGF (Annexes 01 and 05).

use std::collections::HashMap;

use capiba_core::cpf::normalize_pt_ascii;
use serde_json::Value;

use super::{
    LOA_FUNCTION_MAPPING, is_executive_siconfi_institution, json_value_to_cents,
    normalize_siconfi_header, parse_siconfi_f64,
};

#[derive(Debug, Clone)]
pub struct SiconfiRreoLoaRow {
    pub policy_domain_code: &'static str,
    pub loa_function_code: &'static str,
    pub fiscal_year: i64,
    pub authorized_cents: i64,
    pub committed_cents: i64,
    pub liquidated_cents: i64,
    pub reference_period: String,
    pub is_provisional: bool,
}

#[derive(Debug, Clone)]
pub struct SiconfiRreo01Summary {
    pub fiscal_year: i64,
    pub reference_period: String,
    pub is_provisional: bool,
    pub receita_prevista_atualizada_brl: Option<f64>,
    pub receita_realizada_brl: Option<f64>,
    pub despesa_dotacao_atualizada_brl: Option<f64>,
    pub despesa_empenhada_brl: Option<f64>,
    pub despesa_liquidada_brl: Option<f64>,
    pub despesa_paga_brl: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct SiconfiRgfMetrics {
    pub fiscal_year: i64,
    pub reference_period: String,
    pub is_provisional: bool,
    pub despesa_pessoal_rcl_pct: Option<f64>,
    pub dcl_rcl_pct: Option<f64>,
    pub rgf_05: Option<(SiconfiRgf05Metrics, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiconfiRreo07Summary {
    pub fiscal_year: i64,
    pub reference_period: String,
    pub is_provisional: bool,
    pub rp_proc_pagar_cents: Option<i128>,
    pub rp_nao_proc_pagar_cents: Option<i128>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiconfiRgf05Metrics {
    pub fiscal_year: i64,
    pub reference_period: String,
    pub is_provisional: bool,
    pub caixa_bruta_cents: Option<i128>,
    pub obrigacoes_fin_cents: Option<i128>,
    pub caixa_liquida_cents: Option<i128>,
}

/// Key subfunctions from `RREO-Anexo 02` (liquidated expenditure up to the bimester, in BRL).
#[derive(Debug, Clone, Default)]
pub struct SiconfiRreo02SubfuncMetrics {
    pub fiscal_year: i64,
    pub reference_period: String,
    pub is_provisional: bool,
    pub subfunc_301_atencao_basica_brl: Option<f64>,
    pub subfunc_302_assist_hospitalar_brl: Option<f64>,
    pub subfunc_365_educacao_infantil_brl: Option<f64>,
    pub subfunc_361_ensino_fundamental_brl: Option<f64>,
    pub subfunc_511_saneamento_rural_brl: Option<f64>,
    pub subfunc_512_saneamento_urbano_brl: Option<f64>,
}

fn matches_rgf_period(col_norm: &str, periodo: i64) -> bool {
    col_norm.contains(&format!("{periodo}o quadrimestre"))
        || col_norm.contains(&format!("{periodo} quadrimestre"))
        || col_norm.contains(&format!("{periodo}o semestre"))
        || col_norm.contains(&format!("{periodo} semestre"))
}

/// Filters SICONFI items to the Executive branch when `co_poder` or `instituicao` is present.
fn is_executive_item(it: &Value) -> bool {
    if let Some(co_poder) = it
        .get("co_poder")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !co_poder.eq_ignore_ascii_case("E")
    {
        return false;
    }
    if let Some(inst) = it
        .get("instituicao")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !is_executive_siconfi_institution(inst)
    {
        return false;
    }
    true
}

fn has_exceto_intra_rotulo(items: &[Value]) -> bool {
    items.iter().any(|it| {
        it.get("rotulo")
            .and_then(Value::as_str)
            .is_some_and(|r| r.to_ascii_lowercase().contains("exceto intra"))
    })
}

fn matches_exceto_intra_rotulo(it: &Value, has_exceto_intra: bool) -> bool {
    let rot_low = it
        .get("rotulo")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if has_exceto_intra {
        rot_low.contains("exceto intra")
    } else {
        !rot_low.contains("intra-or")
    }
}

/// Parses `RREO-Anexo 02` JSON payload (Expenses by Function Excluding Intra-Budgetary),
/// populating real `authorized_cents` (`DOTAÇÃO ATUALIZADA (a)`) for `budget_basis='loa_authorized'`.
pub(crate) fn parse_siconfi_rreo_02_rows(
    raw_bytes: &[u8],
    year: i64,
    periodo: i64,
    current_year: i64,
) -> Result<Vec<SiconfiRreoLoaRow>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI RREO-02: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let has_exceto_intra = has_exceto_intra_rotulo(items);

    // (dot_atualizada, dot_inicial, empenhada, liquidada)
    let mut by_fn: HashMap<&str, (i64, i64, i64, i64)> = HashMap::new();
    for it in items {
        if !matches_exceto_intra_rotulo(it, has_exceto_intra) {
            continue;
        }

        let conta = it.get("conta").and_then(Value::as_str).unwrap_or("");
        let conta_norm = normalize_pt_ascii(conta);
        let coluna_norm =
            normalize_siconfi_header(it.get("coluna").and_then(Value::as_str).unwrap_or(""));
        let Some(valor_reais) = parse_siconfi_f64(it.get("valor")) else {
            continue;
        };
        if valor_reais <= 0.0 {
            continue;
        }
        let cents = (valor_reais * 100.0).round() as i64;
        for &(_dca_pref, rreo_name, _dom, code) in LOA_FUNCTION_MAPPING {
            if conta_norm == rreo_name
                || conta_norm == format!("{code} - {rreo_name}")
            {
                let e = by_fn.entry(code).or_insert((0, 0, 0, 0));
                if coluna_norm.starts_with("dotacao atualizada") {
                    e.0 = cents;
                } else if coluna_norm.starts_with("dotacao inicial") {
                    e.1 = cents;
                } else if coluna_norm.starts_with("despesas empenhadas ate o bimestre") {
                    e.2 = cents;
                } else if coluna_norm.starts_with("despesas liquidadas ate o bimestre") {
                    e.3 = cents;
                }
            }
        }
    }

    let reference_period = format!("{year}-B{periodo}");
    let is_provisional = periodo < 6 || year > current_year;
    let mut rows: Vec<SiconfiRreoLoaRow> = Vec::new();
    let mut dom_index: HashMap<&'static str, usize> = HashMap::new();
    for &(_dca_pref, _rreo_name, dom, code) in LOA_FUNCTION_MAPPING {
        if let Some(&(dot_atual, dot_ini, emp, liq)) = by_fn.get(code) {
            let auth = if dot_atual > 0 { dot_atual } else { dot_ini };
            if auth > 0 || emp > 0 {
                if let Some(&idx) = dom_index.get(dom) {
                    let existing = &mut rows[idx];
                    existing.authorized_cents = existing.authorized_cents.saturating_add(auth.max(0));
                    existing.committed_cents = existing.committed_cents.saturating_add(emp.max(0));
                    existing.liquidated_cents = existing.liquidated_cents.saturating_add(liq.max(0));
                } else {
                    dom_index.insert(dom, rows.len());
                    rows.push(SiconfiRreoLoaRow {
                        policy_domain_code: dom,
                        loa_function_code: code,
                        fiscal_year: year,
                        authorized_cents: auth.max(0),
                        committed_cents: emp.max(0),
                        liquidated_cents: liq.max(0),
                        reference_period: reference_period.clone(),
                        is_provisional,
                    });
                }
            }
        }
    }
    Ok(rows)
}

fn match_rreo_02_subfunction(conta_norm: &str) -> Option<&'static str> {
    let trimmed = conta_norm.trim();
    let stripped = trimmed
        .split_once(" - ")
        .map(|(_, rhs)| rhs.trim())
        .unwrap_or(trimmed);
    match stripped {
        "atencao basica" => Some("301"),
        "assistencia hospitalar e ambulatorial" => Some("302"),
        "educacao infantil" => Some("365"),
        "ensino fundamental" => Some("361"),
        "saneamento basico rural" => Some("511"),
        "saneamento basico urbano" => Some("512"),
        _ => None,
    }
}

/// Extracts liquidated expenditure up to the bimester for key `RREO-Anexo 02` subfunctions.
pub(crate) fn parse_siconfi_rreo_02_subfunctions(
    raw_bytes: &[u8],
    year: i64,
    periodo: i64,
    current_year: i64,
) -> Result<Option<SiconfiRreo02SubfuncMetrics>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI RREO-02 subfunções: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(None);
    };
    if items.is_empty() {
        return Ok(None);
    }

    let has_exceto_intra = has_exceto_intra_rotulo(items);

    let mut out = SiconfiRreo02SubfuncMetrics {
        fiscal_year: year,
        reference_period: format!("{year}-B{periodo}"),
        is_provisional: periodo < 6 || year > current_year,
        ..Default::default()
    };

    for it in items {
        if !matches_exceto_intra_rotulo(it, has_exceto_intra) {
            continue;
        }

        let conta_norm =
            normalize_pt_ascii(it.get("conta").and_then(Value::as_str).unwrap_or(""));
        let Some(sub_code) = match_rreo_02_subfunction(&conta_norm) else {
            continue;
        };
        let col_norm =
            normalize_siconfi_header(it.get("coluna").and_then(Value::as_str).unwrap_or(""));
        if !col_norm.starts_with("despesas liquidadas ate o bimestre") {
            continue;
        }
        let Some(valor_reais) = parse_siconfi_f64(it.get("valor")) else {
            continue;
        };
        if !valor_reais.is_finite() || valor_reais < 0.0 {
            continue;
        }
        match sub_code {
            "301" => out.subfunc_301_atencao_basica_brl = Some(valor_reais),
            "302" => out.subfunc_302_assist_hospitalar_brl = Some(valor_reais),
            "365" => out.subfunc_365_educacao_infantil_brl = Some(valor_reais),
            "361" => out.subfunc_361_ensino_fundamental_brl = Some(valor_reais),
            "511" => out.subfunc_511_saneamento_rural_brl = Some(valor_reais),
            "512" => out.subfunc_512_saneamento_urbano_brl = Some(valor_reais),
            _ => {}
        }
    }

    let any_present = out.subfunc_301_atencao_basica_brl.is_some()
        || out.subfunc_302_assist_hospitalar_brl.is_some()
        || out.subfunc_365_educacao_infantil_brl.is_some()
        || out.subfunc_361_ensino_fundamental_brl.is_some()
        || out.subfunc_511_saneamento_rural_brl.is_some()
        || out.subfunc_512_saneamento_urbano_brl.is_some();
    Ok(any_present.then_some(out))
}

/// Parses `RREO-Anexo 01` JSON payload (Aggregate Budget Balance Sheet).
pub(crate) fn parse_siconfi_rreo_01_summary(
    raw_bytes: &[u8],
    year: i64,
    periodo: i64,
    current_year: i64,
) -> Result<Option<SiconfiRreo01Summary>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI RREO-01: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(None);
    };
    if items.is_empty() {
        return Ok(None);
    }

    let mut sum = SiconfiRreo01Summary {
        fiscal_year: year,
        reference_period: format!("{year}-B{periodo}"),
        is_provisional: periodo < 6 || year > current_year,
        receita_prevista_atualizada_brl: None,
        receita_realizada_brl: None,
        despesa_dotacao_atualizada_brl: None,
        despesa_empenhada_brl: None,
        despesa_liquidada_brl: None,
        despesa_paga_brl: None,
    };

    for it in items {
        if !is_executive_item(it) {
            continue;
        }
        let cod = it.get("cod_conta").and_then(Value::as_str).unwrap_or("");
        let col_norm =
            normalize_siconfi_header(it.get("coluna").and_then(Value::as_str).unwrap_or(""));
        let Some(v) = parse_siconfi_f64(it.get("valor")) else {
            continue;
        };
        match cod {
            "ReceitasExcetoIntraOrcamentarias" => {
                if col_norm.starts_with("previsao atualizada") {
                    sum.receita_prevista_atualizada_brl = Some(v);
                } else if col_norm.starts_with("ate o bimestre") {
                    sum.receita_realizada_brl = Some(v);
                }
            }
            "DespesasExcetoIntraOrcamentarias" => {
                if col_norm.starts_with("dotacao atualizada") {
                    sum.despesa_dotacao_atualizada_brl = Some(v);
                } else if col_norm.starts_with("despesas empenhadas ate o bimestre") {
                    sum.despesa_empenhada_brl = Some(v);
                } else if col_norm.starts_with("despesas liquidadas") {
                    sum.despesa_liquidada_brl = Some(v);
                } else if col_norm.starts_with("despesas pagas") {
                    sum.despesa_paga_brl = Some(v);
                }
            }
            _ => {}
        }
    }

    let any_present = sum.receita_realizada_brl.is_some()
        || sum.despesa_dotacao_atualizada_brl.is_some()
        || sum.despesa_paga_brl.is_some();
    Ok(any_present.then_some(sum))
}

/// Parses `/tt/rgf` JSON payload (`rgf_despesa_pessoal_rcl_pct`, `rgf_dcl_rcl_pct`).
pub(crate) fn parse_siconfi_rgf_metrics(
    raw_bytes: &[u8],
    year: i64,
    periodo: i64,
    periodicidade: &str,
    current_year: i64,
) -> Result<Option<SiconfiRgfMetrics>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI RGF: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(None);
    };
    if items.is_empty() {
        return Ok(None);
    }

    let mut dtp_pct: Option<f64> = None;
    let mut dtp_val: Option<f64> = None;
    let mut rcl_pessoal_adj: Option<f64> = None;
    let mut dcl_pct: Option<f64> = None;
    let mut dcl_val: Option<f64> = None;
    let mut rcl_divida_adj: Option<f64> = None;

    for it in items {
        if !is_executive_item(it) {
            continue;
        }
        let cod = it.get("cod_conta").and_then(Value::as_str).unwrap_or("");
        let col_raw = it.get("coluna").and_then(Value::as_str).unwrap_or("");
        let col_norm = normalize_siconfi_header(col_raw);
        let Some(v) = parse_siconfi_f64(it.get("valor")) else {
            continue;
        };

        if cod == "DespesaComPessoalTotal" {
            if col_raw.contains('%') && col_norm.contains("sobre a rcl") {
                dtp_pct = Some(v);
            } else if col_norm == "valor" || matches_rgf_period(&col_norm, periodo) {
                dtp_val = Some(v);
            }
        } else if cod == "ReceitaCorrenteLiquidaAjustada" && col_norm == "valor" {
            rcl_pessoal_adj = Some(v);
        } else if cod == "DividaConsolidadaLiquidaDemonstrativoSimplificado" {
            if col_raw.contains('%') && col_norm.contains("sobre a rcl") {
                dcl_pct = Some(v);
            } else if col_norm.starts_with("valor") {
                dcl_val = Some(v);
            }
        } else if cod == "DividaConsolidadaLiquida" {
            let matches_period = matches_rgf_period(&col_norm, periodo) || col_norm == "valor";
            if matches_period && dcl_val.is_none() {
                dcl_val = Some(v);
            }
        } else if cod == "ReceitaCorrenteLiquidaAjustadaParaCalculoDosLimitesDeEndividamento" {
            let matches_period = matches_rgf_period(&col_norm, periodo)
                || col_norm == "valor"
                || col_norm.starts_with("valor ate");
            if matches_period && rcl_divida_adj.is_none() {
                rcl_divida_adj = Some(v);
            }
        }
    }

    if dtp_pct.is_none()
        && let (Some(dtp), Some(rcl)) = (dtp_val, rcl_pessoal_adj)
        && rcl > 0.0
    {
        dtp_pct = Some((dtp / rcl) * 100.0);
    }
    if dcl_pct.is_none()
        && let (Some(dcl), Some(rcl)) = (dcl_val, rcl_divida_adj)
        && rcl > 0.0
    {
        dcl_pct = Some((dcl / rcl) * 100.0);
    }

    if dtp_pct.is_none() && dcl_pct.is_none() {
        return Ok(None);
    }

    let is_provisional = match periodicidade {
        "S" => periodo < 2 || year >= current_year,
        _ => periodo < 3 || year >= current_year,
    };

    Ok(Some(SiconfiRgfMetrics {
        fiscal_year: year,
        reference_period: format!("{year}-{periodicidade}{periodo}"),
        is_provisional,
        despesa_pessoal_rcl_pct: dtp_pct,
        dcl_rcl_pct: dcl_pct,
        rgf_05: None,
    }))
}

fn rreo_07_conta_priority(conta_norm: &str) -> u8 {
    if conta_norm.is_empty() {
        0
    } else if conta_norm.starts_with("total iii") || conta_norm == "total" {
        4
    } else if conta_norm.contains("exceto intra-orcamentarios") {
        3
    } else if conta_norm == "poder executivo" {
        2
    } else {
        0
    }
}

/// Parses `RREO-Anexo 07` JSON payload (Restos a Pagar) in exact `i128` cents.
pub(crate) fn parse_siconfi_rreo_07_summary(
    raw_bytes: &[u8],
    year: i64,
    periodo: i64,
    current_year: i64,
) -> Result<Option<SiconfiRreo07Summary>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI RREO-07: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(None);
    };
    if items.is_empty() {
        return Ok(None);
    }

    let mut proc_best: Option<(u8, i128)> = None;
    let mut nao_proc_best: Option<(u8, i128)> = None;
    let mut saw_proc_section = false;
    let mut saw_nao_proc_section = false;
    let mut proc_apagar_missing = false;
    let mut nao_proc_apagar_missing = false;

    for it in items {
        let cod = it
            .get("cod_conta")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let conta_norm =
            normalize_pt_ascii(it.get("conta").and_then(Value::as_str).unwrap_or(""));
        let prio = rreo_07_conta_priority(&conta_norm);
        let valor_cents = json_value_to_cents(it.get("valor"));
        if prio == 0 || valor_cents.is_none() {
            if cod == "RestosAPagarProcessadosENaoProcessadosLiquidadosAPagar" {
                proc_apagar_missing = true;
            } else if cod == "RestosAPagarNaoProcessadosAPagar" {
                nao_proc_apagar_missing = true;
            }
            continue;
        }
        let cents = valor_cents.expect("checked Some above");

        if cod == "RestosAPagarProcessadosENaoProcessadosLiquidadosAPagar" {
            update_best_cents(&mut proc_best, prio, cents);
        } else if cod == "RestosAPagarNaoProcessadosAPagar" {
            update_best_cents(&mut nao_proc_best, prio, cents);
        } else if cod.starts_with("RestosAPagarProcessados") {
            saw_proc_section = true;
        } else if cod.starts_with("RestosAPagarNaoProcessados") {
            saw_nao_proc_section = true;
        }
    }

    let rp_proc_pagar_cents = proc_best.map(|(_, c)| c).or(
        if saw_proc_section && !proc_apagar_missing {
            Some(0)
        } else {
            None
        },
    );
    let rp_nao_proc_pagar_cents = nao_proc_best.map(|(_, c)| c).or(
        if saw_nao_proc_section && !nao_proc_apagar_missing {
            Some(0)
        } else {
            None
        },
    );

    if rp_proc_pagar_cents.is_none() && rp_nao_proc_pagar_cents.is_none() {
        return Ok(None);
    }

    Ok(Some(SiconfiRreo07Summary {
        fiscal_year: year,
        reference_period: format!("{year}-B{periodo}"),
        is_provisional: periodo < 6 || year > current_year,
        rp_proc_pagar_cents,
        rp_nao_proc_pagar_cents,
    }))
}

fn rgf_05_conta_priority(conta_norm: &str) -> u8 {
    if conta_norm.starts_with("total iv") || conta_norm == "total" {
        3
    } else if conta_norm.starts_with("total dos recursos nao vinculados") {
        2
    } else if conta_norm.is_empty() {
        1
    } else {
        0
    }
}

fn update_best_cents(slot: &mut Option<(u8, i128)>, prio: u8, cents: i128) {
    if slot.is_none_or(|(p, _)| prio > p) {
        *slot = Some((prio, cents));
    }
}

/// Parses `RGF-Anexo 05` JSON payload (Cash Availability & Restos a Pagar, LRF art. 42)
/// in exact `i128` cents, filtering for Executive branch (`co_poder = E`) when present.
pub(crate) fn parse_siconfi_rgf_05_metrics(
    raw_bytes: &[u8],
    year: i64,
    periodo: i64,
    periodicidade: &str,
    current_year: i64,
) -> Result<Option<SiconfiRgf05Metrics>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI RGF-05: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(None);
    };
    if items.is_empty() {
        return Ok(None);
    }

    let mut caixa_bruta: Option<(u8, i128)> = None;
    let mut caixa_liq_apos_rp: Option<(u8, i128)> = None;
    let mut caixa_liq_antes_rp: Option<(u8, i128)> = None;
    let mut explicit_obrig: Option<(u8, i128)> = None;
    let mut rp_proc_ant: Option<(u8, i128)> = None;
    let mut rp_proc_ex: Option<(u8, i128)> = None;
    let mut rp_nao_proc_ant: Option<(u8, i128)> = None;
    let mut demais_obrig: Option<(u8, i128)> = None;
    let mut rp_nao_proc_ex: Option<(u8, i128)> = None;

    for it in items {
        if !is_executive_item(it) {
            continue;
        }
        let conta_norm =
            normalize_pt_ascii(it.get("conta").and_then(Value::as_str).unwrap_or(""));
        let prio = rgf_05_conta_priority(&conta_norm);
        if prio == 0 {
            continue;
        }
        let Some(cents) = json_value_to_cents(it.get("valor")) else {
            continue;
        };
        let cod = it
            .get("cod_conta")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        match cod {
            "DisponibilidadeDeCaixaBruta" => update_best_cents(&mut caixa_bruta, prio, cents),
            "DisponibilidadeDeCaixaLiquidaAposRP" => {
                update_best_cents(&mut caixa_liq_apos_rp, prio, cents);
            }
            "DisponibilidadeDeCaixaLiquida" => {
                update_best_cents(&mut caixa_liq_antes_rp, prio, cents);
            }
            "ObrigacoesFinanceiras" => update_best_cents(&mut explicit_obrig, prio, cents),
            "RestosAPagarLiquidadosENaoPagosDeExerciciosAnteriores" => {
                update_best_cents(&mut rp_proc_ant, prio, cents);
            }
            "RestosAPagarLiquidadosENaoPagosDoExercicio" => {
                update_best_cents(&mut rp_proc_ex, prio, cents);
            }
            "RestosAPagarEmpenhadosENaoLiquidadosDeExerciciosAnteriores" => {
                update_best_cents(&mut rp_nao_proc_ant, prio, cents);
            }
            "DemaisObrigacoesFinanceiras" => update_best_cents(&mut demais_obrig, prio, cents),
            "RestosAPagarEmpenhadosENaoLiquidadosDoExercicio" => {
                update_best_cents(&mut rp_nao_proc_ex, prio, cents);
            }
            _ => {}
        }
    }

    let caixa_bruta_cents = caixa_bruta.map(|(_, c)| c);
    let caixa_liquida_cents = caixa_liq_apos_rp
        .or(caixa_liq_antes_rp)
        .map(|(_, c)| c);

    let obrigacoes_fin_cents = if let Some((_, c)) = explicit_obrig {
        Some(c)
    } else if rp_proc_ant.is_some()
        || rp_proc_ex.is_some()
        || rp_nao_proc_ant.is_some()
        || demais_obrig.is_some()
        || rp_nao_proc_ex.is_some()
    {
        let mut sum: Option<i128> = Some(0);
        let include_h = caixa_liq_apos_rp.is_some() || caixa_liq_antes_rp.is_none();
        let parts = [
            rp_proc_ant.map(|(_, c)| c),
            rp_proc_ex.map(|(_, c)| c),
            rp_nao_proc_ant.map(|(_, c)| c),
            demais_obrig.map(|(_, c)| c),
            if include_h {
                rp_nao_proc_ex.map(|(_, c)| c)
            } else {
                None
            },
        ];
        for c in parts.into_iter().flatten() {
            sum = sum.and_then(|acc| acc.checked_add(c));
        }
        sum
    } else if caixa_bruta_cents.is_some() && caixa_liquida_cents.is_some() {
        Some(0)
    } else {
        None
    };

    if caixa_bruta_cents.is_none()
        && obrigacoes_fin_cents.is_none()
        && caixa_liquida_cents.is_none()
    {
        return Ok(None);
    }

    let is_provisional = match periodicidade {
        "S" => periodo < 2 || year > current_year,
        _ => periodo < 3 || year > current_year,
    };

    Ok(Some(SiconfiRgf05Metrics {
        fiscal_year: year,
        reference_period: format!("{year}-{periodicidade}{periodo}"),
        is_provisional,
        caixa_bruta_cents,
        obrigacoes_fin_cents,
        caixa_liquida_cents,
    }))
}
