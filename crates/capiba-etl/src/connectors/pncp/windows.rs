//! Date-window validation, clamping, splitting, and 14-digit CNPJ normalization for PNCP queries.

use chrono::{Datelike, NaiveDate};
use serde::{Deserialize, Serialize};

use super::{PNCP_DEFAULT_WINDOW_DAYS, PNCP_HALF_WINDOW_DAYS, PNCP_MAX_INCLUSIVE_DAYS};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PncpDateWindow {
    pub fiscal_year: i64,
    pub start_yyyymmdd: String,
    pub end_yyyymmdd: String,
}

/// Normalizes a CNPJ (`cnpjOrgao`) to exactly 14 ASCII digits (left-padding with zeros when
/// needed), rejecting empty strings or inputs with more than 14 digits.
pub fn normalize_cnpj_14(raw: &str) -> Option<String> {
    let digits: String = raw
        .bytes()
        .filter(u8::is_ascii_digit)
        .map(char::from)
        .collect();
    if digits.is_empty() || digits.len() > 14 {
        return None;
    }
    Some(format!("{digits:0>14}"))
}

/// Validates a `(dataInicial, dataFinal)` window in `yyyyMMdd` format against PNCP's official
/// rule (`1..=365` inclusive days, non-inverted range).
pub fn validate_pncp_window(start_yyyymmdd: &str, end_yyyymmdd: &str) -> Result<i64, String> {
    let start = NaiveDate::parse_from_str(start_yyyymmdd, "%Y%m%d")
        .map_err(|_| format!("dataInicial inválida (esperado yyyyMMdd): '{start_yyyymmdd}'"))?;
    let end = NaiveDate::parse_from_str(end_yyyymmdd, "%Y%m%d")
        .map_err(|_| format!("dataFinal inválida (esperado yyyyMMdd): '{end_yyyymmdd}'"))?;
    if end < start {
        return Err(format!(
            "Janela PNCP invertida: dataFinal ({end_yyyymmdd}) anterior a dataInicial ({start_yyyymmdd})."
        ));
    }
    let inclusive_days = (end - start).num_days() + 1;
    if inclusive_days > PNCP_MAX_INCLUSIVE_DAYS {
        return Err(format!(
            "Janela PNCP excede o limite de {PNCP_MAX_INCLUSIVE_DAYS} dias ({inclusive_days} dias entre {start_yyyymmdd} e {end_yyyymmdd})."
        ));
    }
    Ok(inclusive_days)
}

/// Clamps `dataFinal <= today` and validates the resulting window (`<= PNCP_MAX_INCLUSIVE_DAYS`).
pub fn clamp_pncp_window(
    win: &PncpDateWindow,
    today: NaiveDate,
) -> Result<PncpDateWindow, String> {
    let start = NaiveDate::parse_from_str(&win.start_yyyymmdd, "%Y%m%d")
        .map_err(|_| format!("dataInicial inválida: '{}'", win.start_yyyymmdd))?;
    let parsed_end = NaiveDate::parse_from_str(&win.end_yyyymmdd, "%Y%m%d")
        .map_err(|_| format!("dataFinal inválida: '{}'", win.end_yyyymmdd))?;
    let end = parsed_end.min(today);
    if end < start {
        return Err(format!(
            "Janela PNCP fora do intervalo após clamp dataFinal <= {today}: {}..{}",
            start.format("%Y%m%d"),
            end.format("%Y%m%d")
        ));
    }
    let start_s = start.format("%Y%m%d").to_string();
    let end_s = end.format("%Y%m%d").to_string();
    validate_pncp_window(&start_s, &end_s)?;
    Ok(PncpDateWindow {
        fiscal_year: win.fiscal_year,
        start_yyyymmdd: start_s,
        end_yyyymmdd: end_s,
    })
}

/// Splits `[start, end]` into sub-windows of at most `PNCP_HALF_WINDOW_DAYS` (180 inclusive days).
fn split_pncp_window_in_half(
    fiscal_year: i64,
    start: NaiveDate,
    end: NaiveDate,
) -> Vec<PncpDateWindow> {
    let mut parts = Vec::new();
    let mut cur = start;
    while cur <= end {
        let part_end = (cur + chrono::Duration::days(PNCP_HALF_WINDOW_DAYS - 1)).min(end);
        parts.push(PncpDateWindow {
            fiscal_year,
            start_yyyymmdd: cur.format("%Y%m%d").to_string(),
            end_yyyymmdd: part_end.format("%Y%m%d").to_string(),
        });
        cur = part_end + chrono::Duration::days(1);
    }
    parts
}

/// Splits a PNCP window into sub-windows of at most `PNCP_HALF_WINDOW_DAYS` (180 inclusive days),
/// ensuring `dataFinal <= today` (used as automatic fallback on `HTTP 422` responses).
pub fn split_pncp_window_half(
    win: &PncpDateWindow,
    today: NaiveDate,
) -> Result<Vec<PncpDateWindow>, String> {
    let clamped = clamp_pncp_window(win, today)?;
    let start = NaiveDate::parse_from_str(&clamped.start_yyyymmdd, "%Y%m%d")
        .map_err(|_| String::from("dataInicial inválida"))?;
    let end = NaiveDate::parse_from_str(&clamped.end_yyyymmdd, "%Y%m%d")
        .map_err(|_| String::from("dataFinal inválida"))?;
    Ok(split_pncp_window_in_half(clamped.fiscal_year, start, end))
}

/// Builds valid annual windows (`<= 360` inclusive days, `dataFinal <= today`) for the current
/// year and the two preceding years (e.g. 2026, 2025, 2024). Closed years (`offset >= 1`) are
/// split into two exact semesters (`Jan 01..Jun 30` and `Jul 01..Dec 31`) so Jan 1–6 is never clipped.
pub fn build_valid_pncp_windows(today: NaiveDate) -> Vec<PncpDateWindow> {
    let current_year = today.year();
    let mut windows = Vec::with_capacity(6);

    for offset in 0..3_i32 {
        let year = current_year - offset;
        let fy = i64::from(year);
        if offset == 0 {
            let Some(jan1) = NaiveDate::from_ymd_opt(year, 1, 1) else {
                continue;
            };
            let inclusive_days = (today - jan1).num_days() + 1;
            if inclusive_days <= PNCP_DEFAULT_WINDOW_DAYS {
                let start_s = jan1.format("%Y%m%d").to_string();
                let end_s = today.format("%Y%m%d").to_string();
                if validate_pncp_window(&start_s, &end_s).is_ok() {
                    windows.push(PncpDateWindow {
                        fiscal_year: fy,
                        start_yyyymmdd: start_s,
                        end_yyyymmdd: end_s,
                    });
                }
            } else {
                windows.extend(split_pncp_window_in_half(fy, jan1, today));
            }
            continue;
        }

        // Closed historical years: two exact semesters (<= 184 days) covering Jan 01..Dec 31.
        let semesters = [
            (NaiveDate::from_ymd_opt(year, 1, 1), NaiveDate::from_ymd_opt(year, 6, 30)),
            (NaiveDate::from_ymd_opt(year, 7, 1), NaiveDate::from_ymd_opt(year, 12, 31)),
        ];
        for (s_opt, e_opt) in semesters {
            if let (Some(s), Some(e)) = (s_opt, e_opt) {
                let end = e.min(today);
                if end >= s {
                    let start_s = s.format("%Y%m%d").to_string();
                    let end_s = end.format("%Y%m%d").to_string();
                    if validate_pncp_window(&start_s, &end_s).is_ok() {
                        windows.push(PncpDateWindow {
                            fiscal_year: fy,
                            start_yyyymmdd: start_s,
                            end_yyyymmdd: end_s,
                        });
                    }
                }
            }
        }
    }

    windows
}
