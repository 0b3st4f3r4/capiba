//! Utilitários compartilhados do pipeline ETL do Capiba:
//! HTTP/TLS/cache streaming, SHA-256, parsing CSV/ZIP/HTML, matching de bairros oficiais
//! e registro padronizado de proveniência oficial.

pub mod neighborhood_match;
pub mod csv;
pub mod dbc;
pub mod hash;
pub mod http;
pub mod privacy;
pub mod provenance;
pub mod xlsx;
pub mod zip;

/// Limite exato de inteiros representáveis sem perda em `f64` (`2^53`).
pub const FP64_EXACT_INT_LIMIT: i64 = 1_i64 << 53;

/// Converte métrica em ponto flutuante para inteiro escalado (`* 10_000`) conforme `territory_indicators.metric_value_x10000`.
#[inline]
pub fn scale_metric_x10000(val: f64) -> i64 {
    (val * 10_000.0).round() as i64
}

/// Variante falível de [`scale_metric_x10000`]: rejeita `NaN`, `+/-inf` e estouro de `i64`.
#[inline]
pub fn checked_scale_metric_x10000(val: f64) -> Option<i64> {
    if !val.is_finite() {
        return None;
    }
    let scaled = (val * 10_000.0).round();
    if !scaled.is_finite() || scaled < -9.0e18 || scaled > 9.0e18 {
        return None;
    }
    Some(scaled as i64)
}

/// Variante falível não-negativa de [`checked_scale_metric_x10000`].
#[inline]
pub fn checked_scale_non_negative_x10000(val: f64) -> Option<i64> {
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    checked_scale_metric_x10000(val)
}

/// Converte centavos exatos (`i128`) para `metric_value_x10000` (`i64`) sem passar por `f64`.
#[inline]
pub fn checked_cents_to_x10000(cents: i128) -> Option<i64> {
    cents.checked_mul(100).and_then(|v| i64::try_from(v).ok())
}

/// Faz parsing puramente inteiro de string decimal (PT-BR, EN ou notação científica XLSX)
/// para centavos exatos (`i128`), com arredondamento half-away-from-zero.
pub fn parse_decimal_to_cents(raw: &str) -> Option<i128> {
    let mut s = raw.trim();
    if s.is_empty()
        || s.eq_ignore_ascii_case("n.d.")
        || s.eq_ignore_ascii_case("nd")
        || s.eq_ignore_ascii_case("na")
        || s.eq_ignore_ascii_case("n/a")
        || s.eq_ignore_ascii_case("nan")
        || s.eq_ignore_ascii_case("inf")
        || s.eq_ignore_ascii_case("-inf")
        || s.eq_ignore_ascii_case("+inf")
        || s.eq_ignore_ascii_case("infinity")
        || s == "-"
    {
        return None;
    }
    s = s.trim_start_matches("R$").trim();
    let lower = s.to_ascii_lowercase();
    if lower.contains("nan") || lower.contains("inf") {
        return None;
    }

    let mut negative = false;
    if let Some(rest) = s.strip_prefix('-') {
        negative = true;
        s = rest.trim();
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest.trim();
    }
    if s.is_empty() {
        return None;
    }

    let (mantissa, exp_e) = if let Some(pos) = s.find(['e', 'E']) {
        let m = s[..pos].trim();
        let e_raw = s[pos + 1..].trim();
        let e_val = e_raw.parse::<i32>().ok()?;
        if e_val.abs() > 30 {
            return None;
        }
        (m, e_val)
    } else {
        (s, 0_i32)
    };
    if mantissa.is_empty() {
        return None;
    }

    let mantissa_no_pct = mantissa.trim_end_matches('%').trim();
    let compact: String = mantissa_no_pct
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '\u{a0}')
        .collect();
    if compact.is_empty() {
        return None;
    }

    let has_dot = compact.contains('.');
    let has_comma = compact.contains(',');
    let (int_part_raw, frac_part_raw): (&str, &str) = match (has_dot, has_comma) {
        (false, false) => (compact.as_str(), ""),
        (true, true) => {
            let last_dot = compact.rfind('.')?;
            let last_comma = compact.rfind(',')?;
            if last_comma > last_dot {
                (&compact[..last_comma], &compact[last_comma + 1..])
            } else {
                (&compact[..last_dot], &compact[last_dot + 1..])
            }
        }
        (false, true) => {
            let comma_cnt = compact.matches(',').count();
            if comma_cnt == 1 {
                let pos = compact.find(',')?;
                (&compact[..pos], &compact[pos + 1..])
            } else {
                (compact.as_str(), "")
            }
        }
        (true, false) => {
            let dot_cnt = compact.matches('.').count();
            if dot_cnt == 1 {
                let pos = compact.find('.')?;
                (&compact[..pos], &compact[pos + 1..])
            } else {
                (compact.as_str(), "")
            }
        }
    };

    let mut digits = String::with_capacity(compact.len());
    for ch in int_part_raw.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else if ch != '.' && ch != ',' {
            return None;
        }
    }
    let mut frac_len = 0_i32;
    for ch in frac_part_raw.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
            frac_len += 1;
        } else {
            return None;
        }
    }
    if digits.is_empty() {
        return None;
    }

    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return Some(0);
    }

    let shift = 2_i32 + exp_e - frac_len;
    let mut mag: i128 = 0;
    if shift >= 0 {
        for b in trimmed.bytes() {
            mag = mag.checked_mul(10)?.checked_add(i128::from(b - b'0'))?;
        }
        for _ in 0..shift {
            mag = mag.checked_mul(10)?;
        }
    } else {
        let drop = (-shift) as usize;
        let bytes = trimmed.as_bytes();
        if drop > bytes.len() {
            if drop == bytes.len() + 1 && bytes[0] >= b'5' {
                mag = 1;
            }
        } else {
            let keep = bytes.len() - drop;
            for &b in &bytes[..keep] {
                mag = mag.checked_mul(10)?.checked_add(i128::from(b - b'0'))?;
            }
            if bytes[keep] >= b'5' {
                mag = mag.checked_add(1)?;
            }
        }
    }

    if mag == 0 {
        Some(0)
    } else if negative {
        mag.checked_neg()
    } else {
        Some(mag)
    }
}

/// Normaliza datas (`YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SS`, `DD/MM/YYYY`, `YYYYMMDD`) para ISO `YYYY-MM-DD`.
pub fn normalize_iso_date(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let head = trimmed.split(['T', ' ']).next().unwrap_or(trimmed).trim();

    let (y, m, d): (i32, u32, u32) = if head.len() >= 10
        && head.as_bytes().get(4) == Some(&b'-')
        && head.as_bytes().get(7) == Some(&b'-')
    {
        (
            head[0..4].parse().ok()?,
            head[5..7].parse().ok()?,
            head[8..10].parse().ok()?,
        )
    } else if head.len() >= 10
        && head.as_bytes().get(2) == Some(&b'/')
        && head.as_bytes().get(5) == Some(&b'/')
    {
        (
            head[6..10].parse().ok()?,
            head[3..5].parse().ok()?,
            head[0..2].parse().ok()?,
        )
    } else if head.len() == 8 && head.bytes().all(|b| b.is_ascii_digit()) {
        (
            head[0..4].parse().ok()?,
            head[4..6].parse().ok()?,
            head[6..8].parse().ok()?,
        )
    } else {
        return None;
    };

    if !(1900..=2100).contains(&y) || !(1..=12).contains(&m) {
        return None;
    }
    let max_day = match m {
        2 => {
            if (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0) {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=max_day).contains(&d) {
        return None;
    }
    Some(format!("{y:04}-{m:02}-{d:02}"))
}

/// Extrai a raiz de 8 dígitos exclusivamente de CNPJ válido (14 dígitos; rejeita CPF/Zero-PII).
pub fn cnpj_root_8(cnpj_raw: &str) -> Option<String> {
    let digits: String = cnpj_raw.chars().filter(char::is_ascii_digit).collect();
    if digits.len() != 14 {
        return None;
    }
    Some(digits[..8].to_owned())
}

/// Converte `territory_indicators.metric_value_x10000` de volta para `f64`.
#[inline]
pub fn unscale_metric_x10000(val_x10000: i64) -> f64 {
    (val_x10000 as f64) / 10_000.0
}

/// Converte proporção `[0.0, 1.0]` para partes por milhão (`vote_share_ppm`).
#[inline]
pub fn share_to_ppm(share: f64) -> i64 {
    (share.clamp(0.0, 1.0) * 1_000_000.0).round() as i64
}

/// Faz merge de dois objetos JSON em Rust (chaves de `overlay` sobrescrevem as de `base`).
/// Objetos inválidos são tratados como `{}`.
#[must_use]
pub fn merge_json_objects(base_raw: &str, overlay_raw: &str) -> String {
    let mut base = match serde_json::from_str::<serde_json::Value>(base_raw) {
        Ok(serde_json::Value::Object(m)) => m,
        _ => serde_json::Map::new(),
    };
    if let Ok(serde_json::Value::Object(overlay)) =
        serde_json::from_str::<serde_json::Value>(overlay_raw)
    {
        for (k, v) in overlay {
            base.insert(k, v);
        }
    }
    serde_json::Value::Object(base).to_string()
}

/// Expressão SQL portável para preservar chaves de runtime já existentes em
/// `authority_units.official_channels_json` ao fazer UPSERT de `authority_units`.
#[must_use]
pub fn merge_official_channels_upsert_sql(is_postgres: bool, existing_table: &str) -> String {
    if is_postgres {
        format!(
            "(CASE
                WHEN left(btrim(excluded.official_channels_json), 1) = '{{'
                THEN excluded.official_channels_json::jsonb
                ELSE '{{}}'::jsonb
             END || CASE
                WHEN left(btrim({existing_table}.official_channels_json), 1) = '{{'
                THEN {existing_table}.official_channels_json::jsonb
                ELSE '{{}}'::jsonb
             END)::text"
        )
    } else {
        format!(
            "json_patch(
                CASE
                    WHEN json_valid(excluded.official_channels_json)
                     AND json_type(excluded.official_channels_json) = 'object'
                    THEN excluded.official_channels_json
                    ELSE '{{}}'
                END,
                CASE
                    WHEN json_valid({existing_table}.official_channels_json)
                     AND json_type({existing_table}.official_channels_json) = 'object'
                    THEN {existing_table}.official_channels_json
                    ELSE '{{}}'
                END
            )"
        )
    }
}

/// Executes an iterator of futures via a bounded [`tokio::task::JoinSet`],
/// capping concurrent in-flight tasks at `max_concurrency.max(1)` and
/// returning outputs in deterministic input order.
///
/// If any spawned task panics or is cancelled, returns [`capiba_store::error::StoreError::BadRequest`]
/// and drops the `JoinSet`, aborting all remaining in-flight tasks.
pub(crate) async fn run_bounded_join_set<T, Fut>(
    items: impl IntoIterator<Item = Fut>,
    max_concurrency: usize,
    context: &str,
) -> capiba_store::error::StoreResult<Vec<T>>
where
    T: Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    let cap = max_concurrency.max(1);
    let mut iter = items.into_iter();
    let mut join_set = tokio::task::JoinSet::new();
    let mut indexed: Vec<(usize, T)> = Vec::new();
    let mut next_idx: usize = 0;

    loop {
        while join_set.len() < cap
            && let Some(fut) = iter.next()
        {
            let idx = next_idx;
            next_idx += 1;
            join_set.spawn(async move { (idx, fut.await) });
        }
        let Some(joined) = join_set.join_next().await else {
            break;
        };
        let (idx, val) = joined.map_err(|e| {
            capiba_store::error::StoreError::BadRequest(format!(
                "Erro em tarefa concorrente {context}: {e}"
            ))
        })?;
        indexed.push((idx, val));
    }

    indexed.sort_by_key(|(idx, _)| *idx);
    Ok(indexed.into_iter().map(|(_, val)| val).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_scale_rejects_non_finite_and_overflow() {
        assert_eq!(checked_scale_metric_x10000(f64::NAN), None);
        assert_eq!(checked_scale_metric_x10000(f64::INFINITY), None);
        assert_eq!(checked_scale_metric_x10000(f64::NEG_INFINITY), None);
        assert_eq!(checked_scale_metric_x10000(1.0e16), None);
        assert_eq!(checked_scale_metric_x10000(-42.5), Some(-425_000));
        assert_eq!(checked_scale_non_negative_x10000(-0.01), None);
        assert_eq!(checked_scale_non_negative_x10000(0.0), Some(0));
        assert_eq!(FP64_EXACT_INT_LIMIT, 9_007_199_254_740_992);
    }

    #[test]
    fn parse_decimal_to_cents_and_x10000_is_exact_without_fp64_noise() {
        let pgfn_cents = parse_decimal_to_cents("2839942197752,51").expect("pgfn");
        assert_eq!(pgfn_cents, 283_994_219_775_251);
        assert_eq!(checked_cents_to_x10000(pgfn_cents), Some(28_399_421_977_525_100));

        assert_eq!(parse_decimal_to_cents("1.234.567,89"), Some(123_456_789));
        assert_eq!(parse_decimal_to_cents("1,234,567.89"), Some(123_456_789));
        assert_eq!(parse_decimal_to_cents("-42,50"), Some(-4_250));
        assert_eq!(parse_decimal_to_cents("R$ 5225.00"), Some(522_500));
        assert_eq!(parse_decimal_to_cents("4.433E-2"), Some(4));
        assert_eq!(parse_decimal_to_cents("1.995E+0"), Some(200));
        assert_eq!(parse_decimal_to_cents("0.005"), Some(1));
        assert_eq!(parse_decimal_to_cents("-0.005"), Some(-1));
        assert_eq!(parse_decimal_to_cents("1.25E+11"), Some(12_500_000_000_000));
        assert_eq!(parse_decimal_to_cents("n.d."), None);
        assert_eq!(parse_decimal_to_cents("NaN"), None);
        assert_eq!(parse_decimal_to_cents("-"), None);
    }

    #[test]
    fn normalize_iso_date_and_cnpj_root_8_work() {
        assert_eq!(normalize_iso_date("2024-05-27").as_deref(), Some("2024-05-27"));
        assert_eq!(
            normalize_iso_date("2025-11-07T14:32:00Z").as_deref(),
            Some("2025-11-07")
        );
        assert_eq!(normalize_iso_date("07/11/2025").as_deref(), Some("2025-11-07"));
        assert_eq!(normalize_iso_date("20251107").as_deref(), Some("2025-11-07"));
        assert_eq!(normalize_iso_date("2025-02-29"), None);
        assert_eq!(normalize_iso_date("2024-02-29").as_deref(), Some("2024-02-29"));

        assert_eq!(cnpj_root_8("10.404.184/0001-09").as_deref(), Some("10404184"));
        assert_eq!(cnpj_root_8("12345678901"), None);
    }

    #[tokio::test]
    async fn run_bounded_join_set_preserves_order_and_bounds_concurrency() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let futs = (0_usize..10).map(|i| {
            let active_c = Arc::clone(&active);
            let peak_c = Arc::clone(&peak);
            async move {
                let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
                peak_c.fetch_max(cur, Ordering::SeqCst);
                let sleep_ms = ((10 - i) * 3) as u64;
                tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                active_c.fetch_sub(1, Ordering::SeqCst);
                i * 10
            }
        });

        let out = run_bounded_join_set(futs, 4, "test_order_cap")
            .await
            .expect("join_set should succeed");
        assert_eq!(out, vec![0, 10, 20, 30, 40, 50, 60, 70, 80, 90]);
        assert!(peak.load(Ordering::SeqCst) <= 4);

        let empty: Vec<i32> = run_bounded_join_set(
            std::iter::empty::<std::future::Ready<i32>>(),
            4,
            "empty",
        )
        .await
        .expect("empty join_set");
        assert!(empty.is_empty());
    }

    #[tokio::test]
    async fn run_bounded_join_set_propagates_task_panic_without_panicking_caller() {
        let futs = (0..4).map(|i| async move {
            if i == 2 {
                panic!("simulated worker panic");
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            i
        });
        let err = run_bounded_join_set(futs, 2, "test_panic")
            .await
            .expect_err("panic must propagate as StoreError");
        assert!(matches!(err, capiba_store::error::StoreError::BadRequest(_)));
    }
}
