//! Utilitários compartilhados do pipeline ETL do Capiba:
//! HTTP/TLS/cache streaming, SHA-256, parsing CSV/ZIP/HTML, matching de bairros oficiais
//! e registro padronizado de proveniência oficial.

pub mod bairro_match;
pub mod csv;
pub mod hash;
pub mod http;
pub mod provenance;
pub mod xlsx;

/// Converte métrica em ponto flutuante para inteiro escalado (`* 10_000`) conforme `territory_indicators.metric_value_x10000`.
#[inline]
pub fn scale_metric_x10000(val: f64) -> i64 {
    (val * 10_000.0).round() as i64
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
