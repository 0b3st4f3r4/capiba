//! Utilitários compartilhados do pipeline ETL do Capiba:
//! HTTP/TLS/cache streaming, SHA-256, parsing CSV/ZIP/HTML, matching de bairros oficiais
//! e registro padronizado de proveniência oficial.

pub mod bairro_match;
pub mod csv;
pub mod hash;
pub mod http;
pub mod provenance;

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
