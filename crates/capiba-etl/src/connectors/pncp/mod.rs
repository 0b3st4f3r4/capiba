//! Official PNCP (Portal Nacional de Contratações Públicas — Law 14.133/2021) connector
//! with `<= 365`-day date windows and Receita Federal QSA integration (Axis A — Zero synthetic data policy).

mod parse;
mod persist;
mod transport;
mod windows;
#[cfg(all(test, feature = "sqlite"))]
mod tests;

pub const PNCP_CONTRACTS_BASE: &str = "https://pncp.gov.br/api/consulta/v1/contratos";
pub const PNCP_ORGAOS_BASE: &str = "https://pncp.gov.br/api/pncp/v1/orgaos";

/// Maximum inclusive day span accepted by `/api/consulta/v1/contratos`.
pub const PNCP_MAX_INCLUSIVE_DAYS: i64 = 365;
/// Conservative default window (`<= 360` days) to avoid HTTP 422 rejections on timezone/leap boundaries.
pub const PNCP_DEFAULT_WINDOW_DAYS: i64 = 360;
/// Automatic fallback sub-window (`<= 180` days) triggered on HTTP 422 responses.
pub const PNCP_HALF_WINDOW_DAYS: i64 = 180;
/// Page size within PNCP OpenAPI bounds (`10..=500`).
pub(super) const PNCP_PAGE_SIZE: usize = 50;
/// Reduced page size used during automatic HTTP 422 fallback.
pub const PNCP_FALLBACK_PAGE_SIZE: usize = 20;
/// Operational safety cap on pages per window (never silent truncation: when reached,
/// `territory_data_provenance.is_truncated` and `source_total_records` record the bound).
pub const PNCP_SAFETY_MAX_PAGES: usize = 200;
/// Maximum extra retry attempts on `HTTP 429 Too Many Requests`.
pub const PNCP_MAX_429_RETRIES: usize = 3;
/// Exponential backoff base in milliseconds for `HTTP 429`.
pub(super) const PNCP_BACKOFF_BASE_MS: u64 = 500;
/// Maximum per-attempt wait delay (honoring `Retry-After` without stalling the ETL).
pub(super) const PNCP_MAX_RETRY_DELAY_MS: u64 = 30_000;
/// HTTP timeout tuned to observed Serpro/PNCP latency (fail fast when API stalls).
pub(super) const PNCP_HTTP_TIMEOUT_SECS: u64 = 30;
/// Polite delay between external QSA lookups (BrasilAPI / Minha Receita).
pub(super) const QSA_POLITE_DELAY_MS: u64 = 350;

pub use parse::{RealPncpContract, classify_policy_domain, parse_pncp_contracts_payload};
pub use persist::{
    PncpQsaSyncReport, persist_city_pncp_contracts_db, sync_pncp_and_qsa_db,
    sync_pncp_and_qsa_with_limit_db,
};
#[cfg(feature = "sqlite")]
pub use persist::{persist_city_pncp_contracts, sync_pncp_and_qsa};
pub use transport::{
    compute_429_backoff_ms, fetch_city_pncp_contracts, fetch_city_pncp_contracts_with_pop,
    parse_retry_after_ms,
};
#[allow(unused_imports)]
pub(crate) use transport::{
    PncpHttpResponse, PncpRetryPolicy, classify_pncp_empty_windows,
    collect_pncp_windows_with_transport, execute_pncp_get_with_retry,
};
pub use windows::{
    PncpDateWindow, build_valid_pncp_windows, clamp_pncp_window, normalize_cnpj_14,
    split_pncp_window_half, validate_pncp_window,
};
