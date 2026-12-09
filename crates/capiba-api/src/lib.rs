#![forbid(unsafe_code)]

//! Capiba Axum HTTP server: full REST API, hybrid PQC public key
//! (`ed25519+ml-dsa-65`), HTTP hardening, internal scheduler, static GeoJSON artifacts, and PWA.

pub mod dto;
pub mod email;
pub mod error;
pub mod federation_client;
pub mod govbr;
pub mod harness;
pub mod llm;
pub mod mtls;
pub mod routes;
pub mod scheduler;
pub mod security;
pub mod sql_custody;
pub mod state;
pub mod sync;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{delete, get, post};
use capiba_federation::LockFreeMetrics;
use tower_http::compression::CompressionLayer;
use tower_http::services::ServeDir;
use tower_http::timeout::TimeoutLayer;

pub use crate::error::{ApiError, ApiResult};
pub use crate::state::AppState;

use crate::routes::{
    auth, capital, city_wiki, federation, health, hero_image, lakehouse, ledger, notifications,
    reputation, search, signals, territories, vault,
};
use crate::security::{
    RateLimiter, SecurityConfig, build_cors_layer, rate_limit_middleware,
    read_replica_guard_middleware, security_headers_middleware,
};

struct InflightRequestGuard(Arc<LockFreeMetrics>);

impl Drop for InflightRequestGuard {
    fn drop(&mut self) {
        self.0
            .http_inflight_requests
            .fetch_sub(1, Ordering::Relaxed);
    }
}

async fn http_red_metrics_middleware(
    State(metrics): State<Arc<LockFreeMetrics>>,
    req: Request,
    next: Next,
) -> Response {
    metrics.http_inflight_requests.fetch_add(1, Ordering::Relaxed);
    let _guard = InflightRequestGuard(Arc::clone(&metrics));
    let started = Instant::now();
    let res = next.run(req).await;
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    metrics.record_http_response(res.status().as_u16(), elapsed_ms);
    res
}

pub fn create_router(state: AppState) -> Router {
    let sec = state.security.clone();
    create_router_with_security(state, sec)
}

pub fn create_router_with_security(state: AppState, security_cfg: SecurityConfig) -> Router {
    let static_dir = state.static_data_dir.clone();
    let web_dir = state.web_dir.clone();
    let role = state.role;
    let metrics_red = Arc::clone(&state.metrics);
    let limiter = RateLimiter::new(security_cfg.clone());

    let mut router = Router::new()
        // Health, Kubernetes Probes, OpenMetrics & Post-Quantum Cryptography
        .route("/livez", get(health::livez_handler))
        .route("/readyz", get(health::readyz_handler))
        .route("/metrics", get(federation::federation_metrics_handler))
        .route("/api/health", get(health::health_handler))
        .route("/api/policy/params", get(health::policy_params_handler))
        .route("/api/crypto/public-key", get(health::crypto_public_key_handler))
        // Buscador Web (DuckDuckGo) & Assistente IA (DeepSeek)
        .route("/api/search/web", get(search::web_search_handler))
        .route("/api/assistant/config", get(search::assistant_config_handler))
        .route("/api/assistant/ask", post(search::assistant_ask_handler))
        // Sovereign citizen authentication (CPF + Argon2id + Housing Inclusion + Stays + Gov.br)
        .route("/api/auth/register", post(auth::auth_register_handler))
        .route("/api/auth/login", post(auth::auth_login_handler))
        .route("/api/auth/2fa/verify", post(auth::auth_verify_2fa_handler))
        .route("/api/auth/2fa/resend", post(auth::auth_resend_2fa_handler))
        .route(
            "/api/auth/email/send-verification",
            post(auth::auth_send_email_verification_handler),
        )
        .route(
            "/api/auth/me",
            get(auth::auth_me_handler)
                .patch(auth::auth_update_profile_handler)
                .put(auth::auth_update_profile_handler)
                .delete(auth::auth_delete_me_handler),
        )
        .route("/api/auth/export", get(auth::auth_export_handler))
        .route("/api/auth/logout", post(auth::auth_logout_handler))
        .route(
            "/api/auth/eligibility-pass",
            post(auth::auth_issue_eligibility_pass_handler),
        )
        .route(
            "/api/auth/pass-broker/info",
            get(auth::auth_pass_broker_info_handler),
        )
        .route(
            "/api/auth/pass-broker/issue",
            post(auth::auth_pass_broker_issue_handler),
        )
        .route("/api/auth/temporary-stays", post(auth::auth_create_stay_handler))
        .route(
            "/api/auth/temporary-stays/{stay_id}",
            delete(auth::auth_cancel_stay_handler),
        )
        .route("/api/auth/govbr/status", get(auth::auth_govbr_status_handler))
        .route("/api/auth/govbr/config", get(auth::auth_govbr_config_handler))
        .route("/api/auth/govbr/start", get(auth::auth_govbr_start_handler))
        .route("/api/auth/govbr/callback", get(auth::auth_govbr_callback_handler))
        .route("/api/auth/govbr/pending", get(auth::auth_govbr_pending_handler))
        .route(
            "/api/auth/govbr/complete-registration",
            post(auth::auth_govbr_complete_registration_handler),
        )
        // In-memory location (zero GPS persistence)
        .route("/api/location/resolve", post(auth::resolve_location_handler))
        .route("/api/location/auto-city", post(auth::auto_city_location_handler))
        // National Catalog (27 UFs + 5,570 IBGE municipalities + on-demand activation)
        .route("/api/states", get(territories::list_states_handler))
        .route("/api/states/overview", get(territories::states_overview_handler))
        .route("/api/municipalities", get(territories::list_municipalities_handler))
        .route(
            "/api/municipalities/compare",
            get(territories::compare_municipalities_handler),
        )
        .route(
            "/api/municipalities/search",
            get(territories::search_municipalities_handler),
        )
        .route(
            "/api/municipalities/activate",
            post(territories::activate_municipality_handler),
        )
        // Territorial Intelligence & Institutional Catalog
        .route("/api/domains", get(health::list_domains_handler))
        .route("/api/territories", get(territories::list_territories_handler))
        .route("/api/regions", get(routes::regions::list_regions_handler))
        .route(
            "/api/regions/{id}/rollup",
            get(routes::regions::region_rollup_handler),
        )
        .route(
            "/api/regions/{id}/drilldown",
            get(routes::regions::region_drilldown_handler),
        )
        .route(
            "/api/safe-channel/feed",
            get(routes::safe_channel::safe_channel_feed_handler),
        )
        .route(
            "/api/safe-channel/messages",
            post(routes::safe_channel::safe_channel_post_handler),
        )
        .route(
            "/api/territories/{territory_id}/dossier",
            get(territories::territory_dossier_handler),
        )
        .route(
            "/api/territories/{territory_id}/provenance",
            get(territories::territory_provenance_handler),
        )
        .route(
            "/api/territories/{territory_id}/contracted-subjects",
            get(territories::territory_contracted_subjects_handler),
        )
        .route(
            "/api/territories/{territory_id}/intersectional-equity",
            get(territories::territory_intersectional_equity_handler),
        )
        .route(
            "/api/territories/{territory_id}/did-3-level",
            get(territories::territory_did_3_level_handler),
        )
        .route(
            "/api/territories/{territory_id}/geojson",
            get(territories::territory_geojson_handler),
        )
        .route(
            "/api/territories/{territory_id}/hero-image",
            get(hero_image::territory_hero_image_handler),
        )
        .route(
            "/api/territories/{territory_id}/hero-image/meta",
            get(hero_image::territory_hero_image_meta_handler),
        )
        .route(
            "/api/territories/{territory_id}/wiki",
            get(city_wiki::territory_wiki_handler),
        )
        .route("/api/facilities", get(territories::list_facilities_handler))
        .route("/api/authorities", get(territories::list_authorities_handler))
        .route(
            "/api/authorities/{authority_id}/official-channels",
            post(territories::register_official_channel_handler),
        )
        .route(
            "/api/community-orgs",
            get(territories::list_community_orgs_handler),
        )
        .route(
            "/api/community-orgs/{org_id}/rehab",
            get(territories::community_org_rehab_handler),
        )
        .route(
            "/api/community-orgs/{org_id}/quarantine-vote",
            post(territories::community_org_quarantine_vote_handler),
        )
        .route(
            "/api/community-orgs/{org_id}/rehab-vote",
            post(territories::community_org_rehab_vote_handler),
        )
        // Algedonic Engine + 3D Matrix + Anti-Greenwashing
        .route(
            "/api/signals/preview-routing",
            post(signals::preview_routing_handler),
        )
        .route("/api/signals/similar", get(signals::similar_signals_handler))
        .route(
            "/api/signals",
            post(signals::create_signal_handler).get(signals::list_signals_handler),
        )
        .route("/api/signals/{signal_id}", get(signals::get_signal_detail_handler))
        .route(
            "/api/signals/{signal_id}/corroborate",
            post(signals::corroborate_handler),
        )
        .route("/api/signals/{signal_id}/me-too", post(signals::me_too_handler))
        .route(
            "/api/signals/{signal_id}/authorities",
            post(signals::add_authority_handler),
        )
        .route(
            "/api/signals/{signal_id}/dossier",
            post(signals::issue_dossier_handler),
        )
        .route(
            "/api/signals/{signal_id}/dispatch-pack",
            get(signals::signal_dispatch_pack_handler),
        )
        .route(
            "/api/signals/{signal_id}/respond",
            post(signals::respond_signal_handler),
        )
        .route(
            "/api/signals/{signal_id}/contest",
            post(signals::contest_signal_handler),
        )
        .route(
            "/api/signals/{signal_id}/escalate",
            post(signals::escalate_signal_handler),
        )
        .route(
            "/api/signals/{signal_id}/confirm-resolution",
            post(signals::confirm_resolution_handler),
        )
        .route(
            "/api/signals/{signal_id}/reopen",
            post(signals::reopen_signal_handler),
        )
        .route(
            "/api/signals/{signal_id}/retract",
            post(signals::retract_signal_handler),
        )
        // 4D Anti-Shadow Reputation (5 profiles: authority, facility, territory, mandate, contractor)
        .route(
            "/api/reputation/rankings",
            get(reputation::reputation_rankings_handler),
        )
        .route(
            "/api/reputation/regulatory-inertia",
            get(reputation::regulatory_inertia_handler),
        )
        .route(
            "/api/curation/participatory-validation/evaluate",
            post(reputation::evaluate_participatory_validation_handler),
        )
        .route(
            "/api/reputation/{entity_type}/{entity_id}",
            get(reputation::reputation_profile_handler),
        )
        // Capital Traceability & System 3*
        .route("/api/capital/contracts", get(capital::capital_contracts_handler))
        .route("/api/capital/loa", get(capital::capital_loa_handler))
        .route(
            "/api/capital/amendments",
            get(capital::capital_amendments_handler),
        )
        .route(
            "/api/capital/qsa-alerts",
            get(capital::capital_qsa_alerts_handler),
        )
        .route(
            "/api/capital/equivocations",
            get(capital::capital_equivocations_handler),
        )
        .route(
            "/api/capital/fiscal-flows",
            get(capital::capital_fiscal_flows_handler),
        )
        .route(
            "/api/capital/clientelism-risk",
            get(capital::capital_clientelism_risk_handler),
        )
        .route(
            "/api/capital/forensic-pack/{territory_id}",
            get(capital::capital_forensic_pack_handler),
        )
        .route(
            "/api/stewardship/accounting",
            post(capital::record_stewardship_accounting_handler),
        )
        .route(
            "/api/audit/silent-high-value",
            get(capital::audit_silent_queue_handler),
        )
        .route(
            "/api/audit/field-audits",
            post(capital::create_field_audit_handler),
        )
        // Audit Ledger SHA-256 + Checkpoints Merkle Assinados (PQC)
        .route("/api/ledger/verify", get(ledger::ledger_verify_handler))
        .route(
            "/api/ledger/proof/{checkpoint_id}",
            get(ledger::ledger_checkpoint_proof_handler),
        )
        .route(
            "/api/ledger/checkpoints",
            post(ledger::ledger_checkpoint_handler),
        )
        .route("/api/ledger/anchors", get(ledger::ledger_anchors_handler))
        // Public Stochological Lakehouse (Peaceful Fork Manifest, Time-Travel, Trajectories, Diagnostics, CSR Graph, and HTTP 206 PMTiles)
        .route(
            "/api/lakehouse/manifest",
            get(lakehouse::lakehouse_manifest_handler),
        )
        .route(
            "/api/lakehouse/snapshots",
            get(lakehouse::lakehouse_gold_snapshots_handler),
        )
        .route(
            "/api/lakehouse/trajectories/{territory_id}",
            get(lakehouse::lakehouse_trajectory_handler),
        )
        .route(
            "/api/lakehouse/diagnostics",
            get(lakehouse::lakehouse_diagnostics_handler),
        )
        .route(
            "/api/lakehouse/historical/ibge-1989-2017",
            get(lakehouse::lakehouse_historical_ibge_handler),
        )
        .route(
            "/api/lakehouse/geo/point-layers",
            get(lakehouse::lakehouse_point_layers_handler),
        )
        .route(
            "/api/lakehouse/graph/regional-overlap",
            get(lakehouse::lakehouse_regional_overlap_handler),
        )
        .route(
            "/api/lakehouse/graph/{entity_kind}/{entity_id}",
            get(lakehouse::lakehouse_graph_handler),
        )
        .route("/api/tiles/br.pmtiles", get(lakehouse::pmtiles_archive_handler))
        // HyParView 2PC Federation, FROST t-of-n, Bitemporal Custody & Peaceful Fork
        .route("/api/federation/status", get(federation::federation_status_handler))
        .route(
            "/api/federation/peers/announce",
            post(federation::announce_peer_handler),
        )
        .route(
            "/api/federation/frost/ceremony",
            post(federation::frost_ceremony_handler),
        )
        .route(
            "/api/federation/fork-manifest",
            post(federation::fork_manifest_handler),
        )
        .route(
            "/api/federation/metrics",
            get(federation::federation_metrics_handler),
        )
        .route(
            "/api/federation/cue",
            get(federation::federation_cue_handler),
        )
        .route(
            "/api/federation/audit-drilldown",
            get(federation::federation_audit_drilldown_handler),
        )
        .route(
            "/api/federation/frost/dkg/init",
            post(federation::frost_dkg_init_handler),
        )
        .route(
            "/api/federation/frost/round1",
            post(federation::frost_round1_handler),
        )
        .route(
            "/api/federation/frost/round2",
            post(federation::frost_round2_handler),
        )
        .route(
            "/api/federation/frost/super-checkpoint",
            post(federation::frost_super_checkpoint_handler),
        )
        .route(
            "/api/federation/emergency-lease",
            post(federation::emergency_lease_handler),
        )
        .route(
            "/api/federation/reopen-log",
            post(federation::reopen_log_handler),
        )
        .route(
            "/api/federation/care-ledger",
            post(federation::care_ledger_handler),
        )
        .route(
            "/api/federation/solar/reading",
            post(federation::solar_reading_handler),
        )
        .route(
            "/api/federation/s3star/reconcile",
            post(federation::s3star_reconcile_handler),
        )
        .route(
            "/api/federation/events",
            get(federation::federation_events_get_handler),
        )
        .route(
            "/api/federation/events/push",
            post(federation::federation_events_push_handler),
        )
        // Anti-Retaliation Temporal Vault (Zero PII, Zero Login)
        .route("/api/vault/seal", post(vault::seal_vault_handler))
        .route("/api/vault/verify/{seal_id}", get(vault::verify_vault_handler))
        // Permanent Algedonic Notifications (generated from real data updates)
        .route(
            "/api/notifications/algedonic",
            get(notifications::list_algedonic_notifications_handler),
        )
        .with_state(state)
        .layer(build_cors_layer(&security_cfg));

    if static_dir.is_dir() {
        router = router.nest_service("/static-data", ServeDir::new(static_dir));
    }
    if web_dir.is_dir() {
        router = router.fallback_service(ServeDir::new(web_dir).append_index_html_on_directories(true));
    }

    let request_timeout = Duration::from_secs(security_cfg.request_timeout_secs.clamp(5, 300));
    router
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            request_timeout,
        ))
        .layer(CompressionLayer::new())
        .layer(middleware::from_fn_with_state(
            role,
            read_replica_guard_middleware,
        ))
        .layer(middleware::from_fn_with_state(limiter, rate_limit_middleware))
        .layer(middleware::from_fn_with_state(
            security_cfg,
            security_headers_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            metrics_red,
            http_red_metrics_middleware,
        ))
}
