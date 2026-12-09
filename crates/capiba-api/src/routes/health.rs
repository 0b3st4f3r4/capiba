#![forbid(unsafe_code)]

//! Server health, hybrid PQC public key (`ed25519+ml-dsa-65`), and LOA macro-domain routes.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use capiba_store::pqc::HybridPublicKeyInfo;
use capiba_store::territory_repo::PolicyDomainOut;
use serde_json::{Value, json};

use crate::error::ApiResult;
use crate::state::AppState;

/// Lightweight liveness probe without database or disk I/O (`/livez`).
pub async fn livez_handler() -> Json<Value> {
    Json(json!({
        "status": "alive",
        "engine": "capiba-rust",
    }))
}

/// Fail-closed readiness probe (`/readyz`): returns `503 Service Unavailable` when draining
/// or when the OLTP ledger health check fails or reports tampering.
pub async fn readyz_handler(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    if state.is_draining() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "draining",
                "ready": false,
            })),
        );
    }

    match state.oltp.health_check().await {
        Ok(health) if health.ledger_valid => (
            StatusCode::OK,
            Json(json!({
                "status": "ready",
                "ready": true,
                "oltp_backend": health.backend.as_str(),
                "custody_backend": state.custody_ledger.backend_name(),
                "ledger_valid": true,
            })),
        ),
        Ok(health) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "degraded",
                "ready": false,
                "oltp_backend": health.backend.as_str(),
                "custody_backend": state.custody_ledger.backend_name(),
                "ledger_valid": false,
                "ledger_error": health.ledger_error,
            })),
        ),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "unavailable",
                "ready": false,
                "error": err.to_string(),
            })),
        ),
    }
}

pub async fn health_handler(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let db_str = state.db_path.display().to_string();
    let health = state.oltp.health_check().await?;
    Ok(Json(json!({
        "status": if health.ledger_valid { "ok" } else { "degraded" },
        "engine": "capiba-rust",
        "oltp_backend": health.backend.as_str(),
        "signature_scheme": state.keypair.public_key_info().signature_scheme,
        "db_path": db_str,
        "municipalities_catalog_count": health.municipalities_catalog_count,
        "active_municipalities_count": health.active_municipalities_count,
        "ledger_valid": health.ledger_valid,
        "ledger_entries": health.ledger_entries,
        "ledger_delta_checked": health.ledger_delta_checked,
        "ledger_verify_mode": health.ledger_verify_mode,
        "ledger_error": health.ledger_error,
        "policy_epoch": state.policy_params.params.policy_epoch,
        "policy_params_sha256": state.policy_params.sha256_hex,
    })))
}

pub async fn policy_params_handler(State(state): State<AppState>) -> Json<Value> {
    let p = &state.policy_params.params;
    let r = &p.reputation;
    let reg = &p.regional;
    let c = &p.capital;
    let ld = &p.lakehouse_diagnostics;
    let lg = &p.lakehouse_graph_risk;
    let source_file = state
        .policy_params
        .source_path
        .as_deref()
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned());
    Json(json!({
        "schema_version": p.schema_version,
        "policy_epoch": p.policy_epoch,
        "sha256": state.policy_params.sha256_hex,
        "source_file": source_file,
        "reputation": {
            "interior_threshold_ppm": r.interior_threshold_ppm,
            "boundary_threshold_ppm": r.boundary_threshold_ppm,
            "shadow_spread_threshold_ppm": r.shadow_spread_threshold_ppm,
            "rapid_drop_threshold_ppm": r.rapid_drop_threshold_ppm,
            "default_min_quorum": r.default_min_quorum,
            "opacity_penalty_per_omission_ppm": r.opacity_penalty_per_omission_ppm,
            "max_opacity_penalty_ppm": r.max_opacity_penalty_ppm,
            "strong_outcomes_threshold_ppm": r.strong_outcomes_threshold_ppm,
            "moderate_outcomes_threshold_ppm": r.moderate_outcomes_threshold_ppm,
            "infant_mortality_critical_x100": r.infant_mortality_critical_x100,
            "pne_ideb_early_years_target_x10": r.pne_ideb_early_years_target_x10,
            "pne_ideb_late_years_target_x10": r.pne_ideb_late_years_target_x10,
            "cnes_target_per_100k_x100": r.cnes_target_per_100k_x100,
            "schools_target_per_10k_youth_x100": r.schools_target_per_10k_youth_x100,
            "cultural_sports_target_per_100k_x100": r.cultural_sports_target_per_100k_x100,
            "esf_teams_target_per_10k_x100": r.esf_teams_target_per_10k_x100,
            "sus_beds_target_per_1k_x100": r.sus_beds_target_per_1k_x100,
            "small_municipality_pop_threshold": r.small_municipality_pop_threshold,
            "cnes_ambulatory_hours_target_per_10k_x100": r.cnes_ambulatory_hours_target_per_10k_x100,
            "enrolled_target_per_100_youth_x100": r.enrolled_target_per_100_youth_x100,
            "structural_loa_floor_per_capita_cents_base": r.structural_loa_floor_per_capita_cents_base,
            "adaptive_hw_numerator_ppm": r.adaptive_hw_numerator_ppm,
            "adaptive_hw_min_ppm": r.adaptive_hw_min_ppm,
            "adaptive_hw_max_ppm": r.adaptive_hw_max_ppm,
        },
        "regional": {
            "base_collapse_territory_ppm": reg.base_collapse_territory_ppm,
            "base_collapse_entity_ppm": reg.base_collapse_entity_ppm,
            "pop_exposure_enter_ppm": reg.pop_exposure_enter_ppm,
            "pop_exposure_exit_ppm": reg.pop_exposure_exit_ppm,
            "hub_dependency_enter_ppm": reg.hub_dependency_enter_ppm,
            "coverage_known_floor_ppm": reg.coverage_known_floor_ppm,
            "coverage_tail_floor_ppm": reg.coverage_tail_floor_ppm,
            "boundary_floor_ppm": reg.boundary_floor_ppm,
            "interior_floor_ppm": reg.interior_floor_ppm,
            "simpson_threshold_ppm": reg.simpson_threshold_ppm,
            "provisional_manifest_margin_ppm": reg.provisional_manifest_margin_ppm,
            "intersectional_min_population": reg.intersectional_min_population,
            "intersectional_min_events": reg.intersectional_min_events,
            "rcl_tier_3k_cents": reg.rcl_tier_3k_cents,
            "rcl_tier_5k_cents": reg.rcl_tier_5k_cents,
            "rcl_tier_8k_cents": reg.rcl_tier_8k_cents,
        },
        "capital": {
            "high_paid_ratio_ppm": c.high_paid_ratio_ppm,
            "high_amendment_ratio_ppm": c.high_amendment_ratio_ppm,
            "high_value_silence_cents": c.high_value_silence_cents,
            "min_high_value_silence_cents": c.min_high_value_silence_cents,
            "min_contracts_for_concentration": c.min_contracts_for_concentration,
            "default_s3star_spot_check_rate_ppm": c.default_s3star_spot_check_rate_ppm,
            "high_electoral_hhi_10000": c.high_electoral_hhi_10000,
            "high_discretionary_amendment_rcl_ppm": c.high_discretionary_amendment_rcl_ppm,
            "hub_capture_alert_ppm": c.hub_capture_alert_ppm,
            "regulator_parallel_gate_min_s3_divergences": c.regulator_parallel_gate_min_s3_divergences,
            "regulator_parallel_gate_sla_days": c.regulator_parallel_gate_sla_days,
        },
        "lakehouse_diagnostics": {
            "spot_check_rate_ppm": ld.spot_check_rate_ppm,
            "bunching_min_quorum": ld.bunching_min_quorum,
            "bunching_alert_share_ppm": ld.bunching_alert_share_ppm,
            "national_municipality_universe": ld.national_municipality_universe,
            "moulton_default_icc_ppm": ld.moulton_default_icc_ppm,
            "ebh_alpha_ppm": ld.ebh_alpha_ppm,
        },
        "lakehouse_graph_risk": {
            "high_paid_ratio_ppm": lg.high_paid_ratio_ppm,
            "high_amendment_ratio_ppm": lg.high_amendment_ratio_ppm,
            "min_corroborated_signals": lg.min_corroborated_signals,
        },
    }))
}

pub async fn crypto_public_key_handler(
    State(state): State<AppState>,
) -> Json<HybridPublicKeyInfo> {
    Json(state.keypair.public_key_info())
}

pub async fn list_domains_handler(
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<PolicyDomainOut>>> {
    let items = state.oltp.list_policy_domains().await?;
    Ok(Json(items))
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use capiba_etl::run_offline_fixture;
    use std::path::PathBuf;
    use tower::ServiceExt;

    #[tokio::test]
    async fn livez_and_readyz_reflect_runtime_and_drain_state() {
        let tmp = std::env::temp_dir().join(format!("capiba_probes_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let db_path = tmp.join("probes.db");
        let static_dir = tmp.join("static");
        let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
        run_offline_fixture(&db_path, &static_dir).expect("fixture");

        let state = AppState::new(
            db_path,
            static_dir,
            web_dir,
            String::from("probes-salt-1234567890"),
            "probes-seed-1234567890",
        )
        .expect("state");
        let app = crate::create_router(state.clone());

        let live_resp = app
            .clone()
            .oneshot(Request::get("/livez").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(live_resp.status(), StatusCode::OK);

        let ready_resp = app
            .clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(ready_resp.status(), StatusCode::OK);

        state.begin_draining();
        let drain_resp = app
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(drain_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
