//! Constitutional `EmergencyLease`, allostatic care ledger (`AllostaticCareLedger`), and
//! solar/brownout local emergency controller (`SolarWatchdogEngine` + `LocalEmergencyController`).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use capiba_federation::{
    AllostaticCareLedger, EmergencyLease, FederationError, LocalEmergencyController,
    SignedEmergencyLease, SolarReading, SolarState,
};
use capiba_stoch::core::{
    Bounds, Capacity, ControlTape, Guards, HaltCause as StochHaltCause, Instrument, MissingSlot,
    Params, Regime as StochRegime, SCALE, State as StochState, Thresholds,
};
use capiba_store::error::StoreError;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::error::{ApiError, ApiResult};
use crate::security::OptionalPeerIp;
use crate::state::{AppState, MAX_CARE_LEDGER_KEY_LEN, MAX_CARE_LEDGER_KEYS};

use super::{
    decode_hex_32_store, emergency_lease_counts, require_mtls_for_p3, solar_mode_str,
    unix_now_secs,
};

#[derive(Deserialize)]
pub struct EmergencyLeaseApiReq {
    pub action: Option<String>,
    pub signed_lease: Option<SignedEmergencyLease>,
    pub now_epoch: Option<u64>,
    pub lease_id_hex: Option<String>,
    pub new_sunset_epoch: Option<u64>,
    pub external_counter_sig_hex: Option<String>,
}

/// `POST /api/federation/emergency-lease` (protected by mTLS):
/// registers, renews, or lists constitutional `EmergencyLease` records (separation of powers
/// `external_forum_pk != custodian_pk`, `sunset_epoch > issued_epoch`, and Ed25519 verification).
pub async fn emergency_lease_handler(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    Json(req): Json<EmergencyLeaseApiReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let peer = require_mtls_for_p3(&state, peer_ip, &headers)?;
    let federation = Arc::clone(&state.federation);

    let (status, out) = tokio::task::spawn_blocking(move || -> Result<(StatusCode, Value), ApiError> {
        let rt = federation
            .lock()
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;
        let action = req.action.as_deref().unwrap_or("issue");
        let server_now = unix_now_secs();
        let now_epoch = req.now_epoch.map_or(server_now, |t| t.max(server_now));

        match action {
            "list" => {
                let leases = EmergencyLease::list_from_custody(&rt.custody_ledger)
                    .map_err(ApiError::from)?;
                Ok((
                    StatusCode::OK,
                    json!({
                        "leases": leases,
                        "now_epoch": now_epoch,
                        "mtls_peer": peer,
                    }),
                ))
            }
            "renew" => {
                let lease_id = decode_hex_32_store(
                    req.lease_id_hex.as_deref().unwrap_or(""),
                    "lease_id_hex",
                )?;
                let new_sunset = req.new_sunset_epoch.ok_or_else(|| {
                    ApiError(StoreError::BadRequest(String::from(
                        "new_sunset_epoch obrigatório para renovação.",
                    )))
                })?;
                let sig_bytes = hex::decode(
                    req.external_counter_sig_hex
                        .as_deref()
                        .unwrap_or("")
                        .trim(),
                )
                .map_err(|e| ApiError(StoreError::BadRequest(format!("external_counter_sig_hex inválido: {e}"))))?;
                let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
                    ApiError(StoreError::BadRequest(String::from(
                        "external_counter_sig_hex deve ter 64 bytes.",
                    )))
                })?;
                let mut lease = EmergencyLease::load_from_custody(&rt.custody_ledger, &lease_id)
                    .map_err(ApiError::from)?
                    .ok_or_else(|| {
                        ApiError(StoreError::NotFound(String::from(
                            "EmergencyLease não encontrado na custódia.",
                        )))
                    })?;
                if rt.metrics.local_halt_active.load(Ordering::Acquire)
                    || rt.solar_watchdog.state() == SolarState::PreLvdShutdown
                {
                    return Err(ApiError(StoreError::Conflict(String::from(
                        "Renovação de EmergencyLease bloqueada durante local_halt_active ou PreLvdShutdown.",
                    ))));
                }
                if rt.any_care_floor_breached(200_000) {
                    return Err(ApiError(StoreError::Conflict(String::from(
                        "Renovação de EmergencyLease bloqueada com piso vital alostático violado (AllostaticCareLedger).",
                    ))));
                }
                const MAX_LEASE_SPAN_SECS: u64 = 30 * 86_400;
                if new_sunset.saturating_sub(lease.issued_epoch) > MAX_LEASE_SPAN_SECS {
                    return Err(ApiError(StoreError::BadRequest(format!(
                        "Renovação de EmergencyLease excede o limite constitucional máximo de {MAX_LEASE_SPAN_SECS}s (30 dias)."
                    ))));
                }
                lease
                    .renew_at_and_persist(now_epoch, new_sunset, &sig_arr, &rt.custody_ledger)
                    .map_err(ApiError::from)?;
                Ok((
                    StatusCode::OK,
                    json!({
                        "renewed": true,
                        "lease": lease,
                        "is_active": lease.is_active(now_epoch),
                        "mtls_peer": peer,
                    }),
                ))
            }
            "issue" => {
                let signed = req.signed_lease.ok_or_else(|| {
                    ApiError(StoreError::BadRequest(String::from(
                        "signed_lease obrigatório para emissão.",
                    )))
                })?;
                signed.verify(Some(now_epoch)).map_err(ApiError::from)?;
                if rt.metrics.local_halt_active.load(Ordering::Acquire)
                    || rt.solar_watchdog.state() == SolarState::PreLvdShutdown
                {
                    return Err(ApiError(StoreError::Conflict(String::from(
                        "Emissão de EmergencyLease bloqueada durante local_halt_active ou PreLvdShutdown.",
                    ))));
                }
                if rt.any_care_floor_breached(200_000) {
                    return Err(ApiError(StoreError::Conflict(String::from(
                        "Emissão de EmergencyLease bloqueada com piso vital alostático violado (AllostaticCareLedger).",
                    ))));
                }
                const MAX_LEASE_SPAN_SECS: u64 = 30 * 86_400;
                const MIN_LEASE_COOLDOWN_SECS: u64 = 3_600;
                if signed.lease.sunset_epoch.saturating_sub(signed.lease.issued_epoch)
                    > MAX_LEASE_SPAN_SECS
                {
                    return Err(ApiError(StoreError::BadRequest(format!(
                        "Duração de EmergencyLease excede o limite constitucional máximo de {MAX_LEASE_SPAN_SECS}s (30 dias)."
                    ))));
                }
                let existing_leases = EmergencyLease::list_from_custody(&rt.custody_ledger)
                    .map_err(ApiError::from)?;
                for existing in &existing_leases {
                    if existing.is_active(server_now)
                        || existing.is_active(now_epoch)
                        || server_now < existing.sunset_epoch.saturating_add(MIN_LEASE_COOLDOWN_SECS)
                        || signed.lease.issued_epoch
                            < existing.sunset_epoch.saturating_add(MIN_LEASE_COOLDOWN_SECS)
                    {
                        return Err(ApiError(StoreError::Conflict(String::from(
                            "Sobreposição de EmergencyLease ou cooldown mínimo de 1h ainda não transcorrido.",
                        ))));
                    }
                }
                if signed.lease.issued_epoch > server_now.saturating_add(60) {
                    return Err(ApiError(StoreError::BadRequest(String::from(
                        "Pré-emissão futura de EmergencyLease rejeitada (issued_epoch excede server_now + 60s).",
                    ))));
                }
                signed
                    .lease
                    .issue_to_custody(&rt.custody_ledger)
                    .map_err(|e| match e {
                        FederationError::LeaseViolation(
                            "emergency lease already exists in custody",
                        ) => ApiError(StoreError::Conflict(e.to_string())),
                        other => ApiError::from(other),
                    })?;
                Ok((
                    StatusCode::CREATED,
                    json!({
                        "issued": true,
                        "lease": signed.lease,
                        "is_active": signed.lease.is_active(now_epoch),
                        "mtls_peer": peer,
                    }),
                ))
            }
            other => Err(ApiError(StoreError::BadRequest(format!(
                "Ação emergency-lease inválida '{other}'; esperado: issue | renew | list."
            )))),
        }
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

    Ok((status, Json(out)))
}

#[derive(Deserialize, Default)]
pub struct CareLedgerApiReq {
    pub ledger_key: Option<String>,
    pub r0_care: Option<u64>,
    #[serde(default)]
    pub psi_t: u64,
    #[serde(default)]
    pub recovery_units: Option<u64>,
    pub floor_threshold: Option<u64>,
    pub wake_threshold: Option<u64>,
}

/// `POST /api/federation/care-ledger` (protected by mTLS):
/// accumulates allostatic wear (`AllostaticCareLedger::record_shift_wear_and_persist`)
/// or records audited rest recovery (`record_rest_recovery_and_persist`, `CAP-47-3`)
/// and returns the vital-floor breach assessment (`vital_floor_breached`).
pub async fn care_ledger_handler(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    Json(req): Json<CareLedgerApiReq>,
) -> ApiResult<Json<Value>> {
    let peer = require_mtls_for_p3(&state, peer_ip, &headers)?;
    if req.psi_t > 0 && req.recovery_units.is_some_and(|r| r > 0) {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "Informe psi_t ou recovery_units separadamente.",
        ))));
    }
    let federation = Arc::clone(&state.federation);

    let out = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let mut rt = federation
            .lock()
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;
        let key = req
            .ledger_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned();
        if key.len() > MAX_CARE_LEDGER_KEY_LEN {
            return Err(ApiError(StoreError::BadRequest(format!(
                "ledger_key excede o limite máximo de {MAX_CARE_LEDGER_KEY_LEN} bytes."
            ))));
        }
        if !rt.care_ledgers.contains_key(&key) && rt.care_ledgers.len() >= MAX_CARE_LEDGER_KEYS {
            return Err(ApiError(StoreError::BadRequest(format!(
                "Número máximo de chaves de AllostaticCareLedger atingido ({MAX_CARE_LEDGER_KEYS})."
            ))));
        }
        let default_r0 = req.r0_care.unwrap_or(1_000_000);
        let floor_threshold = req.floor_threshold.unwrap_or(200_000);

        let mut ledger =
            AllostaticCareLedger::load_or_init_from_custody(&rt.custody_ledger, &key, default_r0)
                .map_err(ApiError::from)?;
        let eval = if let Some(recovery_units) = req.recovery_units.filter(|&r| r > 0) {
            let wake_threshold = req
                .wake_threshold
                .unwrap_or_else(|| floor_threshold.saturating_add(100_000));
            ledger
                .record_rest_recovery_and_persist(
                    &rt.custody_ledger,
                    &key,
                    recovery_units,
                    floor_threshold,
                    wake_threshold,
                )
                .map_err(ApiError::from)?
        } else {
            ledger
                .record_shift_wear_and_persist(&rt.custody_ledger, &key, req.psi_t, floor_threshold)
                .map_err(ApiError::from)?
        };
        rt.care_ledgers.insert(key.clone(), ledger);
        if key == "default" {
            rt.care_ledger = ledger;
        }
        Ok(json!({
            "ledger_key": key,
            "evaluation": eval,
            "mtls_peer": peer,
        }))
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

    Ok(Json(out))
}

#[derive(Clone, Default, Deserialize)]
pub struct SolarReadingApiReq {
    pub voltage_scaled: i64,
    pub soc_scaled: i64,
    pub bus_powered: bool,
    pub valid_ts: Option<u64>,
    pub tx_ts: Option<u64>,
    pub fleet_brownout_ratio_millionths: Option<u64>,
    pub tts: Option<i64>,
    pub ttr_eff: Option<i64>,
    pub vital_floor_breached: Option<bool>,
    #[serde(default)]
    pub gov_corrupt: Option<bool>,
}

/// `POST /api/federation/solar/reading` (protected by mTLS):
/// processes solar reading via `SolarWatchdogEngine::step_reading` and evaluates local halt
/// `LocalEmergencyController::evaluate_local_survival` (lock-free Regime III-B during brownouts).
pub async fn solar_reading_handler(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    Json(req): Json<SolarReadingApiReq>,
) -> ApiResult<Json<Value>> {
    let peer = require_mtls_for_p3(&state, peer_ip, &headers)?;
    let federation = Arc::clone(&state.federation);

    let out = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let mut rt = federation
            .lock()
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;
        let now_ts = unix_now_secs();
        let valid_ts = req.valid_ts.unwrap_or(now_ts);
        let tx_ts = req.tx_ts.unwrap_or(now_ts);
        if req.voltage_scaled < 0
            || req.voltage_scaled > SCALE
            || req.soc_scaled < 0
            || req.soc_scaled > SCALE
        {
            return Err(ApiError(StoreError::BadRequest(format!(
                "Telemetria solar fora da faixa [0, {SCALE}]: voltage_scaled={}, soc_scaled={}.",
                req.voltage_scaled, req.soc_scaled
            ))));
        }
        if valid_ts > tx_ts {
            return Err(ApiError(StoreError::BadRequest(format!(
                "Timestamps bitemporais invertidos na leitura solar: valid_ts ({valid_ts}) > tx_ts ({tx_ts})."
            ))));
        }
        let reading = SolarReading {
            voltage_scaled: req.voltage_scaled,
            soc_scaled: req.soc_scaled,
            bus_powered: req.bus_powered,
        };
        let rt_ref = &mut *rt;
        let outcome = rt_ref
            .solar_watchdog
            .step_reading(
                reading,
                valid_ts,
                tx_ts,
                &rt_ref.custody_ledger,
                &rt_ref.metrics,
            )
            .map_err(ApiError::from)?;

        let care_breached = req.vital_floor_breached.unwrap_or(false)
            || rt_ref.any_care_floor_breached(200_000);
        let gov_corrupt = req.gov_corrupt.unwrap_or(false);
        let raw_vital = outcome.raw_vital_floor.clamp(0, SCALE);
        let ema_vital = outcome.ema_vital_floor.clamp(0, SCALE);
        let bounds_lo = raw_vital.min(ema_vital);
        let bounds_hi = raw_vital.max(ema_vital);
        let brownout = req
            .fleet_brownout_ratio_millionths
            .unwrap_or_else(|| {
                rt_ref
                    .metrics
                    .fleet_brownout_ratio_millionths
                    .load(Ordering::Relaxed)
            })
            .min(SCALE as u64);
        let kappa_ppm = outcome.energy_kappa_scale_millionths.clamp(0, SCALE);
        let reserve_ppm = i64::try_from((SCALE as u64).saturating_sub(brownout)).unwrap_or(0);
        let (tts, ttr_eff, clocks_missing) = if outcome.state == SolarState::PreLvdShutdown {
            (0, req.ttr_eff.unwrap_or(1).max(1), false)
        } else {
            match (req.tts, req.ttr_eff) {
                (Some(t_s), Some(t_r)) => (t_s, t_r, false),
                _ => (req.tts.unwrap_or(0), req.ttr_eff.unwrap_or(0), true),
            }
        };
        let params = Params::new(
            tts,
            ttr_eff,
            true,
            care_breached,
            false,
            gov_corrupt,
            Thresholds::new(200_000, 50_000),
        )
        .with_clocks_missing(clocks_missing);

        // Solar reading measures only the local vital subsystem: never fabricates 6 sites at SCALE.
        let sealed = StochState::seal(
            ControlTape::Attested,
            Bounds::new(bounds_lo, bounds_hi, 1, 0),
            Capacity::new(kappa_ppm.max(1), 0, reserve_ppm),
            Guards::new(Instrument::Incomplete(MissingSlot::T1)),
            params,
        )
        .map_err(|e| ApiError(StoreError::BadRequest(format!("Falha ao selar estado Stoch: {e:?}"))))?;

        let was_halt = rt_ref.metrics.local_halt_active.load(Ordering::Acquire);
        let prev_survival_and_gov = rt_ref.last_halt_was_survival_and_gov;
        let regime = LocalEmergencyController::evaluate_local_survival(
            &sealed,
            brownout,
            &rt_ref.metrics,
        )
        .map_err(|e| ApiError(StoreError::BadRequest(format!("Falha LocalEmergencyController: {e:?}"))))?;

        let (is_halt, halt_cause_str, is_survival_and_gov) = match regime {
            StochRegime::AlgedonicHalt { cause } => {
                let label = match cause {
                    StochHaltCause::SurvivalLatency => "survival_latency",
                    StochHaltCause::GovernanceChannel => "governance_channel",
                    StochHaltCause::IrreversibleProbeRefused => "irreversible_probe_refused",
                    StochHaltCause::SurvivalAndGovernance => "survival_and_governance",
                    StochHaltCause::LethalOmissionImpasse => "lethal_omission_impasse",
                };
                (
                    true,
                    Some(label),
                    cause == StochHaltCause::SurvivalAndGovernance,
                )
            }
            _ => (false, None, false),
        };

        let mut halt_docket_control_seq = None;
        if (!was_halt && is_halt) || (is_survival_and_gov && !prev_survival_and_gov) {
            let docket = format!(
                "capiba:halt-docket:v1|cause={}|gov_corrupt={gov_corrupt}|care_breached={care_breached}|solar={}|tts={tts}|ttr_eff={ttr_eff}",
                halt_cause_str.unwrap_or("unknown"),
                solar_mode_str(outcome.state),
            );
            let rec = rt_ref
                .custody_ledger
                .append_control(valid_ts, tx_ts, docket.as_bytes())
                .map_err(|e| ApiError::from(FederationError::Custody(e)))?;
            halt_docket_control_seq = Some(rec.seq);
        }
        rt_ref.last_halt_was_survival_and_gov = is_survival_and_gov;

        let (active_leases, expired_leases) = emergency_lease_counts(&rt_ref.custody_ledger, now_ts);

        Ok(json!({
            "watchdog": {
                "state": solar_mode_str(outcome.state),
                "raw_vital_floor": outcome.raw_vital_floor,
                "ema_vital_floor": outcome.ema_vital_floor,
                "energy_kappa_scale_millionths": outcome.energy_kappa_scale_millionths,
                "checkpoint_written": outcome.checkpoint_written,
            },
            "local_emergency": {
                "regime": format!("{regime:?}"),
                "algedonic_halt": is_halt,
                "halt_cause": halt_cause_str,
                "gov_corrupt": gov_corrupt,
                "halt_docket_control_seq": halt_docket_control_seq,
                "care_vital_floor_breached": care_breached,
                "partial_instrument": true,
                "fleet_brownout_ratio_millionths": brownout,
            },
            "emergency_leases": {
                "active": active_leases,
                "expired": expired_leases,
            },
            "mtls_peer": peer,
        }))
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

    Ok(Json(out))
}
