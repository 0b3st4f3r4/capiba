#![forbid(unsafe_code)]

//! Active Capiba Federation HTTP client/orchestrator (DEC-002 Part 3):
//! - Distributed orchestration of `t-of-n` FROST ceremonies (`round1` -> `round2` -> `super-checkpoint`)
//!   across real HTTP peers, reusing `MtlsConfig` / `build_federation_http_client` from `mtls.rs`;
//! - Active solar/allostatic watchdog poller reading real physical telemetry (via configured URL
//!   or explicit local file, without fabricating synthetic numbers) and submitting to peers'
//!   `/api/federation/solar/reading` endpoint.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use capiba_federation::{
    CheckpointGovernanceKind, FROST_QUOTA_COMMITTEE_SIZE, FROST_QUOTA_THRESHOLD,
    FrostRound1Request, FrostRound1Response, FrostRound2Request, FrostRound2Response,
    GuardianEpochState, GuardianNodeInfo, LockFreeMetrics, MacroRegion, QuotaCommitteeRoster,
    SeatRole, SuperCheckpointEnvelope, build_frost_signing_package,
};
use capiba_store::env_file::EnvSource;
use capiba_store::error::{StoreError, StoreResult};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::error::federation_err_to_store;
use crate::mtls::{MtlsConfig, build_federation_http_client};

/// HTTP endpoint of a Capiba federation guardian peer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationPeerEndpoint {
    pub guardian_id: u16,
    pub base_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
}

fn validate_http_url(raw: &str, field: &str) -> StoreResult<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(StoreError::BadRequest(format!(
            "{field} inválido '{trimmed}': esquema deve ser http:// ou https://."
        )));
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or("");
    if rest.is_empty() || rest.starts_with('/') {
        return Err(StoreError::BadRequest(format!(
            "{field} inválido '{trimmed}': host ausente."
        )));
    }
    Ok(trimmed.to_owned())
}

/// Parses `CAPIBA_FEDERATION_PEERS` from JSON array or CSV
/// (`<guardian_id>=<url>`, `<guardian_id>|<node_id>|<url>`, or `<url>`).
pub fn parse_federation_peers(raw: &str) -> StoreResult<Vec<FederationPeerEndpoint>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let parsed: Vec<FederationPeerEndpoint> = if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<FederationPeerEndpoint>>(trimmed).map_err(|e| {
            StoreError::BadRequest(format!("CAPIBA_FEDERATION_PEERS JSON inválido: {e}"))
        })?
    } else {
        let mut out = Vec::new();
        let mut next_auto_id: u16 = 1;
        for entry in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Some((id_part, url_part)) = entry.split_once('=') {
                let guardian_id = id_part.trim().parse::<u16>().map_err(|_| {
                    StoreError::BadRequest(format!(
                        "guardian_id inválido em CAPIBA_FEDERATION_PEERS: '{id_part}'"
                    ))
                })?;
                out.push(FederationPeerEndpoint {
                    guardian_id,
                    base_url: url_part.trim().to_owned(),
                    node_id: None,
                });
            } else {
                let parts: Vec<&str> = entry.split('|').map(str::trim).collect();
                match parts.as_slice() {
                    [url] => {
                        let guardian_id = next_auto_id;
                        next_auto_id = next_auto_id.saturating_add(1);
                        out.push(FederationPeerEndpoint {
                            guardian_id,
                            base_url: (*url).to_owned(),
                            node_id: None,
                        });
                    }
                    [id_part, node_part, url] => {
                        let guardian_id = id_part.parse::<u16>().map_err(|_| {
                            StoreError::BadRequest(format!(
                                "guardian_id inválido em CAPIBA_FEDERATION_PEERS: '{id_part}'"
                            ))
                        })?;
                        let node_id = (!node_part.is_empty()).then(|| (*node_part).to_owned());
                        out.push(FederationPeerEndpoint {
                            guardian_id,
                            base_url: (*url).to_owned(),
                            node_id,
                        });
                    }
                    _ => {
                        return Err(StoreError::BadRequest(format!(
                            "Entrada inválida em CAPIBA_FEDERATION_PEERS: '{entry}'"
                        )));
                    }
                }
            }
        }
        out
    };

    let mut seen_ids = BTreeSet::new();
    let mut normalized = Vec::with_capacity(parsed.len());
    for mut peer in parsed {
        if peer.guardian_id == 0 {
            return Err(StoreError::BadRequest(String::from(
                "guardian_id em CAPIBA_FEDERATION_PEERS deve ser >= 1.",
            )));
        }
        if !seen_ids.insert(peer.guardian_id) {
            return Err(StoreError::BadRequest(format!(
                "guardian_id duplicado em CAPIBA_FEDERATION_PEERS: {}",
                peer.guardian_id
            )));
        }
        peer.base_url = validate_http_url(&peer.base_url, "CAPIBA_FEDERATION_PEERS.base_url")?;
        peer.node_id = peer
            .node_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        normalized.push(peer);
    }
    normalized.sort_by_key(|p| p.guardian_id);
    Ok(normalized)
}

/// Explicit source of solar/allostatic physical telemetry (never synthesizes fictitious values).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SolarTelemetrySource {
    HttpUrl(String),
    LocalFile(PathBuf),
}

/// Real physical solar/allostatic telemetry reading obtained from the configured source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolarTelemetrySample {
    pub voltage_scaled: i64,
    pub soc_scaled: i64,
    pub bus_powered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_ts: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_ts: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet_brownout_ratio_millionths: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttr_eff: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vital_floor_breached: Option<bool>,
}

impl SolarTelemetrySample {
    pub fn validate(&self) -> StoreResult<()> {
        if !(0..=1_000_000).contains(&self.voltage_scaled) {
            return Err(StoreError::BadRequest(format!(
                "Telemetria solar inválida: voltage_scaled={} fora de [0, 1_000_000].",
                self.voltage_scaled
            )));
        }
        if !(0..=1_000_000).contains(&self.soc_scaled) {
            return Err(StoreError::BadRequest(format!(
                "Telemetria solar inválida: soc_scaled={} fora de [0, 1_000_000].",
                self.soc_scaled
            )));
        }
        if let Some(brownout) = self.fleet_brownout_ratio_millionths
            && brownout > 1_000_000
        {
            return Err(StoreError::BadRequest(format!(
                "Telemetria solar inválida: fleet_brownout_ratio_millionths={brownout} > 1_000_000."
            )));
        }
        if let (Some(v), Some(t)) = (self.valid_ts, self.tx_ts)
            && v > t
        {
            return Err(StoreError::BadRequest(format!(
                "Telemetria solar bitemporal inválida: valid_ts ({v}) > tx_ts ({t})."
            )));
        }
        Ok(())
    }
}

/// Active FROST/Solar federation client configuration loaded from environment variables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FederationClientConfig {
    pub peers: Vec<FederationPeerEndpoint>,
    pub coordinator_url: Option<String>,
    pub frost_epoch: u64,
    pub frost_threshold: Option<u16>,
    pub territory_scope: String,
    pub ceremony_interval_secs: u64,
    pub solar_telemetry_source: Option<SolarTelemetrySource>,
    pub solar_target_urls: Vec<String>,
    pub solar_poll_interval_secs: u64,
}

impl Default for FederationClientConfig {
    fn default() -> Self {
        Self {
            peers: Vec::new(),
            coordinator_url: None,
            frost_epoch: 1,
            frost_threshold: None,
            territory_scope: String::from("BR"),
            ceremony_interval_secs: 0,
            solar_telemetry_source: None,
            solar_target_urls: Vec::new(),
            solar_poll_interval_secs: 0,
        }
    }
}

impl FederationClientConfig {
    pub fn from_env_source(env: &EnvSource) -> StoreResult<Self> {
        let peers = env
            .get("CAPIBA_FEDERATION_PEERS")
            .map(|raw| parse_federation_peers(&raw))
            .transpose()?
            .unwrap_or_default();

        let coordinator_url = env
            .get("CAPIBA_FROST_COORDINATOR_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(|u| validate_http_url(&u, "CAPIBA_FROST_COORDINATOR_URL"))
            .transpose()?;

        let frost_epoch = env.get_u64("CAPIBA_FROST_EPOCH", 1).max(1);
        let frost_threshold = env
            .get("CAPIBA_FROST_THRESHOLD")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(|raw| {
                raw.parse::<u16>().map_err(|_| {
                    StoreError::BadRequest(format!("CAPIBA_FROST_THRESHOLD inválido: '{raw}'"))
                })
            })
            .transpose()?;

        let territory_scope = env
            .get("CAPIBA_FROST_SCOPE")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| String::from("BR"));

        let ceremony_interval_secs = env.get_u64("CAPIBA_FEDERATION_CEREMONY_INTERVAL_SECS", 0);

        let solar_telemetry_source = if let Some(url) = env
            .get("CAPIBA_SOLAR_TELEMETRY_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            Some(SolarTelemetrySource::HttpUrl(validate_http_url(
                &url,
                "CAPIBA_SOLAR_TELEMETRY_URL",
            )?))
        } else {
            env.get("CAPIBA_SOLAR_TELEMETRY_PATH")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .map(|p| SolarTelemetrySource::LocalFile(PathBuf::from(p)))
        };

        let solar_target_urls = env
            .get("CAPIBA_SOLAR_TARGET_URLS")
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|u| validate_http_url(u, "CAPIBA_SOLAR_TARGET_URLS"))
                    .collect::<StoreResult<Vec<_>>>()
            })
            .transpose()?
            .unwrap_or_default();

        let solar_poll_interval_secs = env.get_u64("CAPIBA_SOLAR_POLL_INTERVAL_SECS", 0);

        Ok(Self {
            peers,
            coordinator_url,
            frost_epoch,
            frost_threshold,
            territory_scope,
            ceremony_interval_secs,
            solar_telemetry_source,
            solar_target_urls,
            solar_poll_interval_secs,
        })
    }

    pub fn from_env() -> StoreResult<Self> {
        Self::from_env_source(&EnvSource::load_default())
    }

    /// Resolves target URLs for solar telemetry submission.
    pub fn resolved_solar_targets(&self, local_base_url: Option<&str>) -> Vec<String> {
        if !self.solar_target_urls.is_empty() {
            return self.solar_target_urls.clone();
        }
        if !self.peers.is_empty() {
            return self.peers.iter().map(|p| p.base_url.clone()).collect();
        }
        local_base_url
            .map(|u| vec![u.trim_end_matches('/').to_owned()])
            .unwrap_or_default()
    }
}

/// Outcome of FROST DKG epoch provisioning across multiple HTTP peers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DkgProvisionOutcome {
    pub epoch: u64,
    pub threshold: u16,
    pub total_signers: u16,
    pub group_verifying_key_hex: String,
    pub public_key_package_hex: String,
    pub provisioned_guardians: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dkg_committee_root_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committee_quota_sha256: Option<String>,
}

/// §8.2 `12-of-20` governance quota context attached to distributed FROST ceremonies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributedFrostQuotaContext {
    pub quota_committee: QuotaCommitteeRoster,
    #[serde(default)]
    pub intra_macroregion_substitutions: Vec<(u16, u16)>,
    pub checkpoint_kind: CheckpointGovernanceKind,
}

/// Loads an optional §8.2 `12-of-20` [`QuotaCommitteeRoster`] from `EnvSource`
/// (`CAPIBA_FROST_QUOTA_COMMITTEE_JSON` or `CAPIBA_FROST_QUOTA_COMMITTEE_PATH`).
pub fn load_quota_context_from_env_source(
    env: &EnvSource,
) -> StoreResult<Option<DistributedFrostQuotaContext>> {
    let raw_json = if let Some(json_str) = env
        .get("CAPIBA_FROST_QUOTA_COMMITTEE_JSON")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    {
        Some(json_str)
    } else if let Some(path_str) = env
        .get("CAPIBA_FROST_QUOTA_COMMITTEE_PATH")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    {
        let raw = std::fs::read_to_string(&path_str).map_err(|e| {
            StoreError::BadRequest(format!(
                "Falha ao ler CAPIBA_FROST_QUOTA_COMMITTEE_PATH '{}': {e}",
                path_str
            ))
        })?;
        Some(raw)
    } else {
        None
    };

    let Some(raw) = raw_json else {
        return Ok(None);
    };
    let committee: QuotaCommitteeRoster = serde_json::from_str(&raw).map_err(|e| {
        StoreError::BadRequest(format!("JSON inválido de QuotaCommitteeRoster: {e}"))
    })?;
    committee.validate().map_err(federation_err_to_store)?;
    Ok(Some(DistributedFrostQuotaContext {
        quota_committee: committee,
        intra_macroregion_substitutions: Vec::new(),
        checkpoint_kind: CheckpointGovernanceKind::Routine,
    }))
}

/// Loads an optional §8.2 [`DistributedFrostQuotaContext`] from the default environment.
pub fn load_quota_context_from_env() -> StoreResult<Option<DistributedFrostQuotaContext>> {
    load_quota_context_from_env_source(&EnvSource::load_default())
}

/// Input for a distributed `t-of-n` FROST + `SuperCheckpointEnvelope` ceremony.
#[derive(Clone, Debug)]
pub struct DistributedFrostCeremonyInput {
    pub coordinator_url: String,
    pub peers: Vec<FederationPeerEndpoint>,
    pub epoch: u64,
    pub threshold: u16,
    pub checkpoint_id: Option<String>,
    pub territory_scope: String,
    pub merkle_root_hex: String,
    pub ledger_seq: u64,
    pub valid_ts: Option<u64>,
    pub tx_ts: Option<u64>,
    pub ceremony_id_hex: Option<String>,
    pub assembly_id_hex: Option<String>,
    pub ucan_cid_hex: Option<String>,
    pub attempt: Option<u64>,
    pub verify_on_peers: bool,
}

/// Full outcome of a distributed FROST ceremony executed over live HTTP.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DistributedFrostCeremonyOutcome {
    pub draft: SuperCheckpointEnvelope,
    pub round1_responses: Vec<FrostRound1Response>,
    pub round2_responses: Vec<FrostRound2Response>,
    pub finalized_envelope: SuperCheckpointEnvelope,
    pub verified_peer_urls: Vec<String>,
}

/// Structured response from `POST /api/federation/solar/reading`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SolarWatchdogSummary {
    pub state: String,
    pub raw_vital_floor: i64,
    pub ema_vital_floor: i64,
    pub energy_kappa_scale_millionths: i64,
    pub checkpoint_written: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SolarLocalEmergencySummary {
    pub regime: String,
    pub algedonic_halt: bool,
    pub fleet_brownout_ratio_millionths: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SolarReadingSubmitOutcome {
    pub watchdog: SolarWatchdogSummary,
    pub local_emergency: SolarLocalEmergencySummary,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SolarPollCycleOutcome {
    pub sample: SolarTelemetrySample,
    pub submitted_peers: Vec<(String, SolarReadingSubmitOutcome)>,
}

#[derive(Deserialize)]
struct DkgInitRespDto {
    epoch: u64,
    threshold: u16,
    total_signers: u16,
    group_verifying_key_hex: String,
    public_key_package_hex: String,
    #[serde(default)]
    per_guardian_states: BTreeMap<String, GuardianEpochState>,
    #[serde(default)]
    dkg_committee_root_sha256: Option<String>,
    #[serde(default)]
    committee_quota_sha256: Option<String>,
}

#[derive(Deserialize)]
struct DraftRespDto {
    phase: String,
    draft: SuperCheckpointEnvelope,
    canonical_message_hex: String,
    #[serde(default)]
    dkg_committee_root_sha256: Option<String>,
    #[serde(default)]
    committee_quota_sha256: Option<String>,
}

#[derive(Deserialize)]
struct FinalizeRespDto {
    phase: String,
    verified: bool,
    envelope: SuperCheckpointEnvelope,
}

#[derive(Deserialize)]
struct VerifyEnvelopeRespDto {
    phase: String,
    verified: bool,
}

fn map_http_error(status: reqwest::StatusCode, url: &str, body_text: &str) -> StoreError {
    let msg = format!(
        "Erro HTTP {} ao chamar {}: {}",
        status.as_u16(),
        url,
        body_text.trim()
    );
    match status.as_u16() {
        401 | 403 => StoreError::Auth {
            status: status.as_u16(),
            message: msg,
        },
        404 => StoreError::NotFound(msg),
        409 => StoreError::Conflict(msg),
        _ => StoreError::BadRequest(msg),
    }
}

/// Active HTTP client for orchestrating distributed FROST ceremonies and solar/allostatic watchdog.
#[derive(Clone)]
pub struct FederationHttpClient {
    http: reqwest::Client,
}

impl FederationHttpClient {
    /// Builds an mTLS-capable HTTP client reusing [`build_federation_http_client`].
    pub fn new(mtls: &MtlsConfig) -> StoreResult<Self> {
        let http = build_federation_http_client(mtls)?;
        Ok(Self { http })
    }

    pub fn http_client(&self) -> &reqwest::Client {
        &self.http
    }

    async fn get_json<Resp: DeserializeOwned>(&self, url: &str) -> StoreResult<Resp> {
        let resp = self.http.get(url).send().await.map_err(|e| {
            StoreError::BadRequest(format!("Falha de rede GET {url}: {e}"))
        })?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| {
            StoreError::BadRequest(format!("Falha ao ler resposta GET {url}: {e}"))
        })?;
        if !status.is_success() {
            return Err(map_http_error(
                status,
                url,
                &String::from_utf8_lossy(&bytes),
            ));
        }
        serde_json::from_slice::<Resp>(&bytes).map_err(StoreError::Serialization)
    }

    async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        url: &str,
        body: &Req,
    ) -> StoreResult<Resp> {
        let resp = self.http.post(url).json(body).send().await.map_err(|e| {
            StoreError::BadRequest(format!("Falha de rede POST {url}: {e}"))
        })?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| {
            StoreError::BadRequest(format!("Falha ao ler resposta POST {url}: {e}"))
        })?;
        if !status.is_success() {
            return Err(map_http_error(
                status,
                url,
                &String::from_utf8_lossy(&bytes),
            ));
        }
        serde_json::from_slice::<Resp>(&bytes).map_err(StoreError::Serialization)
    }

    /// Runs distributed DKG on the coordinator and provisions each guardian's `GuardianEpochState`
    /// via `POST /api/federation/frost/dkg/init` on the respective HTTP peers.
    pub async fn init_and_provision_dkg(
        &self,
        coordinator_url: &str,
        epoch: u64,
        threshold: u16,
        guardians: &[GuardianNodeInfo],
        peer_endpoints: &[FederationPeerEndpoint],
        deterministic_seed_hex: Option<&str>,
    ) -> StoreResult<DkgProvisionOutcome> {
        let coord = validate_http_url(coordinator_url, "coordinator_url")?;
        let dkg_url = format!("{coord}/api/federation/frost/dkg/init");
        let dkg_resp: DkgInitRespDto = self
            .post_json(
                &dkg_url,
                &json!({
                    "epoch": epoch,
                    "threshold": threshold,
                    "guardians": guardians,
                    "deterministic_seed_hex": deterministic_seed_hex,
                    "include_per_guardian_states": true,
                }),
            )
            .await?;

        let mut provisioned = Vec::with_capacity(peer_endpoints.len());
        for peer in peer_endpoints {
            let key = peer.guardian_id.to_string();
            let epoch_state = dkg_resp.per_guardian_states.get(&key).ok_or_else(|| {
                StoreError::BadRequest(format!(
                    "Estado DKG ausente para guardian_id={} na resposta de {dkg_url}",
                    peer.guardian_id
                ))
            })?;
            let peer_base = validate_http_url(&peer.base_url, "peer.base_url")?;
            let prov_url = format!("{peer_base}/api/federation/frost/dkg/init");
            let _: Value = self
                .post_json(&prov_url, &json!({ "epoch_state": epoch_state }))
                .await?;
            provisioned.push(peer.guardian_id);
        }

        Ok(DkgProvisionOutcome {
            epoch: dkg_resp.epoch,
            threshold: dkg_resp.threshold,
            total_signers: dkg_resp.total_signers,
            group_verifying_key_hex: dkg_resp.group_verifying_key_hex,
            public_key_package_hex: dkg_resp.public_key_package_hex,
            provisioned_guardians: provisioned,
            dkg_committee_root_sha256: dkg_resp.dkg_committee_root_sha256,
            committee_quota_sha256: dkg_resp.committee_quota_sha256,
        })
    }

    /// Runs distributed §8.2 `12-of-20` DKG on the coordinator using a validated [`QuotaCommitteeRoster`]
    /// and provisions each guardian's `GuardianEpochState` over HTTP.
    pub async fn init_and_provision_dkg_with_quotas(
        &self,
        coordinator_url: &str,
        committee: &QuotaCommitteeRoster,
        peer_endpoints: &[FederationPeerEndpoint],
        deterministic_seed_hex: Option<&str>,
    ) -> StoreResult<DkgProvisionOutcome> {
        committee.validate().map_err(federation_err_to_store)?;
        let coord = validate_http_url(coordinator_url, "coordinator_url")?;
        let dkg_url = format!("{coord}/api/federation/frost/dkg/init");
        let dkg_resp: DkgInitRespDto = self
            .post_json(
                &dkg_url,
                &json!({
                    "epoch": committee.epoch,
                    "threshold": committee.threshold,
                    "quota_committee": committee,
                    "deterministic_seed_hex": deterministic_seed_hex,
                    "include_per_guardian_states": true,
                }),
            )
            .await?;

        let mut provisioned = Vec::with_capacity(peer_endpoints.len());
        for peer in peer_endpoints {
            let key = peer.guardian_id.to_string();
            let epoch_state = dkg_resp.per_guardian_states.get(&key).ok_or_else(|| {
                StoreError::BadRequest(format!(
                    "Estado DKG ausente para guardian_id={} na resposta de {dkg_url}",
                    peer.guardian_id
                ))
            })?;
            let peer_base = validate_http_url(&peer.base_url, "peer.base_url")?;
            let prov_url = format!("{peer_base}/api/federation/frost/dkg/init");
            let _: Value = self
                .post_json(&prov_url, &json!({ "epoch_state": epoch_state }))
                .await?;
            provisioned.push(peer.guardian_id);
        }

        Ok(DkgProvisionOutcome {
            epoch: dkg_resp.epoch,
            threshold: dkg_resp.threshold,
            total_signers: dkg_resp.total_signers,
            group_verifying_key_hex: dkg_resp.group_verifying_key_hex,
            public_key_package_hex: dkg_resp.public_key_package_hex,
            provisioned_guardians: provisioned,
            dkg_committee_root_sha256: dkg_resp.dkg_committee_root_sha256,
            committee_quota_sha256: dkg_resp.committee_quota_sha256,
        })
    }

    /// Orchestrates a full distributed FROST ceremony over HTTP (explicit `t-of-n` mode, e.g. `3-of-5`).
    /// For `12-of-20` quota committees, use [`Self::run_distributed_frost_ceremony_with_quotas`].
    pub async fn run_distributed_frost_ceremony(
        &self,
        input: &DistributedFrostCeremonyInput,
    ) -> StoreResult<DistributedFrostCeremonyOutcome> {
        self.run_distributed_frost_ceremony_with_quotas(input, None)
            .await
    }

    /// Orchestrates a full distributed FROST ceremony over HTTP, enforcing §8.2 [`QuotaCommitteeRoster`]
    /// quorum selection, `dkg_committee_root_sha256` / `committee_quota_sha256` anchoring, and
    /// peer verification when `quota_ctx` is provided (`12-of-20`), while preserving `3-of-5` mode
    /// when `quota_ctx` is `None`.
    pub async fn run_distributed_frost_ceremony_with_quotas(
        &self,
        input: &DistributedFrostCeremonyInput,
        quota_ctx: Option<&DistributedFrostQuotaContext>,
    ) -> StoreResult<DistributedFrostCeremonyOutcome> {
        if input.threshold < 2 || input.peers.len() < usize::from(input.threshold) {
            return Err(StoreError::BadRequest(format!(
                "Cerimônia FROST distribuída requer 2 <= threshold ({}) <= peers ({}).",
                input.threshold,
                input.peers.len()
            )));
        }
        if quota_ctx.is_none()
            && input.threshold == FROST_QUOTA_THRESHOLD
            && input.peers.len() == FROST_QUOTA_COMMITTEE_SIZE
        {
            return Err(StoreError::BadRequest(String::from(
                "Cerimônia FROST 12-de-20 exige QuotaCommitteeRoster validado (§8.2) antes da execução.",
            )));
        }
        if let Some(q) = quota_ctx {
            q.quota_committee
                .validate()
                .map_err(federation_err_to_store)?;
            if input.epoch != q.quota_committee.epoch
                || input.threshold != q.quota_committee.threshold
            {
                return Err(StoreError::BadRequest(format!(
                    "Parâmetros da cerimônia (epoch={}, threshold={}) divergem de quota_committee (epoch={}, threshold={}).",
                    input.epoch,
                    input.threshold,
                    q.quota_committee.epoch,
                    q.quota_committee.threshold,
                )));
            }
        }

        let coord = validate_http_url(&input.coordinator_url, "coordinator_url")?;
        let super_url = format!("{coord}/api/federation/frost/super-checkpoint");

        let mut draft_body = json!({
            "checkpoint_id": input.checkpoint_id,
            "epoch": input.epoch,
            "territory_scope": input.territory_scope,
            "merkle_root_hex": input.merkle_root_hex,
            "ledger_seq": input.ledger_seq,
            "valid_ts": input.valid_ts,
            "tx_ts": input.tx_ts,
            "ceremony_id_hex": input.ceremony_id_hex,
            "assembly_id_hex": input.assembly_id_hex,
            "ucan_cid_hex": input.ucan_cid_hex,
            "attempt": input.attempt,
        });
        if let Some(q) = quota_ctx
            && let Some(obj) = draft_body.as_object_mut()
        {
            obj.insert(
                String::from("quota_committee"),
                serde_json::to_value(&q.quota_committee).map_err(StoreError::Serialization)?,
            );
        }

        let draft_resp: DraftRespDto = self.post_json(&super_url, &draft_body).await?;

        if draft_resp.phase != "draft" && draft_resp.phase != "draft_with_package" {
            return Err(StoreError::BadRequest(format!(
                "Fase inesperada ao preparar rascunho FROST em {super_url}: {}",
                draft_resp.phase
            )));
        }

        let draft = draft_resp.draft;
        let canonical_msg = draft.canonical_message();
        let expected_canonical_hex = hex::encode(&canonical_msg);
        if draft_resp.canonical_message_hex.trim() != expected_canonical_hex {
            return Err(StoreError::Crypto(String::from(
                "Divergência de canonical_message_hex retornado pelo coordenador FROST.",
            )));
        }

        // Round 1 in parallel across configured peers.
        let mut r1_tasks = Vec::with_capacity(input.peers.len());
        for peer in &input.peers {
            let client = self.clone();
            let peer_clone = peer.clone();
            let req = FrostRound1Request {
                epoch: draft.epoch,
                ceremony_id_hex: draft.ceremony_id_hex.clone(),
                assembly_id_hex: draft.assembly_id_hex.clone(),
                ucan_cid_hex: draft.ucan_cid_hex.clone(),
                attempt: draft.attempt,
                guardian_id: peer.guardian_id,
            };
            r1_tasks.push(tokio::spawn(async move {
                let url = format!(
                    "{}/api/federation/frost/round1",
                    peer_clone.base_url.trim_end_matches('/')
                );
                let res: StoreResult<FrostRound1Response> = client.post_json(&url, &req).await;
                (peer_clone, res)
            }));
        }

        let mut r1_ok = Vec::new();
        let mut r1_errors = Vec::new();
        for task in r1_tasks {
            let (peer, res) = task.await.map_err(|e| {
                StoreError::BadRequest(format!("Falha de tarefa Round-1 FROST: {e}"))
            })?;
            match res {
                Ok(resp) => r1_ok.push((peer, resp)),
                Err(e) => r1_errors.push(format!("g{} ({}): {e}", peer.guardian_id, peer.base_url)),
            }
        }

        if r1_ok.len() < usize::from(input.threshold) {
            return Err(StoreError::Conflict(format!(
                "Quórum Round-1 FROST insuficiente ({}/{}): {}",
                r1_ok.len(),
                input.threshold,
                r1_errors.join("; ")
            )));
        }

        r1_ok.sort_by_key(|(p, _)| p.guardian_id);
        let (selected, effective_subs): (
            Vec<(FederationPeerEndpoint, FrostRound1Response)>,
            Vec<(u16, u16)>,
        ) = if let Some(q) = quota_ctx {
            select_quota_compliant_r1_quorum(
                &q.quota_committee,
                r1_ok,
                &q.intra_macroregion_substitutions,
                q.checkpoint_kind,
            )?
        } else {
            (
                r1_ok.into_iter().take(usize::from(input.threshold)).collect(),
                Vec::new(),
            )
        };
        let round1_responses: Vec<FrostRound1Response> =
            selected.iter().map(|(_, r)| r.clone()).collect();

        let (_, signing_package_hex) =
            build_frost_signing_package(&round1_responses, &canonical_msg)
                .map_err(federation_err_to_store)?;

        // Round 2 strictly on the guardians selected in the SigningPackage.
        let mut r2_tasks = Vec::with_capacity(selected.len());
        for (peer, _) in &selected {
            let client = self.clone();
            let peer_clone = peer.clone();
            let req = FrostRound2Request {
                epoch: draft.epoch,
                ceremony_id_hex: draft.ceremony_id_hex.clone(),
                assembly_id_hex: draft.assembly_id_hex.clone(),
                ucan_cid_hex: draft.ucan_cid_hex.clone(),
                attempt: draft.attempt,
                guardian_id: peer.guardian_id,
                message_hex: expected_canonical_hex.clone(),
                signing_package_hex: signing_package_hex.clone(),
            };
            r2_tasks.push(tokio::spawn(async move {
                let url = format!(
                    "{}/api/federation/frost/round2",
                    peer_clone.base_url.trim_end_matches('/')
                );
                let res: StoreResult<FrostRound2Response> = client.post_json(&url, &req).await;
                (peer_clone, res)
            }));
        }

        let mut round2_responses = Vec::with_capacity(selected.len());
        let mut r2_errors = Vec::new();
        for task in r2_tasks {
            let (peer, res) = task.await.map_err(|e| {
                StoreError::BadRequest(format!("Falha de tarefa Round-2 FROST: {e}"))
            })?;
            match res {
                Ok(resp) => round2_responses.push(resp),
                Err(e) => r2_errors.push(format!("g{} ({}): {e}", peer.guardian_id, peer.base_url)),
            }
        }
        round2_responses.sort_by_key(|r| r.guardian_id);

        if round2_responses.len() < usize::from(input.threshold) {
            // Note: coordinator `ucan_cid` is NOT burned on Round-2 abort/insufficiency;
            // only final commit inside `aggregate_and_verify_super_checkpoint` burns `ucan_cid`.
            return Err(StoreError::Conflict(format!(
                "Quórum Round-2 FROST insuficiente ({}/{}): {}",
                round2_responses.len(),
                input.threshold,
                r2_errors.join("; ")
            )));
        }

        let mut finalize_body = json!({
            "draft": draft,
            "round1_responses": round1_responses,
            "round2_responses": round2_responses,
        });
        let quota_digests = if let Some(q) = quota_ctx {
            let dkg_root = match draft_resp.dkg_committee_root_sha256 {
                Some(r) => r,
                None => q
                    .quota_committee
                    .dkg_committee_root_sha256(&draft.frost_group_verifying_key_hex)
                    .map_err(federation_err_to_store)?,
            };
            let quota_sha = match draft_resp.committee_quota_sha256 {
                Some(s) => s,
                None => q
                    .quota_committee
                    .committee_quota_sha256()
                    .map_err(federation_err_to_store)?,
            };
            if let Some(obj) = finalize_body.as_object_mut() {
                obj.insert(
                    String::from("quota_committee"),
                    serde_json::to_value(&q.quota_committee).map_err(StoreError::Serialization)?,
                );
                obj.insert(
                    String::from("dkg_committee_root_sha256"),
                    json!(dkg_root),
                );
                obj.insert(
                    String::from("committee_quota_sha256"),
                    json!(quota_sha),
                );
                obj.insert(
                    String::from("intra_macroregion_substitutions"),
                    json!(effective_subs),
                );
                obj.insert(
                    String::from("checkpoint_kind"),
                    serde_json::to_value(q.checkpoint_kind).map_err(StoreError::Serialization)?,
                );
            }
            Some((dkg_root, quota_sha))
        } else {
            None
        };

        let finalized: FinalizeRespDto = self.post_json(&super_url, &finalize_body).await?;

        if finalized.phase != "finalized" || !finalized.verified {
            return Err(StoreError::Crypto(format!(
                "SuperCheckpointEnvelope não finalizado/verificado por {super_url}."
            )));
        }

        let mut verified_peer_urls = Vec::new();
        if input.verify_on_peers {
            let mut verify_body = json!({ "envelope": finalized.envelope });
            if let (Some(q), Some((dkg_root, quota_sha))) = (quota_ctx, &quota_digests)
                && let Some(obj) = verify_body.as_object_mut()
            {
                obj.insert(
                    String::from("quota_committee"),
                    serde_json::to_value(&q.quota_committee).map_err(StoreError::Serialization)?,
                );
                obj.insert(
                    String::from("dkg_committee_root_sha256"),
                    json!(dkg_root),
                );
                obj.insert(
                    String::from("committee_quota_sha256"),
                    json!(quota_sha),
                );
                obj.insert(
                    String::from("intra_macroregion_substitutions"),
                    json!(effective_subs),
                );
                obj.insert(
                    String::from("checkpoint_kind"),
                    serde_json::to_value(q.checkpoint_kind).map_err(StoreError::Serialization)?,
                );
            }
            for peer in &input.peers {
                let peer_super_url = format!(
                    "{}/api/federation/frost/super-checkpoint",
                    peer.base_url.trim_end_matches('/')
                );
                let ver: VerifyEnvelopeRespDto = self.post_json(&peer_super_url, &verify_body).await?;
                if ver.phase != "verified" || !ver.verified {
                    return Err(StoreError::Crypto(format!(
                        "Par {} rejeitou verificação de SuperCheckpointEnvelope.",
                        peer.base_url
                    )));
                }
                verified_peer_urls.push(peer.base_url.clone());
            }
        }

        Ok(DistributedFrostCeremonyOutcome {
            draft,
            round1_responses,
            round2_responses,
            finalized_envelope: finalized.envelope,
            verified_peer_urls,
        })
    }

    /// Reads real solar/allostatic telemetry from a configured URL or explicit local file.
    /// Never fabricates synthetic numbers when the reading is missing or malformed.
    pub async fn fetch_solar_telemetry(
        &self,
        source: &SolarTelemetrySource,
    ) -> StoreResult<SolarTelemetrySample> {
        let sample = match source {
            SolarTelemetrySource::HttpUrl(url) => self.get_json::<SolarTelemetrySample>(url).await?,
            SolarTelemetrySource::LocalFile(path) => read_local_solar_telemetry(path)?,
        };
        sample.validate()?;
        Ok(sample)
    }

    /// Submits a real physical reading to a peer's `POST /api/federation/solar/reading` endpoint.
    pub async fn submit_solar_reading(
        &self,
        peer_base_url: &str,
        sample: &SolarTelemetrySample,
    ) -> StoreResult<SolarReadingSubmitOutcome> {
        sample.validate()?;
        let base = validate_http_url(peer_base_url, "peer_base_url")?;
        let url = format!("{base}/api/federation/solar/reading");
        self.post_json(&url, sample).await
    }

    /// Executes a complete solar polling cycle: reads real telemetry from source and submits to
    /// target peers, updating `metrics.fleet_brownout_ratio_millionths` when provided.
    pub async fn run_solar_poll_cycle(
        &self,
        source: &SolarTelemetrySource,
        target_urls: &[String],
        metrics: &Arc<LockFreeMetrics>,
    ) -> StoreResult<SolarPollCycleOutcome> {
        if target_urls.is_empty() {
            return Err(StoreError::BadRequest(String::from(
                "Nenhum par alvo configurado para submissão de telemetria solar.",
            )));
        }

        let sample = self.fetch_solar_telemetry(source).await?;
        if let Some(brownout) = sample.fleet_brownout_ratio_millionths {
            metrics
                .fleet_brownout_ratio_millionths
                .store(brownout, Ordering::Relaxed);
        }

        let mut submitted_peers = Vec::new();
        let mut errors = Vec::new();
        for url in target_urls {
            match self.submit_solar_reading(url, &sample).await {
                Ok(outcome) => submitted_peers.push((url.clone(), outcome)),
                Err(e) => errors.push(format!("{url}: {e}")),
            }
        }

        if submitted_peers.is_empty() {
            return Err(StoreError::BadRequest(format!(
                "Falha ao submeter telemetria solar a todos os pares: {}",
                errors.join("; ")
            )));
        }

        Ok(SolarPollCycleOutcome {
            sample,
            submitted_peers,
        })
    }
}

fn derive_effective_substitutions(
    committee: &QuotaCommitteeRoster,
    selected_ids: &[u16],
    declared_subs: &[(u16, u16)],
) -> Vec<(u16, u16)> {
    let selected_set: BTreeSet<u16> = selected_ids.iter().copied().collect();
    let mut subs = Vec::new();
    let mut used_primaries = BTreeSet::new();
    let mut used_alternates = BTreeSet::new();

    for &(p, a) in declared_subs {
        if !selected_set.contains(&p)
            && selected_set.contains(&a)
            && used_primaries.insert(p)
            && used_alternates.insert(a)
        {
            subs.push((p, a));
        }
    }

    for &alt_id in selected_ids {
        let Some(alt_seat) = committee.seat(alt_id) else {
            continue;
        };
        if alt_seat.seat_role != SeatRole::Alternate || used_alternates.contains(&alt_id) {
            continue;
        }
        if let Some(absent_primary) = committee.seats.iter().find(|s| {
            s.macro_region == alt_seat.macro_region
                && s.seat_role == SeatRole::Primary
                && !selected_set.contains(&s.guardian.frost_identifier)
                && !used_primaries.contains(&s.guardian.frost_identifier)
        }) {
            let p_id = absent_primary.guardian.frost_identifier;
            used_primaries.insert(p_id);
            used_alternates.insert(alt_id);
            subs.push((p_id, alt_id));
        }
    }
    subs
}

/// Selects a §8.2 quota-compliant subset from `r1_ok` (across >= 4/5 macroregions, >= 7/12
/// civil/interior, >= 2/3 or 3/3 minority classes, and intra-macroregion alternate substitutions)
/// BEFORE any Round-2 signing shares or `SPENT_UCANS` are requested.
pub(crate) fn select_quota_compliant_r1_quorum(
    committee: &QuotaCommitteeRoster,
    r1_ok: Vec<(FederationPeerEndpoint, FrostRound1Response)>,
    declared_subs: &[(u16, u16)],
    checkpoint_kind: CheckpointGovernanceKind,
) -> StoreResult<(Vec<(FederationPeerEndpoint, FrostRound1Response)>, Vec<(u16, u16)>)> {
    let threshold = usize::from(committee.threshold);
    if r1_ok.len() < threshold {
        return Err(StoreError::Conflict(format!(
            "Quórum Round-1 §8.2 insuficiente ({}/{}).",
            r1_ok.len(),
            threshold
        )));
    }

    let declared_replaced: BTreeSet<u16> = declared_subs.iter().map(|(p, _)| *p).collect();
    let by_id: BTreeMap<u16, (FederationPeerEndpoint, FrostRound1Response)> = r1_ok
        .into_iter()
        .map(|item| (item.0.guardian_id, item))
        .collect();
    let mut avail: Vec<u16> = by_id
        .keys()
        .copied()
        .filter(|id| {
            !declared_replaced.contains(id)
                && committee
                    .seat(*id)
                    .is_some_and(|s| s.guardian.active)
        })
        .collect();
    avail.sort_unstable();

    if avail.len() < threshold {
        return Err(StoreError::Conflict(format!(
            "Pares ativos válidos em Round-1 insuficientes para quórum §8.2 ({}/{}).",
            avail.len(),
            threshold
        )));
    }

    // Round-robin across the 5 macroregions preferring Primary + Interior + Minority classes.
    let mut picked: Vec<u16> = Vec::with_capacity(threshold);
    let mut picked_set: BTreeSet<u16> = BTreeSet::new();
    let mut region_buckets: Vec<Vec<u16>> = MacroRegion::ALL
        .iter()
        .map(|&region| {
            let mut ids: Vec<u16> = avail
                .iter()
                .copied()
                .filter(|id| {
                    committee
                        .seat(*id)
                        .is_some_and(|s| s.macro_region == region)
                })
                .collect();
            ids.sort_by_key(|id| {
                let s = committee.seat(*id).expect("seat");
                (
                    u8::from(s.seat_role != SeatRole::Primary),
                    u8::from(!s.geography.is_interior()),
                    u8::from(!s.guardian_class.is_minority_class()),
                    *id,
                )
            });
            ids
        })
        .collect();

    while picked.len() < threshold {
        let mut progressed = false;
        for bucket in &mut region_buckets {
            if picked.len() >= threshold {
                break;
            }
            if !bucket.is_empty() {
                let id = bucket.remove(0);
                if picked_set.insert(id) {
                    picked.push(id);
                }
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    let mut subs = derive_effective_substitutions(committee, &picked, declared_subs);
    if committee
        .evaluate_signing_quorum(&picked, &subs, checkpoint_kind)
        .is_err()
    {
        // Local greedy swap repair against unused available Round-1 peers.
        let mut found = None;
        let unused: Vec<u16> = avail
            .iter()
            .copied()
            .filter(|id| !picked_set.contains(id))
            .collect();
        'swap_search: for i in 0..picked.len() {
            for &cand in &unused {
                let mut trial = picked.clone();
                trial[i] = cand;
                let trial_subs = derive_effective_substitutions(committee, &trial, declared_subs);
                if committee
                    .evaluate_signing_quorum(&trial, &trial_subs, checkpoint_kind)
                    .is_ok()
                {
                    found = Some((trial, trial_subs));
                    break 'swap_search;
                }
            }
        }
        if let Some((trial, trial_subs)) = found {
            picked = trial;
            subs = trial_subs;
        } else {
            // Fallback: check if using all available Round-1 responders satisfies §8.2 quorum.
            let all_subs = derive_effective_substitutions(committee, &avail, declared_subs);
            committee
                .evaluate_signing_quorum(&avail, &all_subs, checkpoint_kind)
                .map_err(federation_err_to_store)?;
            picked = avail;
            subs = all_subs;
        }
    }

    picked.sort_unstable();
    let selected = picked
        .into_iter()
        .filter_map(|id| by_id.get(&id).cloned())
        .collect();
    Ok((selected, subs))
}

fn read_local_solar_telemetry(path: &Path) -> StoreResult<SolarTelemetrySample> {
    if !path.is_file() {
        return Err(StoreError::NotFound(format!(
            "Arquivo explícito de telemetria solar inexistente: {}",
            path.display()
        )));
    }
    let raw = std::fs::read(path).map_err(|e| {
        StoreError::BadRequest(format!(
            "Falha ao ler arquivo de telemetria solar {}: {e}",
            path.display()
        ))
    })?;
    let sample = serde_json::from_slice::<SolarTelemetrySample>(&raw).map_err(|e| {
        StoreError::BadRequest(format!(
            "JSON de telemetria solar inválido em {}: {e}",
            path.display()
        ))
    })?;
    sample.validate()?;
    Ok(sample)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_federation_peers_csv_and_json_formats() {
        let csv = "1=http://127.0.0.1:8001/, 3=https://guardian-3.capiba.org:8443";
        let peers = parse_federation_peers(csv).expect("csv peers");
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].guardian_id, 1);
        assert_eq!(peers[0].base_url, "http://127.0.0.1:8001");
        assert_eq!(peers[1].guardian_id, 3);
        assert_eq!(peers[1].base_url, "https://guardian-3.capiba.org:8443");

        let json_raw = r#"[
            {"guardian_id":2,"base_url":"https://g2.capiba.org:8443/","node_id":"guardian-2"},
            {"guardian_id":1,"base_url":"https://g1.capiba.org:8443"}
        ]"#;
        let json_peers = parse_federation_peers(json_raw).expect("json peers");
        assert_eq!(json_peers.len(), 2);
        assert_eq!(json_peers[0].guardian_id, 1);
        assert_eq!(json_peers[1].node_id.as_deref(), Some("guardian-2"));

        assert!(parse_federation_peers("1=ftp://invalid").is_err());
        assert!(parse_federation_peers("1=http://a,1=http://b").is_err());
        assert!(parse_federation_peers("0=http://a").is_err());
    }

    #[test]
    fn solar_telemetry_rejects_missing_or_out_of_bounds_readings_without_synthesizing() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_solar_local_test_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");

        // Missing file fails explicitly
        let missing = tmp.join("missing.json");
        assert!(read_local_solar_telemetry(&missing).is_err());

        // Missing required fields fails explicitly (never defaults to fake numbers)
        let incomplete = tmp.join("incomplete.json");
        std::fs::write(&incomplete, r#"{"voltage_scaled": 900000}"#).expect("write");
        assert!(read_local_solar_telemetry(&incomplete).is_err());

        // Out-of-bounds fails explicitly
        let oob = tmp.join("oob.json");
        std::fs::write(
            &oob,
            r#"{"voltage_scaled": 1500000, "soc_scaled": 800000, "bus_powered": true}"#,
        )
        .expect("write");
        assert!(read_local_solar_telemetry(&oob).is_err());

        // Valid real reading succeeds
        let valid = tmp.join("valid.json");
        std::fs::write(
            &valid,
            r#"{"voltage_scaled": 820000, "soc_scaled": 740000, "bus_powered": true, "fleet_brownout_ratio_millionths": 100000}"#,
        )
        .expect("write");
        let parsed = read_local_solar_telemetry(&valid).expect("valid reading");
        assert_eq!(parsed.voltage_scaled, 820_000);
        assert_eq!(parsed.soc_scaled, 740_000);
        assert!(parsed.bus_powered);
        assert_eq!(parsed.fleet_brownout_ratio_millionths, Some(100_000));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn distributed_frost_12_of_20_quota_ceremony_http_avoids_400_and_preserves_ucan_on_r2_abort() {
        use capiba_core::sha256::sha256_hex;
        use capiba_federation::{
            AntiSybilDossier, GuardianClass, QuotaGuardianSeat, RegionalAttestation,
            SeatGeography, SybilAffiliationRecord,
        };
        use capiba_store::pqc::HybridKeypair;
        use ed25519_dalek::SigningKey;
        use tokio::net::TcpListener;

        let tmp = std::env::temp_dir().join(format!(
            "capiba_fed_12of20_e2e_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir tmp");
        let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

        let epoch = 15_u64;
        let published_ts = 1_700_000_000_u64;
        let activation_ts = published_ts + 15 * 86_400 + 1;
        let att_sk1 = SigningKey::from_bytes(&[71_u8; 32]);
        let att_sk2 = SigningKey::from_bytes(&[72_u8; 32]);

        let mut seats = Vec::with_capacity(20);
        let mut peers = Vec::with_capacity(20);
        let mut handles = Vec::with_capacity(20);

        for r_idx in 0..5_usize {
            let region = MacroRegion::ALL[r_idx];
            let uf = match region {
                MacroRegion::N => "PA",
                MacroRegion::NE => "PE",
                MacroRegion::CO => "GO",
                MacroRegion::SE => "MG",
                MacroRegion::S => "RS",
            };
            for slot in 0..4_usize {
                let id = u16::try_from(r_idx * 4 + slot + 1).expect("id");
                let g_dir = tmp.join(format!("g_{id}"));
                std::fs::create_dir_all(&g_dir).expect("mkdir g");
                let seed = format!("fed-20-guardian-{id}");
                let kp = HybridKeypair::from_seed_material(&seed).expect("kp");
                let pk_info = kp.public_key_info();

                let env = EnvSource::parse(&format!(
                    "CAPIBA_NODE_ROLE=frost_guardian\n\
                     CAPIBA_NODE_ID=guardian-20-{id:02}\n\
                     CAPIBA_DB_PATH={}\n\
                     CAPIBA_STATIC_DATA_DIR={}\n\
                     CAPIBA_WEB_DIR={}\n\
                     CAPIBA_SALT=salt-20-{id}\n\
                     CAPIBA_SIGNING_SEED={seed}\n",
                    g_dir.join("capiba.db").display(),
                    g_dir.join("static").display(),
                    web_dir.display(),
                ));
                let state = crate::AppState::from_env_source(&env).expect("state");
                let app = crate::create_router(state);
                let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
                let addr = listener.local_addr().expect("addr");
                let base_url = format!("http://{addr}");
                handles.push(tokio::spawn(async move {
                    axum::serve(listener, app).await.expect("serve");
                }));

                let role = if slot < 3 {
                    SeatRole::Primary
                } else {
                    SeatRole::Alternate
                };
                let geography = if slot == 0 {
                    SeatGeography::CapitalOrMetro {
                        metropolitan_region_id: format!("RM-{uf}"),
                    }
                } else {
                    SeatGeography::Interior {
                        municipality_code: format!("26001{id:02}"),
                    }
                };
                let guardian_class = match slot {
                    0 if r_idx == 4 => GuardianClass::TraditionalPeople,
                    0 => GuardianClass::OversightOrUnion,
                    1 => GuardianClass::TraditionalPeople,
                    2 => GuardianClass::TerritorialMovement,
                    _ => GuardianClass::InteriorUniversity,
                };
                let node_id = format!("guardian-20-{id:02}");
                let cnpj = format!("{:08}000199", 20_000_000 + u32::from(id));
                let att1 = RegionalAttestation::sign(
                    epoch,
                    id,
                    &node_id,
                    region,
                    &cnpj,
                    "att-1",
                    &att_sk1,
                );
                let att2 = RegionalAttestation::sign(
                    epoch,
                    id,
                    &node_id,
                    region,
                    &cnpj,
                    "att-2",
                    &att_sk2,
                );

                seats.push(QuotaGuardianSeat {
                    guardian: GuardianNodeInfo {
                        node_id: node_id.clone(),
                        frost_identifier: id,
                        endpoint_url: base_url.clone(),
                        ed25519_public_key_hex: pk_info.ed25519_public_key_hex,
                        ml_dsa_65_public_key_hex: Some(pk_info.ml_dsa_65_public_key_hex),
                        region_uf: Some(uf.to_owned()),
                        active: true,
                    },
                    macro_region: region,
                    seat_role: role,
                    geography,
                    guardian_class,
                    anti_sybil: AntiSybilDossier {
                        entity_cnpj: cnpj,
                        continuous_activity_months: 36,
                        dormant_cnpj: false,
                        officers: vec![SybilAffiliationRecord::current(format!("off-20-{id}"))],
                        accountants: vec![SybilAffiliationRecord::current(format!("acc-20-{id}"))],
                        addresses: vec![SybilAffiliationRecord::current(format!("addr-20-{id}"))],
                        asns: vec![SybilAffiliationRecord::current_rnp_pop(
                            "AS1916",
                            format!("pop-20-{id}"),
                        )],
                        regional_attestations: vec![att1, att2],
                    },
                });
                peers.push(FederationPeerEndpoint {
                    guardian_id: id,
                    base_url,
                    node_id: Some(node_id),
                });
            }
        }

        let committee = QuotaCommitteeRoster {
            epoch,
            threshold: 12,
            total_signers: 20,
            published_ts,
            activation_ts,
            challenges: Vec::new(),
            seats,
        };
        let quota_ctx = DistributedFrostQuotaContext {
            quota_committee: committee.clone(),
            intra_macroregion_substitutions: Vec::new(),
            checkpoint_kind: CheckpointGovernanceKind::Routine,
        };

        let client = FederationHttpClient::new(&MtlsConfig::default()).expect("client");
        let dkg = client
            .init_and_provision_dkg_with_quotas(
                &peers[0].base_url,
                &committee,
                &peers,
                Some(&hex::encode([0x44_u8; 32])),
            )
            .await
            .expect("12-of-20 dkg provision");
        assert_eq!(dkg.threshold, 12);
        assert_eq!(dkg.total_signers, 20);
        assert!(dkg.dkg_committee_root_sha256.is_some());
        assert!(dkg.committee_quota_sha256.is_some());

        // 1. Missing QuotaCommitteeRoster for 12-of-20 fails fast BEFORE Round 1/2 (no 400 after burning UCANs).
        let base_input = DistributedFrostCeremonyInput {
            coordinator_url: peers[0].base_url.clone(),
            peers: peers.clone(),
            epoch,
            threshold: 12,
            checkpoint_id: Some(String::from("cp-12of20-http-1")),
            territory_scope: String::from("BR"),
            merkle_root_hex: sha256_hex(b"merkle-12of20"),
            ledger_seq: 7,
            valid_ts: Some(1_705_000_000),
            tx_ts: Some(1_705_000_010),
            ceremony_id_hex: Some(hex::encode([0x11_u8; 32])),
            assembly_id_hex: Some(hex::encode([0x22_u8; 32])),
            ucan_cid_hex: Some(hex::encode([0x33_u8; 32])),
            attempt: Some(1),
            verify_on_peers: true,
        };
        assert!(
            client
                .run_distributed_frost_ceremony(&base_input)
                .await
                .is_err()
        );

        // 2. If Round-1 fails/lacks quorum (e.g. only 11 peers reachable), UCAN is unspent and attempt=1 succeeds with full 20 peers.
        let mut short_input = base_input.clone();
        short_input.peers = peers[..11].to_vec();
        assert!(
            client
                .run_distributed_frost_ceremony_with_quotas(&short_input, Some(&quota_ctx))
                .await
                .is_err()
        );

        // 3. Full 12-of-20 ceremony succeeds end-to-end (no HTTP 400 on finalize or verify_on_peers!)
        let outcome = client
            .run_distributed_frost_ceremony_with_quotas(&base_input, Some(&quota_ctx))
            .await
            .expect("12-of-20 distributed ceremony must succeed");
        assert_eq!(outcome.finalized_envelope.threshold, 12);
        assert_eq!(outcome.finalized_envelope.total_signers, 20);
        assert_eq!(outcome.finalized_envelope.participating_signers.len(), 12);
        assert_eq!(outcome.verified_peer_urls.len(), 20);

        for h in handles {
            h.abort();
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
