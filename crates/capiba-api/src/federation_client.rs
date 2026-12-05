#![forbid(unsafe_code)]

//! Cliente/orquestrador HTTP ativo da Federação Capiba (DEC-002 Parte 3):
//! - Orquestração distribuída de cerimônias FROST `t-of-n` (`round1` -> `round2` -> `super-checkpoint`)
//!   entre pares HTTP reais, reutilizando `MtlsConfig` / `build_federation_http_client` de `mtls.rs`;
//! - Poller ativo do watchdog solar/alostático que lê telemetria física real (via URL configurada
//!   ou arquivo local explícito, sem fabricar números sintéticos) e submete ao endpoint
//!   `/api/federation/solar/reading` dos pares.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use capiba_federation::{
    FrostRound1Request, FrostRound1Response, FrostRound2Request, FrostRound2Response,
    GuardianEpochState, GuardianNodeInfo, LockFreeMetrics, SuperCheckpointEnvelope,
    build_frost_signing_package,
};
use capiba_store::env_file::EnvSource;
use capiba_store::error::{StoreError, StoreResult};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::error::federation_err_to_store;
use crate::mtls::{MtlsConfig, build_federation_http_client};

/// Endpoint HTTP de um par guardião da federação Capiba.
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

/// Faz o parsing de `CAPIBA_FEDERATION_PEERS` a partir de JSON array ou CSV
/// (`<guardian_id>=<url>`, `<guardian_id>|<node_id>|<url>` ou `<url>`).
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

/// Fonte explícita de telemetria física solar/alostática (nunca sintetiza valores fictícios).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SolarTelemetrySource {
    HttpUrl(String),
    LocalFile(PathBuf),
}

/// Leitura física real de telemetria solar/alostática obtida da fonte configurada.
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

/// Configuração do cliente ativo de federação FROST/Solar carregada de variáveis de ambiente.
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

    /// Resolve URLs alvo para submissão de telemetria solar.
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

/// Resultado do provisionamento de época DKG FROST em múltiplos pares HTTP.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DkgProvisionOutcome {
    pub epoch: u64,
    pub threshold: u16,
    pub total_signers: u16,
    pub group_verifying_key_hex: String,
    pub public_key_package_hex: String,
    pub provisioned_guardians: Vec<u16>,
}

/// Entrada de uma cerimônia distribuída FROST `t-of-n` + `SuperCheckpointEnvelope`.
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

/// Resultado completo de uma cerimônia distribuída FROST executada via HTTP real.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DistributedFrostCeremonyOutcome {
    pub draft: SuperCheckpointEnvelope,
    pub round1_responses: Vec<FrostRound1Response>,
    pub round2_responses: Vec<FrostRound2Response>,
    pub finalized_envelope: SuperCheckpointEnvelope,
    pub verified_peer_urls: Vec<String>,
}

/// Resposta estruturada de `POST /api/federation/solar/reading`.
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
}

#[derive(Deserialize)]
struct DraftRespDto {
    phase: String,
    draft: SuperCheckpointEnvelope,
    canonical_message_hex: String,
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

/// Cliente HTTP ativo para orquestração de cerimônias FROST distribuídas e watchdog solar/alostático.
#[derive(Clone)]
pub struct FederationHttpClient {
    http: reqwest::Client,
}

impl FederationHttpClient {
    /// Constrói cliente HTTP com suporte a mTLS reutilizando [`build_federation_http_client`].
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

    /// Executa DKG distribuído no coordenador e provisiona o `GuardianEpochState` de cada guardião
    /// via `POST /api/federation/frost/dkg/init` nos respectivos pares HTTP.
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
        })
    }

    /// Orquestra cerimônia FROST distribuída completa via HTTP:
    /// 1) `POST /api/federation/frost/super-checkpoint` (prepara rascunho em `CONTROL_TAPE`)
    /// 2) `POST /api/federation/frost/round1` nos pares guardiões (seleciona quórum `threshold`)
    /// 3) `build_frost_signing_package`
    /// 4) `POST /api/federation/frost/round2` nos guardiões selecionados (queima `SPENT_UCANS` + co-assinatura ML-DSA-65)
    /// 5) `POST /api/federation/frost/super-checkpoint` (agrega e verifica `SuperCheckpointEnvelope`)
    /// 6) Opcionalmente verifica o envelope final em todos os pares configurados.
    pub async fn run_distributed_frost_ceremony(
        &self,
        input: &DistributedFrostCeremonyInput,
    ) -> StoreResult<DistributedFrostCeremonyOutcome> {
        if input.threshold < 2 || input.peers.len() < usize::from(input.threshold) {
            return Err(StoreError::BadRequest(format!(
                "Cerimônia FROST distribuída requer 2 <= threshold ({}) <= peers ({}).",
                input.threshold,
                input.peers.len()
            )));
        }

        let coord = validate_http_url(&input.coordinator_url, "coordinator_url")?;
        let super_url = format!("{coord}/api/federation/frost/super-checkpoint");

        let draft_resp: DraftRespDto = self
            .post_json(
                &super_url,
                &json!({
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
                }),
            )
            .await?;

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

        // Round 1 em paralelo entre os pares configurados.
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
        let selected: Vec<(FederationPeerEndpoint, FrostRound1Response)> =
            r1_ok.into_iter().take(usize::from(input.threshold)).collect();
        let round1_responses: Vec<FrostRound1Response> =
            selected.iter().map(|(_, r)| r.clone()).collect();

        let (_, signing_package_hex) =
            build_frost_signing_package(&round1_responses, &canonical_msg)
                .map_err(federation_err_to_store)?;

        // Round 2 exatamente nos guardiões selecionados no SigningPackage.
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
            return Err(StoreError::Conflict(format!(
                "Quórum Round-2 FROST insuficiente ({}/{}): {}",
                round2_responses.len(),
                input.threshold,
                r2_errors.join("; ")
            )));
        }

        let finalized: FinalizeRespDto = self
            .post_json(
                &super_url,
                &json!({
                    "draft": draft,
                    "round1_responses": round1_responses,
                    "round2_responses": round2_responses,
                }),
            )
            .await?;

        if finalized.phase != "finalized" || !finalized.verified {
            return Err(StoreError::Crypto(format!(
                "SuperCheckpointEnvelope não finalizado/verificado por {super_url}."
            )));
        }

        let mut verified_peer_urls = Vec::new();
        if input.verify_on_peers {
            for peer in &input.peers {
                let peer_super_url = format!(
                    "{}/api/federation/frost/super-checkpoint",
                    peer.base_url.trim_end_matches('/')
                );
                let ver: VerifyEnvelopeRespDto = self
                    .post_json(&peer_super_url, &json!({ "envelope": finalized.envelope }))
                    .await?;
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

    /// Lê telemetria solar/alostática real a partir de URL configurada ou arquivo local explícito.
    /// Nunca fabrica números sintéticos quando a leitura está ausente ou malformada.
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

    /// Submete leitura física real ao endpoint `POST /api/federation/solar/reading` de um par.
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

    /// Executa um ciclo completo de polling solar: lê telemetria real da fonte e submete aos
    /// pares alvo, atualizando `metrics.fleet_brownout_ratio_millionths` quando informado.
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
}
