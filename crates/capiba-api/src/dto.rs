#![forbid(unsafe_code)]

//! Request, query parameter, and response DTOs for the Capiba REST API.

use capiba_store::auth_repo::TerritorialEligibilityPass;
use capiba_store::capital_repo::CitizenAuditWitness;
use capiba_store::ledger_repo::LedgerEntryOut;
use capiba_store::routing_repo::ResolvedTarget;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Serialize)]
pub struct LedgerEventApiOut {
    pub signal_id: String,
    pub event_type: String,
    pub ledger_seq: i64,
    pub entry_hash: String,
    pub created_at: String,
    pub payload: Value,
}

impl From<LedgerEntryOut> for LedgerEventApiOut {
    fn from(e: LedgerEntryOut) -> Self {
        let payload = serde_json::from_str::<Value>(&e.payload_json).unwrap_or_else(|_| json!({}));
        Self {
            signal_id: e.entity_id,
            event_type: e.event_type,
            ledger_seq: e.seq,
            entry_hash: e.entry_hash,
            created_at: e.created_at,
            payload,
        }
    }
}

fn default_housing() -> String {
    String::from("fixed_residence")
}
fn default_public_exposure() -> String {
    String::from("none")
}
fn default_empty() -> String {
    String::new()
}
fn default_demand_nature() -> String {
    String::from("service_or_infrastructure_gap")
}
fn default_stay_reason() -> String {
    String::from("travel")
}
fn default_duration_days() -> i64 {
    15
}
fn default_true() -> bool {
    true
}
fn default_entity_type() -> String {
    String::from("authority")
}
fn default_ranking_limit() -> usize {
    50
}
fn default_similar_limit() -> usize {
    5
}
fn default_audit_limit() -> usize {
    20
}
fn default_search_limit() -> usize {
    30
}

#[derive(Deserialize)]
pub struct RegisterReq {
    pub cpf: String,
    pub password: String,
    pub display_name: String,
    pub email: Option<String>,
    pub two_factor_email_enabled: Option<bool>,
    #[serde(default = "default_housing")]
    pub housing_status: String,
    pub cep: Option<String>,
    pub address_street: Option<String>,
    #[serde(default)]
    pub address_neighborhood: String,
    #[serde(default = "default_empty")]
    pub address_city: String,
    #[serde(default = "default_empty")]
    pub address_state: String,
    pub territory_id: Option<String>,
    pub reference_facility_id: Option<String>,
    #[serde(default = "default_public_exposure")]
    pub public_exposure_status: String,
    pub public_exposure_role: Option<String>,
    pub public_exposure_org: Option<String>,
    pub public_exposure_relationship: Option<String>,
    #[serde(default)]
    pub lgpd_consent_version: Option<String>,
    #[serde(default)]
    pub lgpd_consent_accepted: Option<bool>,
}

#[derive(Deserialize, Default)]
pub struct UpdateProfileReq {
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub two_factor_email_enabled: Option<bool>,
    pub housing_status: Option<String>,
    pub cep: Option<String>,
    pub address_street: Option<String>,
    pub address_neighborhood: Option<String>,
    pub address_city: Option<String>,
    pub address_state: Option<String>,
    pub territory_id: Option<String>,
    pub reference_facility_id: Option<String>,
    #[serde(default)]
    pub clear_reference_facility: bool,
    pub public_exposure_status: Option<String>,
    pub public_exposure_role: Option<String>,
    pub public_exposure_org: Option<String>,
    pub public_exposure_relationship: Option<String>,
    #[serde(default)]
    pub lgpd_consent_version: Option<String>,
    #[serde(default)]
    pub revoke_lgpd_consent: Option<bool>,
    #[serde(default)]
    pub carcara_enabled: Option<bool>,
    #[serde(default)]
    pub carcara_term_version: Option<String>,
    #[serde(default)]
    pub carcara_term_accepted: Option<bool>,
    pub current_password: Option<String>,
    pub new_password: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginReq {
    #[serde(alias = "identifier", alias = "email")]
    pub cpf: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct VerifyTwoFactorReq {
    pub challenge_id: String,
    pub code: String,
}

#[derive(Deserialize)]
pub struct ResendTwoFactorReq {
    pub challenge_id: String,
}

#[derive(Deserialize, Default)]
pub struct GovBrStartQuery {
    pub mode: Option<String>,
    pub return_to: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct GovBrCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    pub mode: Option<String>,
}

#[derive(Deserialize)]
pub struct GovBrPendingQuery {
    pub token: Option<String>,
}

#[derive(Deserialize)]
pub struct CompleteGovBrRegistrationReq {
    pub pending_token: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    #[serde(default = "default_housing")]
    pub housing_status: String,
    pub cep: Option<String>,
    pub address_street: Option<String>,
    #[serde(default)]
    pub address_neighborhood: String,
    #[serde(default = "default_empty")]
    pub address_city: String,
    #[serde(default = "default_empty")]
    pub address_state: String,
    pub territory_id: Option<String>,
    pub reference_facility_id: Option<String>,
    #[serde(default = "default_public_exposure")]
    pub public_exposure_status: String,
    pub public_exposure_role: Option<String>,
    pub public_exposure_org: Option<String>,
    pub public_exposure_relationship: Option<String>,
    #[serde(default)]
    pub lgpd_consent_version: Option<String>,
    #[serde(default)]
    pub lgpd_consent_accepted: Option<bool>,
}

#[derive(Deserialize)]
pub struct CreateStayReq {
    pub territory_id: String,
    #[serde(default = "default_stay_reason")]
    pub stay_reason: String,
    pub cep: Option<String>,
    #[serde(default = "default_duration_days")]
    pub duration_days: i64,
}

#[derive(Deserialize)]
pub struct IssueEligibilityPassReq {
    pub territory_id: String,
    pub ephemeral_pubkey_hex: String,
    pub epoch_day: Option<i64>,
    #[serde(default)]
    pub action_scope: Option<String>,
}

#[derive(Deserialize)]
pub struct PassBrokerIssueReq {
    pub territory_id: String,
    pub ephemeral_pubkey_hex: String,
    pub epoch_day: Option<i64>,
    pub return_origin: Option<String>,
    #[serde(default)]
    pub action_scope: Option<String>,
}

#[derive(Deserialize)]
pub struct ResolveLocationReq {
    pub lat: f64,
    pub lon: f64,
    pub accuracy_m: Option<f64>,
}

#[derive(Deserialize)]
pub struct AutoCityLocationReq {
    pub lat: f64,
    pub lon: f64,
    pub accuracy_m: Option<f64>,
    #[serde(default = "default_true")]
    pub online: bool,
}

#[derive(Serialize)]
pub struct AutoCityLocationResp {
    pub detected: bool,
    pub auto_activated: bool,
    pub municipality_id: Option<String>,
    pub municipality_name: Option<String>,
    pub uf: Option<String>,
    pub preferred_territory_id: Option<String>,
    pub preferred_territory_name: Option<String>,
    pub distance_km: Option<f64>,
    pub detail: String,
}

#[derive(Deserialize)]
pub struct TerritoryQuery {
    pub level: Option<String>,
    pub parent_id: Option<String>,
    pub root_id: Option<String>,
}

#[derive(Deserialize)]
pub struct MunicipalitySearchQuery {
    pub q: Option<String>,
    pub uf: Option<String>,
    #[serde(default = "default_search_limit")]
    pub limit: usize,
    #[serde(default)]
    pub sync: bool,
}

#[derive(Deserialize)]
pub struct ActivateMunicipalityReq {
    pub ibge_code: Option<String>,
    pub name: Option<String>,
    pub uf: Option<String>,
    #[serde(default = "default_true")]
    pub online: bool,
}

#[derive(Deserialize)]
pub struct CompareMunicipalitiesQuery {
    pub ids: String,
}

#[derive(Deserialize)]
pub struct FacilityQuery {
    pub territory_id: Option<String>,
    pub facility_type: Option<String>,
    pub policy_domain_code: Option<String>,
}

#[derive(Deserialize)]
pub struct AuthorityQuery {
    pub territory_id: Option<String>,
    pub branch: Option<String>,
    pub scope_level: Option<String>,
    pub unit_kind: Option<String>,
}

#[derive(Deserialize)]
pub struct CommunityOrgQuery {
    pub territory_id: Option<String>,
    #[serde(default)]
    pub verified_only: bool,
}

#[derive(Deserialize)]
pub struct PreviewRoutingReq {
    pub territory_id: String,
    pub policy_domain_code: Option<String>,
    #[serde(default = "default_demand_nature")]
    pub demand_nature: String,
    pub federative_sphere: Option<String>,
    pub facility_id: Option<String>,
}

#[derive(Serialize)]
pub struct PreviewRoutingResp {
    pub territory_id: String,
    pub facility_id: Option<String>,
    pub policy_domain_code: String,
    pub demand_nature: String,
    pub federative_sphere: String,
    pub managing_authority_id: Option<String>,
    pub targets: Vec<ResolvedTarget>,
}

#[derive(Deserialize)]
pub struct SubmitSignalReq {
    pub territory_id: String,
    pub summary: String,
    pub severity: i64,
    pub policy_domain_code: Option<String>,
    #[serde(default = "default_demand_nature")]
    pub demand_nature: String,
    pub federative_sphere: Option<String>,
    pub facility_id: Option<String>,
    pub external_protocol_channel: Option<String>,
    pub external_protocol_code: Option<String>,
    pub device_lat: Option<f64>,
    pub device_lon: Option<f64>,
    pub device_accuracy_m: Option<f64>,
    pub eligibility_pass: Option<TerritorialEligibilityPass>,
    pub nonce: Option<String>,
    pub signature_hex: Option<String>,
    #[serde(default)]
    pub mediated_entity_id: Option<String>,
    #[serde(default)]
    pub mediated_entity_kind: Option<String>,
    #[serde(default)]
    pub actor_pubkey_hex: Option<String>,
    #[serde(default)]
    pub protective_mode: bool,
    #[serde(default, alias = "carcara_mode")]
    pub carcara_collected: bool,
    #[serde(default, alias = "carcara_verbal_consent_declared")]
    pub carcara_verbal_consent: bool,
    #[serde(default)]
    pub target_subject_kind: Option<String>,
    #[serde(default)]
    pub contract_id: Option<String>,
    #[serde(default)]
    pub contractor_id: Option<String>,
    #[serde(default)]
    pub contractor_cnpj: Option<String>,
    #[serde(default)]
    pub cnpj_root_8: Option<String>,
    #[serde(default)]
    pub concession_id: Option<String>,
}

#[derive(Deserialize)]
pub struct ListSignalsQuery {
    pub territory_id: Option<String>,
    pub policy_domain_code: Option<String>,
    pub trust_tier: Option<String>,
    pub min_stage: Option<i64>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub cursor: Option<String>,
}

#[derive(Deserialize)]
pub struct SimilarQuery {
    pub territory_id: String,
    pub policy_domain_code: Option<String>,
    pub facility_id: Option<String>,
    #[serde(default = "default_similar_limit")]
    pub limit: usize,
}

#[derive(Deserialize)]
pub struct CorroborateReq {
    pub corroborator_type: String,
    pub corroborator_id: Option<String>,
    pub community_org_id: Option<String>,
    pub note: Option<String>,
    pub device_lat: Option<f64>,
    pub device_lon: Option<f64>,
    pub device_accuracy_m: Option<f64>,
    pub eligibility_pass: Option<TerritorialEligibilityPass>,
    pub nonce: Option<String>,
    pub signature_hex: Option<String>,
    #[serde(default)]
    pub mediated_entity_id: Option<String>,
    #[serde(default)]
    pub actor_pubkey_hex: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct MeTooReq {
    pub note: Option<String>,
    pub device_lat: Option<f64>,
    pub device_lon: Option<f64>,
    pub device_accuracy_m: Option<f64>,
    pub eligibility_pass: Option<TerritorialEligibilityPass>,
    pub nonce: Option<String>,
    pub signature_hex: Option<String>,
}

#[derive(Deserialize)]
pub struct AddAuthorityReq {
    pub authority_unit_id: String,
    pub raci_role: String,
    pub activation_stage: i64,
    pub added_by_org_id: String,
    pub justification: String,
}

#[derive(Deserialize)]
pub struct AuthorityResponseReq {
    pub authority_unit_id: String,
    pub summary: String,
    pub evidence_hash: Option<String>,
    #[serde(default)]
    pub response_kind: Option<String>,
    #[serde(default = "default_true")]
    pub verified_by_authority: bool,
    pub official_protocol_ref: Option<String>,
    pub official_protocol_url: Option<String>,
    pub nonce: Option<String>,
    pub signature_hex: Option<String>,
}

#[derive(Deserialize)]
pub struct ContestResponseReq {
    pub community_org_id: Option<String>,
    pub contested_authority_id: Option<String>,
    pub summary: String,
    pub evidence_hash: Option<String>,
    #[serde(alias = "ephemeral_pubkey_hex")]
    pub actor_pubkey_hex: Option<String>,
    #[serde(alias = "signature_hex")]
    pub actor_signature_hex: Option<String>,
    pub eligibility_pass: Option<TerritorialEligibilityPass>,
    pub nonce: Option<String>,
}

#[derive(Deserialize)]
pub struct EscalateReq {
    pub summary: String,
    pub eligibility_pass: Option<TerritorialEligibilityPass>,
    pub nonce: Option<String>,
    pub signature_hex: Option<String>,
}

#[derive(Deserialize)]
pub struct ConfirmResolutionReq {
    pub community_org_id: Option<String>,
    pub summary: String,
    pub evidence_hash: Option<String>,
    #[serde(alias = "ephemeral_pubkey_hex")]
    pub actor_pubkey_hex: Option<String>,
    #[serde(alias = "signature_hex")]
    pub actor_signature_hex: Option<String>,
    pub eligibility_pass: Option<TerritorialEligibilityPass>,
    pub nonce: Option<String>,
}

#[derive(Deserialize)]
pub struct ReopenSignalReq {
    pub community_org_id: Option<String>,
    pub summary: String,
    pub evidence_hash: String,
    pub escrow_deposit: Option<u64>,
    #[serde(alias = "ephemeral_pubkey_hex")]
    pub actor_pubkey_hex: Option<String>,
    #[serde(alias = "signature_hex")]
    pub actor_signature_hex: Option<String>,
    pub eligibility_pass: Option<TerritorialEligibilityPass>,
    pub nonce: Option<String>,
}

#[derive(Deserialize)]
pub struct RetractSignalReq {
    pub community_org_id: Option<String>,
    pub summary: String,
    #[serde(alias = "ephemeral_pubkey_hex")]
    pub actor_pubkey_hex: Option<String>,
    #[serde(alias = "signature_hex")]
    pub actor_signature_hex: Option<String>,
    pub eligibility_pass: Option<TerritorialEligibilityPass>,
    pub nonce: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct CreateCheckpointReq {
    pub external_anchor_ref: Option<String>,
}

#[derive(Deserialize)]
pub struct RankingQuery {
    #[serde(default = "default_entity_type")]
    pub entity_type: String,
    pub q: Option<String>,
    pub territory_id: Option<String>,
    #[serde(default = "default_ranking_limit")]
    pub limit: usize,
    pub mandate_status: Option<String>,
}

#[derive(Deserialize)]
pub struct ContractsQuery {
    pub contractor_id: Option<String>,
    pub authority_unit_id: Option<String>,
    pub policy_domain_code: Option<String>,
    pub territory_id: Option<String>,
    #[serde(default)]
    pub divergence_only: bool,
}

#[derive(Deserialize)]
pub struct LoaQuery {
    pub territory_id: Option<String>,
    pub policy_domain_code: Option<String>,
    pub fiscal_year: Option<i64>,
}

#[derive(Deserialize)]
pub struct AmendmentsQuery {
    pub territory_id: Option<String>,
    pub policy_domain_code: Option<String>,
    pub fiscal_year: Option<i64>,
    #[serde(default = "default_ranking_limit")]
    pub limit: usize,
}

#[derive(Deserialize)]
pub struct QsaAlertsQuery {
    pub territory_id: Option<String>,
}

#[derive(Deserialize)]
pub struct AuditQueueQuery {
    pub territory_id: Option<String>,
    #[serde(default = "default_audit_limit")]
    pub limit: usize,
}

#[derive(Deserialize)]
pub struct FieldAuditReq {
    pub community_org_id: Option<String>,
    pub territory_id: String,
    pub finding_status: String,
    pub summary: String,
    pub contract_id: Option<String>,
    pub facility_id: Option<String>,
    pub evidence_hash: Option<String>,
    #[serde(alias = "ephemeral_pubkey_hex")]
    pub actor_pubkey_hex: Option<String>,
    #[serde(alias = "signature_hex")]
    pub actor_signature_hex: Option<String>,
    #[serde(default)]
    pub quorum_witnesses: Vec<CitizenAuditWitness>,
    pub eligibility_pass: Option<TerritorialEligibilityPass>,
    pub nonce: Option<String>,
}

#[derive(Deserialize)]
pub struct EquivocationsQuery {
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    pub territory_id: Option<String>,
}

#[derive(Deserialize)]
pub struct StewardshipAccountingReq {
    pub funder_hash_hex: String,
    pub funder_label: String,
    pub fiscal_year: i64,
    pub contribution_cents: i64,
    pub cumulative_funder_cents: i64,
    pub annual_budget_cents: i64,
    pub purpose: String,
    pub receipt_sha256: Option<String>,
    pub nonce: Option<String>,
    pub signature_hex: Option<String>,
}

#[derive(Deserialize)]
pub struct OfficialChannelReq {
    pub community_org_id: String,
    pub channel_type: String,
    pub channel_value: String,
    #[serde(default = "default_empty")]
    pub justification: String,
}

#[derive(Deserialize)]
pub struct VoteOscQuarantineReq {
    pub voter_org_id: String,
    pub fraud_digest_hex: String,
    pub nonce: Option<String>,
    pub signature_hex: Option<String>,
}

#[derive(Deserialize)]
pub struct VoteOscRehabReq {
    pub voter_org_id: String,
    #[serde(default)]
    pub vigil_ticks: u64,
    pub nonce: Option<String>,
    pub signature_hex: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct FrostCeremonyApiReq {
    pub territory_scope: Option<String>,
    pub checkpoint_id: Option<String>,
    pub external_anchor_ref: Option<String>,
    pub threshold: Option<u16>,
    pub total_signers: Option<u16>,
    pub assembly_id_hex: Option<String>,
    pub ucan_cid_hex: Option<String>,
    pub attempt: Option<u64>,
    pub quota_committee: Option<capiba_federation::QuotaCommitteeRoster>,
    pub participating_signers: Option<Vec<u16>>,
    #[serde(default)]
    pub intra_macroregion_substitutions: Vec<(u16, u16)>,
    pub checkpoint_kind: Option<capiba_federation::CheckpointGovernanceKind>,
}

#[derive(Deserialize, Default)]
pub struct ForkManifestReq {
    pub fork_id: Option<String>,
    pub target_id_hex: Option<String>,
    pub reason: Option<String>,
    pub epoch: Option<u64>,
    #[serde(default)]
    pub apply_refusal: bool,
}

#[derive(Deserialize)]
pub struct SealVaultReq {
    pub evidence_sha256: String,
    pub territory_id: Option<String>,
    pub category: String,
    pub sealing_pubkey_hex: String,
    pub sealing_signature_hex: String,
    pub nonce: String,
    #[serde(default)]
    pub protective_mode: bool,
}
