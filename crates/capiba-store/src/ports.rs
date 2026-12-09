#![forbid(unsafe_code)]

//! Hexagonal storage ports for Capiba (`CivicOltpStore` and `IdentityVaultStore`).
//!
//! Enforces strict physical segregation between public civic data (`CivicOltpStore`) and LGPD
//! citizen identity data (`IdentityVaultStore`), allowing backends (`sqlite` vs `postgres`)
//! to be swapped without changing HTTP handlers or stochological rules.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use capiba_core::geo::RawDeviceCoords;
use capiba_core::ledger::ChainVerification;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroize;

use crate::algedonia_repo::{
    CommunityAttestationInput, CommunityAttestationReceipt, MediatedEntityProfileOut,
    MediatedSignalInput, OverdueReviewSweepOut, ReopenPrecheckOut, ReopenSignalInput,
    ReopenSignalReceipt, RetractSignalInput, RetractSignalReceipt, SignalDetailOut,
    SignalReceiptOut, SignalSummaryOut, SubmitSignalInput, SubmitSignalWithTargetInput,
};
use crate::auth_repo::{
    CitizenAccount, CompleteGovBrRegistrationInput, EligibilityResult, EmailOtpChallengeCreated,
    GovBrClaimsInput, GovBrLoginOutcome, GovBrOAuthState, ProfileUpdatePolicy, ProfileUpdateQuota,
    RegisterCitizenInput, TemporaryStayOut, TerritorialEligibilityPass, UpdateCitizenProfileInput,
};
use crate::capital_repo::{
    ContractAuditOut, EquivocationCertificateOut, FieldAuditQuorumOut, FiscalEdgeKind,
    FiscalFlowEdgeInput, FiscalFlowEdgeOut, FiscalFlowSummaryOut, LoaExecutionOut,
    ParliamentaryAmendmentOut, QsaRiskAlertOut, RecordFieldAuditInput,
};
use crate::comparison_repo::{
    DidThreeLevelResult, MunicipalityComparisonItem, StateOverviewOut,
};
use crate::error::StoreResult;
use crate::federation_sync_repo::{
    ApplyFederatedEventOutcome, FederationOutboxEvent, FederationPeerRow,
};
use crate::geo_repo::{CatalogCityMatch, DeviceLocationResolution, LocationVerification};
use crate::ledger_repo::{
    CheckpointProofBundle, IncrementalLedgerVerification, LedgerCheckpointOut, LedgerEntryOut,
    MerkleAnchorLogOut,
};
use crate::notifications_repo::AlgedonicNotificationsFeedOut;
use crate::official_index::OfficialOutcomeIndexOut;
use crate::pqc::{HybridKeypair, PqcKeyEpoch};
use crate::reputation_repo::{
    ReputationProfileOut, ReputationRankingItemOut, SimilarSignalOut, StructuralLoadOut,
};
use crate::routing_repo::ResolvedTarget;
use crate::territory_repo::{
    AuthorityUnitOut, CatalogMunicipalityOut, CommunityOrgOut, ContractedSubjectsForTerritoryOut,
    MunicipalitySummaryOut, OscRehabStateOut, PolicyDomainOut, PublicFacilityOut,
    TerritoryDossierOut, TerritoryOut, TerritoryProvenanceReportOut, TopMandateOut,
};
use crate::vault_repo::{SealVaultInput, VaultSealReceiptOut, VaultVerificationOut};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OltpBackendKind {
    SqliteWal,
    PostgresMvcc,
}

impl OltpBackendKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SqliteWal => "sqlite_wal",
            Self::PostgresMvcc => "postgres_mvcc",
        }
    }
}

#[derive(Clone)]
pub struct OutboxSignerContext {
    pub origin_node_id: String,
    pub ed_signing_seed_bytes: [u8; 32],
}

impl fmt::Debug for OutboxSignerContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboxSignerContext")
            .field("origin_node_id", &self.origin_node_id)
            .field("ed_signing_seed_bytes", &"[REDACTED]")
            .finish()
    }
}

impl Drop for OutboxSignerContext {
    fn drop(&mut self) {
        self.ed_signing_seed_bytes.zeroize();
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OltpHealthOut {
    pub backend: OltpBackendKind,
    pub ledger_valid: bool,
    pub ledger_entries: usize,
    pub ledger_delta_checked: usize,
    pub ledger_verify_mode: String,
    pub ledger_error: Option<String>,
    pub municipalities_catalog_count: i64,
    pub active_municipalities_count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicCdcBatch {
    pub entries: Vec<LedgerEntryOut>,
    pub last_seq: i64,
    pub has_more: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResolvedMunicipalityOut {
    pub requested_territory_id: String,
    pub municipality_id: String,
    pub city_name: String,
    pub uf: Option<String>,
    pub state_name: Option<String>,
    pub region: Option<String>,
    pub ibge_code: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterOfficialChannelInput {
    pub authority_id: String,
    pub channel_type: String,
    pub channel_value: String,
    pub community_org_id: String,
    pub justification: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterOfficialChannelOut {
    pub authority_unit_id: String,
    pub official_channels: Value,
    pub ledger_seq: i64,
    pub entry_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PreviewRoutingOut {
    pub policy_domain_code: String,
    pub federative_sphere: String,
    pub managing_authority_id: Option<String>,
    pub targets: Vec<ResolvedTarget>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignalRoutingContextOut {
    pub territory_id: String,
    pub reporter_pseudonym_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignalDispatchContextOut {
    pub detail: SignalDetailOut,
    pub structural_load: StructuralLoadOut,
    pub top_legislators: Vec<TopMandateOut>,
    pub ledger_seq: i64,
    pub ledger_hash: String,
    pub authority_channels: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TerritoryFiscalSummaryOut {
    pub contracts_count: i64,
    pub contracts_brl: f64,
    pub loa_auth_brl: f64,
    pub loa_paid_brl: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SurvivalClockInputs {
    pub response_latencies: Vec<(String, String)>,
    pub active_sla_days: Vec<i64>,
    pub open_signals: Vec<(i64, String, Option<String>)>,
    #[serde(default)]
    pub contested_or_unanswered_count: u64,
    #[serde(default)]
    pub total_responded_or_open_count: u64,
    #[serde(default)]
    pub corroborated_open_created_at: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApplyFederatedBatchOut {
    pub applied_count: usize,
    pub equivocations_detected: usize,
    pub outcomes: Vec<ApplyFederatedEventOutcome>,
}

pub trait TerritoryStorePort: Send + Sync {
    fn list_policy_domains<'a>(&'a self) -> BoxFuture<'a, StoreResult<Vec<PolicyDomainOut>>>;

    fn list_territories<'a>(
        &'a self,
        level: Option<&'a str>,
        parent_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<TerritoryOut>>>;

    fn list_territories_in_subtree<'a>(
        &'a self,
        root_territory_id: &'a str,
        level: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<TerritoryOut>>>;

    fn get_territory_by_id<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<TerritoryOut>>>;

    fn get_territory_ancestry<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>>;

    fn resolve_territory_by_name<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        municipality_id: Option<&'a str>,
        city_name: Option<&'a str>,
        uf: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Option<String>>>;

    fn resolve_municipality_info<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<ResolvedMunicipalityOut>>>;

    fn get_territory_dossier<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryDossierOut>>;

    fn get_provenance<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryProvenanceReportOut>>;

    fn list_facilities<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        facility_type: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<PublicFacilityOut>>>;

    fn list_authorities<'a>(
        &'a self,
        branch: Option<&'a str>,
        scope_level: Option<&'a str>,
        unit_kind: Option<&'a str>,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<AuthorityUnitOut>>>;

    fn get_authority_channels<'a>(
        &'a self,
        authority_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<Value>>>;

    fn list_community_orgs<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        verified_only: bool,
    ) -> BoxFuture<'a, StoreResult<Vec<CommunityOrgOut>>>;

    fn list_active_municipalities<'a>(
        &'a self,
    ) -> BoxFuture<'a, StoreResult<Vec<MunicipalitySummaryOut>>>;

    fn compare_municipalities<'a>(
        &'a self,
        territory_ids: &'a [String],
    ) -> BoxFuture<'a, StoreResult<Vec<MunicipalityComparisonItem>>>;

    fn get_states_overview<'a>(&'a self) -> BoxFuture<'a, StoreResult<Vec<StateOverviewOut>>>;

    fn count_municipalities_catalog<'a>(&'a self) -> BoxFuture<'a, StoreResult<i64>>;

    fn search_municipalities_catalog<'a>(
        &'a self,
        query: Option<&'a str>,
        uf: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<CatalogMunicipalityOut>>>;

    fn refresh_territory_snapshot<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<()>>;

    fn refresh_all_snapshots<'a>(
        &'a self,
        limit: Option<usize>,
    ) -> BoxFuture<'a, StoreResult<usize>>;

    fn list_reputation_rankings<'a>(
        &'a self,
        entity_type: &'a str,
        query: Option<&'a str>,
        territory_scope_id: Option<&'a str>,
        limit: usize,
        min_quorum: Option<i64>,
        mandate_status: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<ReputationRankingItemOut>>>;

    fn get_reputation_profile<'a>(
        &'a self,
        entity_type: &'a str,
        entity_id: &'a str,
        min_quorum: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<ReputationProfileOut>>;

    fn evaluate_official_outcome_index<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Option<OfficialOutcomeIndexOut>>>;

    fn evaluate_structural_load<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<StructuralLoadOut>>;

    fn list_top_territory_mandates<'a>(
        &'a self,
        territory_id: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<TopMandateOut>>>;

    fn resolve_device_location<'a>(
        &'a self,
        coords: RawDeviceCoords,
    ) -> BoxFuture<'a, StoreResult<DeviceLocationResolution>>;

    fn find_nearest_catalog_municipality<'a>(
        &'a self,
        coords: RawDeviceCoords,
        max_radius_m: u64,
    ) -> BoxFuture<'a, StoreResult<Option<CatalogCityMatch>>>;

    fn verify_device_in_territory<'a>(
        &'a self,
        territory_id: &'a str,
        coords: Option<RawDeviceCoords>,
        facility_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<LocationVerification>>;

    fn register_official_channel<'a>(
        &'a self,
        input: &'a RegisterOfficialChannelInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<RegisterOfficialChannelOut>>;

    fn sync_notifications_for_territory<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<usize>>;

    fn list_contracted_subjects_for_territory<'a>(
        &'a self,
        territory_id: &'a str,
        policy_domain_code: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<ContractedSubjectsForTerritoryOut>>;

    fn evaluate_did_3_level_for_municipality<'a>(
        &'a self,
        territory_id: &'a str,
        metric_key: &'a str,
        pre_year: i64,
        post_year: i64,
        treated_territory_ids: &'a [String],
    ) -> BoxFuture<'a, StoreResult<DidThreeLevelResult>>;
}

pub trait SignalStorePort: Send + Sync {
    fn preview_routing<'a>(
        &'a self,
        territory_id: &'a str,
        facility_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        demand_nature: &'a str,
        federative_sphere: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<PreviewRoutingOut>>;

    fn get_signal_routing_context<'a>(
        &'a self,
        signal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<SignalRoutingContextOut>>;

    fn submit_signal<'a>(
        &'a self,
        input: &'a SubmitSignalInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<SignalReceiptOut>>;

    fn submit_signal_with_target<'a>(
        &'a self,
        input: &'a SubmitSignalWithTargetInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<SignalReceiptOut>>;

    fn list_signals<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        trust_tier: Option<&'a str>,
        min_stage: Option<i64>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<SignalSummaryOut>>>;

    #[allow(clippy::too_many_arguments)]
    fn list_signals_page<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        trust_tier: Option<&'a str>,
        min_stage: Option<i64>,
        limit: usize,
        offset: usize,
    ) -> BoxFuture<'a, StoreResult<(Vec<SignalSummaryOut>, i64)>>;

    fn find_similar_open_signals<'a>(
        &'a self,
        territory_id: &'a str,
        policy_domain_code: Option<&'a str>,
        facility_id: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<SimilarSignalOut>>>;

    fn get_signal_detail<'a>(
        &'a self,
        signal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<SignalDetailOut>>;

    #[allow(clippy::too_many_arguments)]
    fn corroborate_signal<'a>(
        &'a self,
        signal_id: &'a str,
        corroborator_type: &'a str,
        corroborator_ref_hash: &'a str,
        community_org_id: Option<&'a str>,
        note: Option<&'a str>,
        action_nullifier: Option<&'a str>,
        actor_pep_declared: bool,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<SignalReceiptOut>>;

    #[allow(clippy::too_many_arguments)]
    fn add_co_responsible_authority<'a>(
        &'a self,
        signal_id: &'a str,
        authority_unit_id: &'a str,
        raci_role: &'a str,
        activation_stage: i64,
        added_by_org_id: &'a str,
        justification: &'a str,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>>;

    fn generate_verifiable_dossier<'a>(
        &'a self,
        signal_id: &'a str,
        keypair: Option<Arc<HybridKeypair>>,
    ) -> BoxFuture<'a, StoreResult<Value>>;

    fn get_signal_dispatch_context<'a>(
        &'a self,
        signal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<SignalDispatchContextOut>>;

    #[allow(clippy::too_many_arguments)]
    fn record_authority_response<'a>(
        &'a self,
        signal_id: &'a str,
        authority_unit_id: &'a str,
        summary: &'a str,
        evidence_hash: Option<&'a str>,
        verified_by_authority: bool,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>>;

    #[allow(clippy::too_many_arguments)]
    fn contest_authority_response<'a>(
        &'a self,
        signal_id: &'a str,
        community_org_id: &'a str,
        contested_authority_id: &'a str,
        summary: &'a str,
        evidence_hash: Option<&'a str>,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>>;

    fn escalate_overdue_signal<'a>(
        &'a self,
        signal_id: &'a str,
        summary: &'a str,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>>;

    fn confirm_community_resolution<'a>(
        &'a self,
        signal_id: &'a str,
        community_org_id: &'a str,
        summary: &'a str,
        evidence_hash: Option<&'a str>,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>>;

    fn submit_community_attestation<'a>(
        &'a self,
        input: &'a CommunityAttestationInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<CommunityAttestationReceipt>>;

    fn get_survival_clock_inputs<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<SurvivalClockInputs>>;

    fn get_mediated_entity_profile<'a>(
        &'a self,
        entity_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<MediatedEntityProfileOut>>>;

    fn submit_mediated_signal<'a>(
        &'a self,
        input: &'a MediatedSignalInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<SignalReceiptOut>>;

    fn precheck_reopen_signal<'a>(
        &'a self,
        input: &'a ReopenSignalInput,
    ) -> BoxFuture<'a, StoreResult<ReopenPrecheckOut>>;

    fn record_reopen_attestation_only<'a>(
        &'a self,
        input: &'a ReopenSignalInput,
    ) -> BoxFuture<'a, StoreResult<ReopenSignalReceipt>>;

    #[allow(clippy::too_many_arguments)]
    fn commit_reopen_resolved_signal<'a>(
        &'a self,
        input: &'a ReopenSignalInput,
        reopen_log_seq: u64,
        reopen_seal_hash: &'a str,
        prior_control_seq: u64,
        escrow_deposit: u64,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<ReopenSignalReceipt>>;

    fn retract_signal<'a>(
        &'a self,
        input: &'a RetractSignalInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<RetractSignalReceipt>>;

    fn sweep_overdue_response_reviews<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        limit: usize,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<OverdueReviewSweepOut>>;
}

pub trait LedgerStorePort: Send + Sync {
    fn verify_incremental_from_checkpoint<'a>(
        &'a self,
    ) -> BoxFuture<'a, StoreResult<IncrementalLedgerVerification>>;

    fn verify_full_chain<'a>(&'a self) -> BoxFuture<'a, StoreResult<ChainVerification>>;

    fn latest_checkpoint<'a>(&'a self) -> BoxFuture<'a, StoreResult<Option<LedgerCheckpointOut>>>;

    fn list_checkpoints<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<LedgerCheckpointOut>>>;

    fn list_pqc_key_epochs<'a>(&'a self) -> BoxFuture<'a, StoreResult<Vec<PqcKeyEpoch>>>;

    fn register_pqc_key_epoch<'a>(
        &'a self,
        kp: Arc<HybridKeypair>,
        valid_from_seq: i64,
        valid_until_seq: Option<i64>,
        rotated_from_fingerprint: Option<&'a str>,
        reason: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<PqcKeyEpoch>>;

    fn create_signed_checkpoint<'a>(
        &'a self,
        external_anchor_ref: Option<&'a str>,
        keypair: Option<Arc<HybridKeypair>>,
        created_at: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<LedgerCheckpointOut>>;

    fn get_checkpoint_proof<'a>(
        &'a self,
        checkpoint_id: i64,
    ) -> BoxFuture<'a, StoreResult<CheckpointProofBundle>>;

    fn append_event<'a>(
        &'a self,
        event_type: &'a str,
        entity_id: &'a str,
        payload: &'a Value,
        created_at: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>>;

    fn consume_capability<'a>(
        &'a self,
        capability_id_hex: &'a str,
        expires_at: &'a str,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<bool>>;

    #[allow(clippy::too_many_arguments)]
    fn consume_frost_nonce<'a>(
        &'a self,
        nonce_consumption_id_hex: &'a str,
        ceremony_id_hex: Option<&'a str>,
        assembly_id_hex: &'a str,
        ucan_cid_hex: &'a str,
        attempt: u64,
        guardian_id: u16,
    ) -> BoxFuture<'a, StoreResult<bool>>;

    fn record_merkle_anchor<'a>(
        &'a self,
        checkpoint_id: i64,
        anchor_backend: &'a str,
        external_anchor_ref: Option<&'a str>,
        payload_json: &'a str,
    ) -> BoxFuture<'a, StoreResult<MerkleAnchorLogOut>>;

    fn list_merkle_anchors<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<MerkleAnchorLogOut>>>;
}

pub trait CapitalStorePort: Send + Sync {
    fn list_equivocation_certificates<'a>(
        &'a self,
        entity_type: Option<&'a str>,
        entity_id: Option<&'a str>,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<EquivocationCertificateOut>>>;

    fn list_contracts_with_audit_scoped<'a>(
        &'a self,
        contractor_id: Option<&'a str>,
        authority_unit_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        territory_id: Option<&'a str>,
        divergence_only: bool,
    ) -> BoxFuture<'a, StoreResult<Vec<ContractAuditOut>>>;

    fn get_silent_high_value_audit_queue_scoped<'a>(
        &'a self,
        min_value_cents: Option<i64>,
        territory_id: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<ContractAuditOut>>>;

    fn get_loa_execution<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        fiscal_year: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<Vec<LoaExecutionOut>>>;

    fn list_parliamentary_amendments<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        fiscal_year: Option<i64>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<ParliamentaryAmendmentOut>>>;

    fn evaluate_qsa_risk_alerts<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<QsaRiskAlertOut>>>;

    fn record_s3star_field_audit_or_quorum<'a>(
        &'a self,
        input: &'a RecordFieldAuditInput,
    ) -> BoxFuture<'a, StoreResult<FieldAuditQuorumOut>>;

    fn get_territory_fiscal_summary<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryFiscalSummaryOut>>;

    fn upsert_fiscal_flow_edge<'a>(
        &'a self,
        input: &'a FiscalFlowEdgeInput,
    ) -> BoxFuture<'a, StoreResult<FiscalFlowEdgeOut>>;

    fn list_fiscal_flow_edges<'a>(
        &'a self,
        territory_id: &'a str,
        fiscal_year: Option<i64>,
        edge_kind: Option<FiscalEdgeKind>,
    ) -> BoxFuture<'a, StoreResult<Vec<FiscalFlowEdgeOut>>>;

    fn summarize_fiscal_flow_edges<'a>(
        &'a self,
        territory_id: &'a str,
        fiscal_year: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<FiscalFlowSummaryOut>>;
}

pub trait RehabGovernancePort: Send + Sync {
    fn get_osc_rehab_state<'a>(
        &'a self,
        org_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<OscRehabStateOut>>;

    fn vote_osc_quarantine<'a>(
        &'a self,
        org_id: &'a str,
        voter_org_id: &'a str,
        fraud_digest_hex: &'a str,
        action_nullifier: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<OscRehabStateOut>>;

    fn vote_osc_rehab_advance<'a>(
        &'a self,
        org_id: &'a str,
        voter_org_id: &'a str,
        vigil_ticks: u64,
        action_nullifier: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<OscRehabStateOut>>;
}

pub trait NotificationStorePort: Send + Sync {
    fn list_algedonic_notifications<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        polarity: Option<&'a str>,
        category: Option<&'a str>,
        before_id: Option<i64>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<AlgedonicNotificationsFeedOut>>;
}

pub trait VaultStorePort: Send + Sync {
    fn seal_temporal_vault_evidence<'a>(
        &'a self,
        kp: Arc<HybridKeypair>,
        input: &'a SealVaultInput,
    ) -> BoxFuture<'a, StoreResult<VaultSealReceiptOut>>;

    fn verify_temporal_vault_seal<'a>(
        &'a self,
        kp: Arc<HybridKeypair>,
        seal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<VaultVerificationOut>>;
}

pub trait FederationStorePort: Send + Sync {
    fn upsert_federation_peer<'a>(
        &'a self,
        peer: &'a FederationPeerRow,
    ) -> BoxFuture<'a, StoreResult<()>>;

    fn fetch_outbox_since<'a>(
        &'a self,
        since_seq: i64,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<FederationOutboxEvent>>>;

    fn apply_federated_events_batch<'a>(
        &'a self,
        events: &'a [FederationOutboxEvent],
    ) -> BoxFuture<'a, StoreResult<ApplyFederatedBatchOut>>;

    fn emit_outbox_event<'a>(
        &'a self,
        outbox_ctx: &'a OutboxSignerContext,
        event_type: &'a str,
        entity_id: &'a str,
        natural_key: &'a str,
        payload: &'a Value,
        urgent: bool,
    ) -> BoxFuture<'a, StoreResult<FederationOutboxEvent>>;

    #[allow(clippy::too_many_arguments)]
    fn create_frost_checkpoint<'a>(
        &'a self,
        checkpoint_id: &'a str,
        territory_scope: &'a str,
        threshold: u16,
        total_signers: u16,
        assembly_id_hex: &'a str,
        ucan_cid_hex: &'a str,
        attempt: u64,
        external_anchor_ref: Option<&'a str>,
        kp: Arc<HybridKeypair>,
    ) -> BoxFuture<'a, StoreResult<LedgerCheckpointOut>>;
}

pub trait CivicOltpStore:
    TerritoryStorePort
    + SignalStorePort
    + LedgerStorePort
    + CapitalStorePort
    + RehabGovernancePort
    + NotificationStorePort
    + VaultStorePort
    + FederationStorePort
    + Send
    + Sync
{
    fn backend_kind(&self) -> OltpBackendKind;

    fn health_check<'a>(&'a self) -> BoxFuture<'a, StoreResult<OltpHealthOut>>;

    fn export_public_cdc_since<'a>(
        &'a self,
        last_exported_seq: i64,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<PublicCdcBatch>>;
}

/// Isolated LGPD identity vault: never implements `export_public_cdc_since` or exposes PII to the Lakehouse.
pub trait IdentityVaultStore: Send + Sync {
    fn authenticate_token<'a>(
        &'a self,
        raw_token: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<CitizenAccount>>>;

    fn check_territory_eligibility<'a>(
        &'a self,
        account: &'a CitizenAccount,
        target_territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<EligibilityResult>>;

    fn register_citizen_account_only<'a>(
        &'a self,
        input: RegisterCitizenInput,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<CitizenAccount>>;

    fn register_citizen<'a>(
        &'a self,
        input: RegisterCitizenInput,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, String, String)>>;

    fn verify_citizen_credentials<'a>(
        &'a self,
        identifier_raw: &'a str,
        password: &'a str,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<CitizenAccount>>;

    fn create_session_for_account<'a>(
        &'a self,
        account_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<(String, String)>>;

    fn revoke_session<'a>(&'a self, raw_token: &'a str) -> BoxFuture<'a, StoreResult<bool>>;

    fn create_email_2fa_challenge<'a>(
        &'a self,
        account_id: &'a str,
        purpose: &'a str,
        target_email: &'a str,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<EmailOtpChallengeCreated>>;

    fn resend_email_2fa_challenge<'a>(
        &'a self,
        challenge_id: &'a str,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, EmailOtpChallengeCreated)>>;

    fn verify_email_2fa_challenge<'a>(
        &'a self,
        challenge_id: &'a str,
        raw_code: &'a str,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, String)>>;

    fn build_citizen_profile_json<'a>(
        &'a self,
        account: &'a CitizenAccount,
        policy: ProfileUpdatePolicy,
    ) -> BoxFuture<'a, StoreResult<Value>>;

    fn export_citizen_data<'a>(
        &'a self,
        account_id: &'a str,
        policy: ProfileUpdatePolicy,
    ) -> BoxFuture<'a, StoreResult<Value>>;

    fn delete_citizen_account<'a>(
        &'a self,
        account_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Value>>;

    fn purge_expired_identity_records<'a>(&'a self) -> BoxFuture<'a, StoreResult<usize>>;

    fn update_citizen_profile<'a>(
        &'a self,
        account_id: &'a str,
        input: UpdateCitizenProfileInput,
        secret_salt: &'a str,
        policy: ProfileUpdatePolicy,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, ProfileUpdateQuota)>>;

    #[allow(clippy::too_many_arguments)]
    fn issue_territorial_eligibility_pass<'a>(
        &'a self,
        kp: Arc<HybridKeypair>,
        account: &'a CitizenAccount,
        territory_id: &'a str,
        ephemeral_pubkey_hex: &'a str,
        epoch_day: i64,
        action_scope: Option<&'a str>,
        nullifier_pepper: Option<&'a [u8]>,
    ) -> BoxFuture<'a, StoreResult<TerritorialEligibilityPass>>;

    fn create_temporary_stay<'a>(
        &'a self,
        account_id: &'a str,
        territory_id: &'a str,
        stay_reason: &'a str,
        cep: Option<&'a str>,
        duration_days: i64,
    ) -> BoxFuture<'a, StoreResult<TemporaryStayOut>>;

    fn cancel_temporary_stay<'a>(
        &'a self,
        account_id: &'a str,
        stay_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<bool>>;

    fn create_govbr_oauth_state<'a>(
        &'a self,
        return_to: &'a str,
    ) -> BoxFuture<'a, StoreResult<GovBrOAuthState>>;

    fn consume_govbr_oauth_state<'a>(
        &'a self,
        state: &'a str,
    ) -> BoxFuture<'a, StoreResult<(String, String, String)>>;

    fn resolve_or_prepare_govbr_login<'a>(
        &'a self,
        claims: GovBrClaimsInput,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<GovBrLoginOutcome>>;

    fn get_govbr_pending_signup_preview<'a>(
        &'a self,
        pending_token: &'a str,
    ) -> BoxFuture<'a, StoreResult<Value>>;

    fn complete_govbr_registration<'a>(
        &'a self,
        input: CompleteGovBrRegistrationInput,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, String, String)>>;
}
