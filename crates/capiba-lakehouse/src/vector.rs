#![forbid(unsafe_code)]

//! Hybrid Vector + BM25 Lakehouse Layer (JSONL + Arrow/Parquet columnar adapter)
//! enforcing the 4 stochological locks for connected LLM usage:
//! 1. Zero PII (`SanitizedVectorChunk` requires `SanitizedSummary` or guardrail validation);
//! 2. No forced Top-K (`NoGroundedEvidence` feeds `FdeState::Neither`);
//! 3. Similarity belongs to `ScaleKind::Ordinal` (`rank_ordinal`, never enters Leontief);
//! 4. Strict `EmbeddingSpec` versioning preventing silent model mixing.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_core::privacy::{SanitizedSummary, sanitize_signal_text};
use capiba_core::sha256::sha256_hex;
use capiba_stoch::disclosure::CoddStatusTag;
use capiba_store::ports::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::{LakehouseError, LakehouseResult};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddingSpec {
    pub provider_id: String,
    pub model_id: String,
    pub dims: u16,
    pub normalized_l2: bool,
    pub spec_sha256_hex: String,
}

impl EmbeddingSpec {
    #[must_use]
    pub fn new(provider_id: &str, model_id: &str, dims: u16, normalized_l2: bool) -> Self {
        let canonical = format!(
            "capiba:embed-spec:v1|provider={}|model={}|dims={dims}|l2={normalized_l2}",
            provider_id.trim().to_ascii_lowercase(),
            model_id.trim()
        );
        Self {
            provider_id: provider_id.trim().to_owned(),
            model_id: model_id.trim().to_owned(),
            dims,
            normalized_l2,
            spec_sha256_hex: sha256_hex(canonical.as_bytes()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VectorCollection {
    SanitizedSignals,
    PncpContracts,
    ResponsesAndS3Star,
    PublicDocuments,
    LegalLoaCorpus,
}

impl VectorCollection {
    pub const ALL: [Self; 5] = [
        Self::SanitizedSignals,
        Self::PncpContracts,
        Self::ResponsesAndS3Star,
        Self::PublicDocuments,
        Self::LegalLoaCorpus,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SanitizedSignals => "vec_sanitized_signals",
            Self::PncpContracts => "vec_pncp_contracts",
            Self::ResponsesAndS3Star => "vec_responses_and_s3star",
            Self::PublicDocuments => "vec_public_documents",
            Self::LegalLoaCorpus => "vec_legal_loa_corpus",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceProvenanceClass {
    OfficialPrimary,
    CorroboratedField,
    UnverifiedLead,
}

impl EvidenceProvenanceClass {
    pub(crate) const fn trust_rank(self) -> u8 {
        match self {
            Self::UnverifiedLead => 0,
            Self::CorroboratedField => 1,
            Self::OfficialPrimary => 2,
        }
    }
}

/// Vector chunk with private text — impossible to construct without passing through `SanitizedSummary`
/// or the ECA/LGPD privacy guardrail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedVectorChunk {
    pub chunk_id: String,
    pub source_ref_id: String,
    pub source_sha256_hex: String,
    pub territory_id: Option<String>,
    pub uf: Option<String>,
    pub policy_domain_code: Option<String>,
    pub valid_year: Option<i32>,
    pub provenance: EvidenceProvenanceClass,
    text: String,
}

impl SanitizedVectorChunk {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn from_sanitized_summary(
        chunk_id: String,
        source_ref_id: String,
        source_sha256_hex: String,
        territory_id: Option<String>,
        uf: Option<String>,
        policy_domain_code: Option<String>,
        valid_year: Option<i32>,
        summary: &SanitizedSummary,
        provenance: EvidenceProvenanceClass,
    ) -> Self {
        Self {
            chunk_id,
            source_ref_id,
            source_sha256_hex,
            territory_id,
            uf,
            policy_domain_code,
            valid_year,
            provenance,
            text: summary.as_str().to_owned(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_official_public_text(
        chunk_id: String,
        source_ref_id: String,
        source_sha256_hex: String,
        territory_id: Option<String>,
        uf: Option<String>,
        policy_domain_code: Option<String>,
        valid_year: Option<i32>,
        raw_text: &str,
        provenance: EvidenceProvenanceClass,
    ) -> LakehouseResult<Self> {
        let sanitized = sanitize_signal_text(raw_text)?;
        Ok(Self::from_sanitized_summary(
            chunk_id,
            source_ref_id,
            source_sha256_hex,
            territory_id,
            uf,
            policy_domain_code,
            valid_year,
            &sanitized,
            provenance,
        ))
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VectorScopeFilter {
    pub territory_id: Option<String>,
    #[serde(default)]
    pub territory_ids: Vec<String>,
    #[serde(default)]
    pub source_ref_prefix: Option<String>,
    pub uf: Option<String>,
    pub policy_domain_code: Option<String>,
    pub valid_year: Option<i32>,
    pub min_provenance: Option<EvidenceProvenanceClass>,
}

pub(crate) struct PreparedVectorScopeFilter<'a> {
    filter: &'a VectorScopeFilter,
    territory_ids_set: Option<HashSet<&'a str>>,
}

impl VectorScopeFilter {
    pub(crate) fn prepare(&self) -> PreparedVectorScopeFilter<'_> {
        let territory_ids_set = (!self.territory_ids.is_empty())
            .then(|| self.territory_ids.iter().map(String::as_str).collect());
        PreparedVectorScopeFilter {
            filter: self,
            territory_ids_set,
        }
    }
}

impl PreparedVectorScopeFilter<'_> {
    pub(crate) fn matches(&self, chunk: &SanitizedVectorChunk) -> bool {
        if let Some(ref tid) = self.filter.territory_id
            && chunk.territory_id.as_deref() != Some(tid.as_str())
        {
            return false;
        }
        if let Some(ref tids_set) = self.territory_ids_set {
            let Some(chunk_tid) = chunk.territory_id.as_deref() else {
                return false;
            };
            if !tids_set.contains(chunk_tid) {
                return false;
            }
        }
        if let Some(ref prefix) = self.filter.source_ref_prefix
            && !chunk.source_ref_id.starts_with(prefix.as_str())
        {
            return false;
        }
        if let Some(ref uf) = self.filter.uf
            && !chunk.uf.as_deref().is_some_and(|u| u.eq_ignore_ascii_case(uf))
        {
            return false;
        }
        if let Some(ref dom) = self.filter.policy_domain_code
            && chunk.policy_domain_code.as_deref() != Some(dom.as_str())
        {
            return false;
        }
        if let Some(yr) = self.filter.valid_year
            && chunk.valid_year != Some(yr)
        {
            return false;
        }
        if let Some(min_p) = self.filter.min_provenance
            && chunk.provenance.trust_rank() < min_p.trust_rank()
        {
            return false;
        }
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetrievedEvidenceHit {
    pub ref_id: String,
    pub source_sha256_hex: String,
    pub dataset_version: u64,
    /// Stevens `ScaleKind::Ordinal`: retrieval rank (`1..=top_k`), never enters any cardinal average.
    pub rank_ordinal: u16,
    pub provenance: EvidenceProvenanceClass,
    pub territory_id: Option<String>,
    pub excerpt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum HybridRetrievalOutcome {
    Hits {
        dataset_version: u64,
        embedding_spec_sha256: String,
        hits: Vec<RetrievedEvidenceHit>,
    },
    NoGroundedEvidence {
        dataset_version: u64,
        codd_status: u8, // CoddStatusTag::ApplicableUnknown = 1
    },
}

pub trait EmbeddingPort: Send + Sync {
    fn spec(&self) -> &EmbeddingSpec;

    fn embed_batch<'a>(
        &'a self,
        texts: &'a [&'a str],
    ) -> BoxFuture<'a, LakehouseResult<Vec<Vec<f32>>>>;
}

pub trait HybridVectorLakehousePort: Send + Sync {
    fn collection_version(&self, collection: VectorCollection) -> LakehouseResult<u64>;

    fn collection_versions(&self) -> LakehouseResult<BTreeMap<String, u64>>;

    fn upsert_chunks<'a>(
        &'a self,
        collection: VectorCollection,
        spec: &'a EmbeddingSpec,
        chunks: &'a [SanitizedVectorChunk],
        vectors: &'a [Vec<f32>],
    ) -> BoxFuture<'a, LakehouseResult<u64>>;

    fn hybrid_search<'a>(
        &'a self,
        collection: VectorCollection,
        spec: &'a EmbeddingSpec,
        query_text: &'a str,
        query_vector: &'a [f32],
        filter: &'a VectorScopeFilter,
        top_k: u16,
    ) -> BoxFuture<'a, LakehouseResult<HybridRetrievalOutcome>>;

    fn find_semantic_neighbors<'a>(
        &'a self,
        collection: VectorCollection,
        spec: &'a EmbeddingSpec,
        query_vector: &'a [f32],
        territory_id: &'a str,
        top_k: u16,
    ) -> BoxFuture<'a, LakehouseResult<HybridRetrievalOutcome>>;
}

fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

pub(crate) fn tokenize_pt_ascii(text: &str) -> Vec<String> {
    normalize_pt_ascii(text)
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| tok.len() >= 2)
        .map(str::to_owned)
        .collect()
}

pub(crate) fn l2_normalize(vec: &mut [f32]) {
    let norm_sq: f32 = vec.iter().map(|x| x * x).sum();
    if norm_sq > 0.0 {
        let inv = 1.0 / norm_sq.sqrt();
        for x in vec {
            *x *= inv;
        }
    }
}

/// Deterministic offline local embedder (token hashing + PT-ASCII character trigrams).
#[derive(Clone, Debug)]
pub struct DeterministicHashEmbedder {
    spec: EmbeddingSpec,
}

impl Default for DeterministicHashEmbedder {
    fn default() -> Self {
        Self::new(64)
    }
}

impl DeterministicHashEmbedder {
    #[must_use]
    pub fn new(dims: u16) -> Self {
        let clamped_dims = dims.clamp(16, 512);
        Self {
            spec: EmbeddingSpec::new(
                "capiba_local_hash",
                "pt_ascii_trigram_v1",
                clamped_dims,
                true,
            ),
        }
    }

    #[must_use]
    pub fn embed_sync(&self, text: &str) -> Vec<f32> {
        let dims = usize::from(self.spec.dims);
        let mut v = vec![0.0_f32; dims];
        let tokens = tokenize_pt_ascii(text);
        for tok in &tokens {
            let h = fnv1a_32(tok.as_bytes());
            let idx = (h as usize) % dims;
            let sign = if (h & (1 << 31)) == 0 { 1.0_f32 } else { -1.0_f32 };
            v[idx] += 2.0 * sign;
            let bytes = tok.as_bytes();
            if bytes.len() >= 3 {
                for w in bytes.windows(3) {
                    let gh = fnv1a_32(w);
                    let g_idx = (gh as usize) % dims;
                    let g_sign = if (gh & (1 << 31)) == 0 { 1.0_f32 } else { -1.0_f32 };
                    v[g_idx] += 0.5 * g_sign;
                }
            }
        }
        l2_normalize(&mut v);
        v
    }
}

impl EmbeddingPort for DeterministicHashEmbedder {
    fn spec(&self) -> &EmbeddingSpec {
        &self.spec
    }

    fn embed_batch<'a>(
        &'a self,
        texts: &'a [&'a str],
    ) -> BoxFuture<'a, LakehouseResult<Vec<Vec<f32>>>> {
        let out: Vec<Vec<f32>> = texts.iter().map(|t| self.embed_sync(t)).collect();
        Box::pin(async move { Ok(out) })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpEmbeddingDialect {
    Ollama,
    OpenAiCompatible,
    Gemini,
}

/// Optional named preset for lightweight local semantic embeddings (`EVO-B13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalEmbeddingProfile {
    pub dialect: HttpEmbeddingDialect,
    pub provider_id: &'static str,
    pub model_id: &'static str,
    pub default_url: &'static str,
    pub dims: u16,
}

/// Resolves a named local semantic embedding profile (`ollama_nomic`, `ollama_bge_m3`, `lmstudio_local`).
#[must_use]
pub fn resolve_local_embedding_profile(profile_name: &str) -> Option<LocalEmbeddingProfile> {
    match profile_name.trim().to_ascii_lowercase().as_str() {
        "ollama_nomic" | "local_ollama" => Some(LocalEmbeddingProfile {
            dialect: HttpEmbeddingDialect::Ollama,
            provider_id: "ollama",
            model_id: "nomic-embed-text",
            default_url: "http://127.0.0.1:11434",
            dims: 768,
        }),
        "ollama_bge_m3" | "bge_m3_local" => Some(LocalEmbeddingProfile {
            dialect: HttpEmbeddingDialect::Ollama,
            provider_id: "ollama",
            model_id: "bge-m3",
            default_url: "http://127.0.0.1:11434",
            dims: 1024,
        }),
        "lmstudio_local" => Some(LocalEmbeddingProfile {
            dialect: HttpEmbeddingDialect::OpenAiCompatible,
            provider_id: "lmstudio",
            model_id: "text-embedding-nomic-embed-text-v1.5",
            default_url: "http://127.0.0.1:1234/v1",
            dims: 768,
        }),
        _ => None,
    }
}

/// Diagnostics indicating whether a persisted vector collection requires explicit reindexing
/// because the active `EmbeddingSpec` diverges from its sealed `manifest.json` (`EVO-B13`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorReindexStatus {
    pub collection: String,
    pub reindex_required: bool,
    pub stored_spec_sha256: Option<String>,
    pub stored_model_id: Option<String>,
    pub active_spec_sha256: String,
    pub active_model_id: String,
    pub stored_records: usize,
}

/// HTTP adapter for real embeddings (local sovereign Ollama, OpenAI/LM Studio, or Gemini).
#[derive(Clone, Debug)]
pub struct HttpEmbeddingAdapter {
    dialect: HttpEmbeddingDialect,
    endpoint_url: String,
    api_key: Option<String>,
    spec: EmbeddingSpec,
    client: reqwest::Client,
}

impl HttpEmbeddingAdapter {
    pub fn new(
        dialect: HttpEmbeddingDialect,
        provider_id: &str,
        model_id: &str,
        endpoint_url: String,
        api_key: Option<String>,
        dims: u16,
    ) -> LakehouseResult<Self> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| LakehouseError::Http(e.to_string()))?;
        Ok(Self {
            dialect,
            endpoint_url: endpoint_url.trim_end_matches('/').to_owned(),
            api_key,
            spec: EmbeddingSpec::new(provider_id, model_id, dims, true),
            client,
        })
    }
}

const MAX_EMBED_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

async fn read_json_capped(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> LakehouseResult<serde_json::Value> {
    if let Some(len) = resp.content_length()
        && usize::try_from(len).is_ok_and(|n| n > max_bytes)
    {
        return Err(LakehouseError::Http(format!(
            "embedding response exceeded {max_bytes} byte limit"
        )));
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| LakehouseError::Http(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(LakehouseError::Http(format!(
                "embedding response exceeded {max_bytes} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|e| LakehouseError::Http(e.to_string()))
}

impl EmbeddingPort for HttpEmbeddingAdapter {
    fn spec(&self) -> &EmbeddingSpec {
        &self.spec
    }

    fn embed_batch<'a>(
        &'a self,
        texts: &'a [&'a str],
    ) -> BoxFuture<'a, LakehouseResult<Vec<Vec<f32>>>> {
        let adapter = self.clone();
        let owned_texts: Vec<String> = texts.iter().map(|s| (*s).to_owned()).collect();
        Box::pin(async move {
            if owned_texts.is_empty() {
                return Ok(Vec::new());
            }
            let mut vectors = Vec::with_capacity(owned_texts.len());
            match adapter.dialect {
                HttpEmbeddingDialect::Ollama => {
                    let url = format!("{}/api/embed", adapter.endpoint_url);
                    let resp = adapter
                        .client
                        .post(&url)
                        .json(&json!({
                            "model": adapter.spec.model_id,
                            "input": owned_texts,
                        }))
                        .send()
                        .await
                        .map_err(|e| LakehouseError::Http(e.to_string()))?;
                    if !resp.status().is_success() {
                        return Err(LakehouseError::Http(format!(
                            "Ollama embed HTTP {}",
                            resp.status()
                        )));
                    }
                    let body: serde_json::Value =
                        read_json_capped(resp, MAX_EMBED_RESPONSE_BYTES).await?;
                    let arr = body["embeddings"]
                        .as_array()
                        .ok_or_else(|| LakehouseError::Http(String::from("embeddings ausente")))?;
                    for item in arr {
                        let mut v: Vec<f32> = item
                            .as_array()
                            .unwrap_or(&Vec::new())
                            .iter()
                            .filter_map(|x| x.as_f64().map(|f| f as f32))
                            .collect();
                        if adapter.spec.normalized_l2 {
                            l2_normalize(&mut v);
                        }
                        vectors.push(v);
                    }
                }
                HttpEmbeddingDialect::OpenAiCompatible => {
                    let url = format!("{}/embeddings", adapter.endpoint_url);
                    let mut req = adapter.client.post(&url).json(&json!({
                        "model": adapter.spec.model_id,
                        "input": owned_texts,
                    }));
                    if let Some(ref k) = adapter.api_key {
                        req = req.bearer_auth(k);
                    }
                    let resp = req
                        .send()
                        .await
                        .map_err(|e| LakehouseError::Http(e.to_string()))?;
                    if !resp.status().is_success() {
                        return Err(LakehouseError::Http(format!(
                            "OpenAI embed HTTP {}",
                            resp.status()
                        )));
                    }
                    let body: serde_json::Value =
                        read_json_capped(resp, MAX_EMBED_RESPONSE_BYTES).await?;
                    let data = body["data"]
                        .as_array()
                        .ok_or_else(|| LakehouseError::Http(String::from("data ausente")))?;
                    for item in data {
                        let mut v: Vec<f32> = item["embedding"]
                            .as_array()
                            .unwrap_or(&Vec::new())
                            .iter()
                            .filter_map(|x| x.as_f64().map(|f| f as f32))
                            .collect();
                        if adapter.spec.normalized_l2 {
                            l2_normalize(&mut v);
                        }
                        vectors.push(v);
                    }
                }
                HttpEmbeddingDialect::Gemini => {
                    if owned_texts.len() == 1 {
                        let url = format!(
                            "{}/models/{}:embedContent",
                            adapter.endpoint_url, adapter.spec.model_id
                        );
                        let mut req = adapter.client.post(&url).json(&json!({
                            "content": { "parts": [{ "text": owned_texts[0] }] }
                        }));
                        if let Some(ref k) = adapter.api_key {
                            req = req.header("x-goog-api-key", k);
                        }
                        let resp = req
                            .send()
                            .await
                            .map_err(|e| LakehouseError::Http(e.to_string()))?;
                        if !resp.status().is_success() {
                            return Err(LakehouseError::Http(format!(
                                "Gemini embed HTTP {}",
                                resp.status()
                            )));
                        }
                        let body: serde_json::Value = resp
                            .json()
                            .await
                            .map_err(|e| LakehouseError::Http(e.to_string()))?;
                        let mut v: Vec<f32> = body["embedding"]["values"]
                            .as_array()
                            .unwrap_or(&Vec::new())
                            .iter()
                            .filter_map(|x| x.as_f64().map(|f| f as f32))
                            .collect();
                        if adapter.spec.normalized_l2 {
                            l2_normalize(&mut v);
                        }
                        vectors.push(v);
                    } else {
                        let model_name = if adapter.spec.model_id.starts_with("models/") {
                            adapter.spec.model_id.clone()
                        } else {
                            format!("models/{}", adapter.spec.model_id)
                        };
                        let url = format!(
                            "{}/models/{}:batchEmbedContents",
                            adapter.endpoint_url, adapter.spec.model_id
                        );
                        for chunk in owned_texts.chunks(100) {
                            let requests: Vec<serde_json::Value> = chunk
                                .iter()
                                .map(|text| {
                                    json!({
                                        "model": model_name,
                                        "content": { "parts": [{ "text": text }] }
                                    })
                                })
                                .collect();
                            let mut req = adapter
                                .client
                                .post(&url)
                                .json(&json!({ "requests": requests }));
                            if let Some(ref k) = adapter.api_key {
                                req = req.header("x-goog-api-key", k);
                            }
                            let resp = req
                                .send()
                                .await
                                .map_err(|e| LakehouseError::Http(e.to_string()))?;
                            if !resp.status().is_success() {
                                return Err(LakehouseError::Http(format!(
                                    "Gemini batchEmbedContents HTTP {}",
                                    resp.status()
                                )));
                            }
                            let body: serde_json::Value = resp
                                .json()
                                .await
                                .map_err(|e| LakehouseError::Http(e.to_string()))?;
                            let embs = body["embeddings"].as_array().ok_or_else(|| {
                                LakehouseError::Http(String::from(
                                    "Gemini batchEmbedContents: campo 'embeddings' ausente",
                                ))
                            })?;
                            for item in embs {
                                let mut v: Vec<f32> = item["values"]
                                    .as_array()
                                    .unwrap_or(&Vec::new())
                                    .iter()
                                    .filter_map(|x| x.as_f64().map(|f| f as f32))
                                    .collect();
                                if adapter.spec.normalized_l2 {
                                    l2_normalize(&mut v);
                                }
                                vectors.push(v);
                            }
                        }
                    }
                }
            }
            Ok(vectors)
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredVectorRecord {
    chunk: SanitizedVectorChunk,
    vector: Vec<f32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CollectionManifest {
    collection: String,
    dataset_version: u64,
    embedding_spec: EmbeddingSpec,
    records_count: usize,
}

#[derive(Clone, Debug)]
struct CachedLocalCollection {
    dataset_version: u64,
    records: Vec<StoredVectorRecord>,
    bm25_index: InvertedBm25Index,
}

const RESPONSES_AND_S3STAR_ALLOWED_PREFIXES: &[&str] = &[
    "s3:",
    "s3star:",
    "equiv:",
    "omission:",
    "resolution_confirmed:",
    "contest_delta_zero:",
];

fn validate_responses_and_s3star_chunk(chunk: &SanitizedVectorChunk) -> LakehouseResult<()> {
    let ref_low = chunk.source_ref_id.trim().to_ascii_lowercase();
    let allowed_prefix = RESPONSES_AND_S3STAR_ALLOWED_PREFIXES
        .iter()
        .any(|prefix| ref_low.starts_with(prefix));
    let verified_provenance = chunk.provenance != EvidenceProvenanceClass::UnverifiedLead;
    if !allowed_prefix || !verified_provenance {
        return Err(LakehouseError::BadRequest(format!(
            "Guarda anti-circularidade (allowlist estrita) em ResponsesAndS3Star rejeitou '{}': requer prefixo auditado (s3:/s3star:/equiv:/omission:/resolution_confirmed:/contest_delta_zero:) e proveniência verificada.",
            chunk.source_ref_id
        )));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct LocalHybridVectorStore {
    root_dir: PathBuf,
    min_cosine_threshold: f32,
    write_lock: Arc<Mutex<()>>,
    cache: Arc<RwLock<HashMap<VectorCollection, Arc<CachedLocalCollection>>>>,
}

impl LocalHybridVectorStore {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            min_cosine_threshold: 0.30,
            write_lock: Arc::new(Mutex::new(())),
            cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn collection_dir(&self, collection: VectorCollection) -> PathBuf {
        self.root_dir.join("vector").join(collection.as_str())
    }

    fn load_manifest(&self, collection: VectorCollection) -> LakehouseResult<Option<CollectionManifest>> {
        let p = self.collection_dir(collection).join("manifest.json");
        if !p.exists() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_str(&std::fs::read_to_string(p)?)?))
    }

    fn load_records(&self, collection: VectorCollection) -> LakehouseResult<Vec<StoredVectorRecord>> {
        let p = self.collection_dir(collection).join("chunks.jsonl");
        if !p.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(p)?;
        let mut out = Vec::new();
        for line in raw.lines() {
            let t = line.trim();
            if !t.is_empty() {
                out.push(serde_json::from_str(t)?);
            }
        }
        Ok(out)
    }

    fn load_or_build_cached(
        &self,
        collection: VectorCollection,
        dataset_version: u64,
    ) -> LakehouseResult<Arc<CachedLocalCollection>> {
        {
            let guard = self
                .cache
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = guard.get(&collection)
                && entry.dataset_version == dataset_version
            {
                return Ok(Arc::clone(entry));
            }
        }

        let records = self.load_records(collection)?;
        let bm25_index = InvertedBm25Index::build(records.iter().map(|r| &r.chunk));
        let built = Arc::new(CachedLocalCollection {
            dataset_version,
            records,
            bm25_index,
        });

        let mut guard = self
            .cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(collection, Arc::clone(&built));
        Ok(built)
    }

    pub fn upsert_chunks_sync(
        &self,
        collection: VectorCollection,
        spec: &EmbeddingSpec,
        chunks: &[SanitizedVectorChunk],
        vectors: &[Vec<f32>],
    ) -> LakehouseResult<u64> {
        if chunks.len() != vectors.len() {
            return Err(LakehouseError::BadRequest(String::from(
                "chunks.len() deve coincidir com vectors.len().",
            )));
        }
        for v in vectors {
            if v.len() != usize::from(spec.dims) {
                return Err(LakehouseError::EmbeddingSpecMismatch(format!(
                    "Dimensão incorreta: esperado {}, recebido {}",
                    spec.dims,
                    v.len()
                )));
            }
        }

        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let existing_manifest = self.load_manifest(collection)?;
        if let Some(ref m) = existing_manifest
            && m.embedding_spec.spec_sha256_hex != spec.spec_sha256_hex
        {
            return Err(LakehouseError::EmbeddingSpecMismatch(format!(
                "Coleção '{}' selada com {}, recebido {}",
                collection.as_str(),
                m.embedding_spec.spec_sha256_hex,
                spec.spec_sha256_hex
            )));
        }

        let mut records = self.load_records(collection)?;
        let mut by_id: BTreeMap<String, StoredVectorRecord> = records
            .drain(..)
            .map(|r| (r.chunk.chunk_id.clone(), r))
            .collect();
        for (chunk, vec) in chunks.iter().zip(vectors.iter()) {
            if collection == VectorCollection::ResponsesAndS3Star {
                validate_responses_and_s3star_chunk(chunk)?;
            }
            let mut v_norm = vec.clone();
            if spec.normalized_l2 {
                l2_normalize(&mut v_norm);
            }
            by_id.insert(
                chunk.chunk_id.clone(),
                StoredVectorRecord {
                    chunk: chunk.clone(),
                    vector: v_norm,
                },
            );
        }

        let next_ver = existing_manifest.map_or(1, |m| m.dataset_version + 1);
        let dir = self.collection_dir(collection);
        std::fs::create_dir_all(&dir)?;

        let final_records: Vec<StoredVectorRecord> = by_id.into_values().collect();
        let mut jsonl = String::new();
        for r in &final_records {
            jsonl.push_str(&serde_json::to_string(r)?);
            jsonl.push('\n');
        }
        std::fs::write(dir.join("chunks.jsonl"), jsonl)?;

        let manifest = CollectionManifest {
            collection: String::from(collection.as_str()),
            dataset_version: next_ver,
            embedding_spec: spec.clone(),
            records_count: final_records.len(),
        };
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_string_pretty(&manifest)?,
        )?;

        let bm25_index = InvertedBm25Index::build(final_records.iter().map(|r| &r.chunk));
        let cached = Arc::new(CachedLocalCollection {
            dataset_version: next_ver,
            records: final_records,
            bm25_index,
        });
        let mut cache_guard = self
            .cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache_guard.insert(collection, cached);
        Ok(next_ver)
    }

    pub fn detect_reindex_needed(
        &self,
        collection: VectorCollection,
        active_spec: &EmbeddingSpec,
    ) -> LakehouseResult<VectorReindexStatus> {
        let existing = self.load_manifest(collection)?;
        Ok(match existing {
            None => VectorReindexStatus {
                collection: String::from(collection.as_str()),
                reindex_required: false,
                stored_spec_sha256: None,
                stored_model_id: None,
                active_spec_sha256: active_spec.spec_sha256_hex.clone(),
                active_model_id: active_spec.model_id.clone(),
                stored_records: 0,
            },
            Some(m) => VectorReindexStatus {
                collection: String::from(collection.as_str()),
                reindex_required: m.embedding_spec.spec_sha256_hex != active_spec.spec_sha256_hex,
                stored_spec_sha256: Some(m.embedding_spec.spec_sha256_hex),
                stored_model_id: Some(m.embedding_spec.model_id),
                active_spec_sha256: active_spec.spec_sha256_hex.clone(),
                active_model_id: active_spec.model_id.clone(),
                stored_records: m.records_count,
            },
        })
    }

    pub fn reindex_collection_sync(
        &self,
        collection: VectorCollection,
        new_spec: &EmbeddingSpec,
        chunks: &[SanitizedVectorChunk],
        vectors: &[Vec<f32>],
    ) -> LakehouseResult<u64> {
        if chunks.len() != vectors.len() {
            return Err(LakehouseError::BadRequest(String::from(
                "chunks.len() deve coincidir com vectors.len().",
            )));
        }
        for v in vectors {
            if v.len() != usize::from(new_spec.dims) {
                return Err(LakehouseError::EmbeddingSpecMismatch(format!(
                    "Dimensão incorreta na reindexação: esperado {}, recebido {}",
                    new_spec.dims,
                    v.len()
                )));
            }
        }

        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let existing_manifest = self.load_manifest(collection)?;
        let next_ver = existing_manifest.map_or(1, |m| m.dataset_version + 1);
        let dir = self.collection_dir(collection);
        std::fs::create_dir_all(&dir)?;

        let mut by_id: BTreeMap<String, StoredVectorRecord> = BTreeMap::new();
        for (chunk, vec) in chunks.iter().zip(vectors.iter()) {
            if collection == VectorCollection::ResponsesAndS3Star {
                validate_responses_and_s3star_chunk(chunk)?;
            }
            let mut v_norm = vec.clone();
            if new_spec.normalized_l2 {
                l2_normalize(&mut v_norm);
            }
            by_id.insert(
                chunk.chunk_id.clone(),
                StoredVectorRecord {
                    chunk: chunk.clone(),
                    vector: v_norm,
                },
            );
        }

        let final_records: Vec<StoredVectorRecord> = by_id.into_values().collect();
        let mut jsonl = String::new();
        for r in &final_records {
            jsonl.push_str(&serde_json::to_string(r)?);
            jsonl.push('\n');
        }
        std::fs::write(dir.join("chunks.jsonl"), jsonl)?;

        let manifest = CollectionManifest {
            collection: String::from(collection.as_str()),
            dataset_version: next_ver,
            embedding_spec: new_spec.clone(),
            records_count: final_records.len(),
        };
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_string_pretty(&manifest)?,
        )?;

        let bm25_index = InvertedBm25Index::build(final_records.iter().map(|r| &r.chunk));
        let cached = Arc::new(CachedLocalCollection {
            dataset_version: next_ver,
            records: final_records,
            bm25_index,
        });
        let mut cache_guard = self
            .cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache_guard.insert(collection, cached);
        Ok(next_ver)
    }

    pub fn hybrid_search_sync(
        &self,
        collection: VectorCollection,
        spec: &EmbeddingSpec,
        query_text: &str,
        query_vector: &[f32],
        filter: &VectorScopeFilter,
        top_k: u16,
    ) -> LakehouseResult<HybridRetrievalOutcome> {
        let Some(manifest) = self.load_manifest(collection)? else {
            return Ok(HybridRetrievalOutcome::NoGroundedEvidence {
                dataset_version: 0,
                codd_status: CoddStatusTag::ApplicableUnknown as u8,
            });
        };
        if manifest.embedding_spec.spec_sha256_hex != spec.spec_sha256_hex {
            return Err(LakehouseError::EmbeddingSpecMismatch(format!(
                "Query EmbeddingSpec ({}) diverge da coleção '{}' ({})",
                spec.spec_sha256_hex,
                collection.as_str(),
                manifest.embedding_spec.spec_sha256_hex
            )));
        }
        if query_vector.len() != usize::from(spec.dims) {
            return Err(LakehouseError::EmbeddingSpecMismatch(format!(
                "Dimensão do vetor de consulta ({}) difere de {}",
                query_vector.len(),
                spec.dims
            )));
        }

        let mut qv = query_vector.to_vec();
        if spec.normalized_l2 {
            l2_normalize(&mut qv);
        }

        let cached = self.load_or_build_cached(collection, manifest.dataset_version)?;
        let prepared_filter = filter.prepare();
        let mut filtered_indices: Vec<usize> = Vec::new();
        let mut filtered_items: Vec<HybridSearchItem<'_>> = Vec::new();
        for (idx, rec) in cached.records.iter().enumerate() {
            if prepared_filter.matches(&rec.chunk) {
                filtered_indices.push(idx);
                filtered_items.push(HybridSearchItem {
                    chunk: &rec.chunk,
                    vector: &rec.vector,
                });
            }
        }

        if filtered_indices.is_empty() {
            return Ok(HybridRetrievalOutcome::NoGroundedEvidence {
                dataset_version: manifest.dataset_version,
                codd_status: CoddStatusTag::ApplicableUnknown as u8,
            });
        }

        Ok(score_hybrid_hits_indexed(
            &filtered_items,
            &filtered_indices,
            &cached.bm25_index,
            query_text,
            &qv,
            self.min_cosine_threshold,
            manifest.dataset_version,
            &manifest.embedding_spec.spec_sha256_hex,
            top_k,
        ))
    }
}

pub(crate) struct HybridSearchItem<'a> {
    pub chunk: &'a SanitizedVectorChunk,
    pub vector: &'a [f32],
}

fn is_generic_civic_token(tok: &str) -> bool {
    matches!(
        tok,
        // PT grammatical / connective stoplist
        "dos"
            | "das"
            | "nos"
            | "nas"
            | "pel"
            | "por"
            | "com"
            | "sem"
            | "sob"
            | "que"
            | "uma"
            | "uns"
            | "aos"
            | "seu"
            | "sua"
            | "sao"
            | "nao"
            | "sim"
            | "mas"
            | "nem"
            | "ate"
            | "pro"
            | "pra"
            | "foi"
            | "era"
            | "tem"
            | "ter"
            | "ser"
            | "num"
            | "dum"
            | "del"
            | "pelo"
            | "pela"
            | "para"
            | "como"
            | "mais"
            | "muito"
            | "sobre"
            | "entre"
            | "isso"
            | "isto"
            | "esse"
            | "essa"
            | "este"
            | "esta"
            | "aqui"
            | "onde"
            | "qual"
            | "quando"
            // Civic administrative boilerplate
            | "municipio"
            | "municipios"
            | "municipal"
            | "municipais"
            | "prefeitura"
            | "contrato"
            | "contratos"
            | "processo"
            | "secretaria"
            | "governo"
            | "publico"
            | "publica"
            | "publicos"
            | "publicas"
            | "estado"
            | "cidade"
            | "estadual"
            | "federal"
            | "lei"
            | "artigo"
            | "decreto"
            | "portaria"
            | "edital"
            | "relatorio"
            | "dados"
            | "valor"
            | "ano"
            | "total"
    ) || tok.len() < 3
}

/// Pre-built inverted BM25 index over all sanitized chunks of a collection version.
#[derive(Clone, Debug)]
pub(crate) struct InvertedBm25Index {
    corpus_count: usize,
    doc_lengths: Vec<u32>,
    postings: HashMap<String, Vec<(usize, u32)>>,
}

impl InvertedBm25Index {
    pub(crate) fn build<'a>(chunks: impl IntoIterator<Item = &'a SanitizedVectorChunk>) -> Self {
        let mut doc_lengths = Vec::new();
        let mut postings: HashMap<String, Vec<(usize, u32)>> = HashMap::new();
        let mut tf_map: HashMap<String, u32> = HashMap::new();

        for (doc_idx, chunk) in chunks.into_iter().enumerate() {
            let tokens = tokenize_pt_ascii(chunk.text());
            doc_lengths.push(u32::try_from(tokens.len()).unwrap_or(u32::MAX));
            tf_map.clear();
            for tok in tokens {
                *tf_map.entry(tok).or_insert(0) += 1;
            }
            for (tok, tf) in tf_map.drain() {
                postings.entry(tok).or_default().push((doc_idx, tf));
            }
        }

        Self {
            corpus_count: doc_lengths.len(),
            doc_lengths,
            postings,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn score_hybrid_hits_indexed(
    filtered_items: &[HybridSearchItem<'_>],
    filtered_indices: &[usize],
    bm25_index: &InvertedBm25Index,
    query_text: &str,
    query_vector: &[f32],
    min_cosine_threshold: f32,
    dataset_version: u64,
    spec_sha256_hex: &str,
    top_k: u16,
) -> HybridRetrievalOutcome {
    if filtered_indices.is_empty() {
        return HybridRetrievalOutcome::NoGroundedEvidence {
            dataset_version,
            codd_status: CoddStatusTag::ApplicableUnknown as u8,
        };
    }

    let raw_query_tokens = tokenize_pt_ascii(query_text);
    let mut query_tokens: Vec<String> = Vec::with_capacity(raw_query_tokens.len());
    let mut seen_q: HashSet<String> = HashSet::new();
    for t in raw_query_tokens {
        if seen_q.insert(t.clone()) {
            query_tokens.push(t);
        }
    }

    let corpus_count = (bm25_index.corpus_count as f32).max(1.0);
    let doc_count = filtered_indices.len() as f32;
    let total_dl: usize = filtered_indices
        .iter()
        .map(|&idx| usize::try_from(bm25_index.doc_lengths[idx]).unwrap_or(usize::MAX))
        .sum();
    let avg_dl = (total_dl as f32 / doc_count).max(1.0);

    let mut filtered_pos: HashMap<usize, usize> = HashMap::with_capacity(filtered_indices.len());
    let mut vec_scores: Vec<(usize, f32)> = Vec::new();
    for (local_i, &global_idx) in filtered_indices.iter().enumerate() {
        filtered_pos.insert(global_idx, local_i);
        let cos: f32 = filtered_items[local_i]
            .vector
            .iter()
            .zip(query_vector.iter())
            .map(|(a, b)| a * b)
            .sum();
        if cos >= min_cosine_threshold {
            vec_scores.push((local_i, cos));
        }
    }

    let mut bm25_totals: Vec<f32> = vec![0.0_f32; filtered_indices.len()];
    let mut specific_match: Vec<bool> = vec![false; filtered_indices.len()];
    let k1 = 1.5_f32;
    let b = 0.75_f32;

    for qt in &query_tokens {
        let Some(posting) = bm25_index.postings.get(qt.as_str()) else {
            continue;
        };
        let df_q = posting.len() as f32;
        let idf = ((corpus_count - df_q + 0.5) / (df_q + 0.5) + 1.0).ln();
        let specific = !is_generic_civic_token(qt);

        for &(doc_idx, tf_u32) in posting {
            let Some(&local_i) = filtered_pos.get(&doc_idx) else {
                continue;
            };
            if specific {
                specific_match[local_i] = true;
            }
            let tf = tf_u32 as f32;
            let dl = bm25_index.doc_lengths[doc_idx] as f32;
            bm25_totals[local_i] +=
                idf * (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * (dl / avg_dl)));
        }
    }

    let mut bm25_scores: Vec<(usize, f32)> = bm25_totals
        .into_iter()
        .enumerate()
        .filter(|&(_, s)| s > 0.0)
        .collect();
    vec_scores.sort_by(|a, b| b.1.total_cmp(&a.1));
    bm25_scores.sort_by(|a, b| b.1.total_cmp(&a.1));

    let mut rrf_scores: HashMap<usize, f32> =
        HashMap::with_capacity(vec_scores.len() + bm25_scores.len());
    for (rank, &(idx, _)) in vec_scores.iter().enumerate() {
        *rrf_scores.entry(idx).or_insert(0.0) += 1.0 / (60.0 + (rank as f32 + 1.0));
    }
    for (rank, &(idx, _)) in bm25_scores.iter().enumerate() {
        if specific_match[idx] {
            *rrf_scores.entry(idx).or_insert(0.0) += 1.0 / (60.0 + (rank as f32 + 1.0));
        }
    }

    let mut ranked: Vec<(usize, f32)> = rrf_scores
        .into_iter()
        .filter(|&(_, score)| score > 0.0)
        .collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    // Deduplicate by source document `(source_ref_id, source_sha256_hex)` BEFORE `truncate(top_k)`,
    // keeping only the highest RRF-scoring chunk (`DEC-119`, `L25`).
    let mut seen_docs: HashSet<(&str, &str)> = HashSet::new();
    let mut deduped: Vec<(usize, f32)> = Vec::with_capacity(ranked.len());
    for (local_idx, score) in ranked {
        let c = filtered_items[local_idx].chunk;
        if seen_docs.insert((c.source_ref_id.as_str(), c.source_sha256_hex.as_str())) {
            deduped.push((local_idx, score));
        }
    }
    deduped.truncate(usize::from(top_k.max(1)));

    if deduped.is_empty() {
        return HybridRetrievalOutcome::NoGroundedEvidence {
            dataset_version,
            codd_status: CoddStatusTag::ApplicableUnknown as u8,
        };
    }

    let hits: Vec<RetrievedEvidenceHit> = deduped
        .into_iter()
        .enumerate()
        .map(|(i, (local_idx, _))| {
            let c = filtered_items[local_idx].chunk;
            let excerpt: String = c.text().chars().take(280).collect();
            RetrievedEvidenceHit {
                ref_id: c.source_ref_id.clone(),
                source_sha256_hex: c.source_sha256_hex.clone(),
                dataset_version,
                rank_ordinal: u16::try_from(i + 1).unwrap_or(u16::MAX),
                provenance: c.provenance,
                territory_id: c.territory_id.clone(),
                excerpt,
            }
        })
        .collect();

    HybridRetrievalOutcome::Hits {
        dataset_version,
        embedding_spec_sha256: String::from(spec_sha256_hex),
        hits,
    }
}

impl HybridVectorLakehousePort for LocalHybridVectorStore {
    fn collection_version(&self, collection: VectorCollection) -> LakehouseResult<u64> {
        Ok(self
            .load_manifest(collection)?
            .map_or(0, |m| m.dataset_version))
    }

    fn collection_versions(&self) -> LakehouseResult<BTreeMap<String, u64>> {
        let mut out = BTreeMap::new();
        for col in VectorCollection::ALL {
            let ver = self.collection_version(col)?;
            if ver > 0 {
                out.insert(String::from(col.as_str()), ver);
            }
        }
        Ok(out)
    }

    fn upsert_chunks<'a>(
        &'a self,
        collection: VectorCollection,
        spec: &'a EmbeddingSpec,
        chunks: &'a [SanitizedVectorChunk],
        vectors: &'a [Vec<f32>],
    ) -> BoxFuture<'a, LakehouseResult<u64>> {
        let store = self.clone();
        let spec_c = spec.clone();
        let chunks_c = chunks.to_vec();
        let vecs_c = vectors.to_vec();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                store.upsert_chunks_sync(collection, &spec_c, &chunks_c, &vecs_c)
            })
            .await
            .map_err(|e| LakehouseError::BadRequest(format!("Vector upsert error: {e}")))?
        })
    }

    fn hybrid_search<'a>(
        &'a self,
        collection: VectorCollection,
        spec: &'a EmbeddingSpec,
        query_text: &'a str,
        query_vector: &'a [f32],
        filter: &'a VectorScopeFilter,
        top_k: u16,
    ) -> BoxFuture<'a, LakehouseResult<HybridRetrievalOutcome>> {
        let store = self.clone();
        let spec_c = spec.clone();
        let q_text = query_text.to_owned();
        let q_vec = query_vector.to_vec();
        let f_c = filter.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                store.hybrid_search_sync(collection, &spec_c, &q_text, &q_vec, &f_c, top_k)
            })
            .await
            .map_err(|e| LakehouseError::BadRequest(format!("Vector search error: {e}")))?
        })
    }

    fn find_semantic_neighbors<'a>(
        &'a self,
        collection: VectorCollection,
        spec: &'a EmbeddingSpec,
        query_vector: &'a [f32],
        territory_id: &'a str,
        top_k: u16,
    ) -> BoxFuture<'a, LakehouseResult<HybridRetrievalOutcome>> {
        let store = self.clone();
        let spec_c = spec.clone();
        let q_vec = query_vector.to_vec();
        let filter = VectorScopeFilter {
            territory_id: Some(territory_id.to_owned()),
            ..VectorScopeFilter::default()
        };
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                store.hybrid_search_sync(collection, &spec_c, "", &q_vec, &filter, top_k)
            })
            .await
            .map_err(|e| LakehouseError::BadRequest(format!("Vector neighbors error: {e}")))?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hybrid_vector_enforces_privacy_spec_lock_and_no_forced_top_k() {
        let dir = std::env::temp_dir().join(format!("capiba_vec_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // 1. ECA/LGPD lock rejects PII before constructing SanitizedVectorChunk
        let pii_err = SanitizedVectorChunk::from_official_public_text(
            String::from("c1"),
            String::from("SIG:1"),
            String::from("aaaa"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("saude")),
            Some(2026),
            "Meu CPF 529.982.247-25 precisa de remédio",
            EvidenceProvenanceClass::CorroboratedField,
        )
        .unwrap_err();
        assert!(matches!(pii_err, LakehouseError::Privacy(_)));

        let embedder = DeterministicHashEmbedder::default();
        let store = LocalHybridVectorStore::new(dir.clone());
        let chunk = SanitizedVectorChunk::from_official_public_text(
            String::from("c-pncp-1"),
            String::from("CTR:CT-001"),
            sha256_hex(b"merenda-escolar"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("educacao")),
            Some(2026),
            "Contrato de fornecimento de merenda escolar para creches municipais.",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap();

        let vecs = embedder.embed_batch(&[chunk.text()]).await.unwrap();
        let ver = store
            .upsert_chunks(VectorCollection::PncpContracts, embedder.spec(), &[chunk], &vecs)
            .await
            .unwrap();
        assert_eq!(ver, 1);

        // 2. Grounded search returns an ordinal Hit
        let qv = embedder
            .embed_batch(&["falta merenda escolar na creche"])
            .await
            .unwrap();
        let hit_out = store
            .hybrid_search(
                VectorCollection::PncpContracts,
                embedder.spec(),
                "merenda escolar creche",
                &qv[0],
                &VectorScopeFilter {
                    territory_id: Some(String::from("br-pe-recife")),
                    ..VectorScopeFilter::default()
                },
                3,
            )
            .await
            .unwrap();
        match hit_out {
            HybridRetrievalOutcome::Hits { hits, .. } => {
                assert_eq!(hits.len(), 1);
                assert_eq!(hits[0].rank_ordinal, 1);
                assert_eq!(hits[0].ref_id, "CTR:CT-001");
            }
            other => panic!("esperado Hits, obtido {other:?}"),
        }

        // 3. Out-of-scope / irrelevant search returns NoGroundedEvidence (zero forced Top-K!)
        let qv_unrelated = embedder
            .embed_batch(&["zzzzqwkjhf exploracao espacial lunar"])
            .await
            .unwrap();
        let miss_out = store
            .hybrid_search(
                VectorCollection::PncpContracts,
                embedder.spec(),
                "zzzzqwkjhf exploracao espacial lunar",
                &qv_unrelated[0],
                &VectorScopeFilter::default(),
                3,
            )
            .await
            .unwrap();
        assert!(matches!(
            miss_out,
            HybridRetrievalOutcome::NoGroundedEvidence { codd_status: 1, .. }
        ));

        // 4. Silent EmbeddingSpec swap is blocked
        let wrong_spec = EmbeddingSpec::new("openai", "text-embedding-3-small", 64, true);
        let spec_err = store
            .hybrid_search(
                VectorCollection::PncpContracts,
                &wrong_spec,
                "merenda",
                &qv[0],
                &VectorScopeFilter::default(),
                3,
            )
            .await
            .unwrap_err();
        assert!(matches!(spec_err, LakehouseError::EmbeddingSpecMismatch(_)));

        // 5. Small subset (<3 docs): generic civic term ("contrato prefeitura") does not bypass cosine cutoff
        let qv_generic = embedder
            .embed_batch(&["contrato prefeitura zzzzqwkjhf"])
            .await
            .unwrap();
        let generic_miss = store
            .hybrid_search(
                VectorCollection::PncpContracts,
                embedder.spec(),
                "contrato prefeitura zzzzqwkjhf",
                &qv_generic[0],
                &VectorScopeFilter {
                    territory_id: Some(String::from("br-pe-recife")),
                    ..VectorScopeFilter::default()
                },
                3,
            )
            .await
            .unwrap();
        assert!(matches!(
            generic_miss,
            HybridRetrievalOutcome::NoGroundedEvidence { .. }
        ));

        // Round 3 P2: specific short civic acronym (`sus`) in <3-doc subset passes when grounded
        let sus_chunk = SanitizedVectorChunk::from_official_public_text(
            String::from("c-pncp-sus"),
            String::from("CTR:CT-SUS"),
            sha256_hex(b"equipamento-sus-upa"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("saude")),
            Some(2026),
            "Contrato de insumos para unidade SUS e UPA municipal.",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap();
        let sus_vec = embedder.embed_batch(&[sus_chunk.text()]).await.unwrap();
        store
            .upsert_chunks(VectorCollection::PncpContracts, embedder.spec(), &[sus_chunk], &sus_vec)
            .await
            .unwrap();
        let qv_sus = embedder.embed_batch(&["sus upa"]).await.unwrap();
        let sus_hit = store
            .hybrid_search(
                VectorCollection::PncpContracts,
                embedder.spec(),
                "sus upa",
                &qv_sus[0],
                &VectorScopeFilter {
                    territory_id: Some(String::from("br-pe-recife")),
                    ..VectorScopeFilter::default()
                },
                3,
            )
            .await
            .unwrap();
        assert!(matches!(sus_hit, HybridRetrievalOutcome::Hits { .. }));

        // 6. DEC-119: meaningful 3-letter tokens (`tce`, `lai`, `uti`) work and duplicate docs deduplicate before top_k
        let chunk_tce_a = SanitizedVectorChunk::from_official_public_text(
            String::from("c-tce-1"),
            String::from("DOC:TCE-01"),
            sha256_hex(b"doc-tce"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("orcamento")),
            Some(2026),
            "Auditoria do TCE sobre pedido LAI e leito de UTI.",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap();
        let chunk_tce_b = SanitizedVectorChunk::from_official_public_text(
            String::from("c-tce-2"),
            String::from("DOC:TCE-01"),
            sha256_hex(b"doc-tce"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("orcamento")),
            Some(2026),
            "Segundo trecho do mesmo documento TCE e LAI sobre UTI.",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap();
        let tce_vecs = embedder
            .embed_batch(&[chunk_tce_a.text(), chunk_tce_b.text()])
            .await
            .unwrap();
        store
            .upsert_chunks(
                VectorCollection::PncpContracts,
                embedder.spec(),
                &[chunk_tce_a, chunk_tce_b],
                &tce_vecs,
            )
            .await
            .unwrap();
        let qv_tce = embedder.embed_batch(&["tce lai uti"]).await.unwrap();
        let tce_hits = store
            .hybrid_search(
                VectorCollection::PncpContracts,
                embedder.spec(),
                "tce lai uti",
                &qv_tce[0],
                &VectorScopeFilter {
                    territory_id: Some(String::from("br-pe-recife")),
                    ..VectorScopeFilter::default()
                },
                5,
            )
            .await
            .unwrap();
        match tce_hits {
            HybridRetrievalOutcome::Hits { hits, .. } => {
                let tce_count = hits.iter().filter(|h| h.ref_id == "DOC:TCE-01").count();
                assert_eq!(tce_count, 1, "chunks from the same document must deduplicate before cutoff");
            }
            other => panic!("expected Hits for 'tce lai uti', got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_arguments)]
    fn score_hybrid_hits_reference(
        all_items: &[HybridSearchItem<'_>],
        filtered_items: &[HybridSearchItem<'_>],
        query_text: &str,
        query_vector: &[f32],
        min_cosine_threshold: f32,
        dataset_version: u64,
        spec_sha256_hex: &str,
        top_k: u16,
    ) -> HybridRetrievalOutcome {
        if filtered_items.is_empty() {
            return HybridRetrievalOutcome::NoGroundedEvidence {
                dataset_version,
                codd_status: CoddStatusTag::ApplicableUnknown as u8,
            };
        }
        let raw_query_tokens = tokenize_pt_ascii(query_text);
        let mut query_tokens: Vec<String> = Vec::with_capacity(raw_query_tokens.len());
        let mut seen_q: HashSet<String> = HashSet::new();
        for t in raw_query_tokens {
            if seen_q.insert(t.clone()) {
                query_tokens.push(t);
            }
        }
        let all_doc_tokens: Vec<Vec<String>> = all_items
            .iter()
            .map(|r| tokenize_pt_ascii(r.chunk.text()))
            .collect();
        let corpus_count = (all_doc_tokens.len() as f32).max(1.0);
        let doc_count = filtered_items.len() as f32;
        let doc_tokens: Vec<Vec<String>> = filtered_items
            .iter()
            .map(|r| tokenize_pt_ascii(r.chunk.text()))
            .collect();
        let avg_dl =
            (doc_tokens.iter().map(|d| d.len()).sum::<usize>() as f32 / doc_count).max(1.0);
        let mut df: HashMap<&str, usize> = HashMap::new();
        for qt in &query_tokens {
            let count = all_doc_tokens
                .iter()
                .filter(|dt| dt.iter().any(|t| t == qt))
                .count();
            df.insert(qt.as_str(), count);
        }

        let mut vec_scores: Vec<(usize, f32)> = Vec::with_capacity(filtered_items.len());
        let mut bm25_scores: Vec<(usize, f32)> = Vec::with_capacity(filtered_items.len());
        let mut specific_match: Vec<bool> = vec![false; filtered_items.len()];

        for (i, rec) in filtered_items.iter().enumerate() {
            let cos: f32 = rec
                .vector
                .iter()
                .zip(query_vector.iter())
                .map(|(a, b)| a * b)
                .sum();
            vec_scores.push((i, cos));

            let dl = doc_tokens[i].len() as f32;
            let mut bm25 = 0.0_f32;
            for qt in &query_tokens {
                let tf = doc_tokens[i].iter().filter(|t| *t == qt).count() as f32;
                if tf > 0.0 {
                    if !is_generic_civic_token(qt) {
                        specific_match[i] = true;
                    }
                    let df_q = *df.get(qt.as_str()).unwrap_or(&0) as f32;
                    let idf = ((corpus_count - df_q + 0.5) / (df_q + 0.5) + 1.0).ln();
                    let k1 = 1.5_f32;
                    let b = 0.75_f32;
                    bm25 +=
                        idf * (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * (dl / avg_dl)));
                }
            }
            bm25_scores.push((i, bm25));
        }

        vec_scores.sort_by(|a, b| b.1.total_cmp(&a.1));
        bm25_scores.sort_by(|a, b| b.1.total_cmp(&a.1));

        let mut rrf_scores: Vec<(usize, f32)> =
            (0..filtered_items.len()).map(|i| (i, 0.0)).collect();
        let mut qualified = vec![false; filtered_items.len()];
        for (rank, &(idx, cos)) in vec_scores.iter().enumerate() {
            if cos >= min_cosine_threshold {
                qualified[idx] = true;
                rrf_scores[idx].1 += 1.0 / (60.0 + (rank as f32 + 1.0));
            }
        }
        for (rank, &(idx, bm25)) in bm25_scores.iter().enumerate() {
            if bm25 > 0.0 && specific_match[idx] {
                qualified[idx] = true;
                rrf_scores[idx].1 += 1.0 / (60.0 + (rank as f32 + 1.0));
            }
        }

        let mut ranked: Vec<(usize, f32)> = rrf_scores
            .into_iter()
            .filter(|(idx, score)| qualified[*idx] && *score > 0.0)
            .collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1));

        let mut seen_docs: HashSet<(&str, &str)> = HashSet::new();
        let mut deduped: Vec<(usize, f32)> = Vec::with_capacity(ranked.len());
        for (idx, score) in ranked {
            let c = filtered_items[idx].chunk;
            if seen_docs.insert((c.source_ref_id.as_str(), c.source_sha256_hex.as_str())) {
                deduped.push((idx, score));
            }
        }
        deduped.truncate(usize::from(top_k.max(1)));
        if deduped.is_empty() {
            return HybridRetrievalOutcome::NoGroundedEvidence {
                dataset_version,
                codd_status: CoddStatusTag::ApplicableUnknown as u8,
            };
        }
        let hits: Vec<RetrievedEvidenceHit> = deduped
            .into_iter()
            .enumerate()
            .map(|(i, (idx, _))| {
                let c = filtered_items[idx].chunk;
                RetrievedEvidenceHit {
                    ref_id: c.source_ref_id.clone(),
                    source_sha256_hex: c.source_sha256_hex.clone(),
                    dataset_version,
                    rank_ordinal: u16::try_from(i + 1).unwrap_or(u16::MAX),
                    provenance: c.provenance,
                    territory_id: c.territory_id.clone(),
                    excerpt: c.text().chars().take(280).collect(),
                }
            })
            .collect();
        HybridRetrievalOutcome::Hits {
            dataset_version,
            embedding_spec_sha256: String::from(spec_sha256_hex),
            hits,
        }
    }

    #[tokio::test]
    async fn inverted_bm25_index_matches_reference_and_invalidates_cache_on_upsert() {
        let dir = std::env::temp_dir().join(format!(
            "capiba_bm25_idx_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let embedder = DeterministicHashEmbedder::default();
        let chunks = [
            SanitizedVectorChunk::from_official_public_text(
                String::from("c1"),
                String::from("REF:1"),
                sha256_hex(b"r1"),
                Some(String::from("br-pe-recife")),
                Some(String::from("PE")),
                Some(String::from("saude")),
                Some(2026),
                "Contrato prefeitura fornecimento insulina farmacia basica ubs",
                EvidenceProvenanceClass::OfficialPrimary,
            )
            .unwrap(),
            SanitizedVectorChunk::from_official_public_text(
                String::from("c2"),
                String::from("REF:2"),
                sha256_hex(b"r2"),
                Some(String::from("br-pe-recife")),
                Some(String::from("PE")),
                Some(String::from("educacao")),
                Some(2026),
                "Contrato prefeitura merenda escolar creches municipais",
                EvidenceProvenanceClass::OfficialPrimary,
            )
            .unwrap(),
            SanitizedVectorChunk::from_official_public_text(
                String::from("c3"),
                String::from("REF:3"),
                sha256_hex(b"r3"),
                Some(String::from("br-pe-olinda")),
                Some(String::from("PE")),
                Some(String::from("saude")),
                Some(2026),
                "Compra de dipirona e insulina para upa regional",
                EvidenceProvenanceClass::CorroboratedField,
            )
            .unwrap(),
        ];
        let refs: Vec<&str> = chunks.iter().map(SanitizedVectorChunk::text).collect();
        let vecs = embedder.embed_batch(&refs).await.unwrap();
        let all_items: Vec<HybridSearchItem<'_>> = chunks
            .iter()
            .zip(vecs.iter())
            .map(|(chunk, vector)| HybridSearchItem { chunk, vector })
            .collect();
        let filtered_indices = vec![0_usize, 1_usize];
        let filtered_items = vec![
            HybridSearchItem {
                chunk: &chunks[0],
                vector: &vecs[0],
            },
            HybridSearchItem {
                chunk: &chunks[1],
                vector: &vecs[1],
            },
        ];
        let index = InvertedBm25Index::build(chunks.iter());
        let q_text = "insulina farmacia basica contrato";
        let qv = embedder.embed_batch(&[q_text]).await.unwrap();

        let indexed_out = score_hybrid_hits_indexed(
            &filtered_items,
            &filtered_indices,
            &index,
            q_text,
            &qv[0],
            0.30,
            1,
            &embedder.spec().spec_sha256_hex,
            5,
        );
        let reference_out = score_hybrid_hits_reference(
            &all_items,
            &filtered_items,
            q_text,
            &qv[0],
            0.30,
            1,
            &embedder.spec().spec_sha256_hex,
            5,
        );
        assert_eq!(indexed_out, reference_out);

        // Generic-only query still yields NoGroundedEvidence on both
        let gen_q = "contrato prefeitura";
        let gen_qv = embedder.embed_batch(&[gen_q]).await.unwrap();
        let gen_idx = score_hybrid_hits_indexed(
            &filtered_items,
            &filtered_indices,
            &index,
            gen_q,
            &gen_qv[0],
            0.99,
            1,
            &embedder.spec().spec_sha256_hex,
            5,
        );
        let gen_ref = score_hybrid_hits_reference(
            &all_items,
            &filtered_items,
            gen_q,
            &gen_qv[0],
            0.99,
            1,
            &embedder.spec().spec_sha256_hex,
            5,
        );
        assert_eq!(gen_idx, gen_ref);

        // Store cache hit + invalidation on upsert
        let store = LocalHybridVectorStore::new(dir.clone());
        let ver1 = store
            .upsert_chunks(VectorCollection::PublicDocuments, embedder.spec(), &chunks[..2], &vecs[..2])
            .await
            .unwrap();
        assert_eq!(ver1, 1);

        let filter_recife = VectorScopeFilter {
            territory_id: Some(String::from("br-pe-recife")),
            ..VectorScopeFilter::default()
        };
        let first_hit = store
            .hybrid_search(
                VectorCollection::PublicDocuments,
                embedder.spec(),
                "insulina farmacia",
                &qv[0],
                &filter_recife,
                5,
            )
            .await
            .unwrap();
        let second_hit = store
            .hybrid_search(
                VectorCollection::PublicDocuments,
                embedder.spec(),
                "insulina farmacia",
                &qv[0],
                &filter_recife,
                5,
            )
            .await
            .unwrap();
        assert_eq!(first_hit, second_hit);

        let c4 = SanitizedVectorChunk::from_official_public_text(
            String::from("c4"),
            String::from("REF:4"),
            sha256_hex(b"r4"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("saude")),
            Some(2026),
            "Tomografia computadorizada e ressonancia magnetica hospital",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap();
        let v4 = embedder.embed_batch(&[c4.text()]).await.unwrap();
        let ver2 = store
            .upsert_chunks(VectorCollection::PublicDocuments, embedder.spec(), &[c4], &v4)
            .await
            .unwrap();
        assert_eq!(ver2, 2);

        let q_tomo = embedder.embed_batch(&["tomografia ressonancia"]).await.unwrap();
        let after_upsert = store
            .hybrid_search(
                VectorCollection::PublicDocuments,
                embedder.spec(),
                "tomografia ressonancia",
                &q_tomo[0],
                &filter_recife,
                5,
            )
            .await
            .unwrap();
        match after_upsert {
            HybridRetrievalOutcome::Hits { dataset_version, hits, .. } => {
                assert_eq!(dataset_version, 2);
                assert!(hits.iter().any(|h| h.ref_id == "REF:4"));
            }
            other => panic!("expected Hits at dataset_version=2, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_embedding_profile_and_reindex_detection_work() {
        let p = resolve_local_embedding_profile("ollama_nomic").expect("ollama_nomic");
        assert_eq!(p.dialect, HttpEmbeddingDialect::Ollama);
        assert_eq!(p.model_id, "nomic-embed-text");
        assert_eq!(p.dims, 768);
        assert!(resolve_local_embedding_profile("unknown_profile").is_none());

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "capiba_vec_reindex_unit_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = LocalHybridVectorStore::new(dir.clone());
        let old_emb = DeterministicHashEmbedder::new(64);
        let chunk = SanitizedVectorChunk::from_official_public_text(
            String::from("c1"),
            String::from("REF:1"),
            sha256_hex(b"r1"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("saude")),
            Some(2026),
            "Abastecimento regular na farmacia municipal",
            EvidenceProvenanceClass::OfficialPrimary,
        )
        .unwrap();
        let v_old = old_emb.embed_sync(chunk.text());
        store
            .upsert_chunks_sync(VectorCollection::PublicDocuments, old_emb.spec(), std::slice::from_ref(&chunk), &[v_old])
            .unwrap();

        let status_same = store
            .detect_reindex_needed(VectorCollection::PublicDocuments, old_emb.spec())
            .unwrap();
        assert!(!status_same.reindex_required);

        let new_emb = DeterministicHashEmbedder::new(128);
        let status_diff = store
            .detect_reindex_needed(VectorCollection::PublicDocuments, new_emb.spec())
            .unwrap();
        assert!(status_diff.reindex_required);
        assert_eq!(status_diff.stored_records, 1);

        let v_new = new_emb.embed_sync(chunk.text());
        let ver = store
            .reindex_collection_sync(VectorCollection::PublicDocuments, new_emb.spec(), &[chunk], &[v_new])
            .unwrap();
        assert_eq!(ver, 2);

        let status_after = store
            .detect_reindex_needed(VectorCollection::PublicDocuments, new_emb.spec())
            .unwrap();
        assert!(!status_after.reindex_required);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn responses_and_s3star_rejects_wiki_and_uncorroborated_circularity() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "capiba_vec_anticirc_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = LocalHybridVectorStore::new(dir.clone());
        let emb = DeterministicHashEmbedder::new(64);

        let unverified = SanitizedVectorChunk::from_official_public_text(
            String::from("bad1"),
            String::from("wiki:recife"),
            sha256_hex(b"bad1"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("saude")),
            Some(2026),
            "Relato de wikipedia local sem vistoria",
            EvidenceProvenanceClass::UnverifiedLead,
        )
        .unwrap();
        let v_unv = emb.embed_sync(unverified.text());
        assert!(
            store
                .upsert_chunks_sync(VectorCollection::ResponsesAndS3Star, emb.spec(), &[unverified], &[v_unv])
                .is_err()
        );

        let circular_auth = SanitizedVectorChunk::from_official_public_text(
            String::from("bad2"),
            String::from("authority_response:prefeitura_x"),
            sha256_hex(b"bad2"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("saude")),
            Some(2026),
            "Resposta declaratoria unilateral sem vistoria de campo",
            EvidenceProvenanceClass::CorroboratedField,
        )
        .unwrap();
        let v_circ = emb.embed_sync(circular_auth.text());
        assert!(
            store
                .upsert_chunks_sync(VectorCollection::ResponsesAndS3Star, emb.spec(), &[circular_auth], &[v_circ])
                .is_err()
        );

        let s3_audit = SanitizedVectorChunk::from_official_public_text(
            String::from("ok1"),
            String::from("s3star:audit_01"),
            sha256_hex(b"ok1"),
            Some(String::from("br-pe-recife")),
            Some(String::from("PE")),
            Some(String::from("saude")),
            Some(2026),
            "Vistoria comunitaria S3* com checklist fotografico verificado",
            EvidenceProvenanceClass::CorroboratedField,
        )
        .unwrap();
        let v_ok = emb.embed_sync(s3_audit.text());
        assert_eq!(
            store
                .upsert_chunks_sync(VectorCollection::ResponsesAndS3Star, emb.spec(), &[s3_audit], &[v_ok])
                .unwrap(),
            1
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn responses_and_s3star_enforces_strict_positive_allowlist_on_upsert_and_reindex() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "capiba_vec_allowlist_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = LocalHybridVectorStore::new(dir.clone());
        let emb = DeterministicHashEmbedder::new(64);
        let emb2 = DeterministicHashEmbedder::new(128);

        let make_chunk = |id: &str, ref_id: &str, prov: EvidenceProvenanceClass| {
            SanitizedVectorChunk::from_official_public_text(
                String::from(id),
                String::from(ref_id),
                sha256_hex(id.as_bytes()),
                Some(String::from("br-pe-recife")),
                Some(String::from("PE")),
                Some(String::from("saude")),
                Some(2026),
                "Registro de auditoria territorial independente em unidade de saude municipal",
                prov,
            )
            .unwrap()
        };

        // Rejected cases (including bypass attempt `authority_response:s3star_stub` with OfficialPrimary)
        let rejected = [
            ("rej1", "authority_response:s3star_stub", EvidenceProvenanceClass::OfficialPrimary),
            ("rej2", "sig_logged:101", EvidenceProvenanceClass::CorroboratedField),
            ("rej3", "response_under_review:202", EvidenceProvenanceClass::CorroboratedField),
            ("rej4", "protocol_only:303", EvidenceProvenanceClass::OfficialPrimary),
            ("rej5", "curation_draft:404", EvidenceProvenanceClass::OfficialPrimary),
            ("rej6", "city_wiki:br-pe-recife", EvidenceProvenanceClass::OfficialPrimary),
            ("rej7", "s3:audit_unverified", EvidenceProvenanceClass::UnverifiedLead),
            ("rej8", "s3star:audit_unverified", EvidenceProvenanceClass::UnverifiedLead),
        ];
        for (id, ref_id, prov) in rejected {
            let ch = make_chunk(id, ref_id, prov);
            let v1 = emb.embed_sync(ch.text());
            assert!(
                store
                    .upsert_chunks_sync(
                        VectorCollection::ResponsesAndS3Star,
                        emb.spec(),
                        std::slice::from_ref(&ch),
                        &[v1],
                    )
                    .is_err(),
                "upsert must reject {ref_id} ({prov:?})"
            );
            let v2 = emb2.embed_sync(ch.text());
            assert!(
                store
                    .reindex_collection_sync(
                        VectorCollection::ResponsesAndS3Star,
                        emb2.spec(),
                        &[ch],
                        &[v2],
                    )
                    .is_err(),
                "reindex must reject {ref_id} ({prov:?})"
            );
        }

        // Accepted allowlist prefixes (including uppercase `S3:` used by `lakehouse_sync.rs`)
        let accepted = [
            ("ok_s3", "S3:aud-001", EvidenceProvenanceClass::CorroboratedField),
            ("ok_s3star", "  s3star:aud-002 ", EvidenceProvenanceClass::CorroboratedField),
            ("ok_equiv", "equiv:cert-003", EvidenceProvenanceClass::OfficialPrimary),
            ("ok_omission", "omission:om-004", EvidenceProvenanceClass::OfficialPrimary),
            ("ok_res", "resolution_confirmed:res-005", EvidenceProvenanceClass::CorroboratedField),
            ("ok_cdz", "contest_delta_zero:cdz-006", EvidenceProvenanceClass::CorroboratedField),
        ];
        let ok_chunks: Vec<SanitizedVectorChunk> = accepted
            .iter()
            .map(|&(id, ref_id, prov)| make_chunk(id, ref_id, prov))
            .collect();
        let ok_vecs1: Vec<Vec<f32>> = ok_chunks.iter().map(|c| emb.embed_sync(c.text())).collect();
        assert_eq!(
            store
                .upsert_chunks_sync(
                    VectorCollection::ResponsesAndS3Star,
                    emb.spec(),
                    &ok_chunks,
                    &ok_vecs1,
                )
                .unwrap(),
            1
        );

        let ok_vecs2: Vec<Vec<f32>> = ok_chunks.iter().map(|c| emb2.embed_sync(c.text())).collect();
        assert_eq!(
            store
                .reindex_collection_sync(
                    VectorCollection::ResponsesAndS3Star,
                    emb2.spec(),
                    &ok_chunks,
                    &ok_vecs2,
                )
                .unwrap(),
            2
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn multi_region_and_source_ref_prefix_filter_public_documents_gazettes() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "capiba_vec_multiregion_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = LocalHybridVectorStore::new(dir.clone());
        let emb = DeterministicHashEmbedder::new(64);

        let chunks = vec![
            SanitizedVectorChunk::from_official_public_text(
                String::from("qd-recife-1"),
                String::from("qd:2611606:2025-04-12"),
                sha256_hex(b"qd-recife-1"),
                Some(String::from("br-pe-recife")),
                Some(String::from("PE")),
                Some(String::from("saude")),
                Some(2025),
                "Diário Oficial Recife dispensa emergencial de hemodiálise e medicamentos oncológicos.",
                EvidenceProvenanceClass::OfficialPrimary,
            )
            .unwrap(),
            SanitizedVectorChunk::from_official_public_text(
                String::from("qd-olinda-1"),
                String::from("qd:2609600:2025-05-03"),
                sha256_hex(b"qd-olinda-1"),
                Some(String::from("br-pe-olinda")),
                Some(String::from("PE")),
                Some(String::from("saude")),
                Some(2025),
                "Diário Oficial Olinda pregão de medicamentos oncológicos e insumos de hemodiálise.",
                EvidenceProvenanceClass::OfficialPrimary,
            )
            .unwrap(),
            SanitizedVectorChunk::from_official_public_text(
                String::from("tce-recife-1"),
                String::from("tce:pe:2025-99"),
                sha256_hex(b"tce-recife-1"),
                Some(String::from("br-pe-recife")),
                Some(String::from("PE")),
                Some(String::from("saude")),
                Some(2025),
                "Acórdão TCE sobre medicamentos oncológicos e hemodiálise no município.",
                EvidenceProvenanceClass::OfficialPrimary,
            )
            .unwrap(),
            SanitizedVectorChunk::from_official_public_text(
                String::from("qd-jaboatao-1"),
                String::from("qd:2607901:2025-06-01"),
                sha256_hex(b"qd-jaboatao-1"),
                Some(String::from("br-pe-jaboatao")),
                Some(String::from("PE")),
                Some(String::from("saude")),
                Some(2025),
                "Diário Oficial Jaboatão contratação de hemodiálise e oncológicos.",
                EvidenceProvenanceClass::OfficialPrimary,
            )
            .unwrap(),
        ];

        let refs: Vec<&str> = chunks.iter().map(SanitizedVectorChunk::text).collect();
        let vecs = emb.embed_batch(&refs).await.unwrap();
        store
            .upsert_chunks(VectorCollection::PublicDocuments, emb.spec(), &chunks, &vecs)
            .await
            .unwrap();

        let query = "hemodiálise medicamentos oncológicos";
        let qv = emb.embed_batch(&[query]).await.unwrap();

        // Multi-region filter (Recife + Olinda) + Querido Diário prefix "qd:"
        let multi_qd_filter = VectorScopeFilter {
            territory_ids: vec![
                String::from("br-pe-recife"),
                String::from("br-pe-olinda"),
            ],
            source_ref_prefix: Some(String::from("qd:")),
            ..VectorScopeFilter::default()
        };
        let out = store
            .hybrid_search(
                VectorCollection::PublicDocuments,
                emb.spec(),
                query,
                &qv[0],
                &multi_qd_filter,
                10,
            )
            .await
            .unwrap();
        match out {
            HybridRetrievalOutcome::Hits { hits, .. } => {
                assert_eq!(hits.len(), 2);
                let ref_ids: Vec<&str> = hits.iter().map(|h| h.ref_id.as_str()).collect();
                assert!(ref_ids.contains(&"qd:2611606:2025-04-12"));
                assert!(ref_ids.contains(&"qd:2609600:2025-05-03"));
                assert!(!ref_ids.contains(&"tce:pe:2025-99"));
                assert!(!ref_ids.contains(&"qd:2607901:2025-06-01"));
            }
            other => panic!("expected Hits, got {other:?}"),
        }

        // Combined territory_id + territory_ids preserves territory_id restriction
        let intersected_filter = VectorScopeFilter {
            territory_id: Some(String::from("br-pe-recife")),
            territory_ids: vec![
                String::from("br-pe-recife"),
                String::from("br-pe-olinda"),
            ],
            source_ref_prefix: Some(String::from("qd:")),
            ..VectorScopeFilter::default()
        };
        let single_out = store
            .hybrid_search(
                VectorCollection::PublicDocuments,
                emb.spec(),
                query,
                &qv[0],
                &intersected_filter,
                10,
            )
            .await
            .unwrap();
        match single_out {
            HybridRetrievalOutcome::Hits { hits, .. } => {
                assert_eq!(hits.len(), 1);
                assert_eq!(hits[0].ref_id, "qd:2611606:2025-04-12");
            }
            other => panic!("expected single Hit, got {other:?}"),
        }

        // Backwards-compatible default filter without territory_ids or source_ref_prefix
        let legacy_filter = VectorScopeFilter {
            territory_id: Some(String::from("br-pe-recife")),
            ..VectorScopeFilter::default()
        };
        let legacy_out = store
            .hybrid_search(
                VectorCollection::PublicDocuments,
                emb.spec(),
                query,
                &qv[0],
                &legacy_filter,
                10,
            )
            .await
            .unwrap();
        match legacy_out {
            HybridRetrievalOutcome::Hits { hits, .. } => {
                assert_eq!(hits.len(), 2);
            }
            other => panic!("expected 2 Hits for br-pe-recife, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
