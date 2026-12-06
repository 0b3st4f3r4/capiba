#![forbid(unsafe_code)]

//! Camada Vetorial + BM25 Híbrida do Lakehouse (JSONL + adaptador colunar Arrow/Parquet)
//! com as 4 travas estocológicas para LLM conectada:
//! 1. Zero PII (`SanitizedVectorChunk` exige `SanitizedSummary` ou passagem por guardrail);
//! 2. Sem Top-K forçado (`NoGroundedEvidence` alimenta `FdeState::Neither`);
//! 3. Similaridade pertence a `ScaleKind::Ordinal` (`rank_ordinal`, nunca entra no Leontief);
//! 4. Versionamento estrito de `EmbeddingSpec` impedindo mistura silenciosa de modelos.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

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

/// Chunk vetorial com texto privado — impossível construir sem passar por `SanitizedSummary`
/// ou pelo guardrail ECA/LGPD.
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
    pub uf: Option<String>,
    pub policy_domain_code: Option<String>,
    pub valid_year: Option<i32>,
    pub min_provenance: Option<EvidenceProvenanceClass>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetrievedEvidenceHit {
    pub ref_id: String,
    pub source_sha256_hex: String,
    pub dataset_version: u64,
    /// Stevens `ScaleKind::Ordinal`: ordem de recuperação (`1..=top_k`), nunca entra em média cardinal.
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

/// Embedder local determinístico e offline (hashing de tokens + trigramas de caracteres PT-ASCII).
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

/// Adaptador HTTP para embeddings reais (Ollama soberano local, OpenAI/LM Studio ou Gemini).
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
                    for text in owned_texts {
                        let url = format!(
                            "{}/models/{}:embedContent",
                            adapter.endpoint_url, adapter.spec.model_id
                        );
                        let mut req = adapter.client.post(&url).json(&json!({
                            "content": { "parts": [{ "text": text }] }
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
pub struct LocalHybridVectorStore {
    root_dir: PathBuf,
    min_cosine_threshold: f32,
    write_lock: Arc<Mutex<()>>,
}

impl LocalHybridVectorStore {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            min_cosine_threshold: 0.30,
            write_lock: Arc::new(Mutex::new(())),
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

        let all_records = self.load_records(collection)?;
        let filtered: Vec<&StoredVectorRecord> = all_records
            .iter()
            .filter(|rec| {
                let c = &rec.chunk;
                if let Some(ref tid) = filter.territory_id
                    && c.territory_id.as_deref() != Some(tid.as_str())
                {
                    return false;
                }
                if let Some(ref uf) = filter.uf
                    && !c.uf.as_deref().is_some_and(|u| u.eq_ignore_ascii_case(uf))
                {
                    return false;
                }
                if let Some(ref dom) = filter.policy_domain_code
                    && c.policy_domain_code.as_deref() != Some(dom.as_str())
                {
                    return false;
                }
                if let Some(yr) = filter.valid_year
                    && c.valid_year != Some(yr)
                {
                    return false;
                }
                if let Some(min_p) = filter.min_provenance
                    && c.provenance.trust_rank() < min_p.trust_rank()
                {
                    return false;
                }
                true
            })
            .collect();

        if filtered.is_empty() {
            return Ok(HybridRetrievalOutcome::NoGroundedEvidence {
                dataset_version: manifest.dataset_version,
                codd_status: CoddStatusTag::ApplicableUnknown as u8,
            });
        }

        let all_items: Vec<HybridSearchItem<'_>> = all_records
            .iter()
            .map(|r| HybridSearchItem {
                chunk: &r.chunk,
                vector: &r.vector,
            })
            .collect();
        let filtered_items: Vec<HybridSearchItem<'_>> = filtered
            .iter()
            .map(|r| HybridSearchItem {
                chunk: &r.chunk,
                vector: &r.vector,
            })
            .collect();

        Ok(score_hybrid_hits(
            &all_items,
            &filtered_items,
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn score_hybrid_hits(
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
    let avg_dl = (doc_tokens.iter().map(|d| d.len()).sum::<usize>() as f32 / doc_count).max(1.0);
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
                bm25 += idf * (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * (dl / avg_dl)));
            }
        }
        bm25_scores.push((i, bm25));
    }

    vec_scores.sort_by(|a, b| b.1.total_cmp(&a.1));
    bm25_scores.sort_by(|a, b| b.1.total_cmp(&a.1));

    let mut rrf_scores: Vec<(usize, f32)> = (0..filtered_items.len()).map(|i| (i, 0.0)).collect();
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

    // Deduplica por documento de origem `(source_ref_id, source_sha256_hex)` ANTES de `truncate(top_k)`
    // mantendo apenas o chunk de maior pontuação RRF (`DEC-119`, `L25`).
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

        // 1. Trava ECA/LGPD recusa PII antes de criar SanitizedVectorChunk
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

        // 2. Busca aderente retorna Hit ordinal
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

        // 3. Busca fora de escopo / sem relevância retorna NoGroundedEvidence (zero Top-K forçado!)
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

        // 4. Troca silenciosa de EmbeddingSpec é bloqueada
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

        // 5. Subconjunto pequeno (<3 docs): termo cívico genérico ("contrato prefeitura") não fura corte de cosseno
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

        // Round 3 P2: sigla cívica curta específica (`sus`) em subconjunto < 3 docs passa quando aderente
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

        // 6. DEC-119: tokens de 3 letras significativos (`tce`, `lai`, `uti`) funcionam e docs repetidos dedupam antes de top_k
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
                assert_eq!(tce_count, 1, "chunks do mesmo documento devem dedupar antes do corte");
            }
            other => panic!("esperado Hits para 'tce lai uti', obtido {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
