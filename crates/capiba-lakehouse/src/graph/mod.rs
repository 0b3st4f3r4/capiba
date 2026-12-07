#![forbid(unsafe_code)]

//! Deterministic CSR (*Compressed Sparse Row*) Corporate Graph in pure Rust (`#![forbid(unsafe_code)]`).
//!
//! Cross-references `contractors`, `contractor_partners_qsa`, `public_contracts`,
//! `parliamentary_amendments`, and `mandates` in 1..=4 hop in-memory BFS traversals,
//! always flagging nominal matches with mandates as `homonymy_verification_required = true`.

mod builder;
mod risk;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_core::sha256::sha256;
use capiba_store::sql_db::CivicSqlDb;
use chrono::{NaiveDate, Utc};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{LakehouseError, LakehouseResult};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphEntityKind {
    Contractor,
    Partner,
    Contract,
    Amendment,
    Mandate,
    Territory,
    Sanction,
}

impl GraphEntityKind {
    pub fn parse(raw: &str) -> LakehouseResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "contractor" => Ok(Self::Contractor),
            "partner" => Ok(Self::Partner),
            "contract" => Ok(Self::Contract),
            "amendment" => Ok(Self::Amendment),
            "mandate" => Ok(Self::Mandate),
            "territory" => Ok(Self::Territory),
            "sanction" => Ok(Self::Sanction),
            other => Err(LakehouseError::BadRequest(format!(
                "Tipo de entidade de grafo inválido: '{other}'"
            ))),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphEdgeKind {
    PartnerOf,
    ContractedBy,
    ContractInTerritory,
    FundedByAmendment,
    AmendmentToTerritory,
    MandateInTerritory,
    NominalMatchHomonymyCheck,
    SanctionedBy,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GraphNode {
    pub kind: GraphEntityKind,
    pub id: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdgeInput {
    pub from_kind: GraphEntityKind,
    pub from_id: String,
    pub to_kind: GraphEntityKind,
    pub to_id: String,
    pub edge_kind: GraphEdgeKind,
    pub weight_cents: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphBuildStats {
    pub node_count: usize,
    pub directed_edge_count: usize,
    pub graph_sha256_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphRiskReport {
    pub root: GraphNode,
    pub hops_explored: u8,
    pub visited_nodes_count: usize,
    pub shared_partner_rings: Vec<String>,
    pub amendment_to_contractor_chains: Vec<String>,
    pub nominal_mandate_matches: Vec<String>,
    #[serde(default)]
    pub sanctioned_entities: Vec<String>,
    pub homonymy_verification_required: bool,
    #[serde(default)]
    pub linked_contract_flow_cents: i64,
    #[serde(default)]
    pub linked_amendment_flow_cents: i64,
    #[serde(default)]
    pub linked_sanction_stock_cents: i64,
    pub total_linked_cents: i64,
    pub graph_sha256_hex: String,
    #[serde(default)]
    pub shared_cnpj_root_branches: Vec<String>,
}

pub trait CivicGraphPort: Send + Sync {
    fn stats(&self) -> GraphBuildStats;
    fn rebuild_from_edges(
        &self,
        nodes: &[GraphNode],
        edges: &[GraphEdgeInput],
    ) -> LakehouseResult<GraphBuildStats>;
    fn rebuild_from_sql(&self, db: &CivicSqlDb) -> LakehouseResult<GraphBuildStats>;
    fn rebuild_from_sqlite(&self, conn: &Connection) -> LakehouseResult<GraphBuildStats>;
    fn analyze_entity_neighborhood(
        &self,
        kind: GraphEntityKind,
        entity_id: &str,
        max_hops: u8,
    ) -> LakehouseResult<GraphRiskReport>;
}

#[derive(Clone, Debug, Default)]
pub(super) struct CsrInner {
    pub(super) nodes: Vec<GraphNode>,
    pub(super) node_index: BTreeMap<(GraphEntityKind, String), u32>,
    pub(super) root8_to_contractors: BTreeMap<String, Vec<u32>>,
    pub(super) offsets: Vec<u32>,
    pub(super) neighbors: Vec<u32>,
    pub(super) edge_kinds: Vec<GraphEdgeKind>,
    pub(super) edge_weights_cents: Vec<i64>,
    pub(super) graph_sha256_hex: String,
}

#[derive(Clone, Debug, Default)]
pub struct CsrCivicGraph {
    pub(super) inner: Arc<RwLock<CsrInner>>,
}

const CSR_SNAPSHOT_MAGIC: &[u8; 10] = b"CAPIBACSR\x01";

impl GraphEntityKind {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Contractor => 0,
            Self::Partner => 1,
            Self::Contract => 2,
            Self::Amendment => 3,
            Self::Mandate => 4,
            Self::Territory => 5,
            Self::Sanction => 6,
        }
    }

    fn from_u8(v: u8) -> LakehouseResult<Self> {
        match v {
            0 => Ok(Self::Contractor),
            1 => Ok(Self::Partner),
            2 => Ok(Self::Contract),
            3 => Ok(Self::Amendment),
            4 => Ok(Self::Mandate),
            5 => Ok(Self::Territory),
            6 => Ok(Self::Sanction),
            _ => Err(LakehouseError::BadRequest(format!(
                "Snapshot CSR corrompido: GraphEntityKind inválido ({v})"
            ))),
        }
    }
}

impl GraphEdgeKind {
    const fn to_u8(self) -> u8 {
        match self {
            Self::PartnerOf => 0,
            Self::ContractedBy => 1,
            Self::ContractInTerritory => 2,
            Self::FundedByAmendment => 3,
            Self::AmendmentToTerritory => 4,
            Self::MandateInTerritory => 5,
            Self::NominalMatchHomonymyCheck => 6,
            Self::SanctionedBy => 7,
        }
    }

    fn from_u8(v: u8) -> LakehouseResult<Self> {
        match v {
            0 => Ok(Self::PartnerOf),
            1 => Ok(Self::ContractedBy),
            2 => Ok(Self::ContractInTerritory),
            3 => Ok(Self::FundedByAmendment),
            4 => Ok(Self::AmendmentToTerritory),
            5 => Ok(Self::MandateInTerritory),
            6 => Ok(Self::NominalMatchHomonymyCheck),
            7 => Ok(Self::SanctionedBy),
            _ => Err(LakehouseError::BadRequest(format!(
                "Snapshot CSR corrompido: GraphEdgeKind inválido ({v})"
            ))),
        }
    }
}

fn push_u32_le(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_len_str(buf: &mut Vec<u8>, s: &str) -> LakehouseResult<()> {
    let b = s.as_bytes();
    let len = u32::try_from(b.len())
        .map_err(|_| LakehouseError::BadRequest(String::from("String CSR excede u32")))?;
    push_u32_le(buf, len);
    buf.extend_from_slice(b);
    Ok(())
}

fn read_u8(data: &[u8], pos: &mut usize) -> LakehouseResult<u8> {
    let b = *data
        .get(*pos)
        .ok_or_else(|| LakehouseError::BadRequest(String::from("Snapshot CSR truncado (u8)")))?;
    *pos += 1;
    Ok(b)
}

fn read_u32_le(data: &[u8], pos: &mut usize) -> LakehouseResult<u32> {
    let end = pos
        .checked_add(4)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| LakehouseError::BadRequest(String::from("Snapshot CSR truncado (u32)")))?;
    let mut arr = [0_u8; 4];
    arr.copy_from_slice(&data[*pos..end]);
    *pos = end;
    Ok(u32::from_le_bytes(arr))
}

fn read_i64_le(data: &[u8], pos: &mut usize) -> LakehouseResult<i64> {
    let end = pos
        .checked_add(8)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| LakehouseError::BadRequest(String::from("Snapshot CSR truncado (i64)")))?;
    let mut arr = [0_u8; 8];
    arr.copy_from_slice(&data[*pos..end]);
    *pos = end;
    Ok(i64::from_le_bytes(arr))
}

fn read_len_string(data: &[u8], pos: &mut usize) -> LakehouseResult<String> {
    let len = usize::try_from(read_u32_le(data, pos)?)
        .map_err(|_| LakehouseError::BadRequest(String::from("Tamanho CSR inválido")))?;
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| LakehouseError::BadRequest(String::from("Snapshot CSR truncado (str)")))?;
    let s = std::str::from_utf8(&data[*pos..end])
        .map_err(|e| LakehouseError::BadRequest(format!("Snapshot CSR UTF-8 inválido: {e}")))?
        .to_owned();
    *pos = end;
    Ok(s)
}

impl CsrCivicGraph {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn default_snapshot_path(lakehouse_root: &Path) -> PathBuf {
        lakehouse_root.join("graph").join("csr_snapshot_v1.bin")
    }

    pub fn save_binary_snapshot(&self, path: &Path) -> LakehouseResult<GraphBuildStats> {
        let g = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut buf = Vec::with_capacity(
            64 + g.nodes.len() * 32 + g.neighbors.len() * 13 + g.root8_to_contractors.len() * 16,
        );
        buf.extend_from_slice(CSR_SNAPSHOT_MAGIC);
        push_len_str(&mut buf, &g.graph_sha256_hex)?;

        let node_cnt = u32::try_from(g.nodes.len())
            .map_err(|_| LakehouseError::BadRequest(String::from("Grafo excede u32 nós")))?;
        push_u32_le(&mut buf, node_cnt);
        for n in &g.nodes {
            buf.push(n.kind.to_u8());
            push_len_str(&mut buf, &n.id)?;
            push_len_str(&mut buf, &n.label)?;
        }

        let off_cnt = u32::try_from(g.offsets.len())
            .map_err(|_| LakehouseError::BadRequest(String::from("Offsets CSR excede u32")))?;
        push_u32_le(&mut buf, off_cnt);
        for &o in &g.offsets {
            push_u32_le(&mut buf, o);
        }

        let edge_cnt = u32::try_from(g.neighbors.len())
            .map_err(|_| LakehouseError::BadRequest(String::from("Arestas CSR excede u32")))?;
        push_u32_le(&mut buf, edge_cnt);
        for &n in &g.neighbors {
            push_u32_le(&mut buf, n);
        }
        for &k in &g.edge_kinds {
            buf.push(k.to_u8());
        }
        for &w in &g.edge_weights_cents {
            buf.extend_from_slice(&w.to_le_bytes());
        }

        let r8_cnt = u32::try_from(g.root8_to_contractors.len())
            .map_err(|_| LakehouseError::BadRequest(String::from("Root8 CSR excede u32")))?;
        push_u32_le(&mut buf, r8_cnt);
        for (root8, indices) in &g.root8_to_contractors {
            push_len_str(&mut buf, root8)?;
            let idx_cnt = u32::try_from(indices.len())
                .map_err(|_| LakehouseError::BadRequest(String::from("Root8 lista excede u32")))?;
            push_u32_le(&mut buf, idx_cnt);
            for &idx in indices {
                push_u32_le(&mut buf, idx);
            }
        }

        let digest = sha256(&buf);
        buf.extend_from_slice(&digest);

        let stats = GraphBuildStats {
            node_count: g.nodes.len(),
            directed_edge_count: g.neighbors.len(),
            graph_sha256_hex: g.graph_sha256_hex.clone(),
        };
        drop(g);

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("bin.tmp");
        std::fs::write(&tmp, &buf)?;
        std::fs::rename(&tmp, path)?;
        Ok(stats)
    }

    pub fn load_binary_snapshot(&self, path: &Path) -> LakehouseResult<GraphBuildStats> {
        let raw = std::fs::read(path)?;
        if raw.len() < CSR_SNAPSHOT_MAGIC.len() + 32 || !raw.starts_with(CSR_SNAPSHOT_MAGIC) {
            return Err(LakehouseError::BadRequest(String::from(
                "Cabeçalho ou tamanho de snapshot CSR inválido.",
            )));
        }
        let split_at = raw.len() - 32;
        let payload = &raw[..split_at];
        let expected = &raw[split_at..];
        let actual = sha256(payload);
        if actual.as_slice() != expected {
            return Err(LakehouseError::IntegrityMismatch(String::from(
                "Adulteração detectada no snapshot binário CSR (SHA-256 divergente).",
            )));
        }

        let mut pos = CSR_SNAPSHOT_MAGIC.len();
        let graph_sha256_hex = read_len_string(payload, &mut pos)?;

        let node_cnt = usize::try_from(read_u32_le(payload, &mut pos)?)
            .map_err(|_| LakehouseError::BadRequest(String::from("node_cnt overflow")))?;
        let mut nodes = Vec::with_capacity(node_cnt.min(65_536));
        let mut node_index = BTreeMap::new();
        for idx in 0..node_cnt {
            let kind = GraphEntityKind::from_u8(read_u8(payload, &mut pos)?)?;
            let id = read_len_string(payload, &mut pos)?;
            let label = read_len_string(payload, &mut pos)?;
            let idx_u32 = u32::try_from(idx)
                .map_err(|_| LakehouseError::BadRequest(String::from("node idx overflow")))?;
            node_index.insert((kind, id.clone()), idx_u32);
            nodes.push(GraphNode { kind, id, label });
        }

        let off_cnt = usize::try_from(read_u32_le(payload, &mut pos)?)
            .map_err(|_| LakehouseError::BadRequest(String::from("off_cnt overflow")))?;
        if (nodes.is_empty() && off_cnt > 1) || (!nodes.is_empty() && off_cnt != nodes.len() + 1) {
            return Err(LakehouseError::BadRequest(String::from(
                "Dimensão de offsets inconsistente com nós CSR.",
            )));
        }
        let mut offsets = Vec::with_capacity(off_cnt.min(65_536));
        for _ in 0..off_cnt {
            offsets.push(read_u32_le(payload, &mut pos)?);
        }

        let edge_cnt = usize::try_from(read_u32_le(payload, &mut pos)?)
            .map_err(|_| LakehouseError::BadRequest(String::from("edge_cnt overflow")))?;
        let mut neighbors = Vec::with_capacity(edge_cnt.min(65_536));
        for _ in 0..edge_cnt {
            let n = read_u32_le(payload, &mut pos)?;
            if usize::try_from(n).unwrap_or(usize::MAX) >= node_cnt {
                return Err(LakehouseError::BadRequest(String::from(
                    "Vizinho CSR fora dos limites de nós.",
                )));
            }
            neighbors.push(n);
        }
        let mut edge_kinds = Vec::with_capacity(edge_cnt.min(65_536));
        for _ in 0..edge_cnt {
            edge_kinds.push(GraphEdgeKind::from_u8(read_u8(payload, &mut pos)?)?);
        }
        let mut edge_weights_cents = Vec::with_capacity(edge_cnt.min(65_536));
        for _ in 0..edge_cnt {
            edge_weights_cents.push(read_i64_le(payload, &mut pos)?);
        }

        if let Some(&last_off) = offsets.last()
            && usize::try_from(last_off).unwrap_or(usize::MAX) != edge_cnt
        {
            return Err(LakehouseError::BadRequest(String::from(
                "Offset final CSR diverge de neighbors.len().",
            )));
        }
        if offsets.windows(2).any(|w| w[0] > w[1]) {
            return Err(LakehouseError::BadRequest(String::from(
                "Offsets CSR não são monotônicos.",
            )));
        }

        let r8_cnt = usize::try_from(read_u32_le(payload, &mut pos)?)
            .map_err(|_| LakehouseError::BadRequest(String::from("r8_cnt overflow")))?;
        let mut root8_to_contractors = BTreeMap::new();
        for _ in 0..r8_cnt {
            let root8 = read_len_string(payload, &mut pos)?;
            let list_len = usize::try_from(read_u32_le(payload, &mut pos)?)
                .map_err(|_| LakehouseError::BadRequest(String::from("r8 len overflow")))?;
            let mut list = Vec::with_capacity(list_len.min(1024));
            for _ in 0..list_len {
                let idx = read_u32_le(payload, &mut pos)?;
                if usize::try_from(idx).unwrap_or(usize::MAX) >= node_cnt {
                    return Err(LakehouseError::BadRequest(String::from(
                        "Índice root8 fora dos limites CSR.",
                    )));
                }
                list.push(idx);
            }
            root8_to_contractors.insert(root8, list);
        }

        if pos != payload.len() {
            return Err(LakehouseError::BadRequest(String::from(
                "Bytes excedentes no snapshot binário CSR.",
            )));
        }

        let stats = GraphBuildStats {
            node_count: nodes.len(),
            directed_edge_count: neighbors.len(),
            graph_sha256_hex: graph_sha256_hex.clone(),
        };
        let mut g = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *g = CsrInner {
            nodes,
            node_index,
            root8_to_contractors,
            offsets,
            neighbors,
            edge_kinds,
            edge_weights_cents,
            graph_sha256_hex,
        };
        Ok(stats)
    }
}

impl CivicGraphPort for CsrCivicGraph {
    fn stats(&self) -> GraphBuildStats {
        let g = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        GraphBuildStats {
            node_count: g.nodes.len(),
            directed_edge_count: g.neighbors.len(),
            graph_sha256_hex: g.graph_sha256_hex.clone(),
        }
    }

    fn rebuild_from_edges(
        &self,
        raw_nodes: &[GraphNode],
        raw_edges: &[GraphEdgeInput],
    ) -> LakehouseResult<GraphBuildStats> {
        self.rebuild_from_edges_sync(raw_nodes, raw_edges)
    }

    fn rebuild_from_sql(&self, db: &CivicSqlDb) -> LakehouseResult<GraphBuildStats> {
        self.rebuild_with_query(|sql| db.query_rows(sql, &[]).map_err(LakehouseError::from))
    }

    fn rebuild_from_sqlite(&self, conn: &Connection) -> LakehouseResult<GraphBuildStats> {
        self.rebuild_with_query(|sql| {
            CivicSqlDb::query_rows_on_sqlite(conn, sql, &[]).map_err(LakehouseError::from)
        })
    }

    fn analyze_entity_neighborhood(
        &self,
        kind: GraphEntityKind,
        entity_id: &str,
        max_hops: u8,
    ) -> LakehouseResult<GraphRiskReport> {
        self.analyze_entity_neighborhood_sync(kind, entity_id, max_hops)
    }
}

pub(super) fn extract_cnpj_root8_from_contractor(node: &GraphNode) -> Option<String> {
    if let Some(open) = node.label.rfind('(')
        && let Some(rel_close) = node.label[open + 1..].find(')')
    {
        let inside = &node.label[open + 1..open + 1 + rel_close];
        let digits: String = inside.chars().filter(char::is_ascii_digit).collect();
        if digits.len() == 14 {
            return Some(digits[..8].to_owned());
        }
    }
    let digits: String = node.id.chars().filter(char::is_ascii_digit).collect();
    if digits.len() == 14 {
        return Some(digits[..8].to_owned());
    }
    None
}

fn normalize_sanction_issuer(raw: &str, default_issuer: &str) -> String {
    let up = normalize_pt_ascii(raw).to_ascii_uppercase();
    if up.is_empty() {
        String::from(default_issuer)
    } else if up.contains("TCU") {
        String::from("TCU")
    } else if up.contains("CNJ") {
        String::from("CNJ")
    } else if up.contains("IBAMA") {
        String::from("IBAMA")
    } else if up.contains("PGFN") {
        String::from("PGFN")
    } else if up.contains("CGU") || up.contains("PORTAL DA TRANSPARENCIA") {
        String::from("CGU")
    } else {
        up
    }
}

fn is_inactive_sanction_status(raw: &str) -> bool {
    let up = normalize_pt_ascii(raw).to_ascii_uppercase();
    !up.is_empty()
        && (up.contains("NADA_CONSTA")
            || up.contains("NADA CONSTA")
            || up.contains("SISTEMA_INDISPONIVEL")
            || up == "REGULAR"
            || up.contains("EXPIRAD")
            || up.contains("VENCID")
            || up.contains("CUMPRID")
            || up.contains("SUSPENS")
            || up.contains("REVOGAD")
            || up.contains("EXTINT")
            || up.contains("CANCELAD")
            || up.contains("ENCERRAD")
            || up.contains("PARCELAD")
            || up.contains("NEGOCIAC")
            || up.contains("BAIXAD")
            || up.contains("QUITAD")
            || up == "INATIVA"
            || up == "INATIVO")
}

fn is_group_root8_scope(v: &Value) -> bool {
    v.get("match_scope")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("cnpj_root_8"))
        || v.get("is_principal").and_then(Value::as_bool) == Some(false)
}

fn is_undated_pgfn_future_leak(v: &Value, today_ymd: &str) -> bool {
    let has_start = [
        "start_date",
        "data_inicio",
        "data_inicio_sancao",
        "inicio_sancao",
        "data_inscricao",
    ]
    .iter()
    .any(|k| {
        v.get(*k)
            .and_then(Value::as_str)
            .and_then(parse_sanction_date_ymd)
            .is_some()
    });
    if has_start {
        return false;
    }
    for ts_key in ["checked_at", "updated_at"] {
        if let Some(raw) = v.get(ts_key).and_then(Value::as_str)
            && let Some(ymd) = parse_sanction_date_ymd(raw)
            && ymd.as_str() > today_ymd
        {
            return true;
        }
    }
    if let Some(ref_period) = v.get("ref_period").and_then(Value::as_str)
        && let Some(period_start_ymd) = parse_ref_period_start_ymd(ref_period)
    {
        if let Some(today_clean) = parse_sanction_date_ymd(today_ymd) {
            if period_start_ymd > today_clean {
                return true;
            }
        } else if let Some(today_yr) = today_ymd
            .trim()
            .get(..4)
            .filter(|s| s.as_bytes().iter().all(u8::is_ascii_digit))
            && &period_start_ymd[..4] > today_yr
        {
            return true;
        }
    }
    false
}

fn quarter_start_month(q: &str) -> Option<&'static str> {
    match q {
        "Q1" | "T1" => Some("01"),
        "Q2" | "T2" => Some("04"),
        "Q3" | "T3" => Some("07"),
        "Q4" | "T4" => Some("10"),
        _ => None,
    }
}

fn parse_ref_period_start_ymd(raw: &str) -> Option<String> {
    let up = raw.trim().to_ascii_uppercase();
    if up.len() == 4 && up.bytes().all(|b| b.is_ascii_digit()) {
        return Some(format!("{up}-01-01"));
    }
    for sep in ['-', '/', ' '] {
        if let Some((a, b)) = up.split_once(sep) {
            let (a, b) = (a.trim(), b.trim());
            if a.len() == 4
                && a.bytes().all(|c| c.is_ascii_digit())
                && let Some(mm) = quarter_start_month(b)
            {
                return Some(format!("{a}-{mm}-01"));
            }
            if b.len() == 4
                && b.bytes().all(|c| c.is_ascii_digit())
                && let Some(mm) = quarter_start_month(a)
            {
                return Some(format!("{b}-{mm}-01"));
            }
        }
    }
    None
}

pub(super) fn parse_sanction_date_ymd(raw: &str) -> Option<String> {
    let clean = raw.trim();
    let b = clean.as_bytes();
    if b.len() < 10 || !b[..10].is_ascii() {
        return None;
    }
    let all_digits = |s: &str| s.bytes().all(|c| c.is_ascii_digit());
    if b[4] == b'-' && b[7] == b'-' {
        let head = &clean[..10];
        if !all_digits(&head[0..4]) || !all_digits(&head[5..7]) || !all_digits(&head[8..10]) {
            return None;
        }
        let y: i32 = head[0..4].parse().ok()?;
        let m: u32 = head[5..7].parse().ok()?;
        let d: u32 = head[8..10].parse().ok()?;
        if (1900..=2100).contains(&y) && NaiveDate::from_ymd_opt(y, m, d).is_some() {
            return Some(head.to_owned());
        }
    }
    if b[2] == b'/' && b[5] == b'/' {
        if !all_digits(&clean[0..2]) || !all_digits(&clean[3..5]) || !all_digits(&clean[6..10]) {
            return None;
        }
        let d: u32 = clean[0..2].parse().ok()?;
        let m: u32 = clean[3..5].parse().ok()?;
        let y: i32 = clean[6..10].parse().ok()?;
        if (1900..=2100).contains(&y) && NaiveDate::from_ymd_opt(y, m, d).is_some() {
            return Some(format!("{y:04}-{m:02}-{d:02}"));
        }
    }
    None
}

/// Returns `true` when the sanction has an inactive/suspended/fulfilled status, expired before
/// `today_ymd` (`end_date < today_ymd`), or had not yet started (`start_date > today_ymd`).
pub fn is_sanction_expired_or_inactive(s: &Value, today_ymd: &str) -> bool {
    if s.get("active").and_then(Value::as_bool) == Some(false)
        || s.get("ativa").and_then(Value::as_bool) == Some(false)
    {
        return true;
    }
    if let Some(status) = s
        .get("situacao")
        .or_else(|| s.get("status"))
        .and_then(Value::as_str)
        && is_inactive_sanction_status(status)
    {
        return true;
    }
    for key in [
        "start_date",
        "data_inicio",
        "data_inicio_sancao",
        "inicio_sancao",
        "data_inscricao",
    ] {
        if let Some(raw) = s.get(key).and_then(Value::as_str)
            && let Some(start_ymd) = parse_sanction_date_ymd(raw)
            && start_ymd.as_str() > today_ymd
        {
            return true;
        }
    }
    for key in ["end_date", "data_fim", "data_fim_sancao", "fim_sancao"] {
        if let Some(raw) = s.get(key).and_then(Value::as_str)
            && let Some(end_ymd) = parse_sanction_date_ymd(raw)
            && end_ymd.as_str() < today_ymd
        {
            return true;
        }
    }
    false
}

/// Extracts multi-issuer sanctions active on reference date `today_ymd` (`YYYY-MM-DD`).
pub fn extract_multi_issuer_sanctions_as_of(
    meta: &Value,
    cnpj: &str,
    today_ymd: &str,
) -> Vec<(String, String, i64)> {
    extract_multi_issuer_sanctions_inner(meta, Some(cnpj), today_ymd)
}

fn extract_multi_issuer_sanctions_inner(
    meta: &Value,
    cnpj: Option<&str>,
    today_ymd: &str,
) -> Vec<(String, String, i64)> {
    let mut out: Vec<(String, String, i64)> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let cnpj_tag = cnpj.unwrap_or("meta");

    let mut push_sanction = |issuer: String, reg: String, code: String, cat: String, fine_cents: i64| {
        let sid = format!("{}:{reg}:{code}:{cnpj_tag}", issuer.to_ascii_lowercase());
        if seen_ids.insert(sid.clone()) {
            out.push((sid, format!("{issuer} {reg} {code} ({cat})"), fine_cents.max(0)));
        }
    };

    let array_sources: &[(&str, &str)] = &[
        ("cgu_sanctions", "CGU"),
        ("multi_issuer_sanctions", "CGU"),
        ("sanctions", "CGU"),
        ("tcu_sanctions", "TCU"),
        ("cnj_sanctions", "CNJ"),
        ("ibama_sanctions", "IBAMA"),
        ("pgfn_sanctions", "PGFN"),
    ];

    let pgfn_parent_obj = meta.get("pgfn_divida_ativa").and_then(Value::as_object);
    let pgfn_parent_val = pgfn_parent_obj.map(|obj| Value::Object(obj.clone()));
    let pgfn_parent_all_inactive = pgfn_parent_obj.is_some_and(|obj| {
        obj.get("situacoes")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                !arr.is_empty()
                    && arr
                        .iter()
                        .all(|item| item.as_str().is_some_and(is_inactive_sanction_status))
            })
    });
    let pgfn_parent_root8 = pgfn_parent_val.as_ref().is_some_and(is_group_root8_scope);
    let pgfn_parent_expired = pgfn_parent_val
        .as_ref()
        .is_some_and(|v| is_sanction_expired_or_inactive(v, today_ymd));
    let pgfn_parent_future_leak = pgfn_parent_val
        .as_ref()
        .is_some_and(|v| is_undated_pgfn_future_leak(v, today_ymd));

    for &(key, default_issuer) in array_sources {
        if let Some(arr) = meta.get(key).and_then(Value::as_array) {
            for s in arr {
                let s_has_own_status = s
                    .get("situacao")
                    .or_else(|| s.get("status"))
                    .and_then(Value::as_str)
                    .is_some_and(|v| !v.trim().is_empty());
                let s_has_own_start = [
                    "start_date",
                    "data_inicio",
                    "data_inicio_sancao",
                    "inicio_sancao",
                    "data_inscricao",
                ]
                .iter()
                .any(|k| {
                    s.get(*k)
                        .and_then(Value::as_str)
                        .and_then(parse_sanction_date_ymd)
                        .is_some()
                });
                let inherited_pgfn_skip = key == "pgfn_sanctions"
                    && (pgfn_parent_root8
                        || pgfn_parent_expired
                        || (!s_has_own_status && pgfn_parent_all_inactive)
                        || (!s_has_own_start && pgfn_parent_future_leak));
                if inherited_pgfn_skip
                    || is_group_root8_scope(s)
                    || is_sanction_expired_or_inactive(s, today_ymd)
                    || (key == "pgfn_sanctions" && is_undated_pgfn_future_leak(s, today_ymd))
                {
                    continue;
                }
                let issuer_raw = s
                    .get("issuer")
                    .or_else(|| s.get("emissor"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let issuer = normalize_sanction_issuer(issuer_raw, default_issuer);
                let reg = s
                    .get("registry")
                    .or_else(|| s.get("tipo"))
                    .or_else(|| s.get("cadastro"))
                    .and_then(Value::as_str)
                    .unwrap_or(&issuer)
                    .to_owned();
                let code = s
                    .get("code")
                    .or_else(|| s.get("codigo"))
                    .or_else(|| s.get("numero_inscricao"))
                    .and_then(Value::as_str)
                    .unwrap_or("SANC")
                    .to_owned();
                let cat = s
                    .get("category")
                    .or_else(|| s.get("descricao"))
                    .or_else(|| s.get("situacao"))
                    .and_then(Value::as_str)
                    .unwrap_or("Sanção")
                    .to_owned();
                let fine_cents = s
                    .get("fine_cents")
                    .or_else(|| s.get("valor_cents"))
                    .or_else(|| s.get("total_consolidado_cents"))
                    .and_then(Value::as_i64)
                    .or_else(|| {
                        s.get("fine_brl")
                            .or_else(|| s.get("valor_brl"))
                            .and_then(Value::as_f64)
                            .map(|v| (v * 100.0).round() as i64)
                    })
                    .unwrap_or(0)
                    .max(0);
                push_sanction(issuer, reg, code, cat, fine_cents);
            }
        }
    }

    if let Some(certificates) = meta.get("tcu_certidoes").and_then(Value::as_array) {
        for cert in certificates {
            if is_sanction_expired_or_inactive(cert, today_ymd) {
                continue;
            }
            let status = cert.get("situacao").and_then(Value::as_str).unwrap_or("");
            let status_upper = normalize_pt_ascii(status).to_ascii_uppercase();
            if !(status_upper.contains("CONSTA")
                && !status_upper.contains("NADA")
                && !status_upper.contains("INDISPONIVEL"))
            {
                continue;
            }
            let issuer_raw = cert
                .get("issuer")
                .or_else(|| cert.get("emissor"))
                .and_then(Value::as_str)
                .unwrap_or("TCU");
            let issuer = normalize_sanction_issuer(issuer_raw, "TCU");
            let reg = cert
                .get("tipo")
                .and_then(Value::as_str)
                .unwrap_or("Certidao")
                .to_owned();
            let code = format!("{issuer}-{reg}");
            let cat = cert
                .get("descricao")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(status)
                .to_owned();
            push_sanction(issuer, reg, code, cat, 0);
        }
    }

    if let Some(pgfn_obj) = pgfn_parent_obj
        && !(pgfn_parent_root8
            || pgfn_parent_expired
            || pgfn_parent_all_inactive
            || pgfn_parent_future_leak)
    {
        let count = pgfn_obj
            .get("inscricoes_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if count > 0 {
            let debt_cents = pgfn_obj
                .get("total_consolidado_cents")
                .and_then(Value::as_i64)
                .or_else(|| {
                    pgfn_obj
                        .get("total_consolidado_brl")
                        .and_then(Value::as_f64)
                        .map(|v| (v * 100.0).round() as i64)
                })
                .unwrap_or(0)
                .max(0);
            let code = pgfn_obj
                .get("sample_inscricoes")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .unwrap_or("SIDA-PJ")
                .to_owned();
            push_sanction(
                String::from("PGFN"),
                String::from("SIDA"),
                code,
                format!("Dívida Ativa SIDA ({count} inscrições PJ)"),
                debt_cents,
            );
        }
    }

    out
}

/// Extracts multi-issuer sanctions (`CGU`, `TCU`, `CNJ`, `IBAMA`, `PGFN`) active today from
/// `contractors.metadata_json`, filtering out expired (`end_date < today`) or suspended records.
pub fn extract_multi_issuer_sanctions(meta: &Value, cnpj: &str) -> Vec<(String, String, i64)> {
    let today_ymd = Utc::now().format("%Y-%m-%d").to_string();
    extract_multi_issuer_sanctions_as_of(meta, cnpj, &today_ymd)
}

/// Returns `true` only if the metadata contains at least one active sanction as of `today_ymd`.
pub fn has_active_sanction_as_of(meta: &Value, today_ymd: &str) -> bool {
    let has_array_key = [
        "cgu_sanctions",
        "multi_issuer_sanctions",
        "sanctions",
        "tcu_sanctions",
        "cnj_sanctions",
        "ibama_sanctions",
        "pgfn_sanctions",
        "tcu_certidoes",
    ]
    .iter()
    .any(|k| meta.get(k).and_then(Value::as_array).is_some());
    if has_array_key || meta.get("pgfn_divida_ativa").and_then(Value::as_object).is_some() {
        return !extract_multi_issuer_sanctions_inner(meta, None, today_ymd).is_empty();
    }
    meta.get("cgu_sanctioned").and_then(Value::as_bool) == Some(true)
        && !is_sanction_expired_or_inactive(meta, today_ymd)
}
