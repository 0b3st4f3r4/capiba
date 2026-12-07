#![forbid(unsafe_code)]

//! Grafo Societário Determinístico CSR (*Compressed Sparse Row*) em Rust puro (`#![forbid(unsafe_code)]`).
//!
//! Cruza `contractors`, `contractor_partners_qsa`, `public_contracts`, `parliamentary_amendments`
//! e `mandates` em travessias BFS de 1..=4 saltos em RAM, sempre marcando coincidência nominal com
//! mandatos como `homonymy_verification_required = true`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, RwLock};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_core::sha256::sha256_hex;
use capiba_store::sql_db::{CivicSqlDb, SqlRow};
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
struct CsrInner {
    nodes: Vec<GraphNode>,
    node_index: BTreeMap<(GraphEntityKind, String), u32>,
    root8_to_contractors: BTreeMap<String, Vec<u32>>,
    offsets: Vec<u32>,
    neighbors: Vec<u32>,
    edge_kinds: Vec<GraphEdgeKind>,
    edge_weights_cents: Vec<i64>,
    graph_sha256_hex: String,
}

fn extract_cnpj_root8_from_contractor(node: &GraphNode) -> Option<String> {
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

#[derive(Clone, Debug, Default)]
pub struct CsrCivicGraph {
    inner: Arc<RwLock<CsrInner>>,
}

impl CsrCivicGraph {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn rebuild_with_query<F>(&self, mut query: F) -> LakehouseResult<GraphBuildStats>
    where
        F: FnMut(&str) -> LakehouseResult<Vec<SqlRow>>,
    {
        let mut nodes: Vec<GraphNode> = Vec::new();
        let mut edges: Vec<GraphEdgeInput> = Vec::new();

        // 1. Contratadas + Sanções Multi-Emissor (CGU, TCU, CNJ, IBAMA, PGFN via metadata_json)
        let c_rows = query(
            "SELECT id, cnpj, legal_name, COALESCE(trade_name, legal_name), COALESCE(metadata_json, '{}')
             FROM contractors",
        )?;
        for r in &c_rows {
            let id = r.get_string(0)?;
            let cnpj = r.get_string(1)?;
            let _legal = r.get_string(2)?;
            let display = r.get_string(3)?;
            let meta_raw = r.get_string(4)?;
            nodes.push(GraphNode {
                kind: GraphEntityKind::Contractor,
                id: id.clone(),
                label: format!("{display} ({cnpj})"),
            });
            if let Ok(meta) = serde_json::from_str::<Value>(&meta_raw) {
                for (sid, slabel, fine) in extract_multi_issuer_sanctions(&meta, &cnpj) {
                    nodes.push(GraphNode {
                        kind: GraphEntityKind::Sanction,
                        id: sid.clone(),
                        label: slabel,
                    });
                    edges.push(GraphEdgeInput {
                        from_kind: GraphEntityKind::Contractor,
                        from_id: id.clone(),
                        to_kind: GraphEntityKind::Sanction,
                        to_id: sid,
                        edge_kind: GraphEdgeKind::SanctionedBy,
                        weight_cents: fine,
                    });
                }
            }
        }

        // Pré-carrega contratos, emendas e escopo territorial para filtrar homonímia QSA x TSE
        let terr_rows =
            query("SELECT id, parent_id, COALESCE(metadata_json, '{}') FROM territories")?;
        let mut terr_meta_map: BTreeMap<String, (Option<String>, String)> = BTreeMap::new();
        for r in &terr_rows {
            terr_meta_map.insert(r.get_string(0)?, (r.get_opt_string(1)?, r.get_string(2)?));
        }

        let pc_rows = query(
            "SELECT id, contract_number, contractor_id, authority_unit_id, territory_id,
                    initial_value_cents + amendments_value_cents AS total_cents
             FROM public_contracts",
        )?;
        let am_rows = query(
            "SELECT id, mandate_id, territory_id, allocated_cents
             FROM parliamentary_amendments",
        )?;
        let au_rows = query("SELECT id, scope_level FROM authority_units")?;
        let at_rows = query("SELECT authority_unit_id, territory_id FROM authority_territories")?;
        let mtv_rows = query("SELECT mandate_id, territory_id FROM mandate_territory_votes")?;

        let mut scope_by_authority: BTreeMap<String, String> = BTreeMap::new();
        for r in &au_rows {
            scope_by_authority.insert(r.get_string(0)?, r.get_string(1)?);
        }
        let mut territories_by_authority: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in &at_rows {
            territories_by_authority
                .entry(r.get_string(0)?)
                .or_default()
                .insert(r.get_string(1)?);
        }
        let mut territories_by_contractor: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in &pc_rows {
            let cid = r.get_string(2)?;
            let aid = r.get_string(3)?;
            let tid = r.get_string(4)?;
            territories_by_contractor
                .entry(cid)
                .or_default()
                .insert(tid.clone());
            territories_by_authority.entry(aid).or_default().insert(tid);
        }
        let mut territories_by_mandate: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in &mtv_rows {
            territories_by_mandate
                .entry(r.get_string(0)?)
                .or_default()
                .insert(r.get_string(1)?);
        }
        for r in &am_rows {
            territories_by_mandate
                .entry(r.get_string(1)?)
                .or_default()
                .insert(r.get_string(2)?);
        }

        // 2. Mandatos TSE (para verificação de homonímia com escopo territorial + emendas)
        struct MandateScope {
            id: String,
            scope_level: String,
            territories: BTreeSet<String>,
            ufs: BTreeSet<String>,
        }
        let m_rows = query("SELECT id, authority_unit_id, holder_name, role_title FROM mandates")?;
        let mut mandate_by_norm_name: BTreeMap<String, Vec<MandateScope>> = BTreeMap::new();
        for r in &m_rows {
            let mid = r.get_string(0)?;
            let aid = r.get_string(1)?;
            let holder = r.get_string(2)?;
            let role = r.get_string(3)?;
            nodes.push(GraphNode {
                kind: GraphEntityKind::Mandate,
                id: mid.clone(),
                label: format!("{holder} ({role})"),
            });
            let mut m_terrs = territories_by_mandate.get(&mid).cloned().unwrap_or_default();
            if let Some(a_terrs) = territories_by_authority.get(&aid) {
                m_terrs.extend(a_terrs.iter().cloned());
            }
            let m_ufs: BTreeSet<String> = m_terrs
                .iter()
                .filter_map(|tid| resolve_uf_for_territory(tid, &terr_meta_map))
                .collect();
            let scope_level = scope_by_authority
                .get(&aid)
                .cloned()
                .unwrap_or_default();
            mandate_by_norm_name
                .entry(normalize_pt_ascii(&holder))
                .or_default()
                .push(MandateScope {
                    id: mid,
                    scope_level,
                    territories: m_terrs,
                    ufs: m_ufs,
                });
        }

        // 3. Sócios QSA
        let q_rows = query(
            "SELECT contractor_id, partner_name, partner_doc_hash FROM contractor_partners_qsa",
        )?;
        for r in &q_rows {
            let cid = r.get_string(0)?;
            let pname = r.get_string(1)?;
            let pdoc_hash = r.get_string(2)?;
            nodes.push(GraphNode {
                kind: GraphEntityKind::Partner,
                id: pdoc_hash.clone(),
                label: pname.clone(),
            });
            edges.push(GraphEdgeInput {
                from_kind: GraphEntityKind::Partner,
                from_id: pdoc_hash.clone(),
                to_kind: GraphEntityKind::Contractor,
                to_id: cid.clone(),
                edge_kind: GraphEdgeKind::PartnerOf,
                weight_cents: 0,
            });
            let norm = normalize_pt_ascii(&pname);
            if norm.split_whitespace().count() >= 2
                && let Some(matches) = mandate_by_norm_name.get(&norm)
            {
                let c_terrs = territories_by_contractor
                    .get(&cid)
                    .cloned()
                    .unwrap_or_default();
                let c_ufs: BTreeSet<String> = c_terrs
                    .iter()
                    .filter_map(|tid| resolve_uf_for_territory(tid, &terr_meta_map))
                    .collect();
                for m in matches {
                    let shares_tid = c_terrs.iter().any(|t| m.territories.contains(t));
                    let shares_uf = c_ufs.iter().any(|u| m.ufs.contains(u));
                    let unscoped_federal =
                        m.scope_level == "federal" && m.ufs.is_empty();
                    if shares_tid || shares_uf || unscoped_federal {
                        edges.push(GraphEdgeInput {
                            from_kind: GraphEntityKind::Partner,
                            from_id: pdoc_hash.clone(),
                            to_kind: GraphEntityKind::Mandate,
                            to_id: m.id.clone(),
                            edge_kind: GraphEdgeKind::NominalMatchHomonymyCheck,
                            weight_cents: 0,
                        });
                    }
                }
            }
        }

        // 4. Contratos PNCP (peso atribuído somente à aresta Contractor -> Contract para não duplicar em 2+ saltos)
        for r in &pc_rows {
            let ctrid = r.get_string(0)?;
            let cnum = r.get_string(1)?;
            let cid = r.get_string(2)?;
            let tid = r.get_string(4)?;
            let tot_cents = r.get_i64(5)?;
            nodes.push(GraphNode {
                kind: GraphEntityKind::Contract,
                id: ctrid.clone(),
                label: cnum,
            });
            nodes.push(GraphNode {
                kind: GraphEntityKind::Territory,
                id: tid.clone(),
                label: tid.clone(),
            });
            edges.push(GraphEdgeInput {
                from_kind: GraphEntityKind::Contractor,
                from_id: cid,
                to_kind: GraphEntityKind::Contract,
                to_id: ctrid.clone(),
                edge_kind: GraphEdgeKind::ContractedBy,
                weight_cents: tot_cents,
            });
            edges.push(GraphEdgeInput {
                from_kind: GraphEntityKind::Contract,
                from_id: ctrid,
                to_kind: GraphEntityKind::Territory,
                to_id: tid,
                edge_kind: GraphEdgeKind::ContractInTerritory,
                weight_cents: 0,
            });
        }

        // 5. Emendas Parlamentares (peso atribuído somente à aresta Mandate -> Amendment)
        for r in &am_rows {
            let amid = r.get_string(0)?;
            let mid = r.get_string(1)?;
            let tid = r.get_string(2)?;
            let alloc_cents = r.get_i64(3)?;
            nodes.push(GraphNode {
                kind: GraphEntityKind::Amendment,
                id: amid.clone(),
                label: amid.clone(),
            });
            nodes.push(GraphNode {
                kind: GraphEntityKind::Territory,
                id: tid.clone(),
                label: tid.clone(),
            });
            edges.push(GraphEdgeInput {
                from_kind: GraphEntityKind::Mandate,
                from_id: mid,
                to_kind: GraphEntityKind::Amendment,
                to_id: amid.clone(),
                edge_kind: GraphEdgeKind::FundedByAmendment,
                weight_cents: alloc_cents,
            });
            edges.push(GraphEdgeInput {
                from_kind: GraphEntityKind::Amendment,
                from_id: amid,
                to_kind: GraphEntityKind::Territory,
                to_id: tid,
                edge_kind: GraphEdgeKind::AmendmentToTerritory,
                weight_cents: 0,
            });
        }

        self.rebuild_from_edges(&nodes, &edges)
    }
}

fn extract_uf_from_territory_id(tid: &str) -> Option<String> {
    let mut parts = tid.split('-');
    if parts.next() != Some("br") {
        return None;
    }
    let uf = parts.next()?;
    (uf.len() == 2 && uf.bytes().all(|b| b.is_ascii_alphabetic()))
        .then(|| uf.to_ascii_uppercase())
}

fn resolve_uf_for_territory(
    tid: &str,
    terr_meta_map: &BTreeMap<String, (Option<String>, String)>,
) -> Option<String> {
    if let Some(uf) = extract_uf_from_territory_id(tid) {
        return Some(uf);
    }
    let mut cur_opt = Some(tid.to_owned());
    let mut visited: BTreeSet<String> = BTreeSet::new();
    for _ in 0..16 {
        let cur = cur_opt.take()?;
        if !visited.insert(cur.clone()) {
            break;
        }
        if let Some(uf) = extract_uf_from_territory_id(&cur) {
            return Some(uf);
        }
        let Some((parent_opt, meta_raw)) = terr_meta_map.get(&cur) else {
            break;
        };
        if let Ok(meta) = serde_json::from_str::<Value>(meta_raw)
            && let Some(uf_str) = meta.get("uf").and_then(Value::as_str)
        {
            let uf_trim = uf_str.trim();
            if uf_trim.len() == 2 && uf_trim.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Some(uf_trim.to_ascii_uppercase());
            }
        }
        cur_opt = parent_opt.clone();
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

fn parse_sanction_date_ymd(raw: &str) -> Option<String> {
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

/// Retorna `true` quando a sanção possui status inativo/suspenso/cumprido, expirou antes de
/// `today_ymd` (`end_date < today_ymd`) ou ainda não havia iniciado (`start_date > today_ymd`).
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

/// Extrai sanções multi-emissor ativas na data de referência `today_ymd` (`YYYY-MM-DD`).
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

    if let Some(certidoes) = meta.get("tcu_certidoes").and_then(Value::as_array) {
        for c in certidoes {
            if is_sanction_expired_or_inactive(c, today_ymd) {
                continue;
            }
            let sit = c.get("situacao").and_then(Value::as_str).unwrap_or("");
            let sit_up = normalize_pt_ascii(sit).to_ascii_uppercase();
            if !(sit_up.contains("CONSTA")
                && !sit_up.contains("NADA")
                && !sit_up.contains("INDISPONIVEL"))
            {
                continue;
            }
            let emissor_raw = c
                .get("issuer")
                .or_else(|| c.get("emissor"))
                .and_then(Value::as_str)
                .unwrap_or("TCU");
            let issuer = normalize_sanction_issuer(emissor_raw, "TCU");
            let reg = c
                .get("tipo")
                .and_then(Value::as_str)
                .unwrap_or("Certidao")
                .to_owned();
            let code = format!("{issuer}-{reg}");
            let cat = c
                .get("descricao")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(sit)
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
        let cnt = pgfn_obj
            .get("inscricoes_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if cnt > 0 {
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
                format!("Dívida Ativa SIDA ({cnt} inscrições PJ)"),
                debt_cents,
            );
        }
    }

    out
}

/// Extrai sanções multi-emissor (`CGU`, `TCU`, `CNJ`, `IBAMA`, `PGFN`) ativas hoje de
/// `contractors.metadata_json`, filtrando registros expirados (`end_date < hoje`) ou suspensos.
pub fn extract_multi_issuer_sanctions(meta: &Value, cnpj: &str) -> Vec<(String, String, i64)> {
    let today_ymd = Utc::now().format("%Y-%m-%d").to_string();
    extract_multi_issuer_sanctions_as_of(meta, cnpj, &today_ymd)
}

/// Retorna `true` apenas se o metadado contiver ao menos uma sanção ativa/em vigor na data `today_ymd`.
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
        let mut nodes_map: BTreeMap<(GraphEntityKind, String), String> = BTreeMap::new();
        for n in raw_nodes {
            nodes_map
                .entry((n.kind, n.id.clone()))
                .or_insert_with(|| n.label.clone());
        }
        for e in raw_edges {
            nodes_map
                .entry((e.from_kind, e.from_id.clone()))
                .or_insert_with(|| e.from_id.clone());
            nodes_map
                .entry((e.to_kind, e.to_id.clone()))
                .or_insert_with(|| e.to_id.clone());
        }

        let mut nodes = Vec::with_capacity(nodes_map.len());
        let mut node_index = BTreeMap::new();
        let mut root8_to_contractors: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        for (idx, ((kind, id), label)) in nodes_map.into_iter().enumerate() {
            let idx_u32 = u32::try_from(idx)
                .map_err(|_| LakehouseError::BadRequest(String::from("Limite u32 de nós CSR")))?;
            node_index.insert((kind, id.clone()), idx_u32);
            let node = GraphNode { kind, id, label };
            if kind == GraphEntityKind::Contractor
                && let Some(root8) = extract_cnpj_root8_from_contractor(&node)
            {
                root8_to_contractors.entry(root8).or_default().push(idx_u32);
            }
            nodes.push(node);
        }

        // Constrói lista de adjacência bidirecional para BFS e ordena deterministicamente
        let mut adj: Vec<Vec<(u32, GraphEdgeKind, i64)>> = vec![Vec::new(); nodes.len()];
        for e in raw_edges {
            let Some(&u) = node_index.get(&(e.from_kind, e.from_id.clone())) else {
                continue;
            };
            let Some(&v) = node_index.get(&(e.to_kind, e.to_id.clone())) else {
                continue;
            };
            adj[u as usize].push((v, e.edge_kind, e.weight_cents));
            if u != v {
                adj[v as usize].push((u, e.edge_kind, e.weight_cents));
            }
        }

        let mut offsets = Vec::with_capacity(nodes.len() + 1);
        let mut neighbors = Vec::new();
        let mut edge_kinds = Vec::new();
        let mut edge_weights_cents = Vec::new();
        let mut digest_acc = String::new();

        for (u_idx, list) in adj.iter_mut().enumerate() {
            list.sort_by_key(|&(v, ek, w)| (v, ek, w));
            list.dedup();
            let off_u32 = u32::try_from(neighbors.len())
                .map_err(|_| LakehouseError::BadRequest(String::from("Limite u32 de arestas CSR")))?;
            offsets.push(off_u32);
            for &(v, ek, w) in list.iter() {
                neighbors.push(v);
                edge_kinds.push(ek);
                edge_weights_cents.push(w);
                digest_acc.push_str(&format!("{u_idx}->{v}:{ek:?}:{w};"));
            }
        }
        let end_u32 = u32::try_from(neighbors.len())
            .map_err(|_| LakehouseError::BadRequest(String::from("Limite u32 de arestas CSR")))?;
        offsets.push(end_u32);

        let graph_sha256_hex = sha256_hex(digest_acc.as_bytes());
        let stats = GraphBuildStats {
            node_count: nodes.len(),
            directed_edge_count: neighbors.len(),
            graph_sha256_hex: graph_sha256_hex.clone(),
        };

        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = CsrInner {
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
        let hops = max_hops.clamp(1, 4);
        let g = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(&root_idx) = g.node_index.get(&(kind, entity_id.to_owned())) else {
            return Err(LakehouseError::NotFound(format!(
                "Entidade não indexada no grafo CSR: {kind:?}/{entity_id}"
            )));
        };

        let mut dist: Vec<Option<u8>> = vec![None; g.nodes.len()];
        let mut queue: VecDeque<u32> = VecDeque::new();
        dist[root_idx as usize] = Some(0);
        queue.push_back(root_idx);

        let mut partner_to_contractors: BTreeMap<String, (String, BTreeSet<String>)> = BTreeMap::new();
        let mut amendment_chains: BTreeSet<String> = BTreeSet::new();
        let mut nominal_matches: BTreeSet<String> = BTreeSet::new();
        let mut sanctioned_entities: BTreeSet<String> = BTreeSet::new();
        let mut seen_contract_nodes: BTreeSet<u32> = BTreeSet::new();
        let mut seen_amendment_nodes: BTreeSet<u32> = BTreeSet::new();
        let mut seen_sanction_edges: BTreeSet<(u32, u32)> = BTreeSet::new();
        let mut linked_contract_flow_cents: i64 = 0;
        let mut linked_amendment_flow_cents: i64 = 0;
        let mut linked_sanction_stock_cents: i64 = 0;
        let mut visited_count = 0usize;
        let mut visited_contractors: BTreeSet<u32> = BTreeSet::new();

        while let Some(u) = queue.pop_front() {
            visited_count += 1;
            if g.nodes[u as usize].kind == GraphEntityKind::Contractor {
                visited_contractors.insert(u);
            }
            let d_u = dist[u as usize].unwrap_or(0);
            if d_u >= hops {
                continue;
            }
            let start = g.offsets[u as usize] as usize;
            let end = g.offsets[u as usize + 1] as usize;
            for idx in start..end {
                let v = g.neighbors[idx];
                let ek = g.edge_kinds[idx];
                let w = g.edge_weights_cents[idx];

                let nu = &g.nodes[u as usize];
                let nv = &g.nodes[v as usize];

                if w > 0 {
                    match ek {
                        GraphEdgeKind::ContractedBy | GraphEdgeKind::ContractInTerritory => {
                            let contract_node_opt = if nu.kind == GraphEntityKind::Contract {
                                Some(u)
                            } else if nv.kind == GraphEntityKind::Contract {
                                Some(v)
                            } else {
                                None
                            };
                            if let Some(c_idx) = contract_node_opt
                                && seen_contract_nodes.insert(c_idx)
                            {
                                linked_contract_flow_cents =
                                    linked_contract_flow_cents.saturating_add(w);
                            }
                        }
                        GraphEdgeKind::FundedByAmendment
                        | GraphEdgeKind::AmendmentToTerritory
                        | GraphEdgeKind::MandateInTerritory => {
                            let amend_node_opt = if nu.kind == GraphEntityKind::Amendment {
                                Some(u)
                            } else if nv.kind == GraphEntityKind::Amendment {
                                Some(v)
                            } else {
                                None
                            };
                            if let Some(a_idx) = amend_node_opt
                                && seen_amendment_nodes.insert(a_idx)
                            {
                                linked_amendment_flow_cents =
                                    linked_amendment_flow_cents.saturating_add(w);
                            }
                        }
                        GraphEdgeKind::SanctionedBy => {
                            let edge_pair = if u <= v { (u, v) } else { (v, u) };
                            if seen_sanction_edges.insert(edge_pair) {
                                linked_sanction_stock_cents =
                                    linked_sanction_stock_cents.saturating_add(w);
                            }
                        }
                        _ => {}
                    }
                }

                if ek == GraphEdgeKind::PartnerOf {
                    if nu.kind == GraphEntityKind::Partner
                        && nv.kind == GraphEntityKind::Contractor
                    {
                        partner_to_contractors
                            .entry(nu.id.clone())
                            .or_insert_with(|| (nu.label.clone(), BTreeSet::new()))
                            .1
                            .insert(nv.label.clone());
                    } else if nv.kind == GraphEntityKind::Partner
                        && nu.kind == GraphEntityKind::Contractor
                    {
                        partner_to_contractors
                            .entry(nv.id.clone())
                            .or_insert_with(|| (nv.label.clone(), BTreeSet::new()))
                            .1
                            .insert(nu.label.clone());
                    }
                }
                if ek == GraphEdgeKind::NominalMatchHomonymyCheck {
                    let (a_lbl, b_lbl) = if u <= v {
                        (&nu.label, &nv.label)
                    } else {
                        (&nv.label, &nu.label)
                    };
                    nominal_matches.insert(format!(
                        "{a_lbl} <-> {b_lbl} (verificar homonímia)"
                    ));
                }
                if matches!(
                    ek,
                    GraphEdgeKind::FundedByAmendment
                        | GraphEdgeKind::AmendmentToTerritory
                        | GraphEdgeKind::MandateInTerritory
                ) {
                    amendment_chains.insert(format!("{} -> {}", nu.label, nv.label));
                }
                if ek == GraphEdgeKind::SanctionedBy {
                    let (ctr_lbl, sanc_lbl) = if nu.kind == GraphEntityKind::Contractor {
                        (&nu.label, &nv.label)
                    } else {
                        (&nv.label, &nu.label)
                    };
                    sanctioned_entities.insert(format!("{ctr_lbl} => {sanc_lbl}"));
                }

                if dist[v as usize].is_none() {
                    dist[v as usize] = Some(d_u + 1);
                    queue.push_back(v);
                }
            }
        }

        let shared_partner_rings: Vec<String> = partner_to_contractors
            .into_values()
            .filter(|(_, ctrs)| ctrs.len() > 1)
            .map(|(partner_label, ctrs)| {
                let joined: Vec<String> = ctrs.into_iter().collect();
                format!("Sócio comum '{partner_label}' em [{}]", joined.join(", "))
            })
            .collect();

        let homonymy_verification_required = !nominal_matches.is_empty();
        let total_linked_cents =
            linked_contract_flow_cents.saturating_add(linked_amendment_flow_cents);

        let mut seen_root8: BTreeSet<String> = BTreeSet::new();
        let mut seen_siblings: BTreeSet<u32> = BTreeSet::new();
        let mut candidates: Vec<(bool, String, String)> = Vec::new();
        for ctr_idx in visited_contractors {
            let Some(root8) = extract_cnpj_root8_from_contractor(&g.nodes[ctr_idx as usize]) else {
                continue;
            };
            if !seen_root8.insert(root8.clone()) {
                continue;
            }
            let Some(group) = g.root8_to_contractors.get(&root8) else {
                continue;
            };
            if group.len() < 2 {
                continue;
            }
            for &sib_idx in group {
                if sib_idx == ctr_idx || !seen_siblings.insert(sib_idx) {
                    continue;
                }
                let sib_start = g.offsets[sib_idx as usize] as usize;
                let sib_end = g.offsets[sib_idx as usize + 1] as usize;
                let has_sanction = g.edge_kinds[sib_start..sib_end]
                    .iter()
                    .any(|&ek| ek == GraphEdgeKind::SanctionedBy);
                candidates.push((
                    has_sanction,
                    root8.clone(),
                    g.nodes[sib_idx as usize].label.clone(),
                ));
            }
        }
        candidates.sort_by(|a, b| (!a.0).cmp(&(!b.0)).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
        let total_candidates = candidates.len();
        let mut shared_cnpj_root_branches: Vec<String> = candidates
            .into_iter()
            .take(32)
            .map(|(has_sanction, root8, label)| {
                if has_sanction {
                    format!("Raiz CNPJ {root8}: {label} [filial com sanção ativa — verificar grupo econômico]")
                } else {
                    format!("Raiz CNPJ {root8}: {label} [mesma raiz CNPJ]")
                }
            })
            .collect();
        if total_candidates > 32 {
            shared_cnpj_root_branches.push(format!(
                "... (+{} outras filiais com mesma raiz CNPJ omitidas)",
                total_candidates - 32
            ));
        }

        Ok(GraphRiskReport {
            root: g.nodes[root_idx as usize].clone(),
            hops_explored: hops,
            visited_nodes_count: visited_count,
            shared_partner_rings,
            amendment_to_contractor_chains: amendment_chains.into_iter().collect(),
            nominal_mandate_matches: nominal_matches.into_iter().collect(),
            sanctioned_entities: sanctioned_entities.into_iter().collect(),
            homonymy_verification_required,
            linked_contract_flow_cents,
            linked_amendment_flow_cents,
            linked_sanction_stock_cents,
            total_linked_cents,
            graph_sha256_hex: g.graph_sha256_hex.clone(),
            shared_cnpj_root_branches,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csr_detects_shared_partner_ring_and_flags_homonymy() {
        let graph = CsrCivicGraph::new();
        let nodes = vec![
            GraphNode {
                kind: GraphEntityKind::Contractor,
                id: String::from("c1"),
                label: String::from("Empresa Alfa"),
            },
            GraphNode {
                kind: GraphEntityKind::Contractor,
                id: String::from("c2"),
                label: String::from("Empresa Beta"),
            },
            GraphNode {
                kind: GraphEntityKind::Partner,
                id: String::from("p1"),
                label: String::from("Fulano da Silva"),
            },
            GraphNode {
                kind: GraphEntityKind::Mandate,
                id: String::from("m1"),
                label: String::from("Fulano da Silva (Deputado)"),
            },
        ];
        let edges = vec![
            GraphEdgeInput {
                from_kind: GraphEntityKind::Partner,
                from_id: String::from("p1"),
                to_kind: GraphEntityKind::Contractor,
                to_id: String::from("c1"),
                edge_kind: GraphEdgeKind::PartnerOf,
                weight_cents: 0,
            },
            GraphEdgeInput {
                from_kind: GraphEntityKind::Partner,
                from_id: String::from("p1"),
                to_kind: GraphEntityKind::Contractor,
                to_id: String::from("c2"),
                edge_kind: GraphEdgeKind::PartnerOf,
                weight_cents: 0,
            },
            GraphEdgeInput {
                from_kind: GraphEntityKind::Partner,
                from_id: String::from("p1"),
                to_kind: GraphEntityKind::Mandate,
                to_id: String::from("m1"),
                edge_kind: GraphEdgeKind::NominalMatchHomonymyCheck,
                weight_cents: 0,
            },
        ];
        let stats = graph.rebuild_from_edges(&nodes, &edges).unwrap();
        assert_eq!(stats.node_count, 4);

        let report = graph
            .analyze_entity_neighborhood(GraphEntityKind::Contractor, "c1", 3)
            .unwrap();
        assert_eq!(report.shared_partner_rings.len(), 1);
        assert!(report.homonymy_verification_required);
        assert_eq!(report.nominal_mandate_matches.len(), 1);
    }

    #[test]
    fn csr_detects_cgu_sanction_chain_through_contract() {
        let graph = CsrCivicGraph::new();
        let nodes = vec![
            GraphNode {
                kind: GraphEntityKind::Territory,
                id: String::from("br-pe-recife"),
                label: String::from("Recife"),
            },
            GraphNode {
                kind: GraphEntityKind::Contract,
                id: String::from("pc-1"),
                label: String::from("CT-01"),
            },
            GraphNode {
                kind: GraphEntityKind::Contractor,
                id: String::from("ctr-1"),
                label: String::from("Empresa Sancionada"),
            },
            GraphNode {
                kind: GraphEntityKind::Sanction,
                id: String::from("cgu:CEIS:1002"),
                label: String::from("CGU CEIS 1002 (IMPEDIMENTO)"),
            },
        ];
        let edges = vec![
            GraphEdgeInput {
                from_kind: GraphEntityKind::Contractor,
                from_id: String::from("ctr-1"),
                to_kind: GraphEntityKind::Contract,
                to_id: String::from("pc-1"),
                edge_kind: GraphEdgeKind::ContractedBy,
                weight_cents: 500_000,
            },
            GraphEdgeInput {
                from_kind: GraphEntityKind::Contract,
                from_id: String::from("pc-1"),
                to_kind: GraphEntityKind::Territory,
                to_id: String::from("br-pe-recife"),
                edge_kind: GraphEdgeKind::ContractedBy,
                weight_cents: 500_000,
            },
            GraphEdgeInput {
                from_kind: GraphEntityKind::Contractor,
                from_id: String::from("ctr-1"),
                to_kind: GraphEntityKind::Sanction,
                to_id: String::from("cgu:CEIS:1002"),
                edge_kind: GraphEdgeKind::SanctionedBy,
                weight_cents: 100_000,
            },
        ];
        graph.rebuild_from_edges(&nodes, &edges).unwrap();
        let rep = graph
            .analyze_entity_neighborhood(GraphEntityKind::Territory, "br-pe-recife", 3)
            .unwrap();
        assert_eq!(rep.sanctioned_entities.len(), 1);
        assert!(rep.sanctioned_entities[0].contains("CGU CEIS 1002"));
    }

    #[test]
    fn sqlite_rebuild_ingests_multi_issuer_sanctions_and_preserves_cgu_compat() {
        let conn = Connection::open_in_memory().expect("mem");
        let db = CivicSqlDb::from_sqlite_connection(conn);
        db.init_schema().expect("schema");

        let meta = serde_json::json!({
            "cgu_sanctions": [
                {"registry": "CEIS", "code": "1002", "category": "IMPEDIMENTO", "fine_cents": 100_000}
            ],
            "tcu_certidoes": [
                {"emissor": "TCU", "tipo": "Inidôneos", "situacao": "CONSTA", "descricao": "Licitantes Inidôneos"},
                {"emissor": "CNJ", "tipo": "CNIA", "situacao": "CONSTA", "descricao": "Improbidade Administrativa"},
                {"emissor": "Portal da Transparência", "tipo": "CNEP", "situacao": "NADA_CONSTA", "descricao": "CNEP"}
            ],
            "ibama_sanctions": [
                {"registry": "AUTO_INFRACAO", "code": "IB-77", "category": "Desmatamento Ilegal", "fine_cents": 250_000}
            ],
            "pgfn_divida_ativa": {
                "inscricoes_count": 2,
                "total_consolidado_cents": 500_000,
                "sample_inscricoes": ["CDA-999"]
            }
        })
        .to_string();

        db.in_transaction(|tx| {
            use capiba_store::sql_db::SqlParam;
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code)
                 VALUES ('educacao', 'Educação', '12') ON CONFLICT DO NOTHING",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
                 VALUES ('pref-recife', 'Prefeitura', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, metadata_json, created_at)
                 VALUES ('ctr-multi', '12.345.678/0001-99', 'Multi Sancionada LTDA', 'PNCP', ?1, '2026-01-01T00:00:00Z')",
                &[SqlParam::from(meta.as_str())],
            )?;
            tx.execute(
                "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, source_name, updated_at)
                 VALUES ('pc-multi', 'CT-MULTI', 'ctr-multi', 'pref-recife', 'br-pe-recife', 'educacao', 'Obra', 1_000_000, '2026-01-01', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let graph = CsrCivicGraph::new();
        graph.rebuild_from_sql(&db).expect("rebuild");

        let rep = graph
            .analyze_entity_neighborhood(GraphEntityKind::Territory, "br-pe-recife", 3)
            .expect("analyze");
        assert_eq!(rep.sanctioned_entities.len(), 5, "CGU + TCU + CNJ + IBAMA + PGFN (NADA_CONSTA skipped)");
        assert!(rep.sanctioned_entities.iter().any(|s| s.contains("CGU CEIS 1002")));
        assert!(rep.sanctioned_entities.iter().any(|s| s.contains("TCU Inidôneos")));
        assert!(rep.sanctioned_entities.iter().any(|s| s.contains("CNJ CNIA")));
        assert!(rep.sanctioned_entities.iter().any(|s| s.contains("IBAMA AUTO_INFRACAO IB-77")));
        assert!(rep.sanctioned_entities.iter().any(|s| s.contains("PGFN SIDA CDA-999")));
        assert_eq!(rep.linked_contract_flow_cents, 1_000_000);
        assert_eq!(rep.total_linked_cents, 1_000_000);
        assert_eq!(
            rep.linked_sanction_stock_cents, 850_000,
            "multi-issuer sanctions (CGU 100k + IBAMA 250k + PGFN 500k) must all sum without collapse"
        );
    }

    #[test]
    fn homonym_partners_with_distinct_pdoc_hash_do_not_form_false_ring() {
        let graph = CsrCivicGraph::new();
        let nodes = vec![
            GraphNode {
                kind: GraphEntityKind::Territory,
                id: String::from("br-pe-recife"),
                label: String::from("Recife"),
            },
            GraphNode {
                kind: GraphEntityKind::Contractor,
                id: String::from("c1"),
                label: String::from("Empresa Alfa"),
            },
            GraphNode {
                kind: GraphEntityKind::Contractor,
                id: String::from("c2"),
                label: String::from("Empresa Beta"),
            },
            GraphNode {
                kind: GraphEntityKind::Contract,
                id: String::from("k1"),
                label: String::from("CT-1"),
            },
            GraphNode {
                kind: GraphEntityKind::Contract,
                id: String::from("k2"),
                label: String::from("CT-2"),
            },
            GraphNode {
                kind: GraphEntityKind::Partner,
                id: String::from("pdoc-1"),
                label: String::from("João da Silva"),
            },
            GraphNode {
                kind: GraphEntityKind::Partner,
                id: String::from("pdoc-2"),
                label: String::from("João da Silva"),
            },
        ];
        let edges = vec![
            GraphEdgeInput {
                from_kind: GraphEntityKind::Partner,
                from_id: String::from("pdoc-1"),
                to_kind: GraphEntityKind::Contractor,
                to_id: String::from("c1"),
                edge_kind: GraphEdgeKind::PartnerOf,
                weight_cents: 0,
            },
            GraphEdgeInput {
                from_kind: GraphEntityKind::Partner,
                from_id: String::from("pdoc-2"),
                to_kind: GraphEntityKind::Contractor,
                to_id: String::from("c2"),
                edge_kind: GraphEdgeKind::PartnerOf,
                weight_cents: 0,
            },
            GraphEdgeInput {
                from_kind: GraphEntityKind::Contractor,
                from_id: String::from("c1"),
                to_kind: GraphEntityKind::Contract,
                to_id: String::from("k1"),
                edge_kind: GraphEdgeKind::ContractedBy,
                weight_cents: 100_000,
            },
            GraphEdgeInput {
                from_kind: GraphEntityKind::Contract,
                from_id: String::from("k1"),
                to_kind: GraphEntityKind::Territory,
                to_id: String::from("br-pe-recife"),
                edge_kind: GraphEdgeKind::ContractInTerritory,
                weight_cents: 0,
            },
            GraphEdgeInput {
                from_kind: GraphEntityKind::Contractor,
                from_id: String::from("c2"),
                to_kind: GraphEntityKind::Contract,
                to_id: String::from("k2"),
                edge_kind: GraphEdgeKind::ContractedBy,
                weight_cents: 200_000,
            },
            GraphEdgeInput {
                from_kind: GraphEntityKind::Contract,
                from_id: String::from("k2"),
                to_kind: GraphEntityKind::Territory,
                to_id: String::from("br-pe-recife"),
                edge_kind: GraphEdgeKind::ContractInTerritory,
                weight_cents: 0,
            },
        ];
        graph.rebuild_from_edges(&nodes, &edges).unwrap();
        let rep = graph
            .analyze_entity_neighborhood(GraphEntityKind::Territory, "br-pe-recife", 4)
            .unwrap();
        assert!(
            rep.shared_partner_rings.is_empty(),
            "homonym partners with distinct pdoc_hash must not form a false ring: {:?}",
            rep.shared_partner_rings
        );
    }

    #[test]
    fn homonymy_mandate_match_respects_territorial_uf_scope() {
        let conn = Connection::open_in_memory().expect("mem");
        let db = CivicSqlDb::from_sqlite_connection(conn);
        db.init_schema().expect("schema");

        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES
                    ('br-pe-recife', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z'),
                    ('recife-rpa-1', 'br-pe-recife', 'neighborhood', 'RPA 1 Recife', '2026-01-01T00:00:00Z'),
                    ('br-pe-olinda', NULL, 'municipality', 'Olinda', '2026-01-01T00:00:00Z'),
                    ('br-rs-porto-alegre', NULL, 'municipality', 'Porto Alegre', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code)
                 VALUES ('educacao', 'Educação', '12') ON CONFLICT DO NOTHING",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
                 VALUES
                    ('pref-recife', 'Pref Recife', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z'),
                    ('cam-olinda', 'Câmara Olinda', 'legislative', 'legislative_house', 'municipal', '2026-01-01T00:00:00Z'),
                    ('cam-poa', 'Câmara POA', 'legislative', 'legislative_house', 'municipal', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
                 VALUES
                    ('cam-olinda', 'br-pe-olinda', 'primary'),
                    ('cam-poa', 'br-rs-porto-alegre', 'primary')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, term_start, status, created_at)
                 VALUES
                    ('m-pe', 'cam-olinda', 'Carlos Alberto Santos', 'Vereador PE', '2025-01-01', 'active', '2025-01-01T00:00:00Z'),
                    ('m-rs', 'cam-poa', 'Carlos Alberto Santos', 'Vereador RS', '2025-01-01', 'active', '2025-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
                 VALUES ('ctr-pe', '11.222.333/0001-44', 'Construtora PE LTDA', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
                 VALUES ('ctr-pe', 'Carlos Alberto Santos', 'doc-carlos-pe', 'Sócio', 2025, 'RFB')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, source_name, updated_at)
                 VALUES ('pc-pe', 'CT-PE', 'ctr-pe', 'pref-recife', 'recife-rpa-1', 'educacao', 'Obra', 100000, '2026-01-01', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed scope");

        let graph = CsrCivicGraph::new();
        graph.rebuild_from_sql(&db).expect("rebuild");
        let rep = graph
            .analyze_entity_neighborhood(GraphEntityKind::Contractor, "ctr-pe", 2)
            .expect("analyze");
        assert!(rep.homonymy_verification_required);
        assert_eq!(rep.nominal_mandate_matches.len(), 1);
        assert!(rep.nominal_mandate_matches[0].contains("Vereador PE"));
        assert!(!rep.nominal_mandate_matches[0].contains("Vereador RS"));
    }

    #[test]
    fn bfs_does_not_double_count_flows_and_separates_sanction_stock() {
        let conn = Connection::open_in_memory().expect("mem");
        let db = CivicSqlDb::from_sqlite_connection(conn);
        db.init_schema().expect("schema");

        let meta = serde_json::json!({
            "cgu_sanctions": [
                {"registry": "CEIS", "code": "9001", "category": "IMPEDIMENTO", "fine_cents": 500_000}
            ]
        })
        .to_string();

        db.in_transaction(|tx| {
            use capiba_store::sql_db::SqlParam;
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code)
                 VALUES ('educacao', 'Educação', '12') ON CONFLICT DO NOTHING",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
                 VALUES ('pref-recife', 'Pref Recife', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, term_start, status, created_at)
                 VALUES ('m-rec', 'pref-recife', 'Maria Silva Sauro', 'Prefeita', '2025-01-01', 'active', '2025-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, metadata_json, created_at)
                 VALUES ('ctr-flow', '33.444.555/0001-66', 'Fluxo LTDA', 'PNCP', ?1, '2026-01-01T00:00:00Z')",
                &[SqlParam::from(meta.as_str())],
            )?;
            tx.execute(
                "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, source_name, updated_at)
                 VALUES ('pc-flow', 'CT-FLOW', 'ctr-flow', 'pref-recife', 'br-pe-recife', 'educacao', 'Obra', 1_000_000, '2026-01-01', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO parliamentary_amendments (id, mandate_id, territory_id, policy_domain_code, fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at)
                 VALUES ('am-flow', 'm-rec', 'br-pe-recife', 'educacao', 2026, 300_000, 0, 'Emenda teste', 'Transparencia', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed flow");

        let graph = CsrCivicGraph::new();
        graph.rebuild_from_sql(&db).expect("rebuild");
        let rep = graph
            .analyze_entity_neighborhood(GraphEntityKind::Territory, "br-pe-recife", 4)
            .expect("analyze");
        assert_eq!(rep.linked_contract_flow_cents, 1_000_000);
        assert_eq!(rep.linked_amendment_flow_cents, 300_000);
        assert_eq!(rep.total_linked_cents, 1_300_000);
        assert_eq!(rep.linked_sanction_stock_cents, 500_000);

        let g = graph.inner.read().unwrap();
        assert!(g.edge_kinds.contains(&GraphEdgeKind::ContractInTerritory));
        assert!(g.edge_kinds.contains(&GraphEdgeKind::AmendmentToTerritory));
        assert!(!g.edge_kinds.contains(&GraphEdgeKind::MandateInTerritory));
    }

    #[cfg(feature = "postgres")]
    #[test]
    fn postgres_csr_graph_rebuild_from_sql_works() {
        let require_pg = std::env::var("CAPIBA_REQUIRE_PG_TESTS").as_deref() == Ok("1");
        let pg_url = match std::env::var("CAPIBA_TEST_POSTGRES_URL") {
            Ok(v) if !v.trim().is_empty() => v,
            _ if require_pg => {
                panic!("CAPIBA_REQUIRE_PG_TESTS=1 exige CAPIBA_TEST_POSTGRES_URL definida");
            }
            _ => return,
        };

        use capiba_store::sql_db::SqlParam;

        let db = CivicSqlDb::connect_postgres(&pg_url).expect("connect pg");
        db.init_schema().expect("init pg schema");

        let suffix = "pg_csr_test";
        let terr_id = format!("terr-{suffix}");
        let auth_id = format!("auth-{suffix}");
        let c1_id = format!("ctr-1-{suffix}");
        let c2_id = format!("ctr-2-{suffix}");
        let m_id = format!("mand-{suffix}");
        let pc_id = format!("pubctr-{suffix}");
        let am_id = format!("amend-{suffix}");
        let doc_hash = format!("doc-hash-{suffix}");

        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES (?1, NULL, 'municipality', 'Recife PG Graph', '2026-01-01T00:00:00Z')
                 ON CONFLICT(id) DO NOTHING",
                &[SqlParam::from(terr_id.as_str())],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at)
                 VALUES (?1, 'Prefeitura Teste PG', 'executive', 'executive_head', 'municipal', 1, 15, 1, '2026-01-01T00:00:00Z')
                 ON CONFLICT(id) DO NOTHING",
                &[SqlParam::from(auth_id.as_str())],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at)
                 VALUES (?1, '11.111.111/0001-11', 'Empresa PG Alfa LTDA', 'PG Alfa', 'empresa_privada', 'Teste', '2026-01-01T00:00:00Z'),
                        (?2, '22.222.222/0001-22', 'Empresa PG Beta LTDA', 'PG Beta', 'empresa_privada', 'Teste', '2026-01-01T00:00:00Z')
                 ON CONFLICT(id) DO NOTHING",
                &[SqlParam::from(c1_id.as_str()), SqlParam::from(c2_id.as_str())],
            )?;
            tx.execute(
                "INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, term_start, status, created_at)
                 VALUES (?1, ?2, 'Maria Teste Silva', 'Vereadora', '2025-01-01', 'active', '2025-01-01T00:00:00Z')
                 ON CONFLICT(id) DO NOTHING",
                &[SqlParam::from(m_id.as_str()), SqlParam::from(auth_id.as_str())],
            )?;
            tx.execute(
                "INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
                 VALUES (?1, 'Maria Teste Silva', ?3, 'Sócio-Administrador', 2025, 'RFB'),
                        (?2, 'Maria Teste Silva', ?3, 'Sócio-Administrador', 2025, 'RFB')
                 ON CONFLICT(contractor_id, partner_doc_hash, reference_year) DO NOTHING",
                &[
                    SqlParam::from(c1_id.as_str()),
                    SqlParam::from(c2_id.as_str()),
                    SqlParam::from(doc_hash.as_str()),
                ],
            )?;
            tx.execute(
                "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, amendments_value_cents, paid_value_cents, start_date, status, source_name, updated_at)
                 VALUES (?1, 'CT-PG-001', ?2, ?3, ?4, 'educacao', 'Obra escola PG', 500000, 100000, 200000, '2026-02-01', 'active', 'PNCP', '2026-02-01T00:00:00Z')
                 ON CONFLICT(id) DO NOTHING",
                &[
                    SqlParam::from(pc_id.as_str()),
                    SqlParam::from(c1_id.as_str()),
                    SqlParam::from(auth_id.as_str()),
                    SqlParam::from(terr_id.as_str()),
                ],
            )?;
            tx.execute(
                "INSERT INTO parliamentary_amendments (id, mandate_id, territory_id, policy_domain_code, fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at)
                 VALUES (?1, ?2, ?3, 'educacao', 2026, 300000, 0, 'Emenda PG teste', 'Transparencia', '2026-02-01T00:00:00Z')
                 ON CONFLICT(id) DO NOTHING",
                &[
                    SqlParam::from(am_id.as_str()),
                    SqlParam::from(m_id.as_str()),
                    SqlParam::from(terr_id.as_str()),
                ],
            )?;
            Ok(())
        })
        .expect("seed pg graph");

        let graph = CsrCivicGraph::new();
        let stats = graph.rebuild_from_sql(&db).expect("rebuild_from_sql pg");
        assert!(stats.node_count >= 6);
        assert!(stats.directed_edge_count >= 10);

        let report = graph
            .analyze_entity_neighborhood(GraphEntityKind::Contractor, &c1_id, 4)
            .expect("analyze pg contractor");
        assert!(report.homonymy_verification_required);
        assert!(!report.shared_partner_rings.is_empty());
        assert!(report.total_linked_cents >= 600_000);

        let _ = db.in_transaction(|tx| {
            tx.execute("DELETE FROM parliamentary_amendments WHERE id = ?1", &[SqlParam::from(am_id.as_str())])?;
            tx.execute("DELETE FROM public_contracts WHERE id = ?1", &[SqlParam::from(pc_id.as_str())])?;
            tx.execute("DELETE FROM contractor_partners_qsa WHERE partner_doc_hash = ?1", &[SqlParam::from(doc_hash.as_str())])?;
            tx.execute("DELETE FROM mandates WHERE id = ?1", &[SqlParam::from(m_id.as_str())])?;
            tx.execute("DELETE FROM contractors WHERE id IN (?1, ?2)", &[SqlParam::from(c1_id.as_str()), SqlParam::from(c2_id.as_str())])?;
            tx.execute("DELETE FROM authority_units WHERE id = ?1", &[SqlParam::from(auth_id.as_str())])?;
            tx.execute("DELETE FROM territories WHERE id = ?1", &[SqlParam::from(terr_id.as_str())])?;
            Ok(())
        });
    }

    #[test]
    fn expired_and_suspended_sanctions_are_excluded_while_active_sanctions_remain() {
        let meta = serde_json::json!({
            "cgu_sanctioned": true,
            "cgu_sanctions": [
                {
                    "registry": "CEIS",
                    "code": "EXP-ISO",
                    "category": "Inidoneidade",
                    "end_date": "2024-05-01",
                    "fine_cents": 100_000
                },
                {
                    "registry": "CNEP",
                    "code": "EXP-BR",
                    "category": "Multa",
                    "data_fim": "31/12/2025",
                    "fine_cents": 200_000
                },
                {
                    "registry": "CEPIM",
                    "code": "SUSP-1",
                    "category": "Impedimento",
                    "situacao": "SUSPENSA JUDICIALMENTE",
                    "end_date": "2029-12-31",
                    "fine_cents": 300_000
                },
                {
                    "registry": "CEIS",
                    "code": "ACT-1",
                    "category": "Impedimento Vigente",
                    "end_date": "2029-12-31",
                    "fine_cents": 400_000
                },
                {
                    "registry": "CNEP",
                    "code": "ACT-OPEN",
                    "category": "Sem fim definido",
                    "end_date": "Sem informação",
                    "fine_cents": 150_000
                }
            ]
        });
        let active = extract_multi_issuer_sanctions_as_of(&meta, "12345678000199", "2026-12-05");
        let ids: Vec<&str> = active.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(active.len(), 2, "only active sanctions should remain: {active:?}");
        assert!(ids.contains(&"cgu:CEIS:ACT-1:12345678000199"));
        assert!(ids.contains(&"cgu:CNEP:ACT-OPEN:12345678000199"));
        assert!(has_active_sanction_as_of(&meta, "2026-12-05"));

        let only_expired = serde_json::json!({
            "cgu_sanctioned": true,
            "cgu_sanctions": [
                { "registry": "CEIS", "code": "EXP-1", "end_date": "2021-01-01" },
                { "registry": "CNEP", "code": "SUSP-2", "situacao": "CUMPRIDA", "end_date": "2029-01-01" }
            ]
        });
        assert!(extract_multi_issuer_sanctions_as_of(&only_expired, "12345678000199", "2026-12-05").is_empty());
        assert!(!has_active_sanction_as_of(&only_expired, "2026-12-05"));

        // Non-ASCII multibyte straddling byte index 10 must return None instead of panicking;
        // future start_date must also be excluded as-of historical reference date.
        let utf8_and_future = serde_json::json!({
            "cgu_sanctioned": true,
            "cgu_sanctions": [
                { "registry": "CEIS", "code": "UTF8-ISO", "end_date": "2025-02-0á" },
                { "registry": "CEIS", "code": "UTF8-BR", "data_fim": "10/02/202á" },
                { "registry": "CNEP", "code": "FUTURE-1", "start_date": "2026-06-01", "end_date": "2029-12-31" }
            ]
        });
        assert_eq!(parse_sanction_date_ymd("2025-02-0á"), None);
        assert_eq!(parse_sanction_date_ymd("10/02/202á"), None);
        assert_eq!(parse_sanction_date_ymd("2025-02-29"), None);
        assert_eq!(parse_sanction_date_ymd("2025-02-31"), None);
        assert_eq!(parse_sanction_date_ymd("2025-04-31"), None);
        assert_eq!(parse_sanction_date_ymd("29/02/2025"), None);
        assert_eq!(parse_sanction_date_ymd("+202-01-01"), None);
        assert_eq!(
            parse_sanction_date_ymd("2024-02-29"),
            Some(String::from("2024-02-29"))
        );
        assert_eq!(
            parse_sanction_date_ymd("29/02/2024"),
            Some(String::from("2024-02-29"))
        );
        let as_of_jan =
            extract_multi_issuer_sanctions_as_of(&utf8_and_future, "12345678000199", "2026-01-15");
        assert_eq!(
            as_of_jan.len(),
            2,
            "FUTURE-1 must be excluded on 2026-01-15 while malformed dates do not panic: {as_of_jan:?}"
        );
        assert!(!as_of_jan.iter().any(|(id, _, _)| id.contains("FUTURE-1")));
        assert_eq!(
            extract_multi_issuer_sanctions_as_of(&utf8_and_future, "12345678000199", "2026-12-05")
                .len(),
            3,
            "when end_date is malformed (UTF-8), fallback keeps non-future entries while FUTURE-1 is active on 2026-12-05"
        );

        // P1-3B2 Gatecrasher: match_scope == "cnpj_root_8", situacoes suspensas/parceladas e vazamento futuro sem start_date
        let root8_group = serde_json::json!({
            "pgfn_sanctions": [{
                "registry": "SIDA",
                "code": "INS-FILIAL",
                "match_scope": "cnpj_root_8",
                "situacao": "ATIVA"
            }],
            "pgfn_divida_ativa": {
                "match_scope": "cnpj_root_8",
                "inscricoes_count": 3,
                "total_consolidado_brl": 900_000.0,
                "situacoes": ["EM COBRANCA"]
            }
        });
        assert!(extract_multi_issuer_sanctions_as_of(&root8_group, "12345678000199", "2026-12-05").is_empty());
        assert!(!has_active_sanction_as_of(&root8_group, "2026-12-05"));

        let inactive_pgfn = serde_json::json!({
            "pgfn_divida_ativa": {
                "match_scope": "cnpj14_exact",
                "inscricoes_count": 2,
                "total_consolidado_brl": 120_000.0,
                "situacoes": ["SUSPENSA", "PARCELADA"],
                "ref_period": "2024-Q1"
            }
        });
        assert!(!has_active_sanction_as_of(&inactive_pgfn, "2026-12-05"));

        let future_pgfn = serde_json::json!({
            "pgfn_sanctions": [{
                "registry": "SIDA",
                "code": "INS-2026",
                "match_scope": "cnpj14_exact",
                "situacao": "ATIVA",
                "ref_period": "2026-Q3",
                "checked_at": "2026-08-01T00:00:00Z"
            }],
            "pgfn_divida_ativa": {
                "match_scope": "cnpj14_exact",
                "inscricoes_count": 1,
                "total_consolidado_brl": 50_000.0,
                "situacoes": ["ATIVA"],
                "ref_period": "2026-Q3"
            }
        });
        assert!(!has_active_sanction_as_of(&future_pgfn, "2024-03-10"));
        assert!(has_active_sanction_as_of(&future_pgfn, "2026-09-01"));

        let dated_pgfn = serde_json::json!({
            "pgfn_sanctions": [{
                "registry": "SIDA",
                "code": "INS-OLD",
                "match_scope": "cnpj14_exact",
                "situacao": "ATIVA",
                "data_inscricao": "2023-05-01"
            }]
        });
        assert!(has_active_sanction_as_of(&dated_pgfn, "2024-03-10"));

        // P1-A / P1-B: formato exato pareado de compras_pgfn_tcu.rs (situacoes/checked_at apenas no pai) + today_ymd UTF-8
        let paired_inactive = serde_json::json!({
            "pgfn_divida_ativa": {
                "match_scope": "cnpj14_exact",
                "inscricoes_count": 2,
                "total_consolidado_brl": 120_000.0,
                "situacoes": ["SUSPENSA", "PARCELADA"],
                "ref_period": "2024-Q1",
                "checked_at": "2024-06-01T00:00:00Z"
            },
            "pgfn_sanctions": [{
                "issuer": "PGFN",
                "registry": "PGFN-SIDA",
                "code": "PGFN-SIDA",
                "category": "Divida Ativa SIDA",
                "fine_cents": 12_000_000,
                "match_scope": "cnpj14_exact"
            }]
        });
        assert!(!has_active_sanction_as_of(&paired_inactive, "2026-12-05"));

        let paired_future = serde_json::json!({
            "pgfn_divida_ativa": {
                "match_scope": "cnpj14_exact",
                "inscricoes_count": 1,
                "total_consolidado_brl": 90_000.0,
                "situacoes": ["ATIVA"],
                "ref_period": "2026-Q3",
                "checked_at": "2026-08-01T00:00:00Z"
            },
            "pgfn_sanctions": [{
                "issuer": "PGFN",
                "registry": "PGFN-SIDA",
                "code": "PGFN-SIDA",
                "category": "Divida Ativa SIDA",
                "fine_cents": 9_000_000,
                "match_scope": "cnpj14_exact"
            }]
        });
        assert!(!has_active_sanction_as_of(&paired_future, "2024-03-10"));
        let _no_panic_utf8 = has_active_sanction_as_of(&paired_future, "€€");
        assert!(has_active_sanction_as_of(&paired_future, "2026-09-01"));

        // Round 3 P2: formato "QN/YYYY" separado de `is_principal == false` para testar cada guarda de forma independente
        let br_quarter_principal = serde_json::json!({
            "pgfn_divida_ativa": {
                "match_scope": "cnpj14_exact",
                "inscricoes_count": 1,
                "total_consolidado_brl": 50_000.0,
                "situacoes": ["ATIVA"],
                "ref_period": "Q3/2026",
                "is_principal": true
            }
        });
        assert!(!has_active_sanction_as_of(&br_quarter_principal, "2026-06-01"));
        assert!(has_active_sanction_as_of(&br_quarter_principal, "2026-09-01"));

        let coobligated_non_principal = serde_json::json!({
            "pgfn_divida_ativa": {
                "match_scope": "cnpj14_exact",
                "inscricoes_count": 1,
                "total_consolidado_brl": 50_000.0,
                "situacoes": ["ATIVA"],
                "ref_period": "2024-Q1",
                "is_principal": false
            }
        });
        assert!(!has_active_sanction_as_of(&coobligated_non_principal, "2026-09-01"));
    }

    #[test]
    fn shared_cnpj_root8_index_surfaces_sanctioned_branch_first_without_clique_edges() {
        let graph = CsrCivicGraph::new();
        let nodes = vec![
            GraphNode {
                kind: GraphEntityKind::Contractor,
                id: String::from("ctr-matriz"),
                label: String::from("Grupo Alfa Matriz (12345678000195)"),
            },
            GraphNode {
                kind: GraphEntityKind::Contractor,
                id: String::from("ctr-filial-sanc"),
                label: String::from("Grupo Alfa Filial 02 (12.345.678/0002-76)"),
            },
            GraphNode {
                kind: GraphEntityKind::Contractor,
                id: String::from("ctr-filial-limpa"),
                label: String::from("Grupo Alfa Filial 03 (12345678000357)"),
            },
            GraphNode {
                kind: GraphEntityKind::Sanction,
                id: String::from("cgu:ceis:99"),
                label: String::from("CEIS Inidônea"),
            },
        ];
        let edges = vec![GraphEdgeInput {
            from_kind: GraphEntityKind::Contractor,
            from_id: String::from("ctr-filial-sanc"),
            to_kind: GraphEntityKind::Sanction,
            to_id: String::from("cgu:ceis:99"),
            edge_kind: GraphEdgeKind::SanctionedBy,
            weight_cents: 500_000,
        }];
        let stats = graph.rebuild_from_edges(&nodes, &edges).expect("rebuild");
        assert_eq!(stats.directed_edge_count, 2, "O(N) root8 index must not synthesize clique edges");

        let report = graph
            .analyze_entity_neighborhood(GraphEntityKind::Contractor, "ctr-matriz", 2)
            .expect("neighborhood");
        assert!(report.sanctioned_entities.is_empty(), "P1-3B2: filial sanction must not pollute root sanctioned_entities");
        assert_eq!(report.linked_sanction_stock_cents, 0);
        assert_eq!(report.shared_cnpj_root_branches.len(), 2);
        assert!(
            report.shared_cnpj_root_branches[0].contains("ctr-filial-sanc")
                || report.shared_cnpj_root_branches[0].contains("12.345.678/0002-76"),
            "sanctioned branch must rank first: {:?}",
            report.shared_cnpj_root_branches
        );
        assert!(report.shared_cnpj_root_branches[0].contains("filial com sanção ativa"));
        assert!(report.shared_cnpj_root_branches[1].contains("mesma raiz CNPJ"));
    }
}
