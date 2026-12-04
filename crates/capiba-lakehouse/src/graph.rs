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
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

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
    FundedByAmendment,
    MandateInTerritory,
    NominalMatchHomonymyCheck,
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
    pub homonymy_verification_required: bool,
    pub total_linked_cents: i64,
    pub graph_sha256_hex: String,
}

pub trait CivicGraphPort: Send + Sync {
    fn stats(&self) -> GraphBuildStats;
    fn rebuild_from_edges(
        &self,
        nodes: &[GraphNode],
        edges: &[GraphEdgeInput],
    ) -> LakehouseResult<GraphBuildStats>;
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
    offsets: Vec<u32>,
    neighbors: Vec<u32>,
    edge_kinds: Vec<GraphEdgeKind>,
    edge_weights_cents: Vec<i64>,
    graph_sha256_hex: String,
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
        for (idx, ((kind, id), label)) in nodes_map.into_iter().enumerate() {
            let idx_u32 = u32::try_from(idx)
                .map_err(|_| LakehouseError::BadRequest(String::from("Limite u32 de nós CSR")))?;
            node_index.insert((kind, id.clone()), idx_u32);
            nodes.push(GraphNode { kind, id, label });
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
            offsets,
            neighbors,
            edge_kinds,
            edge_weights_cents,
            graph_sha256_hex,
        };
        Ok(stats)
    }

    fn rebuild_from_sqlite(&self, conn: &Connection) -> LakehouseResult<GraphBuildStats> {
        let mut nodes: Vec<GraphNode> = Vec::new();
        let mut edges: Vec<GraphEdgeInput> = Vec::new();

        // 1. Contratadas
        let mut c_stmt = conn
            .prepare("SELECT id, cnpj, legal_name, COALESCE(trade_name, legal_name) FROM contractors")
            .map_err(capiba_store::error::StoreError::from)?;
        let c_rows: Vec<(String, String, String, String)> = c_stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .map_err(capiba_store::error::StoreError::from)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(capiba_store::error::StoreError::from)?;
        for (id, cnpj, _legal, display) in &c_rows {
            nodes.push(GraphNode {
                kind: GraphEntityKind::Contractor,
                id: id.clone(),
                label: format!("{display} ({cnpj})"),
            });
        }

        // 2. Mandatos TSE (para verificação de homonímia + emendas)
        let mut m_stmt = conn
            .prepare("SELECT id, holder_name, role_title FROM mandates")
            .map_err(capiba_store::error::StoreError::from)?;
        let m_rows: Vec<(String, String, String)> = m_stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(capiba_store::error::StoreError::from)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(capiba_store::error::StoreError::from)?;
        let mut mandate_by_norm_name: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        for (mid, holder, role) in &m_rows {
            nodes.push(GraphNode {
                kind: GraphEntityKind::Mandate,
                id: mid.clone(),
                label: format!("{holder} ({role})"),
            });
            mandate_by_norm_name
                .entry(normalize_pt_ascii(holder))
                .or_default()
                .push((mid.clone(), holder.clone()));
        }

        // 3. Sócios QSA
        let mut q_stmt = conn
            .prepare(
                "SELECT contractor_id, partner_name, partner_doc_hash FROM contractor_partners_qsa",
            )
            .map_err(capiba_store::error::StoreError::from)?;
        let q_rows: Vec<(String, String, String)> = q_stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(capiba_store::error::StoreError::from)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(capiba_store::error::StoreError::from)?;
        for (cid, pname, pdoc_hash) in &q_rows {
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
            let norm = normalize_pt_ascii(pname);
            if let Some(matches) = mandate_by_norm_name.get(&norm) {
                for (mid, _mholder) in matches {
                    edges.push(GraphEdgeInput {
                        from_kind: GraphEntityKind::Partner,
                        from_id: pdoc_hash.clone(),
                        to_kind: GraphEntityKind::Mandate,
                        to_id: mid.clone(),
                        edge_kind: GraphEdgeKind::NominalMatchHomonymyCheck,
                        weight_cents: 0,
                    });
                }
            }
        }

        // 4. Contratos PNCP
        let mut pc_stmt = conn
            .prepare(
                "SELECT id, contract_number, contractor_id, territory_id,
                        initial_value_cents + amendments_value_cents AS total_cents
                 FROM public_contracts",
            )
            .map_err(capiba_store::error::StoreError::from)?;
        let pc_rows: Vec<(String, String, String, String, i64)> = pc_stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .map_err(capiba_store::error::StoreError::from)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(capiba_store::error::StoreError::from)?;
        for (ctrid, cnum, cid, tid, tot_cents) in &pc_rows {
            nodes.push(GraphNode {
                kind: GraphEntityKind::Contract,
                id: ctrid.clone(),
                label: cnum.clone(),
            });
            nodes.push(GraphNode {
                kind: GraphEntityKind::Territory,
                id: tid.clone(),
                label: tid.clone(),
            });
            edges.push(GraphEdgeInput {
                from_kind: GraphEntityKind::Contractor,
                from_id: cid.clone(),
                to_kind: GraphEntityKind::Contract,
                to_id: ctrid.clone(),
                edge_kind: GraphEdgeKind::ContractedBy,
                weight_cents: *tot_cents,
            });
            edges.push(GraphEdgeInput {
                from_kind: GraphEntityKind::Contract,
                from_id: ctrid.clone(),
                to_kind: GraphEntityKind::Territory,
                to_id: tid.clone(),
                edge_kind: GraphEdgeKind::ContractedBy,
                weight_cents: *tot_cents,
            });
        }

        // 5. Emendas Parlamentares
        let mut am_stmt = conn
            .prepare(
                "SELECT id, mandate_id, territory_id, allocated_cents
                 FROM parliamentary_amendments",
            )
            .map_err(capiba_store::error::StoreError::from)?;
        let am_rows: Vec<(String, String, String, i64)> = am_stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .map_err(capiba_store::error::StoreError::from)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(capiba_store::error::StoreError::from)?;
        for (amid, mid, tid, alloc_cents) in &am_rows {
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
                from_id: mid.clone(),
                to_kind: GraphEntityKind::Amendment,
                to_id: amid.clone(),
                edge_kind: GraphEdgeKind::FundedByAmendment,
                weight_cents: *alloc_cents,
            });
            edges.push(GraphEdgeInput {
                from_kind: GraphEntityKind::Amendment,
                from_id: amid.clone(),
                to_kind: GraphEntityKind::Territory,
                to_id: tid.clone(),
                edge_kind: GraphEdgeKind::MandateInTerritory,
                weight_cents: *alloc_cents,
            });
        }

        self.rebuild_from_edges(&nodes, &edges)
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

        let mut partner_to_contractors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut amendment_chains: BTreeSet<String> = BTreeSet::new();
        let mut nominal_matches: BTreeSet<String> = BTreeSet::new();
        let mut seen_weighted_edges: BTreeSet<(u32, u32, GraphEdgeKind)> = BTreeSet::new();
        let mut total_linked_cents: i64 = 0;
        let mut visited_count = 0usize;

        while let Some(u) = queue.pop_front() {
            visited_count += 1;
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

                let edge_pair = if u <= v { (u, v, ek) } else { (v, u, ek) };
                if seen_weighted_edges.insert(edge_pair) {
                    total_linked_cents = total_linked_cents.saturating_add(w);
                }

                let nu = &g.nodes[u as usize];
                let nv = &g.nodes[v as usize];

                if ek == GraphEdgeKind::PartnerOf {
                    if nu.kind == GraphEntityKind::Partner
                        && nv.kind == GraphEntityKind::Contractor
                    {
                        partner_to_contractors
                            .entry(nu.label.clone())
                            .or_default()
                            .insert(nv.label.clone());
                    } else if nv.kind == GraphEntityKind::Partner
                        && nu.kind == GraphEntityKind::Contractor
                    {
                        partner_to_contractors
                            .entry(nv.label.clone())
                            .or_default()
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
                    GraphEdgeKind::FundedByAmendment | GraphEdgeKind::MandateInTerritory
                ) {
                    amendment_chains.insert(format!("{} -> {}", nu.label, nv.label));
                }

                if dist[v as usize].is_none() {
                    dist[v as usize] = Some(d_u + 1);
                    queue.push_back(v);
                }
            }
        }

        let shared_partner_rings: Vec<String> = partner_to_contractors
            .into_iter()
            .filter(|(_, ctrs)| ctrs.len() > 1)
            .map(|(partner, ctrs)| {
                let joined: Vec<String> = ctrs.into_iter().collect();
                format!("Sócio comum '{partner}' em [{}]", joined.join(", "))
            })
            .collect();

        let homonymy_verification_required = !nominal_matches.is_empty();

        Ok(GraphRiskReport {
            root: g.nodes[root_idx as usize].clone(),
            hops_explored: hops,
            visited_nodes_count: visited_count,
            shared_partner_rings,
            amendment_to_contractor_chains: amendment_chains.into_iter().collect(),
            nominal_mandate_matches: nominal_matches.into_iter().collect(),
            homonymy_verification_required,
            total_linked_cents,
            graph_sha256_hex: g.graph_sha256_hex.clone(),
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
}
