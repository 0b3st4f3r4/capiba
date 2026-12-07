//! CSR graph construction from SQL queries and raw node/edge batches.

use std::collections::{BTreeMap, BTreeSet};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_core::sha256::sha256_hex;
use capiba_store::sql_db::SqlRow;
use serde_json::Value;

use crate::error::{LakehouseError, LakehouseResult};

use super::{
    CsrCivicGraph, CsrInner, GraphBuildStats, GraphEdgeInput, GraphEdgeKind, GraphEntityKind,
    GraphNode, extract_cnpj_root8_from_contractor, extract_multi_issuer_sanctions,
};

impl CsrCivicGraph {
    pub(super) fn rebuild_with_query<F>(&self, mut query: F) -> LakehouseResult<GraphBuildStats>
    where
        F: FnMut(&str) -> LakehouseResult<Vec<SqlRow>>,
    {
        let mut nodes: Vec<GraphNode> = Vec::new();
        let mut edges: Vec<GraphEdgeInput> = Vec::new();

        // 1. Contractors + Multi-Issuer Sanctions (CGU, TCU, CNJ, IBAMA, PGFN via metadata_json)
        let contractor_rows = query(
            "SELECT id, cnpj, legal_name, COALESCE(trade_name, legal_name), COALESCE(metadata_json, '{}')
             FROM contractors",
        )?;
        for r in &contractor_rows {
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
                for (sanction_id, sanction_label, fine) in
                    extract_multi_issuer_sanctions(&meta, &cnpj)
                {
                    nodes.push(GraphNode {
                        kind: GraphEntityKind::Sanction,
                        id: sanction_id.clone(),
                        label: sanction_label,
                    });
                    edges.push(GraphEdgeInput {
                        from_kind: GraphEntityKind::Contractor,
                        from_id: id.clone(),
                        to_kind: GraphEntityKind::Sanction,
                        to_id: sanction_id,
                        edge_kind: GraphEdgeKind::SanctionedBy,
                        weight_cents: fine,
                    });
                }
            }
        }

        // Preload contracts, amendments, and territorial scopes to filter QSA x TSE homonymy
        let territory_rows =
            query("SELECT id, parent_id, COALESCE(metadata_json, '{}') FROM territories")?;
        let mut territory_meta_map: BTreeMap<String, (Option<String>, String)> = BTreeMap::new();
        for r in &territory_rows {
            territory_meta_map.insert(r.get_string(0)?, (r.get_opt_string(1)?, r.get_string(2)?));
        }

        let contract_rows = query(
            "SELECT id, contract_number, contractor_id, authority_unit_id, territory_id,
                    initial_value_cents + amendments_value_cents AS total_cents
             FROM public_contracts",
        )?;
        let amendment_rows = query(
            "SELECT id, mandate_id, territory_id, allocated_cents
             FROM parliamentary_amendments",
        )?;
        let authority_rows = query("SELECT id, scope_level FROM authority_units")?;
        let authority_territory_rows =
            query("SELECT authority_unit_id, territory_id FROM authority_territories")?;
        let mandate_vote_rows =
            query("SELECT mandate_id, territory_id FROM mandate_territory_votes")?;

        let mut scope_by_authority: BTreeMap<String, String> = BTreeMap::new();
        for r in &authority_rows {
            scope_by_authority.insert(r.get_string(0)?, r.get_string(1)?);
        }
        let mut territories_by_authority: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in &authority_territory_rows {
            territories_by_authority
                .entry(r.get_string(0)?)
                .or_default()
                .insert(r.get_string(1)?);
        }
        let mut territories_by_contractor: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in &contract_rows {
            let contractor_id = r.get_string(2)?;
            let authority_id = r.get_string(3)?;
            let territory_id = r.get_string(4)?;
            territories_by_contractor
                .entry(contractor_id)
                .or_default()
                .insert(territory_id.clone());
            territories_by_authority
                .entry(authority_id)
                .or_default()
                .insert(territory_id);
        }
        let mut territories_by_mandate: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in &mandate_vote_rows {
            territories_by_mandate
                .entry(r.get_string(0)?)
                .or_default()
                .insert(r.get_string(1)?);
        }
        for r in &amendment_rows {
            territories_by_mandate
                .entry(r.get_string(1)?)
                .or_default()
                .insert(r.get_string(2)?);
        }

        // 2. TSE Mandates (for homonymy checking against territorial scope + amendments)
        struct MandateScope {
            id: String,
            scope_level: String,
            territories: BTreeSet<String>,
            ufs: BTreeSet<String>,
        }
        let mandate_rows =
            query("SELECT id, authority_unit_id, holder_name, role_title FROM mandates")?;
        let mut mandate_by_norm_name: BTreeMap<String, Vec<MandateScope>> = BTreeMap::new();
        for r in &mandate_rows {
            let mandate_id = r.get_string(0)?;
            let authority_id = r.get_string(1)?;
            let holder = r.get_string(2)?;
            let role = r.get_string(3)?;
            nodes.push(GraphNode {
                kind: GraphEntityKind::Mandate,
                id: mandate_id.clone(),
                label: format!("{holder} ({role})"),
            });
            let mut mandate_territories = territories_by_mandate
                .get(&mandate_id)
                .cloned()
                .unwrap_or_default();
            if let Some(authority_territories) = territories_by_authority.get(&authority_id) {
                mandate_territories.extend(authority_territories.iter().cloned());
            }
            let mandate_ufs: BTreeSet<String> = mandate_territories
                .iter()
                .filter_map(|tid| resolve_uf_for_territory(tid, &territory_meta_map))
                .collect();
            let scope_level = scope_by_authority
                .get(&authority_id)
                .cloned()
                .unwrap_or_default();
            mandate_by_norm_name
                .entry(normalize_pt_ascii(&holder))
                .or_default()
                .push(MandateScope {
                    id: mandate_id,
                    scope_level,
                    territories: mandate_territories,
                    ufs: mandate_ufs,
                });
        }

        // 3. QSA Partners
        let qsa_rows = query(
            "SELECT contractor_id, partner_name, partner_doc_hash FROM contractor_partners_qsa",
        )?;
        for r in &qsa_rows {
            let contractor_id = r.get_string(0)?;
            let partner_name = r.get_string(1)?;
            let partner_doc_hash = r.get_string(2)?;
            nodes.push(GraphNode {
                kind: GraphEntityKind::Partner,
                id: partner_doc_hash.clone(),
                label: partner_name.clone(),
            });
            edges.push(GraphEdgeInput {
                from_kind: GraphEntityKind::Partner,
                from_id: partner_doc_hash.clone(),
                to_kind: GraphEntityKind::Contractor,
                to_id: contractor_id.clone(),
                edge_kind: GraphEdgeKind::PartnerOf,
                weight_cents: 0,
            });
            let norm = normalize_pt_ascii(&partner_name);
            if norm.split_whitespace().count() >= 2
                && let Some(matches) = mandate_by_norm_name.get(&norm)
            {
                let contractor_territories = territories_by_contractor
                    .get(&contractor_id)
                    .cloned()
                    .unwrap_or_default();
                let contractor_ufs: BTreeSet<String> = contractor_territories
                    .iter()
                    .filter_map(|tid| resolve_uf_for_territory(tid, &territory_meta_map))
                    .collect();
                for m in matches {
                    let shares_tid = contractor_territories
                        .iter()
                        .any(|t| m.territories.contains(t));
                    let shares_uf = contractor_ufs.iter().any(|u| m.ufs.contains(u));
                    let unscoped_federal = m.scope_level == "federal" && m.ufs.is_empty();
                    if shares_tid || shares_uf || unscoped_federal {
                        edges.push(GraphEdgeInput {
                            from_kind: GraphEntityKind::Partner,
                            from_id: partner_doc_hash.clone(),
                            to_kind: GraphEntityKind::Mandate,
                            to_id: m.id.clone(),
                            edge_kind: GraphEdgeKind::NominalMatchHomonymyCheck,
                            weight_cents: 0,
                        });
                    }
                }
            }
        }

        // 4. PNCP Contracts (weight assigned only to Contractor -> Contract edge to avoid double-counting in 2+ hops)
        for r in &contract_rows {
            let contract_id = r.get_string(0)?;
            let contract_number = r.get_string(1)?;
            let contractor_id = r.get_string(2)?;
            let territory_id = r.get_string(4)?;
            let total_cents = r.get_i64(5)?;
            nodes.push(GraphNode {
                kind: GraphEntityKind::Contract,
                id: contract_id.clone(),
                label: contract_number,
            });
            nodes.push(GraphNode {
                kind: GraphEntityKind::Territory,
                id: territory_id.clone(),
                label: territory_id.clone(),
            });
            edges.push(GraphEdgeInput {
                from_kind: GraphEntityKind::Contractor,
                from_id: contractor_id,
                to_kind: GraphEntityKind::Contract,
                to_id: contract_id.clone(),
                edge_kind: GraphEdgeKind::ContractedBy,
                weight_cents: total_cents,
            });
            edges.push(GraphEdgeInput {
                from_kind: GraphEntityKind::Contract,
                from_id: contract_id,
                to_kind: GraphEntityKind::Territory,
                to_id: territory_id,
                edge_kind: GraphEdgeKind::ContractInTerritory,
                weight_cents: 0,
            });
        }

        // 5. Parliamentary Amendments (weight assigned only to Mandate -> Amendment edge)
        for r in &amendment_rows {
            let amendment_id = r.get_string(0)?;
            let mandate_id = r.get_string(1)?;
            let territory_id = r.get_string(2)?;
            let allocated_cents = r.get_i64(3)?;
            nodes.push(GraphNode {
                kind: GraphEntityKind::Amendment,
                id: amendment_id.clone(),
                label: amendment_id.clone(),
            });
            nodes.push(GraphNode {
                kind: GraphEntityKind::Territory,
                id: territory_id.clone(),
                label: territory_id.clone(),
            });
            edges.push(GraphEdgeInput {
                from_kind: GraphEntityKind::Mandate,
                from_id: mandate_id,
                to_kind: GraphEntityKind::Amendment,
                to_id: amendment_id.clone(),
                edge_kind: GraphEdgeKind::FundedByAmendment,
                weight_cents: allocated_cents,
            });
            edges.push(GraphEdgeInput {
                from_kind: GraphEntityKind::Amendment,
                from_id: amendment_id,
                to_kind: GraphEntityKind::Territory,
                to_id: territory_id,
                edge_kind: GraphEdgeKind::AmendmentToTerritory,
                weight_cents: 0,
            });
        }

        self.rebuild_from_edges_sync(&nodes, &edges)
    }

    pub(super) fn rebuild_from_edges_sync(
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

        // Build bidirectional adjacency list for BFS and sort deterministically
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
            let off_u32 = u32::try_from(neighbors.len()).map_err(|_| {
                LakehouseError::BadRequest(String::from("Limite u32 de arestas CSR"))
            })?;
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
    territory_meta_map: &BTreeMap<String, (Option<String>, String)>,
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
        let Some((parent_opt, meta_raw)) = territory_meta_map.get(&cur) else {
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
