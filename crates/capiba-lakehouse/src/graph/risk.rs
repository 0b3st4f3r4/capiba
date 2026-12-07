//! Multi-hop BFS neighborhood risk analysis over the CSR civic graph.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::error::{LakehouseError, LakehouseResult};

use super::{
    CsrCivicGraph, GraphEdgeKind, GraphEntityKind, GraphRiskReport,
    extract_cnpj_root8_from_contractor,
};

impl CsrCivicGraph {
    pub(super) fn analyze_entity_neighborhood_sync(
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

        let mut partner_to_contractors: BTreeMap<String, (String, BTreeSet<String>)> =
            BTreeMap::new();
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
            let Some(root8) = extract_cnpj_root8_from_contractor(&g.nodes[ctr_idx as usize])
            else {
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
                let has_sanction =
                    g.edge_kinds[sib_start..sib_end].contains(&GraphEdgeKind::SanctionedBy);
                candidates.push((
                    has_sanction,
                    root8.clone(),
                    g.nodes[sib_idx as usize].label.clone(),
                ));
            }
        }
        candidates.sort_by(|a, b| {
            (!a.0)
                .cmp(&(!b.0))
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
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
