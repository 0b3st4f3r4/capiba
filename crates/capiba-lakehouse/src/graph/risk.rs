//! Multi-hop BFS neighborhood risk analysis and regional overlap detection over the CSR civic graph.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use capiba_core::policy_params::LakehouseGraphRiskPolicyParams;
use capiba_core::sha256::sha256_hex;

use crate::error::{LakehouseError, LakehouseResult};
use crate::iceberg::is_consortium_scope_marker;

use super::{
    CsrCivicGraph, CsrInner, FiscalEdgeKind, FiscalGraphEdgeInput, GraphEdgeKind, GraphEntityKind,
    GraphRiskReport, RegionalCnpjRoot8Overlap, RegionalContractorOverlap,
    RegionalIntermediaryOverlap, RegionalOverlapReport, RegionalPartnerOverlap,
    extract_cnpj_root8_from_contractor,
};

const SCALE_PPM: i128 = 1_000_000;

/// Evaluates whether `capital_divergence_alert` may fire for an epistemically-typed set of fiscal edges.
///
/// By construction (`§4.1`), only [`FiscalEdgeKind::DeterministicKey`] edges contribute causal
/// `weight_cents`. [`FiscalEdgeKind::FungiblePool`], [`FiscalEdgeKind::OpaqueGap`], and
/// [`FiscalEdgeKind::StructuralAffiliation`] never sum causal cents and never trigger `capital_divergence_alert`.
#[must_use]
pub fn evaluate_causal_capital_divergence_alert(
    edges: &[FiscalGraphEdgeInput],
    paid_ratio_ppm: i64,
    amendment_ratio_ppm: i64,
    corroborated_signals: i64,
    irregular_s3star_audits: i64,
) -> bool {
    evaluate_causal_capital_divergence_alert_with_params(
        edges,
        paid_ratio_ppm,
        amendment_ratio_ppm,
        corroborated_signals,
        irregular_s3star_audits,
        &LakehouseGraphRiskPolicyParams::default(),
    )
}

/// Versioned-policy variant of [`evaluate_causal_capital_divergence_alert`].
#[must_use]
pub fn evaluate_causal_capital_divergence_alert_with_params(
    edges: &[FiscalGraphEdgeInput],
    paid_ratio_ppm: i64,
    amendment_ratio_ppm: i64,
    corroborated_signals: i64,
    irregular_s3star_audits: i64,
    params: &LakehouseGraphRiskPolicyParams,
) -> bool {
    let deterministic_flow_cents: i128 = edges
        .iter()
        .filter(|e| e.fiscal_edge_kind.can_trigger_capital_divergence_alert())
        .map(|e| i128::from(e.fiscal_edge_kind.causal_weight_cents(e.weight_cents)))
        .sum();
    if deterministic_flow_cents <= 0 {
        return false;
    }
    let high_disbursement = paid_ratio_ppm >= params.high_paid_ratio_ppm
        || amendment_ratio_ppm >= params.high_amendment_ratio_ppm;
    (high_disbursement && corroborated_signals >= params.min_corroborated_signals)
        || (irregular_s3star_audits > 0 && paid_ratio_ppm >= params.high_paid_ratio_ppm)
}

fn edge_fiscal_kind(g: &CsrInner, idx: usize, ek: GraphEdgeKind) -> FiscalEdgeKind {
    g.fiscal_edge_kinds
        .get(idx)
        .copied()
        .unwrap_or_else(|| ek.default_fiscal_kind())
}

fn contract_deterministic_cents(g: &CsrInner, c_idx: u32) -> i64 {
    let start = g.offsets[c_idx as usize] as usize;
    let end = g.offsets[c_idx as usize + 1] as usize;
    let mut best = 0_i64;
    for idx in start..end {
        let ek = g.edge_kinds[idx];
        let fk = edge_fiscal_kind(g, idx, ek);
        if fk == FiscalEdgeKind::DeterministicKey
            && matches!(
                ek,
                GraphEdgeKind::ContractedBy
                    | GraphEdgeKind::ContractInTerritory
                    | GraphEdgeKind::ContractTargetTerritory
                    | GraphEdgeKind::AuthorityContracted
            )
        {
            best = best.max(g.edge_weights_cents[idx].max(0));
        }
    }
    best
}

fn contractor_has_active_sanction(g: &CsrInner, ctr_idx: u32) -> bool {
    let start = g.offsets[ctr_idx as usize] as usize;
    let end = g.offsets[ctr_idx as usize + 1] as usize;
    (start..end).any(|idx| {
        let ek = g.edge_kinds[idx];
        ek == GraphEdgeKind::SanctionedBy
            && edge_fiscal_kind(g, idx, ek) == FiscalEdgeKind::DeterministicKey
    })
}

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

        let mut dist: HashMap<u32, u8> = HashMap::new();
        let mut queue: VecDeque<u32> = VecDeque::new();
        dist.insert(root_idx, 0);
        queue.push_back(root_idx);

        let mut partner_to_contractors: BTreeMap<String, (String, BTreeSet<String>)> =
            BTreeMap::new();
        let mut amendment_chains: BTreeSet<String> = BTreeSet::new();
        let mut nominal_matches: BTreeSet<String> = BTreeSet::new();
        let mut internal_homonymy_leads: BTreeSet<String> = BTreeSet::new();
        let mut structural_affiliation_leads: BTreeSet<String> = BTreeSet::new();
        let mut development_intermediary_chains: BTreeSet<String> = BTreeSet::new();
        let mut sanctioned_entities: BTreeSet<String> = BTreeSet::new();
        let mut seen_contract_nodes: BTreeSet<u32> = BTreeSet::new();
        let mut seen_amendment_nodes: BTreeSet<u32> = BTreeSet::new();
        let mut seen_sanction_edges: BTreeSet<(u32, u32)> = BTreeSet::new();
        let mut linked_contract_flow_cents: i64 = 0;
        let mut linked_amendment_flow_cents: i64 = 0;
        let mut linked_sanction_stock_cents: i64 = 0;
        let mut visited_count = 0usize;
        let mut visited_contractors: BTreeSet<u32> = BTreeSet::new();
        let mut causal_deterministic_edges_traversed = 0usize;
        let mut structural_affiliation_edges_traversed = 0usize;

        while let Some(u) = queue.pop_front() {
            visited_count += 1;
            if g.nodes[u as usize].kind == GraphEntityKind::Contractor {
                visited_contractors.insert(u);
            }
            let d_u = dist.get(&u).copied().unwrap_or(0);
            if d_u >= hops {
                continue;
            }
            let start = g.offsets[u as usize] as usize;
            let end = g.offsets[u as usize + 1] as usize;
            for idx in start..end {
                let v = g.neighbors[idx];
                let ek = g.edge_kinds[idx];
                let fk = edge_fiscal_kind(&g, idx, ek);
                let w = fk.causal_weight_cents(g.edge_weights_cents[idx]);

                // FungiblePool / OpaqueGap never participate in causal CSR flow traversal
                if !fk.creates_csr_edge() {
                    continue;
                }
                match fk {
                    FiscalEdgeKind::DeterministicKey => {
                        causal_deterministic_edges_traversed += 1;
                    }
                    FiscalEdgeKind::StructuralAffiliation => {
                        structural_affiliation_edges_traversed += 1;
                    }
                    FiscalEdgeKind::FungiblePool | FiscalEdgeKind::OpaqueGap => continue,
                }

                let nu = &g.nodes[u as usize];
                let nv = &g.nodes[v as usize];

                if fk == FiscalEdgeKind::DeterministicKey && w > 0 {
                    match ek {
                        GraphEdgeKind::ContractedBy
                        | GraphEdgeKind::ContractInTerritory
                        | GraphEdgeKind::ContractTargetTerritory
                        | GraphEdgeKind::AuthorityContracted => {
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
                        | GraphEdgeKind::MandateInTerritory
                        | GraphEdgeKind::MandateToAuthorityUnit => {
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
                        structural_affiliation_leads.insert(format!(
                            "[StructuralAffiliation/QSA] {} -> {}",
                            nu.label, nv.label
                        ));
                    } else if nv.kind == GraphEntityKind::Partner
                        && nu.kind == GraphEntityKind::Contractor
                    {
                        partner_to_contractors
                            .entry(nv.id.clone())
                            .or_insert_with(|| (nv.label.clone(), BTreeSet::new()))
                            .1
                            .insert(nu.label.clone());
                        structural_affiliation_leads.insert(format!(
                            "[StructuralAffiliation/QSA] {} -> {}",
                            nv.label, nu.label
                        ));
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
                    internal_homonymy_leads.insert(format!(
                        "internal_homonymy_lead: {a_lbl} <-> {b_lbl}"
                    ));
                    structural_affiliation_leads.insert(format!(
                        "[StructuralAffiliation/internal_homonymy_lead] {a_lbl} <-> {b_lbl}"
                    ));
                }
                if fk == FiscalEdgeKind::DeterministicKey
                    && matches!(
                        ek,
                        GraphEdgeKind::MandateToAuthorityUnit
                            | GraphEdgeKind::AuthorityContracted
                            | GraphEdgeKind::ContractTargetTerritory
                    )
                {
                    development_intermediary_chains.insert(format!(
                        "[DeterministicKey/{ek:?}] {} -> {}",
                        nu.label, nv.label
                    ));
                }
                if fk == FiscalEdgeKind::DeterministicKey
                    && matches!(
                        ek,
                        GraphEdgeKind::FundedByAmendment
                            | GraphEdgeKind::AmendmentToTerritory
                            | GraphEdgeKind::MandateInTerritory
                    )
                {
                    amendment_chains.insert(format!("{} -> {}", nu.label, nv.label));
                }
                if fk == FiscalEdgeKind::DeterministicKey && ek == GraphEdgeKind::SanctionedBy {
                    let (ctr_lbl, sanc_lbl) = if nu.kind == GraphEntityKind::Contractor {
                        (&nu.label, &nv.label)
                    } else {
                        (&nv.label, &nu.label)
                    };
                    sanctioned_entities.insert(format!("{ctr_lbl} => {sanc_lbl}"));
                }

                if let std::collections::hash_map::Entry::Vacant(e) = dist.entry(v) {
                    e.insert(d_u + 1);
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
        for (has_sanction, root8, label) in &candidates {
            let tag = if *has_sanction {
                format!("[StructuralAffiliation/cnpj_root_8] Raiz CNPJ {root8}: {label} (filial com sanção)")
            } else {
                format!("[StructuralAffiliation/cnpj_root_8] Raiz CNPJ {root8}: {label}")
            };
            structural_affiliation_leads.insert(tag);
        }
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

        let capital_divergence_alert_eligible =
            causal_deterministic_edges_traversed > 0 && linked_contract_flow_cents > 0;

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
            internal_homonymy_leads: internal_homonymy_leads.into_iter().collect(),
            structural_affiliation_leads: structural_affiliation_leads.into_iter().collect(),
            development_intermediary_chains: development_intermediary_chains
                .into_iter()
                .collect(),
            causal_deterministic_edges_traversed,
            structural_affiliation_edges_traversed,
            fungible_pool_edges_ignored: g.fungible_pool_edges_ignored,
            opaque_gap_edges_ignored: g.opaque_gap_edges_ignored,
            capital_divergence_alert_eligible,
        })
    }

    /// Deterministic regional corporate/contractual overlap analysis across multiple
    /// municipalities and/or public consortia belonging to `mesh_id` (`GET /api/lakehouse/graph/regional-overlap`).
    ///
    /// Strictly enforces epistemic typing:
    /// - Only [`FiscalEdgeKind::DeterministicKey`] contributes monetary flow (`deterministic_flow_cents`).
    /// - [`FiscalEdgeKind::StructuralAffiliation`] (`PartnerOf`, `cnpj_root_8`, `NominalMatchHomonymyCheck`)
    ///   surfaces corporate/QSA overlap and `internal_homonymy_leads` without inflating monetary totals.
    /// - [`FiscalEdgeKind::FungiblePool`] and [`FiscalEdgeKind::OpaqueGap`] are excluded by construction.
    pub(super) fn analyze_regional_overlap_sync(
        &self,
        mesh_id: &str,
        territory_ids: &[String],
    ) -> LakehouseResult<RegionalOverlapReport> {
        let mesh_clean = mesh_id.trim();
        if mesh_clean.is_empty() {
            return Err(LakehouseError::BadRequest(String::from(
                "mesh_id não pode ser vazio em analyze_regional_overlap.",
            )));
        }
        let requested_set: BTreeSet<String> = territory_ids
            .iter()
            .map(|t| t.trim())
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .collect();
        if requested_set.is_empty() {
            return Err(LakehouseError::BadRequest(String::from(
                "territory_ids deve conter ao menos um território válido.",
            )));
        }
        let requested_territory_ids: Vec<String> = requested_set.iter().cloned().collect();

        let g = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let consortium_territories_included: Vec<String> = requested_territory_ids
            .iter()
            .filter(|tid| {
                is_consortium_scope_marker(
                    tid,
                    g.territory_levels.get(tid.as_str()).map(String::as_str),
                    None,
                )
            })
            .cloned()
            .collect();

        let mut indexed_territory_ids: Vec<String> = Vec::new();
        let mut regional_contract_nodes: BTreeMap<u32, i64> = BTreeMap::new();
        // contractor idx -> (territories, contract_indices)
        let mut contractor_acc: BTreeMap<u32, (BTreeSet<String>, BTreeSet<u32>)> = BTreeMap::new();
        // intermediary (AuthorityUnit / Mandate) idx -> (territories, deterministic_cents_by_contract_or_amend)
        let mut intermediary_acc: BTreeMap<u32, (BTreeSet<String>, BTreeMap<u32, i64>)> =
            BTreeMap::new();
        let mut au_contract_acc: BTreeMap<u32, (BTreeSet<String>, BTreeMap<u32, i64>)> =
            BTreeMap::new();
        let mut internal_homonymy_leads: BTreeSet<String> = BTreeSet::new();

        for tid in &requested_territory_ids {
            let Some(&t_idx) = g.node_index.get(&(GraphEntityKind::Territory, tid.clone()))
            else {
                continue;
            };
            indexed_territory_ids.push(tid.clone());
            let t_start = g.offsets[t_idx as usize] as usize;
            let t_end = g.offsets[t_idx as usize + 1] as usize;
            for t_edge in t_start..t_end {
                let n_idx = g.neighbors[t_edge];
                let ek = g.edge_kinds[t_edge];
                let fk = edge_fiscal_kind(&g, t_edge, ek);
                if fk != FiscalEdgeKind::DeterministicKey {
                    continue;
                }
                let neighbor_node = &g.nodes[n_idx as usize];
                match neighbor_node.kind {
                    GraphEntityKind::Contract => {
                        let c_cents = contract_deterministic_cents(&g, n_idx);
                        regional_contract_nodes.entry(n_idx).or_insert(c_cents);

                        let c_start = g.offsets[n_idx as usize] as usize;
                        let c_end = g.offsets[n_idx as usize + 1] as usize;
                        for c_edge in c_start..c_end {
                            let cn_idx = g.neighbors[c_edge];
                            let cek = g.edge_kinds[c_edge];
                            let cfk = edge_fiscal_kind(&g, c_edge, cek);
                            if cfk != FiscalEdgeKind::DeterministicKey {
                                continue;
                            }
                            match g.nodes[cn_idx as usize].kind {
                                GraphEntityKind::Contractor => {
                                    let entry = contractor_acc
                                        .entry(cn_idx)
                                        .or_insert_with(|| (BTreeSet::new(), BTreeSet::new()));
                                    entry.0.insert(tid.clone());
                                    entry.1.insert(n_idx);
                                }
                                GraphEntityKind::AuthorityUnit => {
                                    let entry = au_contract_acc
                                        .entry(cn_idx)
                                        .or_insert_with(|| (BTreeSet::new(), BTreeMap::new()));
                                    entry.0.insert(tid.clone());
                                    entry.1.entry(n_idx).or_insert(c_cents);
                                }
                                _ => {}
                            }
                        }
                    }
                    GraphEntityKind::Amendment => {
                        let a_start = g.offsets[n_idx as usize] as usize;
                        let a_end = g.offsets[n_idx as usize + 1] as usize;
                        for a_edge in a_start..a_end {
                            let m_idx = g.neighbors[a_edge];
                            let aek = g.edge_kinds[a_edge];
                            let afk = edge_fiscal_kind(&g, a_edge, aek);
                            if afk == FiscalEdgeKind::DeterministicKey
                                && g.nodes[m_idx as usize].kind == GraphEntityKind::Mandate
                            {
                                let w = afk.causal_weight_cents(g.edge_weights_cents[a_edge]);
                                let entry = intermediary_acc
                                    .entry(m_idx)
                                    .or_insert_with(|| (BTreeSet::new(), BTreeMap::new()));
                                entry.0.insert(tid.clone());
                                entry.1.entry(n_idx).or_insert(w);
                            }
                        }
                    }
                    GraphEntityKind::Mandate => {
                        let entry = intermediary_acc
                            .entry(n_idx)
                            .or_insert_with(|| (BTreeSet::new(), BTreeMap::new()));
                        entry.0.insert(tid.clone());
                    }
                    _ => {}
                }
            }
        }

        for (au_idx, (au_tids, au_contracts)) in au_contract_acc {
            let entry = intermediary_acc
                .entry(au_idx)
                .or_insert_with(|| (BTreeSet::new(), BTreeMap::new()));
            entry.0.extend(au_tids.iter().cloned());
            for (&c_idx, &c_cents) in &au_contracts {
                entry.1.entry(c_idx).or_insert(c_cents);
            }

            // Traverse AuthorityUnit -> Mandate (`CODEVASF/DNOCS/DNIT` -> `Mandate`) once per distinct AuthorityUnit
            let au_start = g.offsets[au_idx as usize] as usize;
            let au_end = g.offsets[au_idx as usize + 1] as usize;
            for au_edge in au_start..au_end {
                let m_idx = g.neighbors[au_edge];
                let aek = g.edge_kinds[au_edge];
                let afk = edge_fiscal_kind(&g, au_edge, aek);
                if afk == FiscalEdgeKind::DeterministicKey
                    && g.nodes[m_idx as usize].kind == GraphEntityKind::Mandate
                {
                    let m_entry = intermediary_acc
                        .entry(m_idx)
                        .or_insert_with(|| (BTreeSet::new(), BTreeMap::new()));
                    m_entry.0.extend(au_tids.iter().cloned());
                    for (&c_idx, &c_cents) in &au_contracts {
                        m_entry.1.entry(c_idx).or_insert(c_cents);
                    }
                }
            }
        }

        // StructuralAffiliation: PartnerOf + cnpj_root_8 + NominalMatchHomonymyCheck across regional contractors
        let mut partner_acc: BTreeMap<u32, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
        let mut root8_acc: BTreeMap<String, (BTreeSet<String>, BTreeSet<u32>)> = BTreeMap::new();

        for (&ctr_idx, (ctr_tids, _)) in &contractor_acc {
            let ctr_node = &g.nodes[ctr_idx as usize];
            if let Some(root8) = extract_cnpj_root8_from_contractor(ctr_node) {
                let entry = root8_acc
                    .entry(root8)
                    .or_insert_with(|| (BTreeSet::new(), BTreeSet::new()));
                entry.0.extend(ctr_tids.iter().cloned());
                entry.1.insert(ctr_idx);
            }
            let c_start = g.offsets[ctr_idx as usize] as usize;
            let c_end = g.offsets[ctr_idx as usize + 1] as usize;
            for idx in c_start..c_end {
                let p_idx = g.neighbors[idx];
                let ek = g.edge_kinds[idx];
                if ek == GraphEdgeKind::PartnerOf
                    && g.nodes[p_idx as usize].kind == GraphEntityKind::Partner
                {
                    let p_entry = partner_acc
                        .entry(p_idx)
                        .or_insert_with(|| (BTreeSet::new(), BTreeSet::new()));
                    p_entry.0.extend(ctr_tids.iter().cloned());
                    p_entry.1.insert(ctr_node.id.clone());
                }
            }
        }

        for &p_idx in partner_acc.keys() {
            let p_start = g.offsets[p_idx as usize] as usize;
            let p_end = g.offsets[p_idx as usize + 1] as usize;
            for p_edge in p_start..p_end {
                if g.edge_kinds[p_edge] == GraphEdgeKind::NominalMatchHomonymyCheck {
                    let m_node = &g.nodes[g.neighbors[p_edge] as usize];
                    internal_homonymy_leads.insert(format!(
                        "internal_homonymy_lead: {} <-> {}",
                        g.nodes[p_idx as usize].label, m_node.label
                    ));
                }
            }
        }

        let mut overlapping_contract_nodes: BTreeSet<u32> = BTreeSet::new();
        let mut overlapping_contractors: Vec<RegionalContractorOverlap> = Vec::new();
        for (ctr_idx, (tids, c_indices)) in contractor_acc {
            if tids.len() < 2 {
                continue;
            }
            let ctr_node = &g.nodes[ctr_idx as usize];
            let mut flow: i64 = 0;
            let mut c_ids = Vec::with_capacity(c_indices.len());
            for c_idx in c_indices {
                overlapping_contract_nodes.insert(c_idx);
                let c_cents = regional_contract_nodes.get(&c_idx).copied().unwrap_or(0);
                flow = flow.saturating_add(c_cents);
                c_ids.push(g.nodes[c_idx as usize].id.clone());
            }
            c_ids.sort();
            overlapping_contractors.push(RegionalContractorOverlap {
                contractor_id: ctr_node.id.clone(),
                contractor_label: ctr_node.label.clone(),
                cnpj_root_8: extract_cnpj_root8_from_contractor(ctr_node),
                territory_ids: tids.into_iter().collect(),
                contract_ids: c_ids,
                deterministic_flow_cents: flow,
                has_active_sanction: contractor_has_active_sanction(&g, ctr_idx),
            });
        }
        overlapping_contractors.sort_by(|a, b| {
            b.deterministic_flow_cents
                .cmp(&a.deterministic_flow_cents)
                .then_with(|| a.contractor_id.cmp(&b.contractor_id))
        });

        let mut overlapping_partners: Vec<RegionalPartnerOverlap> = partner_acc
            .into_iter()
            .filter(|(_, (tids, _))| tids.len() >= 2)
            .map(|(p_idx, (tids, ctrs))| {
                let p_node = &g.nodes[p_idx as usize];
                RegionalPartnerOverlap {
                    partner_id: p_node.id.clone(),
                    partner_label: p_node.label.clone(),
                    territory_ids: tids.into_iter().collect(),
                    contractor_ids: ctrs.into_iter().collect(),
                    fiscal_edge_kind: FiscalEdgeKind::StructuralAffiliation,
                }
            })
            .collect();
        overlapping_partners.sort_by(|a, b| {
            b.territory_ids
                .len()
                .cmp(&a.territory_ids.len())
                .then_with(|| a.partner_id.cmp(&b.partner_id))
        });

        let mut overlapping_cnpj_root8_groups: Vec<RegionalCnpjRoot8Overlap> = root8_acc
            .into_iter()
            .filter(|(_, (tids, _))| tids.len() >= 2)
            .map(|(root8, (tids, ctr_indices))| {
                let mut all_group_indices: BTreeSet<u32> = ctr_indices;
                if let Some(full_group) = g.root8_to_contractors.get(&root8) {
                    for &idx in full_group {
                        all_group_indices.insert(idx);
                    }
                }
                let mut any_sanction = false;
                let mut c_ids = Vec::new();
                let mut c_labels = Vec::new();
                for idx in all_group_indices {
                    any_sanction |= contractor_has_active_sanction(&g, idx);
                    c_ids.push(g.nodes[idx as usize].id.clone());
                    c_labels.push(g.nodes[idx as usize].label.clone());
                }
                RegionalCnpjRoot8Overlap {
                    cnpj_root_8: root8,
                    territory_ids: tids.into_iter().collect(),
                    contractor_ids: c_ids,
                    contractor_labels: c_labels,
                    any_sanctioned_branch: any_sanction,
                    fiscal_edge_kind: FiscalEdgeKind::StructuralAffiliation,
                }
            })
            .collect();
        overlapping_cnpj_root8_groups.sort_by(|a, b| {
            (!a.any_sanctioned_branch)
                .cmp(&(!b.any_sanctioned_branch))
                .then_with(|| b.territory_ids.len().cmp(&a.territory_ids.len()))
                .then_with(|| a.cnpj_root_8.cmp(&b.cnpj_root_8))
        });

        let mut overlapping_intermediaries: Vec<RegionalIntermediaryOverlap> = intermediary_acc
            .into_iter()
            .filter(|(_, (tids, _))| tids.len() >= 2)
            .map(|(e_idx, (tids, flow_map))| {
                let node = &g.nodes[e_idx as usize];
                let flow: i64 = flow_map
                    .into_values()
                    .fold(0_i64, |acc, v| acc.saturating_add(v));
                RegionalIntermediaryOverlap {
                    entity_kind: node.kind,
                    entity_id: node.id.clone(),
                    entity_label: node.label.clone(),
                    territory_ids: tids.into_iter().collect(),
                    deterministic_flow_cents: flow,
                }
            })
            .collect();
        overlapping_intermediaries.sort_by(|a, b| {
            b.deterministic_flow_cents
                .cmp(&a.deterministic_flow_cents)
                .then_with(|| a.entity_id.cmp(&b.entity_id))
        });

        let total_i128: i128 = regional_contract_nodes
            .values()
            .map(|&v| i128::from(v.max(0)))
            .sum();
        let overlap_i128: i128 = overlapping_contract_nodes
            .iter()
            .filter_map(|c_idx| regional_contract_nodes.get(c_idx))
            .map(|&v| i128::from(v.max(0)))
            .sum();
        let total_regional_deterministic_flow_cents =
            i64::try_from(total_i128).unwrap_or(i64::MAX);
        let overlapping_deterministic_flow_cents =
            i64::try_from(overlap_i128).unwrap_or(i64::MAX);
        let overlap_share_ppm = if total_i128 > 0 {
            Some(
                i64::try_from((overlap_i128 * SCALE_PPM) / total_i128)
                    .unwrap_or(1_000_000)
                    .clamp(0, 1_000_000),
            )
        } else {
            None
        };

        let overlap_sha256_hex = sha256_hex(
            format!(
                "regional-overlap|mesh={mesh_clean}|tids={}|graph={}|tot={total_regional_deterministic_flow_cents}|ov={overlapping_deterministic_flow_cents}|ctrs={}|partners={}|r8={}",
                requested_territory_ids.join(","),
                g.graph_sha256_hex,
                overlapping_contractors.len(),
                overlapping_partners.len(),
                overlapping_cnpj_root8_groups.len(),
            )
            .as_bytes(),
        );

        Ok(RegionalOverlapReport {
            mesh_id: mesh_clean.to_owned(),
            requested_territory_ids,
            indexed_territory_ids,
            total_regional_deterministic_flow_cents,
            overlapping_deterministic_flow_cents,
            overlap_share_ppm,
            overlapping_contractors,
            overlapping_partners,
            overlapping_cnpj_root8_groups,
            overlapping_intermediaries,
            internal_homonymy_leads: internal_homonymy_leads.into_iter().collect(),
            consortium_territories_included,
            graph_sha256_hex: g.graph_sha256_hex.clone(),
            overlap_sha256_hex,
        })
    }
}
