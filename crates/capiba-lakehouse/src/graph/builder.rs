//! CSR graph construction from SQL queries and epistemically-typed node/edge batches.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_core::sha256::{Sha256, hex_encode};
use capiba_store::sql_db::SqlRow;
use serde_json::Value;

use crate::error::{LakehouseError, LakehouseResult};

use super::{
    CsrCivicGraph, CsrInner, FiscalEdgeKind, FiscalGraphEdgeInput, GraphBuildStats, GraphEdgeInput,
    GraphEdgeKind, GraphEntityKind, GraphNode, extract_cnpj_root8_from_contractor,
    extract_multi_issuer_sanctions,
};

fn is_foment_or_development_authority(
    auth_id: &str,
    auth_name: &str,
    unit_kind: &str,
    taxonomy_code: Option<&str>,
) -> bool {
    if unit_kind.eq_ignore_ascii_case("development_or_foment_entity") {
        return true;
    }
    let check_tokens = |raw: &str| {
        let up = normalize_pt_ascii(raw).to_ascii_uppercase();
        up.contains("CODEVASF")
            || up.contains("DNOCS")
            || up.contains("DNIT")
            || up.contains("SUDENE")
            || up.contains("SUDAM")
            || up.contains("SUDECO")
    };
    check_tokens(auth_id)
        || check_tokens(auth_name)
        || taxonomy_code.is_some_and(check_tokens)
}

fn has_explicit_cnpj14(cnpj: &str) -> bool {
    cnpj.chars().filter(char::is_ascii_digit).count() == 14
}

fn extract_root8_digits(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
    if digits.len() == 8 || digits.len() == 14 {
        Some(digits[..8].to_owned())
    } else {
        None
    }
}

fn is_explicit_ibge7(ibge_code: Option<&str>, territory_id: &str) -> bool {
    if let Some(code) = ibge_code {
        let digits: String = code.chars().filter(char::is_ascii_digit).collect();
        if digits.len() == 7 {
            return true;
        }
    }
    let tid_digits: String = territory_id.chars().filter(char::is_ascii_digit).collect();
    tid_digits.len() == 7
}

impl CsrCivicGraph {
    pub(super) fn rebuild_with_query<F>(&self, mut query: F) -> LakehouseResult<GraphBuildStats>
    where
        F: FnMut(&str) -> LakehouseResult<Vec<SqlRow>>,
    {
        let mut nodes: Vec<GraphNode> = Vec::new();
        let mut edges: Vec<FiscalGraphEdgeInput> = Vec::new();
        let mut explicit_root8_by_contractor: BTreeMap<String, String> = BTreeMap::new();
        let mut contractor_cnpj_map: BTreeMap<String, String> = BTreeMap::new();

        // 1. Contractors + Multi-Issuer Sanctions (CGU, TCU, CNJ, IBAMA, PGFN via metadata_json)
        let contractor_rows = query(
            "SELECT id, cnpj, legal_name, COALESCE(trade_name, legal_name), COALESCE(metadata_json, '{}'), cnpj_root_8
             FROM contractors",
        )
        .or_else(|_| {
            query(
                "SELECT id, cnpj, legal_name, COALESCE(trade_name, legal_name), COALESCE(metadata_json, '{}'), NULL
                 FROM contractors",
            )
        })?;
        for r in &contractor_rows {
            let id = r.get_string(0)?;
            let cnpj = r.get_string(1)?;
            let _legal = r.get_string(2)?;
            let display = r.get_string(3)?;
            let meta_raw = r.get_string(4)?;
            let explicit_r8 = r.get_opt_string(5).ok().flatten();
            contractor_cnpj_map.insert(id.clone(), cnpj.clone());
            if let Some(r8) = explicit_r8
                .as_deref()
                .and_then(extract_root8_digits)
                .or_else(|| extract_root8_digits(&cnpj))
            {
                explicit_root8_by_contractor.insert(id.clone(), r8);
            }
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
                    edges.push(FiscalGraphEdgeInput::new(
                        GraphEntityKind::Contractor,
                        id.clone(),
                        GraphEntityKind::Sanction,
                        sanction_id,
                        GraphEdgeKind::SanctionedBy,
                        FiscalEdgeKind::DeterministicKey,
                        fine,
                    ));
                }
            }
        }

        // Preload territories, contracts, amendments, and authority units
        let territory_rows = query(
            "SELECT id, parent_id, COALESCE(metadata_json, '{}'), ibge_code, level FROM territories",
        )
        .or_else(|_| {
            query("SELECT id, parent_id, COALESCE(metadata_json, '{}'), NULL, 'municipality' FROM territories")
        })?;
        let mut territory_meta_map: BTreeMap<String, (Option<String>, String)> = BTreeMap::new();
        let mut territory_ibge_map: BTreeMap<String, Option<String>> = BTreeMap::new();
        let mut territory_level_map: BTreeMap<String, String> = BTreeMap::new();
        for r in &territory_rows {
            let tid = r.get_string(0)?;
            let pid = r.get_opt_string(1)?;
            let meta = r.get_string(2)?;
            let ibge = r.get_opt_string(3).ok().flatten();
            let lvl = r.get_opt_string(4).ok().flatten().unwrap_or_else(|| String::from("municipality"));
            territory_meta_map.insert(tid.clone(), (pid, meta));
            territory_ibge_map.insert(tid.clone(), ibge);
            territory_level_map.insert(tid, lvl);
        }

        let contract_rows = query(
            "SELECT id, contract_number, contractor_id, authority_unit_id, territory_id,
                    initial_value_cents + amendments_value_cents AS total_cents,
                    COALESCE(metadata_json, '{}')
             FROM public_contracts",
        )?;
        let amendment_rows = query(
            "SELECT id, mandate_id, territory_id, allocated_cents
             FROM parliamentary_amendments",
        )?;
        let authority_rows = query(
            "SELECT id, scope_level, name, unit_kind, institution_taxonomy_code FROM authority_units",
        )
        .or_else(|_| {
            query("SELECT id, scope_level, name, unit_kind, NULL FROM authority_units")
        })?;
        let authority_territory_rows =
            query("SELECT authority_unit_id, territory_id FROM authority_territories")?;
        let mandate_vote_rows =
            query("SELECT mandate_id, territory_id FROM mandate_territory_votes")?;

        // Optional Phase 2 tables: contract_target_territories & fiscal_flow_edges (graceful when absent)
        let target_territory_rows = query(
            "SELECT contract_id, territory_id FROM contract_target_territories",
        )
        .unwrap_or_default();
        let mut targets_by_contract: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in &target_territory_rows {
            if let (Ok(cid), Ok(tid)) = (r.get_string(0), r.get_string(1)) {
                targets_by_contract.entry(cid).or_default().insert(tid);
            }
        }

        let mut scope_by_authority: BTreeMap<String, String> = BTreeMap::new();
        let mut foment_authorities: BTreeMap<String, String> = BTreeMap::new();
        for r in &authority_rows {
            let aid = r.get_string(0)?;
            let scope = r.get_string(1)?;
            let name = r.get_string(2)?;
            let ukind = r.get_string(3)?;
            let tax_code = r.get_opt_string(4).ok().flatten();
            scope_by_authority.insert(aid.clone(), scope);
            if is_foment_or_development_authority(&aid, &name, &ukind, tax_code.as_deref()) {
                foment_authorities.insert(aid, name);
            }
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
            let cid = r.get_string(0)?;
            let contractor_id = r.get_string(2)?;
            let authority_id = r.get_string(3)?;
            let territory_id = r.get_string(4)?;
            territories_by_contractor
                .entry(contractor_id.clone())
                .or_default()
                .insert(territory_id.clone());
            territories_by_authority
                .entry(authority_id.clone())
                .or_default()
                .insert(territory_id);
            if let Some(extra_targets) = targets_by_contract.get(&cid) {
                for t_tid in extra_targets {
                    territories_by_contractor
                        .entry(contractor_id.clone())
                        .or_default()
                        .insert(t_tid.clone());
                    territories_by_authority
                        .entry(authority_id.clone())
                        .or_default()
                        .insert(t_tid.clone());
                }
            }
        }
        let mut territories_by_mandate: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in &mandate_vote_rows {
            territories_by_mandate
                .entry(r.get_string(0)?)
                .or_default()
                .insert(r.get_string(1)?);
        }
        let mut amendment_mandate_by_id: BTreeMap<String, String> = BTreeMap::new();
        for r in &amendment_rows {
            let aid = r.get_string(0)?;
            let mid = r.get_string(1)?;
            let tid = r.get_string(2)?;
            amendment_mandate_by_id.insert(aid, mid.clone());
            territories_by_mandate
                .entry(mid)
                .or_default()
                .insert(tid);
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
            edges.push(FiscalGraphEdgeInput::new(
                GraphEntityKind::Partner,
                partner_doc_hash.clone(),
                GraphEntityKind::Contractor,
                contractor_id.clone(),
                GraphEdgeKind::PartnerOf,
                FiscalEdgeKind::StructuralAffiliation,
                0,
            ));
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
                        edges.push(FiscalGraphEdgeInput::new(
                            GraphEntityKind::Partner,
                            partner_doc_hash.clone(),
                            GraphEntityKind::Mandate,
                            m.id.clone(),
                            GraphEdgeKind::NominalMatchHomonymyCheck,
                            FiscalEdgeKind::StructuralAffiliation,
                            0,
                        ));
                    }
                }
            }
        }

        // 4. PNCP Contracts + Federal Intermediaries (CODEVASF/DNOCS/DNIT) + contract_target_territories
        for r in &contract_rows {
            let contract_id = r.get_string(0)?;
            let contract_number = r.get_string(1)?;
            let contractor_id = r.get_string(2)?;
            let authority_id = r.get_string(3)?;
            let territory_id = r.get_string(4)?;
            let total_cents = r.get_i64(5)?;
            let meta_raw = r.get_string(6)?;
            let meta_val = serde_json::from_str::<Value>(&meta_raw).unwrap_or(Value::Null);
            let cnpj_ok = contractor_cnpj_map
                .get(&contractor_id)
                .is_some_and(|c| has_explicit_cnpj14(c));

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

            let contract_fiscal_kind = if cnpj_ok || contractor_cnpj_map.contains_key(&contractor_id) {
                FiscalEdgeKind::DeterministicKey
            } else {
                FiscalEdgeKind::OpaqueGap
            };
            edges.push(FiscalGraphEdgeInput::new(
                GraphEntityKind::Contractor,
                contractor_id,
                GraphEntityKind::Contract,
                contract_id.clone(),
                GraphEdgeKind::ContractedBy,
                contract_fiscal_kind,
                total_cents,
            ));
            edges.push(FiscalGraphEdgeInput::new(
                GraphEntityKind::Contract,
                contract_id.clone(),
                GraphEntityKind::Territory,
                territory_id.clone(),
                GraphEdgeKind::ContractInTerritory,
                FiscalEdgeKind::DeterministicKey,
                0,
            ));

            // Trail: Mandate -> CODEVASF/DNOCS/DNIT -> Contract -> contract_target_territories
            if let Some(auth_name) = foment_authorities.get(&authority_id) {
                nodes.push(GraphNode {
                    kind: GraphEntityKind::AuthorityUnit,
                    id: authority_id.clone(),
                    label: auth_name.clone(),
                });
                let targets = targets_by_contract.get(&contract_id);
                let any_target_has_ibge7 = targets
                    .into_iter()
                    .flatten()
                    .chain(std::iter::once(&territory_id))
                    .any(|tid| {
                        let ibge = territory_ibge_map.get(tid).and_then(|o| o.as_deref());
                        is_explicit_ibge7(ibge, tid)
                            || meta_val
                                .get("ibge7")
                                .or_else(|| meta_val.get("target_ibge7"))
                                .and_then(Value::as_str)
                                .is_some_and(|s| is_explicit_ibge7(Some(s), tid))
                    });
                let trail_fiscal = if cnpj_ok && any_target_has_ibge7 {
                    FiscalEdgeKind::DeterministicKey
                } else {
                    FiscalEdgeKind::OpaqueGap
                };

                edges.push(FiscalGraphEdgeInput::new(
                    GraphEntityKind::AuthorityUnit,
                    authority_id.clone(),
                    GraphEntityKind::Contract,
                    contract_id.clone(),
                    GraphEdgeKind::AuthorityContracted,
                    trail_fiscal,
                    0,
                ));

                // Optional explicit Mandate -> CODEVASF/DNOCS/DNIT link via contract metadata
                let explicit_mandate = meta_val
                    .get("mandate_id")
                    .or_else(|| meta_val.get("sponsor_mandate_id"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| {
                        meta_val
                            .get("amendment_id")
                            .and_then(Value::as_str)
                            .and_then(|aid| amendment_mandate_by_id.get(aid).cloned())
                    });
                if let Some(mid) = explicit_mandate {
                    edges.push(FiscalGraphEdgeInput::new(
                        GraphEntityKind::Mandate,
                        mid,
                        GraphEntityKind::AuthorityUnit,
                        authority_id.clone(),
                        GraphEdgeKind::MandateToAuthorityUnit,
                        trail_fiscal,
                        0,
                    ));
                }
            }

            if let Some(extra_targets) = targets_by_contract.get(&contract_id) {
                for target_tid in extra_targets {
                    let ibge = territory_ibge_map.get(target_tid).and_then(|o| o.as_deref());
                    let target_fiscal = if cnpj_ok && is_explicit_ibge7(ibge, target_tid) {
                        FiscalEdgeKind::DeterministicKey
                    } else {
                        FiscalEdgeKind::OpaqueGap
                    };
                    if target_fiscal.creates_csr_edge() {
                        nodes.push(GraphNode {
                            kind: GraphEntityKind::Territory,
                            id: target_tid.clone(),
                            label: target_tid.clone(),
                        });
                    }
                    edges.push(FiscalGraphEdgeInput::new(
                        GraphEntityKind::Contract,
                        contract_id.clone(),
                        GraphEntityKind::Territory,
                        target_tid.clone(),
                        GraphEdgeKind::ContractTargetTerritory,
                        target_fiscal,
                        0,
                    ));
                }
            }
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
            edges.push(FiscalGraphEdgeInput::new(
                GraphEntityKind::Mandate,
                mandate_id,
                GraphEntityKind::Amendment,
                amendment_id.clone(),
                GraphEdgeKind::FundedByAmendment,
                FiscalEdgeKind::DeterministicKey,
                allocated_cents,
            ));
            edges.push(FiscalGraphEdgeInput::new(
                GraphEntityKind::Amendment,
                amendment_id,
                GraphEntityKind::Territory,
                territory_id,
                GraphEdgeKind::AmendmentToTerritory,
                FiscalEdgeKind::DeterministicKey,
                0,
            ));
        }

        // 6. Optional Phase 2 SQL table `fiscal_flow_edges` (gracefully ignored if table absent)
        let fiscal_rows = query(
            "SELECT source_node_type, source_node_id, target_node_type, target_node_id, edge_kind, weight_cents FROM fiscal_flow_edges",
        )
        .or_else(|_| {
            query("SELECT from_kind, from_id, to_kind, to_id, edge_kind, weight_cents FROM fiscal_flow_edges")
        })
        .or_else(|_| {
            query("SELECT source_kind, source_id, target_kind, target_id, edge_kind, weight_cents FROM fiscal_flow_edges")
        })
        .unwrap_or_default();
        for r in &fiscal_rows {
            let Ok(from_k_raw) = r.get_string(0) else {
                continue;
            };
            let Ok(from_id) = r.get_string(1) else {
                continue;
            };
            let Ok(to_k_raw) = r.get_string(2) else {
                continue;
            };
            let Ok(to_id) = r.get_string(3) else {
                continue;
            };
            let Ok(fk_raw) = r.get_string(4) else {
                continue;
            };
            let Ok(weight) = r.get_i64(5) else {
                continue;
            };
            let Ok(fiscal_kind) = FiscalEdgeKind::parse(&fk_raw) else {
                continue;
            };
            let (from_kind, to_kind) = match (
                GraphEntityKind::parse(&from_k_raw),
                GraphEntityKind::parse(&to_k_raw),
            ) {
                (Ok(fk), Ok(tk)) => (fk, tk),
                (from_res, to_res)
                    if matches!(
                        fiscal_kind,
                        FiscalEdgeKind::FungiblePool | FiscalEdgeKind::OpaqueGap
                    ) =>
                {
                    (
                        from_res.unwrap_or(GraphEntityKind::AuthorityUnit),
                        to_res.unwrap_or(GraphEntityKind::Territory),
                    )
                }
                _ => continue,
            };
            let graph_edge_kind = match (from_kind, to_kind, fiscal_kind) {
                (_, _, FiscalEdgeKind::FungiblePool) => GraphEdgeKind::FungiblePoolTransfer,
                (_, _, FiscalEdgeKind::OpaqueGap) => GraphEdgeKind::OpaqueFiscalGap,
                (
                    GraphEntityKind::Partner,
                    GraphEntityKind::Contractor,
                    FiscalEdgeKind::StructuralAffiliation,
                )
                | (
                    GraphEntityKind::Contractor,
                    GraphEntityKind::Partner,
                    FiscalEdgeKind::StructuralAffiliation,
                ) => GraphEdgeKind::PartnerOf,
                (_, _, FiscalEdgeKind::StructuralAffiliation) => GraphEdgeKind::SharedCnpjRoot8,
                (GraphEntityKind::Mandate, GraphEntityKind::AuthorityUnit, _) => {
                    GraphEdgeKind::MandateToAuthorityUnit
                }
                (GraphEntityKind::AuthorityUnit, GraphEntityKind::Contract, _) => {
                    GraphEdgeKind::AuthorityContracted
                }
                (
                    GraphEntityKind::Contract | GraphEntityKind::AuthorityUnit,
                    GraphEntityKind::Territory,
                    _,
                ) => GraphEdgeKind::ContractTargetTerritory,
                (GraphEntityKind::Contractor, GraphEntityKind::Contract, _) => {
                    GraphEdgeKind::ContractedBy
                }
                (GraphEntityKind::Mandate, GraphEntityKind::Amendment, _) => {
                    GraphEdgeKind::FundedByAmendment
                }
                (GraphEntityKind::Mandate, GraphEntityKind::Territory, _) => {
                    GraphEdgeKind::MandateInTerritory
                }
                (GraphEntityKind::Amendment, GraphEntityKind::Territory, _) => {
                    GraphEdgeKind::AmendmentToTerritory
                }
                _ => GraphEdgeKind::ContractedBy,
            };
            edges.push(FiscalGraphEdgeInput::new(
                from_kind,
                from_id,
                to_kind,
                to_id,
                graph_edge_kind,
                fiscal_kind,
                weight,
            ));
        }

        self.rebuild_from_epistemic_edges_sync(
            &nodes,
            &edges,
            &territory_level_map,
            &explicit_root8_by_contractor,
        )
    }

    pub(super) fn rebuild_from_edges_sync(
        &self,
        raw_nodes: &[GraphNode],
        raw_edges: &[GraphEdgeInput],
    ) -> LakehouseResult<GraphBuildStats> {
        let typed: Vec<FiscalGraphEdgeInput> = raw_edges
            .iter()
            .cloned()
            .map(FiscalGraphEdgeInput::from)
            .collect();
        self.rebuild_from_epistemic_edges_sync(
            raw_nodes,
            &typed,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
    }

    pub(super) fn rebuild_from_epistemic_edges_sync(
        &self,
        raw_nodes: &[GraphNode],
        raw_edges: &[FiscalGraphEdgeInput],
        territory_levels: &BTreeMap<String, String>,
        explicit_root8_by_contractor: &BTreeMap<String, String>,
    ) -> LakehouseResult<GraphBuildStats> {
        let mut nodes_map: BTreeMap<(GraphEntityKind, String), String> = BTreeMap::new();
        for n in raw_nodes {
            nodes_map
                .entry((n.kind, n.id.clone()))
                .or_insert_with(|| n.label.clone());
        }
        for e in raw_edges {
            // FungiblePool / OpaqueGap never create causal CSR edges, so only materialize endpoints
            // when they are already present or belong to DeterministicKey / StructuralAffiliation.
            if e.fiscal_edge_kind.creates_csr_edge() {
                nodes_map
                    .entry((e.from_kind, e.from_id.clone()))
                    .or_insert_with(|| e.from_id.clone());
                nodes_map
                    .entry((e.to_kind, e.to_id.clone()))
                    .or_insert_with(|| e.to_id.clone());
            }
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
                && let Some(root8) = explicit_root8_by_contractor
                    .get(&node.id)
                    .cloned()
                    .or_else(|| extract_cnpj_root8_from_contractor(&node))
            {
                root8_to_contractors.entry(root8).or_default().push(idx_u32);
            }
            nodes.push(node);
        }

        // Build bidirectional adjacency list enforcing epistemic construction guarantees:
        // - FungiblePool and OpaqueGap NEVER create a causal CSR edge.
        // - Only DeterministicKey carries non-zero causal `weight_cents`.
        let mut adj: Vec<Vec<(u32, GraphEdgeKind, FiscalEdgeKind, i64)>> =
            vec![Vec::new(); nodes.len()];
        let mut fungible_pool_edges_ignored = 0_usize;
        let mut opaque_gap_edges_ignored = 0_usize;

        for e in raw_edges {
            match e.fiscal_edge_kind {
                FiscalEdgeKind::FungiblePool => {
                    fungible_pool_edges_ignored += 1;
                    continue;
                }
                FiscalEdgeKind::OpaqueGap => {
                    opaque_gap_edges_ignored += 1;
                    continue;
                }
                FiscalEdgeKind::DeterministicKey | FiscalEdgeKind::StructuralAffiliation => {}
            }
            let Some(&u) = node_index.get(&(e.from_kind, e.from_id.clone())) else {
                continue;
            };
            let Some(&v) = node_index.get(&(e.to_kind, e.to_id.clone())) else {
                continue;
            };
            let causal_w = e.fiscal_edge_kind.causal_weight_cents(e.weight_cents);
            adj[u as usize].push((v, e.edge_kind, e.fiscal_edge_kind, causal_w));
            if u != v {
                adj[v as usize].push((u, e.edge_kind, e.fiscal_edge_kind, causal_w));
            }
        }

        let mut offsets = Vec::with_capacity(nodes.len() + 1);
        let mut neighbors = Vec::new();
        let mut edge_kinds = Vec::new();
        let mut fiscal_edge_kinds = Vec::new();
        let mut edge_weights_cents = Vec::new();
        let mut hasher = Sha256::new();
        let mut edge_buf = String::with_capacity(64);

        for (u_idx, list) in adj.iter_mut().enumerate() {
            list.sort_by_key(|&(v, ek, fk, w)| (v, ek, fk, w));
            list.dedup();
            let off_u32 = u32::try_from(neighbors.len()).map_err(|_| {
                LakehouseError::BadRequest(String::from("Limite u32 de arestas CSR"))
            })?;
            offsets.push(off_u32);
            for &(v, ek, fk, w) in list.iter() {
                neighbors.push(v);
                edge_kinds.push(ek);
                fiscal_edge_kinds.push(fk);
                edge_weights_cents.push(w);
                edge_buf.clear();
                let _ = write!(&mut edge_buf, "{u_idx}->{v}:{ek:?}:{fk:?}:{w};");
                hasher.update(edge_buf.as_bytes());
            }
        }
        let end_u32 = u32::try_from(neighbors.len())
            .map_err(|_| LakehouseError::BadRequest(String::from("Limite u32 de arestas CSR")))?;
        offsets.push(end_u32);

        let graph_sha256_hex = hex_encode(&hasher.finalize());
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
            territory_levels: territory_levels.clone(),
            offsets,
            neighbors,
            edge_kinds,
            fiscal_edge_kinds,
            edge_weights_cents,
            fungible_pool_edges_ignored,
            opaque_gap_edges_ignored,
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
