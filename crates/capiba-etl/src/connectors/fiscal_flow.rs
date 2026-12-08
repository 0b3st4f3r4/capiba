#![forbid(unsafe_code)]

//! Fase 2 — Materialização e sincronização de `fiscal_flow_edges` e `contractors.cnpj_root_8`.
//!
//! Distingue estritamente os 4 regimes epistêmicos de [`FiscalEdgeKind`]:
//! - `DeterministicKey`: contratos/convênios com CNPJ-14 e IBGE-7 explícitos (incluindo trilha
//!   `Mandate -> CODEVASF/DNOCS/DNIT -> Contract -> contract_target_territories`), únicos
//!   autorizados a somar `weight_cents` e disparar `capital_divergence_alert`.
//! - `StructuralAffiliation`: vínculos societários (`cnpj_root_8` em `contractors`, QSA
//!   `partner_doc_hash`, operadoras de concessões reguladas), sempre com `weight_cents = 0`.
//! - `FungiblePool`: repasses fungíveis sem aresta contratual causal (FPM, FUNDEB, FNS, LOA).
//! - `OpaqueGap`: transferências sem plano/rastreabilidade causal (Emenda Pix sem plano de ação,
//!   ou contratos regionais/fomento sem `ibge7` ou CNPJ-14 explícito).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::capital_repo::FiscalEdgeKind;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::cnpj_root_8;
use crate::common::csv::digits_only;
use crate::common::neighborhood_match::slugify;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FiscalFlowSyncReport {
    pub status: String,
    pub contractors_cnpj_root8_updated: usize,
    pub deterministic_edges_upserted: usize,
    pub structural_affiliation_edges_upserted: usize,
    pub fungible_pool_edges_upserted: usize,
    pub opaque_gap_edges_upserted: usize,
    pub total_edges_upserted: usize,
}

struct EdgeRowSpec {
    id: String,
    source_node_type: String,
    source_node_id: String,
    target_node_type: String,
    target_node_id: String,
    edge_kind: FiscalEdgeKind,
    weight_cents: i64,
    fiscal_year: i64,
    territory_id: Option<String>,
    policy_domain_code: Option<String>,
    contract_id: Option<String>,
    cnpj_root_8: Option<String>,
    source_name: String,
    evidence_ref: Option<String>,
    metadata_json: String,
}

fn is_foment_or_development_authority(
    auth_id: &str,
    auth_name: &str,
    unit_kind: &str,
    taxonomy_code: Option<&str>,
) -> bool {
    if unit_kind.eq_ignore_ascii_case("development_or_foment_entity") {
        return true;
    }
    let matches_token = |raw: &str| {
        let up = normalize_pt_ascii(raw).to_ascii_uppercase();
        up.contains("CODEVASF")
            || up.contains("DNOCS")
            || up.contains("DNIT")
            || up.contains("SUDENE")
            || up.contains("SUDAM")
            || up.contains("SUDECO")
    };
    matches_token(auth_id)
        || matches_token(auth_name)
        || taxonomy_code.is_some_and(matches_token)
}

fn parse_year_4(raw: &str, fallback: i64) -> i64 {
    raw.trim()
        .get(..4)
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|y| (1990..=2100).contains(y))
        .unwrap_or(fallback)
}

fn is_explicit_ibge7_str(raw: Option<&str>) -> bool {
    raw.map(digits_only).is_some_and(|d| d.len() == 7)
}

fn is_emenda_pix_without_plan(
    amendment_id: &str,
    purpose: &str,
    has_linked_contract: bool,
) -> (bool, bool) {
    let norm = normalize_pt_ascii(purpose);
    let is_pix = norm.contains("transferencia especial")
        || norm.contains("transferencias especiais")
        || norm.contains("emenda pix")
        || norm.contains("emendas pix");
    if !is_pix {
        return (false, false);
    }
    if norm.contains("sem plano")
        || norm.contains("plano ausente")
        || norm.contains("sem plano de acao")
    {
        return (true, true);
    }
    let has_plan = amendment_id.starts_with("emenda-tgov-")
        || has_linked_contract
        || norm.contains("plano de acao")
        || norm.contains("plano_acao")
        || norm.contains("id_plano");
    (true, !has_plan)
}

fn upsert_edge_tx(tx: &impl SqlExec, edge: &EdgeRowSpec, now: &str) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO fiscal_flow_edges (
            id, source_node_type, source_node_id, target_node_type, target_node_id,
            edge_kind, weight_cents, fiscal_year, territory_id, policy_domain_code,
            contract_id, cnpj_root_8, source_name, evidence_ref, metadata_json, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
         ON CONFLICT(id) DO UPDATE SET
            source_node_type = excluded.source_node_type,
            source_node_id = excluded.source_node_id,
            target_node_type = excluded.target_node_type,
            target_node_id = excluded.target_node_id,
            edge_kind = excluded.edge_kind,
            weight_cents = excluded.weight_cents,
            fiscal_year = excluded.fiscal_year,
            territory_id = excluded.territory_id,
            policy_domain_code = excluded.policy_domain_code,
            contract_id = excluded.contract_id,
            cnpj_root_8 = excluded.cnpj_root_8,
            source_name = excluded.source_name,
            evidence_ref = excluded.evidence_ref,
            metadata_json = excluded.metadata_json",
        &[
            SqlParam::from(edge.id.as_str()),
            SqlParam::from(edge.source_node_type.as_str()),
            SqlParam::from(edge.source_node_id.as_str()),
            SqlParam::from(edge.target_node_type.as_str()),
            SqlParam::from(edge.target_node_id.as_str()),
            SqlParam::from(edge.edge_kind.as_str()),
            SqlParam::Int(edge.weight_cents.max(0)),
            SqlParam::Int(edge.fiscal_year),
            SqlParam::from(edge.territory_id.as_deref()),
            SqlParam::from(edge.policy_domain_code.as_deref()),
            SqlParam::from(edge.contract_id.as_deref()),
            SqlParam::from(edge.cnpj_root_8.as_deref()),
            SqlParam::from(edge.source_name.as_str()),
            SqlParam::from(edge.evidence_ref.as_deref()),
            SqlParam::from(edge.metadata_json.as_str()),
            SqlParam::from(now),
        ],
    )?;
    Ok(())
}

/// Preenche a coluna indexada `contractors.cnpj_root_8` a partir de `contractors.cnpj`
/// para todas as contratadas com CNPJ-14 válido.
pub fn backfill_contractors_cnpj_root8_db(db: &CivicSqlDb) -> StoreResult<usize> {
    let rows = db.query_rows(
        "SELECT id, cnpj, COALESCE(cnpj_root_8, '') FROM contractors",
        &[],
    )?;
    let mut updates: Vec<(String, String)> = Vec::new();
    for r in rows {
        let cid = r.get_string(0)?;
        let cnpj = r.get_string(1)?;
        let cur = r.get_string(2)?;
        if let Some(root8) = cnpj_root_8(&cnpj)
            && cur != root8
        {
            updates.push((cid, root8));
        }
    }
    if updates.is_empty() {
        return Ok(0);
    }
    db.in_transaction(|tx| {
        for (cid, root8) in &updates {
            tx.execute(
                "UPDATE contractors SET cnpj_root_8 = ?1 WHERE id = ?2",
                &[SqlParam::from(root8.as_str()), SqlParam::from(cid.as_str())],
            )?;
        }
        Ok(())
    })?;
    Ok(updates.len())
}

/// Materializa e sincroniza todas as arestas epistêmicas em `fiscal_flow_edges`
/// (`DeterministicKey`, `StructuralAffiliation`, `FungiblePool`, `OpaqueGap`),
/// atualizando antes `contractors.cnpj_root_8`.
pub fn sync_fiscal_flow_edges_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    fiscal_year_filter: Option<i64>,
) -> StoreResult<FiscalFlowSyncReport> {
    db.init_schema()?;
    let contractors_updated = backfill_contractors_cnpj_root8_db(db)?;

    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_ascii_lowercase()));

    // 1. Territórios (ancestralidade + IBGE-7 explícito)
    let terr_rows = db.query_rows(
        "SELECT id, parent_id, level, ibge_code FROM territories",
        &[],
    )?;
    let mut terr_parent: HashMap<String, Option<String>> = HashMap::with_capacity(terr_rows.len());
    let mut terr_level: HashMap<String, String> = HashMap::with_capacity(terr_rows.len());
    let mut terr_ibge: HashMap<String, Option<String>> = HashMap::with_capacity(terr_rows.len());
    for r in terr_rows {
        let tid = r.get_string(0)?;
        let pid = r.get_opt_string(1)?;
        let lvl = r.get_string(2)?;
        let ibge = r.get_opt_string(3)?;
        terr_parent.insert(tid.clone(), pid);
        terr_level.insert(tid.clone(), lvl);
        terr_ibge.insert(tid, ibge);
    }

    let territory_matches_uf = |tid: &str| -> bool {
        let Some(ref target_uf_tid) = norm_uf else {
            return true;
        };
        let mut cur = Some(tid.to_owned());
        for _ in 0..10 {
            let Some(c) = cur else {
                break;
            };
            if &c == target_uf_tid {
                return true;
            }
            cur = terr_parent.get(&c).and_then(|p| p.clone());
        }
        tid.starts_with(&format!("{target_uf_tid}-"))
    };

    let has_explicit_ibge7_in_ancestry = |tid: &str| -> bool {
        let mut cur = Some(tid.to_owned());
        for _ in 0..10 {
            let Some(c) = cur else {
                break;
            };
            if let Some(ibge) = terr_ibge.get(&c).and_then(|o| o.as_deref())
                && is_explicit_ibge7_str(Some(ibge))
            {
                return true;
            }
            cur = terr_parent.get(&c).and_then(|p| p.clone());
        }
        false
    };

    // 2. Autoridades (fomento CODEVASF/DNOCS/DNIT e consórcios públicos)
    let auth_rows = db.query_rows(
        "SELECT id, name, unit_kind, institution_taxonomy_code FROM authority_units",
        &[],
    )?;
    let mut foment_auths: HashMap<String, String> = HashMap::new();
    let mut consortium_auths: BTreeSet<String> = BTreeSet::new();
    for r in auth_rows {
        let aid = r.get_string(0)?;
        let aname = r.get_string(1)?;
        let ukind = r.get_string(2)?;
        let tax = r.get_opt_string(3)?;
        if is_foment_or_development_authority(&aid, &aname, &ukind, tax.as_deref()) {
            foment_auths.insert(aid.clone(), aname);
        }
        if ukind.eq_ignore_ascii_case("public_consortium") {
            consortium_auths.insert(aid);
        }
    }

    // 3. Contratadas (`cnpj_root_8` + CNPJ-14)
    let ctr_rows = db.query_rows(
        "SELECT id, cnpj, COALESCE(cnpj_root_8, '') FROM contractors",
        &[],
    )?;
    let mut contractor_info: HashMap<String, (String, Option<String>, bool)> =
        HashMap::with_capacity(ctr_rows.len());
    for r in ctr_rows {
        let cid = r.get_string(0)?;
        let cnpj = r.get_string(1)?;
        let r8_col = r.get_string(2)?;
        let cnpj14_ok = digits_only(&cnpj).len() == 14;
        let root8 = if r8_col.len() == 8 {
            Some(r8_col)
        } else {
            cnpj_root_8(&cnpj)
        };
        contractor_info.insert(cid, (cnpj, root8, cnpj14_ok));
    }

    // 4. Territórios-alvo de contratos + Emendas Parlamentares
    let mut targets_by_contract: BTreeMap<String, Vec<(String, i64)>> = BTreeMap::new();
    for r in db.query_rows(
        "SELECT contract_id, territory_id, allocation_share_ppm
         FROM contract_target_territories
         ORDER BY contract_id ASC, allocation_share_ppm DESC, territory_id ASC",
        &[],
    )? {
        targets_by_contract
            .entry(r.get_string(0)?)
            .or_default()
            .push((r.get_string(1)?, r.get_i64(2)?));
    }

    struct AmendmentRow {
        id: String,
        mandate_id: String,
        territory_id: String,
        policy_domain_code: String,
        fiscal_year: i64,
        allocated_cents: i64,
        paid_cents: i64,
        purpose: String,
        source_name: String,
    }
    let mut amendments: Vec<AmendmentRow> = Vec::new();
    let mut amendment_mandate_by_id: HashMap<String, String> = HashMap::new();
    for r in db.query_rows(
        "SELECT id, mandate_id, territory_id, policy_domain_code, fiscal_year,
                allocated_cents, paid_cents, purpose, source_name
         FROM parliamentary_amendments
         ORDER BY id ASC",
        &[],
    )? {
        let row = AmendmentRow {
            id: r.get_string(0)?,
            mandate_id: r.get_string(1)?,
            territory_id: r.get_string(2)?,
            policy_domain_code: r.get_string(3)?,
            fiscal_year: r.get_i64(4)?,
            allocated_cents: r.get_i64(5)?,
            paid_cents: r.get_i64(6)?,
            purpose: r.get_string(7)?,
            source_name: r.get_string(8)?,
        };
        amendment_mandate_by_id.insert(row.id.clone(), row.mandate_id.clone());
        amendments.push(row);
    }

    let mut edges: Vec<EdgeRowSpec> = Vec::new();
    let mut linked_amendments: BTreeSet<String> = BTreeSet::new();
    let mut primary_territory_by_contractor: HashMap<String, (i64, String)> = HashMap::new();

    // 5. Contratos Públicos (`DeterministicKey` ou `OpaqueGap` quando sem CNPJ-14 / IBGE-7)
    let contract_rows = db.query_rows(
        "SELECT id, contract_number, contractor_id, authority_unit_id, territory_id,
                policy_domain_code, initial_value_cents, amendments_value_cents,
                start_date, source_name, COALESCE(metadata_json, '{}')
         FROM public_contracts
         ORDER BY id ASC",
        &[],
    )?;

    for r in contract_rows {
        let cid = r.get_string(0)?;
        let cnum = r.get_string(1)?;
        let contractor_id = r.get_string(2)?;
        let auth_id = r.get_string(3)?;
        let primary_tid = r.get_string(4)?;
        let dom = r.get_string(5)?;
        let init_c = r.get_i64(6)?.max(0);
        let amend_c = r.get_i64(7)?.max(0);
        let total_cents = init_c.saturating_add(amend_c);
        let start_date = r.get_string(8)?;
        let src_name = r.get_string(9)?;
        let meta_raw = r.get_string(10)?;
        let yr = parse_year_4(&start_date, 2025);
        if let Some(fy_f) = fiscal_year_filter
            && yr != fy_f
        {
            continue;
        }
        primary_territory_by_contractor
            .entry(contractor_id.clone())
            .or_insert_with(|| (yr, primary_tid.clone()));

        let meta_val: Value = serde_json::from_str(&meta_raw).unwrap_or(Value::Null);
        let explicit_amend_id = meta_val
            .get("amendment_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if let Some(ref aid) = explicit_amend_id {
            linked_amendments.insert(aid.clone());
        }
        let explicit_mandate_id = meta_val
            .get("mandate_id")
            .or_else(|| meta_val.get("sponsor_mandate_id"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                explicit_amend_id
                    .as_deref()
                    .and_then(|aid| amendment_mandate_by_id.get(aid).cloned())
            });
        let meta_ibge_ok = is_explicit_ibge7_str(
            meta_val
                .get("ibge7")
                .or_else(|| meta_val.get("target_ibge7"))
                .and_then(Value::as_str),
        );

        let (_, root8_opt, cnpj14_ok) = contractor_info
            .get(&contractor_id)
            .cloned()
            .unwrap_or_else(|| (String::new(), None, false));
        let is_foment = foment_auths.contains_key(&auth_id);
        let is_consortium = consortium_auths.contains(&auth_id);

        let targets = targets_by_contract
            .get(&cid)
            .cloned()
            .unwrap_or_else(|| vec![(primary_tid.clone(), 1_000_000)]);
        if !targets.iter().any(|(t, _)| territory_matches_uf(t)) {
            continue;
        }

        let all_targets_have_ibge = targets
            .iter()
            .all(|(t, _)| meta_ibge_ok || has_explicit_ibge7_in_ancestry(t));

        // Trilha estrutural de fomento: Mandate -> CODEVASF/DNOCS/DNIT -> Contract
        if is_foment {
            let trail_kind = if cnpj14_ok && all_targets_have_ibge {
                FiscalEdgeKind::DeterministicKey
            } else {
                FiscalEdgeKind::OpaqueGap
            };
            if let Some(ref mid) = explicit_mandate_id {
                edges.push(EdgeRowSpec {
                    id: format!("ffe:mand-auth:{}:{}:{}", slugify(mid), slugify(&auth_id), slugify(&cid)),
                    source_node_type: String::from("mandate"),
                    source_node_id: mid.clone(),
                    target_node_type: String::from("authority_unit"),
                    target_node_id: auth_id.clone(),
                    edge_kind: trail_kind,
                    weight_cents: 0,
                    fiscal_year: yr,
                    territory_id: Some(primary_tid.clone()),
                    policy_domain_code: Some(dom.clone()),
                    contract_id: Some(cid.clone()),
                    cnpj_root_8: root8_opt.clone(),
                    source_name: src_name.clone(),
                    evidence_ref: Some(cnum.clone()),
                    metadata_json: json!({"trail":"mandate_to_foment_agency"}).to_string(),
                });
            }
            edges.push(EdgeRowSpec {
                id: format!("ffe:auth-ctr:{}:{}", slugify(&auth_id), slugify(&cid)),
                source_node_type: String::from("authority_unit"),
                source_node_id: auth_id.clone(),
                target_node_type: String::from("contract"),
                target_node_id: cid.clone(),
                edge_kind: trail_kind,
                weight_cents: 0,
                fiscal_year: yr,
                territory_id: Some(primary_tid.clone()),
                policy_domain_code: Some(dom.clone()),
                contract_id: Some(cid.clone()),
                cnpj_root_8: root8_opt.clone(),
                source_name: src_name.clone(),
                evidence_ref: Some(cnum.clone()),
                metadata_json: json!({"trail":"foment_agency_to_contract"}).to_string(),
            });
        }

        // Alocação por território-alvo (`contract_target_territories` ou `public_contracts.territory_id`)
        for (idx, (target_tid, share_ppm)) in targets.iter().enumerate() {
            if !territory_matches_uf(target_tid) {
                continue;
            }
            let target_ibge_ok = meta_ibge_ok || has_explicit_ibge7_in_ancestry(target_tid);
            let share_cents = i64::try_from(
                (i128::from(total_cents) * i128::from((*share_ppm).clamp(0, 1_000_000)))
                    / 1_000_000_i128,
            )
            .unwrap_or(i64::MAX);

            let edge_kind = if cnpj14_ok && target_ibge_ok {
                FiscalEdgeKind::DeterministicKey
            } else {
                FiscalEdgeKind::OpaqueGap
            };
            let is_hub_target = is_consortium && idx == 0 && targets.len() >= 2;
            edges.push(EdgeRowSpec {
                id: format!("ffe:ctr-terr:{}:{}", slugify(&cid), slugify(target_tid)),
                source_node_type: String::from("contract"),
                source_node_id: cid.clone(),
                target_node_type: String::from(if is_hub_target {
                    "consortium_hub"
                } else {
                    "territory"
                }),
                target_node_id: target_tid.clone(),
                edge_kind,
                weight_cents: share_cents,
                fiscal_year: yr,
                territory_id: Some(target_tid.clone()),
                policy_domain_code: Some(dom.clone()),
                contract_id: Some(cid.clone()),
                cnpj_root_8: root8_opt.clone(),
                source_name: src_name.clone(),
                evidence_ref: Some(cnum.clone()),
                metadata_json: json!({
                    "allocation_share_ppm": share_ppm,
                    "is_hub": is_hub_target,
                    "has_cnpj14": cnpj14_ok,
                    "has_ibge7": target_ibge_ok,
                })
                .to_string(),
            });
        }
    }

    // 6. Emendas Parlamentares: `OpaqueGap` para Emenda Pix sem plano; `DeterministicKey` quando há plano/IBGE7
    for am in &amendments {
        if !territory_matches_uf(&am.territory_id) {
            continue;
        }
        if let Some(fy_f) = fiscal_year_filter
            && am.fiscal_year != fy_f
        {
            continue;
        }
        let has_linked_ctr = linked_amendments.contains(&am.id);
        let (is_pix, missing_plan) =
            is_emenda_pix_without_plan(&am.id, &am.purpose, has_linked_ctr);
        let amount_cents = am.allocated_cents.max(am.paid_cents).max(0);
        if is_pix && missing_plan {
            edges.push(EdgeRowSpec {
                id: format!("ffe:pix-gap:{}", slugify(&am.id)),
                source_node_type: String::from("emenda_pix"),
                source_node_id: am.id.clone(),
                target_node_type: String::from("territory"),
                target_node_id: am.territory_id.clone(),
                edge_kind: FiscalEdgeKind::OpaqueGap,
                weight_cents: amount_cents,
                fiscal_year: am.fiscal_year,
                territory_id: Some(am.territory_id.clone()),
                policy_domain_code: Some(am.policy_domain_code.clone()),
                contract_id: None,
                cnpj_root_8: None,
                source_name: am.source_name.clone(),
                evidence_ref: Some(am.id.clone()),
                metadata_json: json!({
                    "reason": "emenda_pix_sem_plano_acao",
                    "mandate_id": am.mandate_id,
                })
                .to_string(),
            });
        } else if !has_linked_ctr && has_explicit_ibge7_in_ancestry(&am.territory_id) {
            edges.push(EdgeRowSpec {
                id: format!("ffe:amend-det:{}", slugify(&am.id)),
                source_node_type: String::from("mandate"),
                source_node_id: am.mandate_id.clone(),
                target_node_type: String::from("territory"),
                target_node_id: am.territory_id.clone(),
                edge_kind: FiscalEdgeKind::DeterministicKey,
                weight_cents: amount_cents,
                fiscal_year: am.fiscal_year,
                territory_id: Some(am.territory_id.clone()),
                policy_domain_code: Some(am.policy_domain_code.clone()),
                contract_id: None,
                cnpj_root_8: None,
                source_name: am.source_name.clone(),
                evidence_ref: Some(am.id.clone()),
                metadata_json: json!({
                    "amendment_id": am.id,
                    "has_action_plan": true,
                })
                .to_string(),
            });
        }
    }

    // 7. `StructuralAffiliation`: `cnpj_root_8` em `contractors`, QSA (`partner_doc_hash`), e concessões
    let mut root8_members: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (cid, (_cnpj, root8_opt, _)) in &contractor_info {
        if let Some(ref r8) = *root8_opt {
            root8_members.entry(r8.clone()).or_default().push(cid.clone());
        }
    }
    for (cid, (_cnpj, root8_opt, _)) in &contractor_info {
        let Some(ref r8) = *root8_opt else {
            continue;
        };
        let (yr, tid_opt) = primary_territory_by_contractor
            .get(cid)
            .map(|(y, t)| (*y, Some(t.clone())))
            .unwrap_or((fiscal_year_filter.unwrap_or(2025), None));
        if let Some(ref tid) = tid_opt
            && !territory_matches_uf(tid)
        {
            continue;
        }
        let shared_cnt = root8_members.get(r8).map_or(1, Vec::len);
        edges.push(EdgeRowSpec {
            id: format!("ffe:root8:{}:{}", slugify(cid), r8),
            source_node_type: String::from("contractor"),
            source_node_id: cid.clone(),
            target_node_type: String::from("cnpj_root_8"),
            target_node_id: r8.clone(),
            edge_kind: FiscalEdgeKind::StructuralAffiliation,
            weight_cents: 0,
            fiscal_year: yr,
            territory_id: tid_opt,
            policy_domain_code: None,
            contract_id: None,
            cnpj_root_8: Some(r8.clone()),
            source_name: String::from("RFB / CNPJ Root-8"),
            evidence_ref: None,
            metadata_json: json!({"shared_contractors_in_root8": shared_cnt}).to_string(),
        });
    }

    for r in db.query_rows(
        "SELECT contractor_id, partner_doc_hash, reference_year, source_name
         FROM contractor_partners_qsa
         ORDER BY contractor_id ASC, partner_doc_hash ASC, reference_year DESC",
        &[],
    )? {
        let cid = r.get_string(0)?;
        let partner_hash = r.get_string(1)?;
        let ref_yr = r.get_i64(2)?;
        let src_name = r.get_string(3)?;
        if let Some(fy_f) = fiscal_year_filter
            && ref_yr != fy_f
        {
            continue;
        }
        let root8_opt = contractor_info.get(&cid).and_then(|x| x.1.clone());
        let tid_opt = primary_territory_by_contractor.get(&cid).map(|(_, t)| t.clone());
        if let Some(ref tid) = tid_opt
            && !territory_matches_uf(tid)
        {
            continue;
        }
        edges.push(EdgeRowSpec {
            id: format!("ffe:qsa:{}:{}", slugify(&partner_hash), slugify(&cid)),
            source_node_type: String::from("partner"),
            source_node_id: partner_hash,
            target_node_type: String::from("contractor"),
            target_node_id: cid,
            edge_kind: FiscalEdgeKind::StructuralAffiliation,
            weight_cents: 0,
            fiscal_year: ref_yr,
            territory_id: tid_opt,
            policy_domain_code: None,
            contract_id: None,
            cnpj_root_8: root8_opt,
            source_name: src_name,
            evidence_ref: None,
            metadata_json: json!({"affiliation":"qsa_partner_doc_hash"}).to_string(),
        });
    }

    // 8. `FungiblePool`: FPM / FUNDEB / FNS / LOA sem aresta contratual causal
    for r in db.query_rows(
        "SELECT territory_id, policy_domain_code, fiscal_year,
                SUM(authorized_cents), SUM(committed_cents), SUM(liquidated_cents), SUM(paid_cents)
         FROM budget_execution_loa
         GROUP BY territory_id, policy_domain_code, fiscal_year
         ORDER BY territory_id ASC, fiscal_year ASC, policy_domain_code ASC",
        &[],
    )? {
        let tid = r.get_string(0)?;
        if !territory_matches_uf(&tid) {
            continue;
        }
        let dom = r.get_string(1)?;
        let yr = r.get_i64(2)?;
        if let Some(fy_f) = fiscal_year_filter
            && yr != fy_f
        {
            continue;
        }
        let auth_c = r.get_i64(3)?.max(0);
        let comm_c = r.get_i64(4)?.max(0);
        let liq_c = r.get_i64(5)?.max(0);
        let paid_c = r.get_i64(6)?.max(0);
        let pool_c = paid_c.max(liq_c).max(comm_c).max(auth_c);
        if pool_c <= 0 {
            continue;
        }
        edges.push(EdgeRowSpec {
            id: format!("ffe:pool:loa:{}:{}:{}", slugify(&tid), slugify(&dom), yr),
            source_node_type: String::from("treasury"),
            source_node_id: format!("loa:{dom}"),
            target_node_type: String::from("territory"),
            target_node_id: tid.clone(),
            edge_kind: FiscalEdgeKind::FungiblePool,
            weight_cents: pool_c,
            fiscal_year: yr,
            territory_id: Some(tid),
            policy_domain_code: Some(dom),
            contract_id: None,
            cnpj_root_8: None,
            source_name: String::from("SICONFI LOA"),
            evidence_ref: None,
            metadata_json: json!({"pool_kind":"loa_budget"}).to_string(),
        });
    }

    for r in db.query_rows(
        "SELECT territory_id, metric_key, metric_value_x10000, reference_year, source_name
         FROM territory_indicators
         WHERE metric_key IN (
             'tesouro_fpm_transferido_brl',
             'tesouro_fundeb_transferido_brl',
             'fns_repasses_brl',
             'sus_fns_repasses_brl'
         )
         AND metric_value_x10000 > 0
         ORDER BY territory_id ASC, reference_year ASC, metric_key ASC",
        &[],
    )? {
        let tid = r.get_string(0)?;
        if !territory_matches_uf(&tid) {
            continue;
        }
        let key = r.get_string(1)?;
        let val_x10k = r.get_i64(2)?;
        let yr = r.get_i64(3)?;
        let src_name = r.get_string(4)?;
        if let Some(fy_f) = fiscal_year_filter
            && yr != fy_f
        {
            continue;
        }
        let cents = i64::try_from(i128::from(val_x10k) / 100_i128).unwrap_or(i64::MAX);
        if cents <= 0 {
            continue;
        }
        let (pool_code, dom_opt) = if key.contains("fundeb") {
            ("fundeb", Some(String::from("educacao")))
        } else if key.contains("fns") {
            ("fns", Some(String::from("saude")))
        } else {
            ("fpm", None)
        };
        edges.push(EdgeRowSpec {
            id: format!("ffe:pool:{}:{}:{}", pool_code, slugify(&tid), yr),
            source_node_type: String::from("treasury"),
            source_node_id: String::from(pool_code),
            target_node_type: String::from("territory"),
            target_node_id: tid.clone(),
            edge_kind: FiscalEdgeKind::FungiblePool,
            weight_cents: cents,
            fiscal_year: yr,
            territory_id: Some(tid),
            policy_domain_code: dom_opt,
            contract_id: None,
            cnpj_root_8: None,
            source_name: src_name,
            evidence_ref: None,
            metadata_json: json!({"pool_kind": pool_code, "metric_key": key}).to_string(),
        });
    }

    let now = utc_now_iso();
    let mut det_cnt = 0_usize;
    let mut str_cnt = 0_usize;
    let mut fun_cnt = 0_usize;
    let mut opq_cnt = 0_usize;

    db.in_transaction(|tx| {
        for e in &edges {
            upsert_edge_tx(tx, e, &now)?;
            match e.edge_kind {
                FiscalEdgeKind::DeterministicKey => det_cnt += 1,
                FiscalEdgeKind::StructuralAffiliation => str_cnt += 1,
                FiscalEdgeKind::FungiblePool => fun_cnt += 1,
                FiscalEdgeKind::OpaqueGap => opq_cnt += 1,
            }
        }
        Ok(())
    })?;

    Ok(FiscalFlowSyncReport {
        status: String::from(if edges.is_empty() && contractors_updated == 0 {
            "empty"
        } else {
            "synced"
        }),
        contractors_cnpj_root8_updated: contractors_updated,
        deterministic_edges_upserted: det_cnt,
        structural_affiliation_edges_upserted: str_cnt,
        fungible_pool_edges_upserted: fun_cnt,
        opaque_gap_edges_upserted: opq_cnt,
        total_edges_upserted: edges.len(),
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use capiba_store::capital_repo::{list_fiscal_flow_edges, summarize_fiscal_flow_edges};
    use capiba_store::db::{init_schema, open_connection};
    use std::path::Path;

    #[test]
    fn materializes_all_four_fiscal_edge_kinds_with_codevasf_trail_and_zero_fungible_sum() {
        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = "2026-12-08T00:00:00Z";
        conn.execute_batch(&format!(
            "INSERT OR IGNORE INTO policy_domains (code, popular_label, loa_function_code, pilot_priority) VALUES
                ('infraestrutura_saneamento_habitacao', 'Infraestrutura', '17', 1),
                ('educacao', 'Educação', '12', 1),
                ('orcamento_integridade_administracao', 'Orçamento', '04', 1);
             INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
                ('br-pe', 'br', 'state', 'Pernambuco', '26', '{now}'),
                ('br-pe-petrolina', 'br-pe', 'municipality', 'Petrolina', '2611101', '{now}'),
                ('br-pe-juazeiro-sem-ibge', 'br-pe', 'custom_zone', 'Zona Sem IBGE', NULL, '{now}');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, active, created_at) VALUES
                ('codevasf-br', 'CODEVASF — 3ª SR', 'executive', 'development_or_foment_entity', 'federal', 1, '{now}'),
                ('gab-dep-1', 'Gabinete Dep. Federal', 'legislative', 'parliamentary_office', 'federal', 1, '{now}');
             INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, term_start, election_year, term_status, status, created_at) VALUES
                ('mand-fed-1', 'gab-dep-1', 'Deputado Teste', 'Deputado Federal', '2023-02-01', 2022, 'in_office', 'active', '{now}');
             INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at) VALUES
                ('ctr-ok', '10.404.184/0001-09', 'Construtora Vale LTDA', 'PNCP', '{now}'),
                ('ctr-nocnpj', 'SEM_CNPJ', 'Entidade Sem CNPJ', 'PNCP', '{now}');
             INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name) VALUES
                ('ctr-ok', 'Socio Hash Test', 'hash-socio-01', 'Sócio-Administrador', 2025, 'RFB');
             INSERT INTO public_contracts (
                id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code,
                object_summary, initial_value_cents, amendments_value_cents, paid_value_cents,
                start_date, status, source_name, metadata_json, updated_at
             ) VALUES
                ('ct-codevasf-ok', 'CV-001/2025', 'ctr-ok', 'codevasf-br', 'br-pe-petrolina', 'infraestrutura_saneamento_habitacao',
                 'Adutora Petrolina', 50_000_000, 0, 20_000_000, '2025-03-01', 'active', 'Compras.gov', '{{\"mandate_id\":\"mand-fed-1\"}}', '{now}'),
                ('ct-codevasf-gap', 'CV-002/2025', 'ctr-nocnpj', 'codevasf-br', 'br-pe-juazeiro-sem-ibge', 'infraestrutura_saneamento_habitacao',
                 'Obra sem IBGE7/CNPJ', 30_000_000, 0, 0, '2025-04-01', 'active', 'Compras.gov', '{{}}', '{now}');
             INSERT INTO contract_target_territories (contract_id, territory_id, allocation_share_ppm, source_name, created_at) VALUES
                ('ct-codevasf-ok', 'br-pe-petrolina', 1000000, 'Compras.gov', '{now}');
             INSERT INTO parliamentary_amendments (id, mandate_id, territory_id, policy_domain_code, fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at) VALUES
                ('emenda-cgu-pix-1', 'mand-fed-1', 'br-pe-petrolina', 'orcamento_integridade_administracao', 2025, 80_000_000, 80_000_000, 'Transferência Especial (Emenda Pix) — Sem plano', 'CGU', '{now}');
             INSERT INTO budget_execution_loa (territory_id, policy_domain_code, fiscal_year, loa_function_code, authorized_cents, committed_cents, liquidated_cents, paid_cents, source_name, updated_at) VALUES
                ('br-pe-petrolina', 'educacao', 2025, '12', 120_000_000, 100_000_000, 90_000_000, 90_000_000, 'SICONFI', '{now}');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('br-pe-petrolina', 'tesouro_fpm_transferido_brl', 400000000, 'BRL', 2025, 'Tesouro', '{now}');"
        ))
        .expect("seed");

        let db = CivicSqlDb::from_sqlite_connection(conn);
        let rep = sync_fiscal_flow_edges_db(&db, Some("PE"), Some(2025)).expect("sync fiscal flows");
        assert_eq!(rep.contractors_cnpj_root8_updated, 1);
        assert!(rep.deterministic_edges_upserted >= 3); // mand->codevasf, codevasf->ct, ct->petrolina
        assert!(rep.structural_affiliation_edges_upserted >= 2); // cnpj_root_8 + QSA
        assert_eq!(rep.fungible_pool_edges_upserted, 2); // LOA + FPM
        assert!(rep.opaque_gap_edges_upserted >= 2); // ct-codevasf-gap + emenda-cgu-pix-1

        db.with_sqlite_conn(|c| {
            let root8: Option<String> = c
                .query_row("SELECT cnpj_root_8 FROM contractors WHERE id = 'ctr-ok'", [], |r| r.get(0))
                .unwrap();
            assert_eq!(root8.as_deref(), Some("10404184"));

            let summary = summarize_fiscal_flow_edges(c, "br-pe-petrolina", Some(2025)).unwrap();
            // Only DeterministicKey sums weight_cents (50_000_000), ignoring LOA (120M), FPM (4M), and Emenda Pix OpaqueGap (80M)!
            assert_eq!(summary.deterministic_weight_cents, 50_000_000);
            assert_eq!(summary.fungible_pool_edges, 2);
            assert_eq!(summary.opaque_gap_edges, 1);

            let det_edges = list_fiscal_flow_edges(
                c,
                "br-pe-petrolina",
                Some(2025),
                Some(FiscalEdgeKind::DeterministicKey),
            )
            .unwrap();
            assert!(det_edges.iter().any(|e| e.source_node_type == "mandate" && e.target_node_id == "codevasf-br"));
            assert!(det_edges.iter().any(|e| e.source_node_id == "codevasf-br" && e.target_node_id == "ct-codevasf-ok"));
            Ok(())
        })
        .unwrap();
    }
}
