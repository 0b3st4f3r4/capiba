#![forbid(unsafe_code)]

//! Suíte de conformidade agnóstica de backend para validar paridade SQLite ↔ PostgreSQL
//! sobre o contrato [`CivicOltpStore`].

use capiba_stoch::disclosure::Level1Cue;

use crate::error::StoreError;
use crate::ports::CivicOltpStore;

#[derive(Clone, Debug)]
pub struct ConformanceFixtureIds {
    pub checkpoint_id: i64,
    pub total_ledger_entries: usize,
    pub codd_unknown_territory_id: String,
    pub codd_unknown_territory_name: String,
    pub osc_org_id: String,
    pub voter_org_id: String,
}

/// Executa bateria de invariantes obrigatórios em qualquer implementação de [`CivicOltpStore`].
pub async fn run_oltp_conformance_suite(
    store: &dyn CivicOltpStore,
    fixture: &ConformanceFixtureIds,
) -> Result<(), String> {
    let health = store
        .health_check()
        .await
        .map_err(|e| format!("health_check falhou: {e}"))?;
    if !health.ledger_valid {
        return Err(format!("ledger_valid deve ser true, erro={:?}", health.ledger_error));
    }
    if health.ledger_verify_mode != "incremental" {
        return Err(format!(
            "após checkpoint, health_check deve usar modo 'incremental', obteve '{}'",
            health.ledger_verify_mode
        ));
    }
    if health.ledger_entries != fixture.total_ledger_entries {
        return Err(format!(
            "esperado {} entradas no ledger, obteve {}",
            fixture.total_ledger_entries, health.ledger_entries
        ));
    }

    let proof = store
        .get_checkpoint_proof(fixture.checkpoint_id)
        .await
        .map_err(|e| format!("get_checkpoint_proof falhou: {e}"))?;
    if !proof.merkle_root_matches || !proof.chain_valid || proof.leaf_hashes.is_empty() {
        return Err(String::from("prova Merkle/chain do checkpoint inválida"));
    }
    if proof.entries.len() != proof.leaf_hashes.len() {
        return Err(String::from("entries.len() difere de leaf_hashes.len()"));
    }

    let cdc = store
        .export_public_cdc_since(0, 2)
        .await
        .map_err(|e| format!("export_public_cdc_since falhou: {e}"))?;
    if cdc.entries.len() != 2 || !cdc.has_more {
        return Err(format!(
            "CDC paginado incorreto: len={}, has_more={}",
            cdc.entries.len(),
            cdc.has_more
        ));
    }

    store
        .refresh_territory_snapshot(&fixture.codd_unknown_territory_id)
        .await
        .map_err(|e| format!("refresh_territory_snapshot falhou: {e}"))?;
    let rankings = store
        .list_reputation_rankings(
            "territory",
            Some(&fixture.codd_unknown_territory_name),
            None,
            10,
            None,
        )
        .await
        .map_err(|e| format!("list_reputation_rankings falhou: {e}"))?;
    let hit = rankings
        .iter()
        .find(|item| item.entity_id == fixture.codd_unknown_territory_id)
        .ok_or_else(|| String::from("território materializado ausente no ranking"))?;
    if Level1Cue::unpack(hit.disclosure_level1_packed_byte).is_err() {
        return Err(String::from("disclosure_level1_packed_byte inválido"));
    }

    let profile = store
        .get_reputation_profile("territory", &fixture.codd_unknown_territory_id, None)
        .await
        .map_err(|e| format!("get_reputation_profile falhou: {e}"))?;
    if profile.structural_load.v_struct_ppm.is_some()
        || profile.structural_load.v_op_ppm.is_some()
    {
        return Err(String::from(
            "violação Codd: território sem Eixo B nem LOA retornou carga estrutural sintética",
        ));
    }

    let rehab = store
        .get_osc_rehab_state(&fixture.osc_org_id)
        .await
        .map_err(|e| format!("get_osc_rehab_state falhou: {e}"))?;
    if !rehab.has_witness_power || rehab.phase != "active" {
        return Err(format!("estado inicial de RehabLattice inesperado: {:?}", rehab));
    }

    let self_vote = store
        .vote_osc_quarantine(
            &fixture.osc_org_id,
            &fixture.osc_org_id,
            &"ab".repeat(32),
        )
        .await;
    if !matches!(self_vote, Err(StoreError::Conflict(_))) {
        return Err(String::from("auto-voto no RehabLattice deveria retornar Conflict"));
    }

    let voted = store
        .vote_osc_quarantine(
            &fixture.osc_org_id,
            &fixture.voter_org_id,
            &"cd".repeat(32),
        )
        .await
        .map_err(|e| format!("vote_osc_quarantine falhou: {e}"))?;
    if voted.attested_fraud_count == 0 {
        return Err(String::from("voto de quarentena deveria registrar digest"));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{init_schema, open_connection};
    use crate::ledger_repo::{append_event, create_signed_checkpoint};
    use crate::pqc::HybridKeypair;
    use crate::sqlite_adapter::SqliteCivicStore;
    use serde_json::json;

    #[tokio::test]
    async fn sqlite_civic_store_passes_oltp_conformance_suite() {
        let dir = std::env::temp_dir().join(format!(
            "capiba_store_conf_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("civic.db");

        let conn = open_connection(&db_path).expect("open");
        init_schema(&conn).expect("schema");
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                ('br-ba-salvador', NULL, 'municipality', 'Salvador', '2026-01-01T00:00:00Z');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('br-ba-salvador', 'populacao_total', 24180050000, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00Z');
             INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, created_at) VALUES
                ('org-a', 'Coletivo A', 'br-ba-salvador', 'movimento_popular', 'verified', '2026-01-01T00:00:00Z'),
                ('org-b', 'Coletivo B', 'br-ba-salvador', 'movimento_popular', 'verified', '2026-01-01T00:00:00Z');",
        )
        .expect("seed");

        let kp = HybridKeypair::from_seed_material("conformance-seed").expect("kp");
        append_event(&conn, "ev_1", "e1", &json!({"n": 1}), None).expect("ev1");
        append_event(&conn, "ev_2", "e2", &json!({"n": 2}), None).expect("ev2");
        let cp = create_signed_checkpoint(&conn, Some("conf-1"), Some(&kp), None).expect("cp");
        append_event(&conn, "ev_3", "e3", &json!({"n": 3}), None).expect("ev3");
        drop(conn);

        let store = SqliteCivicStore::new(db_path.clone(), false);
        run_oltp_conformance_suite(
            &store,
            &ConformanceFixtureIds {
                checkpoint_id: cp.id,
                total_ledger_entries: 3,
                codd_unknown_territory_id: String::from("br-ba-salvador"),
                codd_unknown_territory_name: String::from("Salvador"),
                osc_org_id: String::from("org-a"),
                voter_org_id: String::from("org-b"),
            },
        )
        .await
        .expect("conformance suite");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
