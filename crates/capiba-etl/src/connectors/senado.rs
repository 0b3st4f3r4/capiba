//! Conector Oficial do Senado Federal — 81 Senadores Reais em exercício
//! (`legis.senado.leg.br`, Eixo D / Eixo F com validação estrita `.leg.br`).

use std::collections::HashSet;
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::upsert_data_provenance_db;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::hash::sha256_hex;
use crate::common::http::build_http_client;
use crate::common::merge_official_channels_upsert_sql;
use crate::connectors::channels::is_official_brazilian_domain;
use crate::national::orchestrator::{BRAZIL_STATES, find_state_by_uf};

const SENADO_ATUAL_URL: &str = "https://legis.senado.leg.br/dadosabertos/senador/lista/atual.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenadoIngestReport {
    pub senators_ingested: usize,
    pub states_covered: usize,
    pub payload_sha256: Option<String>,
}

pub async fn ingest_senado_mandates(
    db_path: &Path,
    online: bool,
) -> StoreResult<SenadoIngestReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    ingest_senado_mandates_db(&db, online).await
}

pub async fn ingest_senado_mandates_db(
    db: &CivicSqlDb,
    online: bool,
) -> StoreResult<SenadoIngestReport> {
    if !online {
        return Ok(SenadoIngestReport {
            senators_ingested: 0,
            states_covered: 0,
            payload_sha256: None,
        });
    }
    let client = build_http_client(15)
        .map_err(|e| StoreError::BadRequest(format!("Erro HTTP Senado: {e}")))?;
    let resp = match client.get(SENADO_ATUAL_URL).send().await {
        Ok(r) if r.status().is_success() => r,
        _ => {
            return Ok(SenadoIngestReport {
                senators_ingested: 0,
                states_covered: 0,
                payload_sha256: None,
            });
        }
    };
    let raw_bytes = resp
        .bytes()
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro leitura Senado: {e}")))?;
    let payload_hash = sha256_hex(&raw_bytes);
    let val: Value = serde_json::from_slice(&raw_bytes)
        .map_err(|e| StoreError::BadRequest(format!("JSON inválido Senado: {e}")))?;
    let Some(pars) = val
        .pointer("/ListaParlamentarEmExercicio/Parlamentares/Parlamentar")
        .and_then(Value::as_array)
    else {
        return Ok(SenadoIngestReport {
            senators_ingested: 0,
            states_covered: 0,
            payload_sha256: Some(payload_hash),
        });
    };

    let now = utc_now_iso();
    db.init_schema()?;
    let (senators_ingested, states_covered) = db.in_transaction(|tx| {
        // Garante unidade Senado Federal (`senado-br`)
        tx.execute(
            "INSERT INTO authority_units (
                id, parent_unit_id, name, branch, unit_kind, scope_level,
                can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at
             ) VALUES ('senado-br', NULL, 'Senado Federal', 'legislative', 'legislative_house',
                       'federal', 1, 20, '{\"portal\":\"https://www12.senado.leg.br\"}', 1, ?1)
             ON CONFLICT DO NOTHING",
            &[SqlParam::from(&now)],
        )?;
        tx.execute(
            "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
             VALUES ('senado-br', 'br', 'primary')
             ON CONFLICT DO NOTHING",
            &[],
        )?;

        let mut senators_ingested = 0_usize;
        let mut states_seen: HashSet<String> = HashSet::new();

        let channels_merge_sql =
            merge_official_channels_upsert_sql(tx.is_postgres(), "authority_units");
        let gab_upsert_sql = format!(
            "INSERT INTO authority_units (
                id, parent_unit_id, name, branch, unit_kind, scope_level,
                can_receive_direct_dispatch, escalation_target_id, sla_days,
                official_channels_json, active, created_at, policy_domain_code
             ) VALUES (?1, 'senado-br', ?2, 'legislative', 'parliamentary_office', 'federal',
                       1, 'senado-br', 20, ?3, 1, ?4, NULL)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                official_channels_json = {channels_merge_sql},
                active = 1"
        );

        for p in pars {
            let Some(ident) = p.get("IdentificacaoParlamentar") else {
                continue;
            };
            let Some(code) = ident.get("CodigoParlamentar").and_then(Value::as_str) else {
                continue;
            };
            let Some(nome) = ident.get("NomeParlamentar").and_then(Value::as_str) else {
                continue;
            };
            let Some(uf) = ident.get("UfParlamentar").and_then(Value::as_str) else {
                continue;
            };
            let Some(st) = find_state_by_uf(uf) else {
                continue;
            };
            let partido = ident
                .get("SiglaPartidoParlamentar")
                .and_then(Value::as_str)
                .unwrap_or("S/P");
            let email = ident
                .get("EmailParlamentar")
                .and_then(Value::as_str)
                .filter(|e| is_official_brazilian_domain(e));
            let url = ident
                .get("UrlPaginaParlamentar")
                .and_then(Value::as_str)
                .filter(|u| is_official_brazilian_domain(u))
                .unwrap_or("https://www25.senado.leg.br/");

            let gab_id = format!("gab-sen-{code}");
            let mand_id = format!("mand-sen-{code}");
            let state_tid = format!("br-{}", st.uf.to_lowercase());

            tx.execute(
                &gab_upsert_sql,
                &[
                    SqlParam::from(&gab_id),
                    SqlParam::from(format!("Gabinete Sen. {nome} ({partido}/{})", st.uf)),
                    SqlParam::from(
                        json!({
                            "email_oficial": email,
                            "pagina_oficial": url,
                            "dominio_validado": true,
                        })
                        .to_string(),
                    ),
                    SqlParam::from(&now),
                ],
            )?;
            tx.execute(
                "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
                 VALUES (?1, ?2, 'primary')
                 ON CONFLICT DO NOTHING",
                &[SqlParam::from(&gab_id), SqlParam::from(&state_tid)],
            )?;
            tx.execute(
                "INSERT INTO mandates (
                    id, authority_unit_id, legislative_house_id, holder_name,
                    role_title, tse_candidate_sq, party_acronym, term_start,
                    term_end, status, public_source_url, created_at
                 ) VALUES (?1, ?2, 'senado-br', ?3, 'Senador(a) da República', ?4, ?5,
                           '2023-02-01', '2031-01-31', 'active', ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET
                    holder_name = excluded.holder_name,
                    party_acronym = excluded.party_acronym,
                    public_source_url = excluded.public_source_url,
                    status = 'active'",
                &[
                    SqlParam::from(&mand_id),
                    SqlParam::from(&gab_id),
                    SqlParam::from(nome),
                    SqlParam::from(format!("SENADO-{code}")),
                    SqlParam::from(partido),
                    SqlParam::from(url),
                    SqlParam::from(&now),
                ],
            )?;

            senators_ingested += 1;
            states_seen.insert(state_tid);
        }

        for st in BRAZIL_STATES {
            let state_tid = format!("br-{}", st.uf.to_lowercase());
            if states_seen.contains(&state_tid) {
                upsert_data_provenance_db(
                    tx,
                    &state_tid,
                    "D",
                    "senado_federal_mandatos",
                    "Senado Federal — Senadores em Exercício (API Oficial)",
                    "ingested",
                    Some(2026),
                    3,
                    Some(SENADO_ATUAL_URL),
                    Some(&payload_hash),
                    "Bancada real do Senado Federal ingerida com canais oficiais .senado.leg.br.",
                    &now,
                )?;
                upsert_data_provenance_db(
                    tx,
                    &state_tid,
                    "F",
                    "canais_institucionais_verificados",
                    "Canais Oficiais Validados (.gov.br / .leg.br / .mp.br / .jus.br)",
                    "ingested",
                    Some(2026),
                    3,
                    Some(SENADO_ATUAL_URL),
                    Some(&payload_hash),
                    "E-mails e páginas oficiais .senado.leg.br validados contra lista estrita de domínios.",
                    &now,
                )?;
            }
        }

        Ok((senators_ingested, states_seen.len()))
    })?;

    Ok(SenadoIngestReport {
        senators_ingested,
        states_covered,
        payload_sha256: Some(payload_hash),
    })
}


