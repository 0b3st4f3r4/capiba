//! Conector Oficial da Câmara dos Deputados (57ª Legislatura — 513 Deputados Federais
//! em exercício, ciclo 2022, com validação estrita `.camara.leg.br`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use capiba_core::sha256::{Sha256, hex_encode};
use capiba_store::db::Connection;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam, SqliteConnRef};
use capiba_store::territory_repo::upsert_data_provenance_db;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::http::build_http_client;
use crate::common::merge_official_channels_upsert_sql;
use crate::connectors::channels::is_official_brazilian_domain;
use crate::connectors::tse::{classify_mandate_cycle, current_reference_date_ymd};
use crate::national::orchestrator::{BRAZIL_STATES, find_state_by_uf};

pub const CAMARA_DEPUTIES_LEG57_URL: &str =
    "https://dadosabertos.camara.leg.br/api/v2/deputados?idLegislatura=57&ordem=ASC&ordenarPor=nome&itens=100";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CamaraDeputiesReport {
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub status: String,
    pub deputies_upserted: usize,
    pub states_covered: usize,
    pub verified_emails_count: usize,
    pub detail: String,
}



pub(crate) fn ensure_federal_houses_db(tx: &impl SqlExec, now: &str) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO authority_units (
            id, parent_unit_id, name, branch, unit_kind, scope_level,
            can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at
         ) VALUES ('presidencia-br', NULL, 'Presidência da República (Ouvidoria-Geral / Casa Civil)',
                   'executive', 'executive_head', 'federal', 1, 30,
                   '{\"portal\":\"https://www.gov.br/planalto\"}', 1, ?1)
         ON CONFLICT DO NOTHING",
        &[SqlParam::from(now)],
    )?;
    tx.execute(
        "INSERT INTO authority_units (
            id, parent_unit_id, name, branch, unit_kind, scope_level,
            can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at
         ) VALUES ('congresso-br', NULL, 'Congresso Nacional',
                   'legislative', 'legislative_house', 'federal', 1, 30,
                   '{\"portal\":\"https://www.congressonacional.leg.br\"}', 1, ?1)
         ON CONFLICT DO NOTHING",
        &[SqlParam::from(now)],
    )?;
    tx.execute(
        "INSERT INTO authority_units (
            id, parent_unit_id, name, branch, unit_kind, scope_level,
            can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at
         ) VALUES ('camara-deputados-br', 'congresso-br', 'Câmara dos Deputados',
                   'legislative', 'legislative_house', 'federal', 1, 20,
                   '{\"portal\":\"https://www.camara.leg.br\"}', 1, ?1)
         ON CONFLICT DO NOTHING",
        &[SqlParam::from(now)],
    )?;
    tx.execute(
        "INSERT INTO authority_units (
            id, parent_unit_id, name, branch, unit_kind, scope_level,
            can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at
         ) VALUES ('senado-br', 'congresso-br', 'Senado Federal',
                   'legislative', 'legislative_house', 'federal', 1, 20,
                   '{\"portal\":\"https://www12.senado.leg.br\"}', 1, ?1)
         ON CONFLICT DO NOTHING",
        &[SqlParam::from(now)],
    )?;
    for uid in [
        "presidencia-br",
        "congresso-br",
        "camara-deputados-br",
        "senado-br",
    ] {
        tx.execute(
            "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
             VALUES (?1, 'br', 'primary')
             ON CONFLICT DO NOTHING",
            &[SqlParam::from(uid)],
        )?;
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn ensure_federal_houses(tx: &Connection, now: &str) -> StoreResult<()> {
    ensure_federal_houses_db(&SqliteConnRef(tx), now)
}


/// Sincroniza os 513 Deputados Federais reais em exercício (57ª Legislatura, eleitos no ciclo 2022)
/// diretamente da API Oficial da Câmara dos Deputados (`dadosabertos.camara.leg.br`), com cache local
/// em `raw_cache_dir/camara_deputados_leg57.json` e validação estrita de e-mails `.camara.leg.br`.
pub async fn sync_camara_deputies_2022(
    db_path: &Path,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<CamaraDeputiesReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_camara_deputies_2022_db(&db, raw_cache_dir, uf_filter, online).await
}

/// Versão dual-SQL de [`sync_camara_deputies_2022`] operando sobre [`CivicSqlDb`].
pub async fn sync_camara_deputies_2022_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<CamaraDeputiesReport> {
    fs::create_dir_all(raw_cache_dir).map_err(|e| {
        StoreError::BadRequest(format!(
            "Erro ao criar diretório de cache TSE/Câmara {}: {e}",
            raw_cache_dir.display()
        ))
    })?;

    let cache_path = raw_cache_dir.join("camara_deputados_leg57.json");
    let raw_bytes: Vec<u8> = if cache_path.is_file()
        && let Ok(bytes) = fs::read(&cache_path)
        && serde_json::from_slice::<Vec<Value>>(&bytes)
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    {
        bytes
    } else if !online {
        return Ok(CamaraDeputiesReport {
            source_url: String::from(CAMARA_DEPUTIES_LEG57_URL),
            cache_path: None,
            payload_sha256: None,
            status: String::from("connector_pending"),
            deputies_upserted: 0,
            states_covered: 0,
            verified_emails_count: 0,
            detail: String::from(
                "Modo offline sem cache local camara_deputados_leg57.json.",
            ),
        });
    } else {
        let client = match build_http_client(20) {
            Ok(c) => c,
            Err(e) => {
                return Ok(CamaraDeputiesReport {
                    source_url: String::from(CAMARA_DEPUTIES_LEG57_URL),
                    cache_path: None,
                    payload_sha256: None,
                    status: String::from("source_unavailable"),
                    deputies_upserted: 0,
                    states_covered: 0,
                    verified_emails_count: 0,
                    detail: format!("Erro HTTP Câmara dos Deputados: {e}"),
                });
            }
        };

        let mut all_deputies: Vec<Value> = Vec::new();
        let mut page = 1_usize;
        loop {
            let page_url = format!("{CAMARA_DEPUTIES_LEG57_URL}&pagina={page}");
            let resp = match client
                .get(&page_url)
                .header("Accept", "application/json")
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    return Ok(CamaraDeputiesReport {
                        source_url: page_url,
                        cache_path: None,
                        payload_sha256: None,
                        status: String::from("source_unavailable"),
                        deputies_upserted: 0,
                        states_covered: 0,
                        verified_emails_count: 0,
                        detail: format!(
                            "API Câmara dos Deputados respondeu HTTP {} na página {page}.",
                            r.status()
                        ),
                    });
                }
                Err(e) => {
                    return Ok(CamaraDeputiesReport {
                        source_url: page_url,
                        cache_path: None,
                        payload_sha256: None,
                        status: String::from("source_unavailable"),
                        deputies_upserted: 0,
                        states_covered: 0,
                        verified_emails_count: 0,
                        detail: format!("Erro de rede na API Câmara dos Deputados: {e}"),
                    });
                }
            };
            let val: Value = match resp.json().await {
                Ok(v) => v,
                Err(e) => {
                    return Ok(CamaraDeputiesReport {
                        source_url: page_url,
                        cache_path: None,
                        payload_sha256: None,
                        status: String::from("source_unavailable"),
                        deputies_upserted: 0,
                        states_covered: 0,
                        verified_emails_count: 0,
                        detail: format!("JSON inválido retornado pela Câmara dos Deputados: {e}"),
                    });
                }
            };
            let items = val
                .get("dados")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if items.is_empty() {
                break;
            }
            let has_next = val
                .get("links")
                .and_then(Value::as_array)
                .map(|links| {
                    links
                        .iter()
                        .any(|l| l.get("rel").and_then(Value::as_str) == Some("next"))
                })
                .unwrap_or(false);
            all_deputies.extend(items);
            if !has_next || page >= 20 {
                break;
            }
            page += 1;
        }

        let serialized = serde_json::to_vec(&all_deputies).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao serializar cache Câmara dos Deputados: {e}"))
        })?;
        let part = raw_cache_dir.join("camara_deputados_leg57.json.part");
        fs::write(&part, &serialized).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao gravar {}: {e}", part.display()))
        })?;
        fs::rename(&part, &cache_path).map_err(|e| {
            let _ = fs::remove_file(&part);
            StoreError::BadRequest(format!("Erro ao salvar {}: {e}", cache_path.display()))
        })?;
        serialized
    };

    let mut hasher = Sha256::new();
    hasher.update(&raw_bytes);
    let payload_hash = hex_encode(&hasher.finalize());

    let deputies: Vec<Value> = serde_json::from_slice(&raw_bytes).map_err(|e| {
        StoreError::BadRequest(format!("Cache camara_deputados_leg57.json inválido: {e}"))
    })?;

    let uf_filter_up = uf_filter.map(|s| s.trim().to_ascii_uppercase());
    let ref_date = current_reference_date_ymd();
    let cycle = classify_mandate_cycle(2022, "DEPUTADO FEDERAL", &ref_date);
    let now = utc_now_iso();

    db.init_schema()?;
    let (deputies_upserted, verified_emails_count, states_covered) = db.in_transaction(|tx| {
        ensure_federal_houses_db(tx, &now)?;

        let mut deputies_upserted = 0_usize;
        let mut verified_emails_count = 0_usize;
        let mut per_state_counts: HashMap<String, usize> = HashMap::new();
        let mut per_state_emails: HashMap<String, usize> = HashMap::new();

        let channels_merge_sql =
            merge_official_channels_upsert_sql(tx.is_postgres(), "authority_units");
        let gab_upsert_sql = format!(
            "INSERT INTO authority_units (
                id, parent_unit_id, name, branch, unit_kind, scope_level,
                can_receive_direct_dispatch, escalation_target_id, sla_days,
                official_channels_json, active, created_at
             ) VALUES (?1, 'camara-deputados-br', ?2, 'legislative', 'parliamentary_office', 'federal',
                       1, 'camara-deputados-br', 20, ?3, 1, ?4)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                official_channels_json = {channels_merge_sql},
                active = 1"
        );

        // Deduplica por id de deputado (API pode retornar múltiplas entradas se houver licença/retorno)
        let mut seen_ids: HashSet<i64> = HashSet::new();
        for dep in &deputies {
            let Some(dep_id) = dep.get("id").and_then(Value::as_i64) else {
                continue;
            };
            if !seen_ids.insert(dep_id) {
                continue;
            }
            let Some(nome) = dep
                .get("nome")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(uf_raw) = dep.get("siglaUf").and_then(Value::as_str) else {
                continue;
            };
            let Some(st) = find_state_by_uf(uf_raw) else {
                continue;
            };
            if let Some(ref target_uf) = uf_filter_up
                && st.uf != *target_uf
            {
                continue;
            }

            let state_tid = format!("br-{}", st.uf.to_ascii_lowercase());
            let state_exists = tx
                .query_opt(
                    "SELECT EXISTS(SELECT 1 FROM territories WHERE id = ?1)",
                    &[SqlParam::from(&state_tid)],
                )?
                .and_then(|r| r.get_bool(0).ok())
                .unwrap_or(false);
            if !state_exists {
                continue;
            }

            let partido = dep
                .get("siglaPartido")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("S/P");
            let email = dep
                .get("email")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|e| !e.is_empty() && is_official_brazilian_domain(e));
            let profile_url = format!("https://www.camara.leg.br/deputados/{dep_id}");

            let gab_id = format!("gab-camara-{dep_id}");
            let mand_id = format!("mand-camara-57-{dep_id}");

            tx.execute(
                &gab_upsert_sql,
                &[
                    SqlParam::from(&gab_id),
                    SqlParam::from(format!("Gabinete Dep. Fed. {nome} ({partido}/{})", st.uf)),
                    SqlParam::from(
                        json!({
                            "email_oficial": email,
                            "pagina_oficial": profile_url,
                            "dominio_validado": email.is_some(),
                            "legislatura": 57,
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
                    term_end, status, election_year, term_status, public_source_url, created_at
                 ) VALUES (?1, ?2, 'camara-deputados-br', ?3, 'Deputado(a) Federal', ?4, ?5,
                           ?6, ?7, ?8, 2022, ?9, ?10, ?11)
                 ON CONFLICT(id) DO UPDATE SET
                    holder_name = excluded.holder_name,
                    party_acronym = excluded.party_acronym,
                    term_start = excluded.term_start,
                    term_end = excluded.term_end,
                    status = excluded.status,
                    election_year = excluded.election_year,
                    term_status = excluded.term_status,
                    public_source_url = excluded.public_source_url",
                &[
                    SqlParam::from(&mand_id),
                    SqlParam::from(&gab_id),
                    SqlParam::from(nome),
                    SqlParam::from(format!("CAMARA-57-{dep_id}")),
                    SqlParam::from(partido),
                    SqlParam::from(cycle.term_start),
                    SqlParam::from(cycle.term_end),
                    SqlParam::from(cycle.status),
                    SqlParam::from(cycle.term_status),
                    SqlParam::from(&profile_url),
                    SqlParam::from(&now),
                ],
            )?;

            deputies_upserted += 1;
            *per_state_counts.entry(state_tid.clone()).or_insert(0) += 1;
            if email.is_some() {
                verified_emails_count += 1;
                *per_state_emails.entry(state_tid).or_insert(0) += 1;
            }
        }

        for st in BRAZIL_STATES {
            let state_tid = format!("br-{}", st.uf.to_ascii_lowercase());
            let Some(&cnt) = per_state_counts.get(&state_tid) else {
                continue;
            };
            upsert_data_provenance_db(
                tx,
                &state_tid,
                "D",
                "camara_deputados_mandatos",
                "Câmara dos Deputados — Deputados Federais (57ª Legislatura / Eleição 2022)",
                "ingested",
                Some(2022),
                cnt as i64,
                Some(CAMARA_DEPUTIES_LEG57_URL),
                Some(&payload_hash),
                &format!(
                    "{cnt} deputados federais reais ingeridos via API Oficial da Câmara dos Deputados."
                ),
                &now,
            )?;
            let email_cnt = per_state_emails.get(&state_tid).copied().unwrap_or(0);
            if email_cnt > 0 {
                let prev_verified: i64 = tx
                    .query_opt(
                        "SELECT records_count FROM territory_data_provenance
                         WHERE territory_id = ?1 AND source_code = 'canais_institucionais_verificados'",
                        &[SqlParam::from(&state_tid)],
                    )?
                    .and_then(|r| r.get_i64(0).ok())
                    .unwrap_or(0);
                let total_verified = prev_verified.max(email_cnt as i64);
                upsert_data_provenance_db(
                    tx,
                    &state_tid,
                    "F",
                    "canais_institucionais_verificados",
                    "Canais Oficiais Validados (.gov.br / .leg.br / .mp.br / .jus.br)",
                    "ingested",
                    Some(2026),
                    total_verified,
                    Some(CAMARA_DEPUTIES_LEG57_URL),
                    Some(&payload_hash),
                    &format!(
                        "{email_cnt} e-mails oficiais .camara.leg.br validados (além da bancada do Senado)."
                    ),
                    &now,
                )?;
            }
        }

        Ok((
            deputies_upserted,
            verified_emails_count,
            per_state_counts.len(),
        ))
    })?;

    Ok(CamaraDeputiesReport {
        source_url: String::from(CAMARA_DEPUTIES_LEG57_URL),
        cache_path: Some(cache_path.display().to_string()),
        payload_sha256: Some(payload_hash),
        status: String::from("ingested"),
        deputies_upserted,
        states_covered,
        verified_emails_count,
        detail: format!(
            "{deputies_upserted} deputados federais (57ª Legislatura, ciclo 2022) ingeridos em {states_covered} UFs ({verified_emails_count} e-mails .camara.leg.br validados).",
        ),
    })
}


#[cfg(test)]
mod tests {
    use super::*;
    use capiba_store::db::open_connection;

    #[tokio::test]
    async fn sync_camara_deputies_2022_from_cache_validates_official_emails() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba-camara-2022-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let cache_dir = tmp.join("raw/tse");
        fs::create_dir_all(&cache_dir).expect("mkdir cache");
        let db = tmp.join("test.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db, &stat).expect("seed fixture");

        let sample_json = json!([
            {
                "id": 220601,
                "nome": "Deputado Oficial PE",
                "siglaPartido": "PSB",
                "siglaUf": "PE",
                "idLegislatura": 57,
                "email": "dep.oficial@camara.leg.br"
            },
            {
                "id": 220602,
                "nome": "Deputado Sem Dominio Oficial",
                "siglaPartido": "PL",
                "siglaUf": "PE",
                "idLegislatura": 57,
                "email": "pessoal@gmail.com"
            }
        ]);
        fs::write(
            cache_dir.join("camara_deputados_leg57.json"),
            serde_json::to_vec(&sample_json).expect("json"),
        )
        .expect("write cache");

        let rep = sync_camara_deputies_2022(&db, &cache_dir, Some("PE"), false)
            .await
            .expect("sync camara");
        assert_eq!(rep.status, "ingested");
        assert_eq!(rep.deputies_upserted, 2);
        assert_eq!(rep.states_covered, 1);
        assert_eq!(rep.verified_emails_count, 1); // gmail.com rejeitado pela validação estrita
        assert!(rep.payload_sha256.as_ref().is_some_and(|h| h.len() == 64));

        let conn = open_connection(&db).expect("open db");
        let (yr, ts): (i64, String) = conn
            .query_row(
                "SELECT election_year, term_status FROM mandates WHERE id = 'mand-camara-57-220601'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("mandate camara");
        assert_eq!(yr, 2022);
        assert_eq!(ts, "in_office");

        let _ = fs::remove_dir_all(&tmp);
    }

}
