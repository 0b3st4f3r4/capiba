//! Official Chamber of Deputies connector (57th Legislature — 513 active Federal Deputies,
//! 2022 cycle, with strict `.camara.leg.br` institutional domain validation).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use capiba_core::sha256::{Sha256, hex_encode};
#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
#[cfg(feature = "sqlite")]
use capiba_store::sql_db::SqliteConnRef;
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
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

#[cfg(feature = "sqlite")]
#[allow(dead_code)]
pub(crate) fn ensure_federal_houses(tx: &Connection, now: &str) -> StoreResult<()> {
    ensure_federal_houses_db(&SqliteConnRef(tx), now)
}


/// Sincroniza os 513 Deputados Federais reais em exercício (57ª Legislatura, eleitos no ciclo 2022)
/// diretamente da API Oficial da Câmara dos Deputados (`dadosabertos.camara.leg.br`), com cache local
/// em `raw_cache_dir/camara_deputados_leg57.json` e validação estrita de e-mails `.camara.leg.br`.
#[cfg(feature = "sqlite")]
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
    let cached_payload = if cache_path.is_file()
        && let Ok(bytes) = fs::read(&cache_path)
    {
        if let Ok(arr) = serde_json::from_slice::<Vec<Value>>(&bytes)
            && !arr.is_empty()
        {
            Some((bytes, arr, false))
        } else if let Ok(obj) = serde_json::from_slice::<Value>(&bytes)
            && let Some(arr) = obj.get("dados").and_then(Value::as_array).cloned()
            && !arr.is_empty()
        {
            let trunc = obj
                .get("is_truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Some((bytes, arr, trunc))
        } else {
            None
        }
    } else {
        None
    };

    let (raw_bytes, deputies, is_truncated): (Vec<u8>, Vec<Value>, bool) =
        if let Some((bytes, arr, trunc)) = cached_payload {
            (bytes, arr, trunc)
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
            let mut is_truncated = false;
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
                if has_next && page >= 20 {
                    is_truncated = true;
                    break;
                }
                if !has_next {
                    break;
                }
                page += 1;
            }

            let serialized = if is_truncated {
                serde_json::to_vec(&json!({
                    "dados": all_deputies,
                    "is_truncated": true,
                }))
            } else {
                serde_json::to_vec(&all_deputies)
            }
            .map_err(|e| {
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
            (serialized, all_deputies, is_truncated)
        };

    let mut hasher = Sha256::new();
    hasher.update(&raw_bytes);
    let payload_hash = hex_encode(&hasher.finalize());

    let uf_filter_up = uf_filter.map(|s| s.trim().to_ascii_uppercase());
    let ref_date = current_reference_date_ymd();
    let ref_year = ref_date
        .get(..4)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(2026);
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
        let mut active_mandate_ids: HashSet<String> = HashSet::new();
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

            active_mandate_ids.insert(mand_id);
            deputies_upserted += 1;
            *per_state_counts.entry(state_tid.clone()).or_insert(0) += 1;
            if email.is_some() {
                verified_emails_count += 1;
                *per_state_emails.entry(state_tid).or_insert(0) += 1;
            }
        }

        // Desativa gabinetes e mandatos da 57ª legislatura ausentes da lista ativa
        // exclusivamente quando !is_truncated e estritamente escopado ao uf_filter ativo.
        if !is_truncated && !active_mandate_ids.is_empty() {
            let existing_rows = if let Some(ref target_uf) = uf_filter_up {
                let target_tid = format!("br-{}", target_uf.to_ascii_lowercase());
                tx.query_rows(
                    "SELECT m.id, m.authority_unit_id
                     FROM mandates m
                     JOIN authority_territories at ON at.authority_unit_id = m.authority_unit_id
                     JOIN authority_units au ON au.id = m.authority_unit_id
                     WHERE m.legislative_house_id = 'camara-deputados-br'
                       AND m.id LIKE 'mand-camara-57-%'
                       AND at.territory_id = ?1
                       AND (m.status != 'ended' OR au.active = 1)",
                    &[SqlParam::from(&target_tid)],
                )?
            } else {
                tx.query_rows(
                    "SELECT m.id, m.authority_unit_id
                     FROM mandates m
                     JOIN authority_units au ON au.id = m.authority_unit_id
                     WHERE m.legislative_house_id = 'camara-deputados-br'
                       AND m.id LIKE 'mand-camara-57-%'
                       AND (m.status != 'ended' OR au.active = 1)",
                    &[],
                )?
            };
            for row in existing_rows {
                let mid = row.get_string(0)?;
                let gid = row.get_string(1)?;
                if !active_mandate_ids.contains(&mid) {
                    tx.execute(
                        "UPDATE mandates SET status = 'ended', term_status = 'ended' WHERE id = ?1",
                        &[SqlParam::from(&mid)],
                    )?;
                    tx.execute(
                        "UPDATE authority_units SET active = 0 WHERE id = ?1",
                        &[SqlParam::from(&gid)],
                    )?;
                }
            }
        }

        let ref_year_str = ref_year.to_string();
        for st in BRAZIL_STATES {
            let state_tid = format!("br-{}", st.uf.to_ascii_lowercase());
            let Some(&cnt) = per_state_counts.get(&state_tid) else {
                continue;
            };
            let mand_meta = ProvenanceMeta {
                source_total_records: Some(cnt as i64),
                is_truncated,
                reference_period: Some("2022"),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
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
                &mand_meta,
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
                let email_meta = ProvenanceMeta {
                    source_total_records: Some(total_verified),
                    is_truncated,
                    reference_period: Some(&ref_year_str),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    &state_tid,
                    "F",
                    "canais_institucionais_verificados",
                    "Canais Oficiais Validados (.gov.br / .leg.br / .mp.br / .jus.br)",
                    "ingested",
                    Some(ref_year),
                    total_verified,
                    Some(CAMARA_DEPUTIES_LEG57_URL),
                    Some(&payload_hash),
                    &format!(
                        "{email_cnt} e-mails oficiais .camara.leg.br validados (além da bancada do Senado)."
                    ),
                    &now,
                    &email_meta,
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


#[cfg(all(test, feature = "sqlite"))]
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
        {
            let conn = open_connection(&db).expect("open db seed");
            conn.execute_batch(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-sp', 'br', 'state', 'São Paulo', '35', '2026-01-01T00:00:00Z')
                 ON CONFLICT DO NOTHING;",
            )
            .expect("seed br-sp");
        }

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

    #[tokio::test]
    async fn camara_deactivates_absent_deputies_scoped_by_uf_and_skips_when_truncated() {
        let tmp = std::env::temp_dir().join(format!("capiba-camara-deact-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let cache_dir = tmp.join("raw/tse");
        fs::create_dir_all(&cache_dir).expect("mkdir cache");
        let db = tmp.join("test.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db, &stat).expect("seed fixture");
        {
            let conn = open_connection(&db).expect("open db seed");
            conn.execute_batch(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-sp', 'br', 'state', 'São Paulo', '35', '2026-01-01T00:00:00Z')
                 ON CONFLICT DO NOTHING;",
            )
            .expect("seed br-sp");
        }

        // 1. Seed inicial com 2 deputados PE (220601, 220602) e 1 deputado SP (220701)
        let initial_json = json!([
            {"id": 220601, "nome": "Dep PE Fica", "siglaPartido": "PSB", "siglaUf": "PE", "idLegislatura": 57, "email": "fica@camara.leg.br"},
            {"id": 220602, "nome": "Dep PE Sai", "siglaPartido": "PL", "siglaUf": "PE", "idLegislatura": 57, "email": "sai@camara.leg.br"},
            {"id": 220701, "nome": "Dep SP Intacto", "siglaPartido": "PT", "siglaUf": "SP", "idLegislatura": 57, "email": "sp@camara.leg.br"}
        ]);
        fs::write(
            cache_dir.join("camara_deputados_leg57.json"),
            serde_json::to_vec(&initial_json).unwrap(),
        )
        .unwrap();
        sync_camara_deputies_2022(&db, &cache_dir, None, false)
            .await
            .expect("sync initial");

        // 2. Re-sync com cache truncado (`is_truncated: true`) contendo apenas 220601: NÃO pode desativar 220602
        let trunc_json = json!({
            "dados": [
                {"id": 220601, "nome": "Dep PE Fica", "siglaPartido": "PSB", "siglaUf": "PE", "idLegislatura": 57, "email": "fica@camara.leg.br"}
            ],
            "is_truncated": true
        });
        fs::write(
            cache_dir.join("camara_deputados_leg57.json"),
            serde_json::to_vec(&trunc_json).unwrap(),
        )
        .unwrap();
        sync_camara_deputies_2022(&db, &cache_dir, Some("PE"), false)
            .await
            .expect("sync truncated");
        let conn = open_connection(&db).expect("open db");
        let status_trunc: String = conn
            .query_row("SELECT status FROM mandates WHERE id = 'mand-camara-57-220602'", [], |r| r.get(0))
            .unwrap();
        assert_ne!(status_trunc, "ended", "truncated sync must not deactivate mandates");

        // 3. Re-sync completo (`!is_truncated`) escopado a PE sem 220602: desativa 220602 mas preserva SP (220701)
        let pe_only_json = json!([
            {"id": 220601, "nome": "Dep PE Fica", "siglaPartido": "PSB", "siglaUf": "PE", "idLegislatura": 57, "email": "fica@camara.leg.br"}
        ]);
        fs::write(
            cache_dir.join("camara_deputados_leg57.json"),
            serde_json::to_vec(&pe_only_json).unwrap(),
        )
        .unwrap();
        sync_camara_deputies_2022(&db, &cache_dir, Some("PE"), false)
            .await
            .expect("sync pe scoped");

        let (m2_status, g2_active): (String, i64) = conn
            .query_row(
                "SELECT m.status, au.active FROM mandates m
                 JOIN authority_units au ON au.id = m.authority_unit_id
                 WHERE m.id = 'mand-camara-57-220602'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(m2_status, "ended");
        assert_eq!(g2_active, 0);

        let (sp_status, sp_active): (String, i64) = conn
            .query_row(
                "SELECT m.status, au.active FROM mandates m
                 JOIN authority_units au ON au.id = m.authority_unit_id
                 WHERE m.id = 'mand-camara-57-220701'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_ne!(sp_status, "ended");
        assert_eq!(sp_active, 1);

        let _ = fs::remove_dir_all(&tmp);
    }
}
