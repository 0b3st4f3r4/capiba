//! Official Federal Senate connector — 81 active Brazilian Senators (`legis.senado.leg.br`, Axis D / Axis F
//! with strict `.leg.br` institutional domain validation).

use std::collections::{HashMap, HashSet};
#[cfg(feature = "sqlite")]
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::upsert_data_provenance_db;
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::hash::sha256_hex;
use crate::common::http::build_http_client;
use crate::common::{merge_official_channels_upsert_sql, normalize_iso_date};
use crate::connectors::channels::is_official_brazilian_domain;
use crate::national::orchestrator::{BRAZIL_STATES, find_state_by_uf};

const SENADO_ATUAL_URL: &str = "https://legis.senado.leg.br/dadosabertos/senador/lista/atual.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenadoIngestReport {
    pub senators_ingested: usize,
    pub states_covered: usize,
    pub payload_sha256: Option<String>,
}

#[cfg(feature = "sqlite")]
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
    persist_senado_atual_payload_db(db, &raw_bytes)
}

pub(crate) fn persist_senado_atual_payload_db(
    db: &CivicSqlDb,
    raw_bytes: &[u8],
) -> StoreResult<SenadoIngestReport> {
    let payload_hash = sha256_hex(raw_bytes);
    let val: Value = serde_json::from_slice(raw_bytes)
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
    let ref_year = i64::from(Utc::now().year());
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
        let mut active_mandate_ids: HashSet<String> = HashSet::new();
        let mut per_state_counts: HashMap<String, i64> = HashMap::new();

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

            let term_start = p
                .pointer("/Mandato/PrimeiraLegislaturaDoMandato/DataInicio")
                .and_then(Value::as_str)
                .and_then(normalize_iso_date)
                .unwrap_or_else(|| String::from("2023-02-01"));
            let term_end = p
                .pointer("/Mandato/SegundaLegislaturaDoMandato/DataFim")
                .and_then(Value::as_str)
                .and_then(normalize_iso_date)
                .unwrap_or_else(|| String::from("2031-01-31"));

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
                    term_end, status, term_status, public_source_url, created_at
                 ) VALUES (?1, ?2, 'senado-br', ?3, 'Senador(a) da República', ?4, ?5,
                           ?6, ?7, 'active', 'in_office', ?8, ?9)
                 ON CONFLICT(id) DO UPDATE SET
                    holder_name = excluded.holder_name,
                    party_acronym = excluded.party_acronym,
                    term_start = excluded.term_start,
                    term_end = excluded.term_end,
                    public_source_url = excluded.public_source_url,
                    status = 'active',
                    term_status = 'in_office'",
                &[
                    SqlParam::from(&mand_id),
                    SqlParam::from(&gab_id),
                    SqlParam::from(nome),
                    SqlParam::from(format!("SENADO-{code}")),
                    SqlParam::from(partido),
                    SqlParam::from(&term_start),
                    SqlParam::from(&term_end),
                    SqlParam::from(url),
                    SqlParam::from(&now),
                ],
            )?;

            active_mandate_ids.insert(mand_id);
            senators_ingested += 1;
            *per_state_counts.entry(state_tid).or_insert(0) += 1;
        }

        if !active_mandate_ids.is_empty() {
            let existing_senate_mandates = tx.query_rows(
                "SELECT id FROM mandates WHERE legislative_house_id = 'senado-br' AND status != 'ended'",
                &[],
            )?;
            for row in existing_senate_mandates {
                let mid = row.get_string(0)?;
                if !active_mandate_ids.contains(&mid) {
                    tx.execute(
                        "UPDATE mandates SET status = 'ended', term_status = 'ended' WHERE id = ?1",
                        &[SqlParam::from(&mid)],
                    )?;
                }
            }
        }

        for st in BRAZIL_STATES {
            let state_tid = format!("br-{}", st.uf.to_lowercase());
            if let Some(&uf_count) = per_state_counts.get(&state_tid) {
                upsert_data_provenance_db(
                    tx,
                    &state_tid,
                    "D",
                    "senado_federal_mandatos",
                    "Senado Federal — Senadores em Exercício (API Oficial)",
                    "ingested",
                    Some(ref_year),
                    uf_count,
                    Some(SENADO_ATUAL_URL),
                    Some(&payload_hash),
                    &format!(
                        "Bancada real do Senado Federal ingerida ({uf_count} senador(es) em exercício) com canais oficiais .senado.leg.br."
                    ),
                    &now,
                )?;
                upsert_data_provenance_db(
                    tx,
                    &state_tid,
                    "F",
                    "canais_institucionais_verificados",
                    "Canais Oficiais Validados (.gov.br / .leg.br / .mp.br / .jus.br)",
                    "ingested",
                    Some(ref_year),
                    uf_count,
                    Some(SENADO_ATUAL_URL),
                    Some(&payload_hash),
                    "E-mails e páginas oficiais .senado.leg.br validados contra lista estrita de domínios.",
                    &now,
                )?;
            }
        }

        Ok((senators_ingested, per_state_counts.len()))
    })?;

    Ok(SenadoIngestReport {
        senators_ingested,
        states_covered,
        payload_sha256: Some(payload_hash),
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn senado_parses_real_legislature_dates_ends_absent_and_records_uf_count() {
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem db");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                 ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                 ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                 ('br-sp', 'br', 'state', 'São Paulo', '35', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at) VALUES
                 ('senado-br', 'Senado Federal', 'legislative', 'legislative_house', 'federal', '2026-01-01T00:00:00Z'),
                 ('gab-sen-9999', 'Gabinete Antigo', 'legislative', 'parliamentary_office', 'federal', '2026-01-01T00:00:00Z'),
                 ('gab-sen-5001', 'Gabinete Senador 2019', 'legislative', 'parliamentary_office', 'federal', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            // Pre-existing mandate with wrong hardcoded 2023..2031 that must be corrected on conflict,
            // plus an absent senator mandate (9999) that must be marked ended.
            tx.execute(
                "INSERT INTO mandates (id, authority_unit_id, legislative_house_id, holder_name, role_title, term_start, term_end, status, created_at) VALUES
                 ('mand-sen-5001', 'gab-sen-5001', 'senado-br', 'Senador 2019', 'Senador(a) da República', '2023-02-01', '2031-01-31', 'active', '2026-01-01T00:00:00Z'),
                 ('mand-sen-9999', 'gab-sen-9999', 'senado-br', 'Ex-Senador Licenciado', 'Senador(a) da República', '2019-02-01', '2027-01-31', 'active', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let payload = br#"{
          "ListaParlamentarEmExercicio": {
            "Parlamentares": {
              "Parlamentar": [
                {
                  "IdentificacaoParlamentar": {
                    "CodigoParlamentar": "5001",
                    "NomeParlamentar": "Senador 2019 PE",
                    "UfParlamentar": "PE",
                    "SiglaPartidoParlamentar": "PSD",
                    "EmailParlamentar": "sen.5001@senado.leg.br",
                    "UrlPaginaParlamentar": "https://www25.senado.leg.br/web/senadores/senador/-/perfil/5001"
                  },
                  "Mandato": {
                    "PrimeiraLegislaturaDoMandato": { "NumeroLegislatura": "56", "DataInicio": "2019-02-01", "DataFim": "2023-01-31" },
                    "SegundaLegislaturaDoMandato": { "NumeroLegislatura": "57", "DataInicio": "2023-02-01", "DataFim": "2027-01-31" }
                  }
                },
                {
                  "IdentificacaoParlamentar": {
                    "CodigoParlamentar": "5002",
                    "NomeParlamentar": "Senadora 2023 PE",
                    "UfParlamentar": "PE",
                    "SiglaPartidoParlamentar": "PT"
                  },
                  "Mandato": {
                    "PrimeiraLegislaturaDoMandato": { "NumeroLegislatura": "57", "DataInicio": "2023-02-01", "DataFim": "2027-01-31" },
                    "SegundaLegislaturaDoMandato": { "NumeroLegislatura": "58", "DataInicio": "2027-02-01", "DataFim": "2031-01-31" }
                  }
                },
                {
                  "IdentificacaoParlamentar": {
                    "CodigoParlamentar": "5003",
                    "NomeParlamentar": "Senador 2019 SP",
                    "UfParlamentar": "SP",
                    "SiglaPartidoParlamentar": "MDB"
                  },
                  "Mandato": {
                    "PrimeiraLegislaturaDoMandato": { "NumeroLegislatura": "56", "DataInicio": "2019-02-01", "DataFim": "2023-01-31" },
                    "SegundaLegislaturaDoMandato": { "NumeroLegislatura": "57", "DataInicio": "2023-02-01", "DataFim": "2027-01-31" }
                  }
                }
              ]
            }
          }
        }"#;

        let rep = persist_senado_atual_payload_db(&db, payload).expect("persist senado");
        assert_eq!(rep.senators_ingested, 3);
        assert_eq!(rep.states_covered, 2);

        let r_5001 = db
            .query_rows(
                "SELECT term_start, term_end, status FROM mandates WHERE id = 'mand-sen-5001'",
                &[],
            )
            .expect("q5001");
        assert_eq!(r_5001[0].get_string(0).unwrap(), "2019-02-01");
        assert_eq!(r_5001[0].get_string(1).unwrap(), "2027-01-31");
        assert_eq!(r_5001[0].get_string(2).unwrap(), "active");

        let r_5002 = db
            .query_rows(
                "SELECT term_start, term_end FROM mandates WHERE id = 'mand-sen-5002'",
                &[],
            )
            .expect("q5002");
        assert_eq!(r_5002[0].get_string(0).unwrap(), "2023-02-01");
        assert_eq!(r_5002[0].get_string(1).unwrap(), "2031-01-31");

        let r_9999 = db
            .query_rows(
                "SELECT status FROM mandates WHERE id = 'mand-sen-9999'",
                &[],
            )
            .expect("q9999");
        assert_eq!(r_9999[0].get_string(0).unwrap(), "ended");

        // Actual per-UF counts (2 for PE, 1 for SP — never hardcoded 3)
        let prov_pe = db
            .query_rows(
                "SELECT records_count FROM territory_data_provenance
                 WHERE territory_id = 'br-pe' AND source_code = 'senado_federal_mandatos'",
                &[],
            )
            .expect("prov pe");
        assert_eq!(prov_pe[0].get_i64(0).unwrap(), 2);

        let prov_sp = db
            .query_rows(
                "SELECT records_count FROM territory_data_provenance
                 WHERE territory_id = 'br-sp' AND source_code = 'senado_federal_mandatos'",
                &[],
            )
            .expect("prov sp");
        assert_eq!(prov_sp[0].get_i64(0).unwrap(), 1);
    }
}


