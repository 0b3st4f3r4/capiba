//! Temporal mandate cycle classification and streaming ingestion of TSE `consulta_cand`
//! (candidates/mandates) and `votacao_candidato_munzona` (nominal votes per municipality/zone).

use std::collections::HashMap;
use std::io::BufRead;

use capiba_core::cpf::normalize_pt_ascii;
#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::sql_db::{SqlExec, SqlParam};
#[cfg(feature = "sqlite")]
use capiba_store::sql_db::SqliteConnRef;
use serde_json::json;

use crate::common::csv::{
    decode_cp1252_line as decode_tse_line, parse_csv_line_semicolon as parse_tse_csv_line,
};
use crate::common::merge_official_channels_upsert_sql;
use crate::common::neighborhood_match::slugify;
use crate::connectors::chamber_deputies::ensure_federal_houses_db;
use crate::national::orchestrator::find_state_by_uf;

use super::lookup::{TerritoryAuthorityLookup, clean_tse_field};

/// Deterministic temporal classification of a Brazilian electoral mandate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MandateCycleMeta {
    pub term_start: &'static str,
    pub term_end: &'static str,
    /// Value compatible with `CHECK (status IN ('active', 'ended', 'suspended'))`.
    pub status: &'static str,
    /// Value compatible with `CHECK (term_status IN ('in_office', 'elected_transition_2027', 'ended', 'suspended'))`.
    pub term_status: &'static str,
}

pub fn provenance_meta_for_year(year: i64) -> (&'static str, &'static str) {
    match year {
        2020 => (
            "tse_eleicoes_2020_municipal",
            "TSE Dados Abertos — Eleições Municipais 2020 (Prefeitos, Vices e Vereadores 2021–2024)",
        ),
        2022 => (
            "tse_eleicoes_2022_est_fed",
            "TSE Dados Abertos — Eleições Gerais 2022 (Presidente, Governadores, Deputados e Senadores 1/3)",
        ),
        2024 => (
            "tse_eleicoes_2024_municipal",
            "TSE Dados Abertos — Eleições Municipais 2024 (Prefeitos, Vices e Vereadores 2025–2028)",
        ),
        2026 => (
            "tse_eleicoes_2026_est_fed",
            "TSE Dados Abertos — Eleições Gerais 2026 (Eleitos Posse 2027–2030 / Senadores 2/3)",
        ),
        _ => (
            "tse_eleicoes_outro_ciclo",
            "TSE Dados Abertos — Ciclo Eleitoral Oficial",
        ),
    }
}

pub fn current_reference_date_ymd() -> String {
    chrono::Utc::now().format("%Y-%m-%d").to_string()
}

/// Classifies constitutional inauguration/end dates and temporal status (`in_office` |
/// `elected_transition_2027` | `ended`) according to election cycle, office, and reference date (`YYYY-MM-DD`).
pub fn classify_mandate_cycle(
    election_year: i64,
    cargo_normalized_upper: &str,
    reference_date_ymd: &str,
) -> MandateCycleMeta {
    let is_senator = cargo_normalized_upper.contains("SENADOR")
        || (cargo_normalized_upper.contains("SUPLENTE")
            && !cargo_normalized_upper.contains("DEPUTADO")
            && !cargo_normalized_upper.contains("VEREADOR"));
    let is_deputy = cargo_normalized_upper.contains("DEPUTADO");

    let (term_start, term_end) = match election_year {
        2020 => ("2021-01-01", "2024-12-31"),
        2022 => {
            if is_senator {
                ("2023-02-01", "2031-01-31")
            } else if is_deputy {
                ("2023-02-01", "2027-01-31")
            } else {
                ("2023-01-01", "2026-12-31")
            }
        }
        2024 => ("2025-01-01", "2028-12-31"),
        2026 => {
            if is_senator {
                ("2027-02-01", "2035-01-31")
            } else if is_deputy {
                ("2027-02-01", "2031-01-31")
            } else {
                ("2027-01-01", "2030-12-31")
            }
        }
        _ => ("2025-01-01", "2028-12-31"),
    };

    if reference_date_ymd < term_start {
        MandateCycleMeta {
            term_start,
            term_end,
            status: "suspended",
            term_status: "elected_transition_2027",
        }
    } else if reference_date_ymd > term_end {
        MandateCycleMeta {
            term_start,
            term_end,
            status: "ended",
            term_status: "ended",
        }
    } else {
        MandateCycleMeta {
            term_start,
            term_end,
            status: "active",
            term_status: "in_office",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateStanding {
    Elected,
    Suplente,
}

#[cfg(all(test, feature = "sqlite"))]
pub(super) fn is_elected_status(raw_sit: &str) -> bool {
    let sit = normalize_pt_ascii(raw_sit).to_ascii_uppercase();
    sit.contains("ELEITO") && !sit.contains("NAO ELEITO") && !sit.contains("SUPLENTE")
}

fn classify_candidate_standing(raw_sit: &str, cargo_up: &str) -> Option<CandidateStanding> {
    let sit = normalize_pt_ascii(raw_sit).to_ascii_uppercase();
    if cargo_up.contains("SUPLENTE") {
        // 1st / 2nd Senator Alternate: TSE emits DS_CARGO = "1º SUPLENTE" and DS_SIT_TOT_TURNO = "ELEITO".
        return (sit.contains("ELEITO") && !sit.contains("NAO ELEITO"))
            .then_some(CandidateStanding::Suplente);
    }
    if sit.contains("NAO ELEITO") {
        return None;
    }
    if sit.contains("SUPLENTE") {
        return Some(CandidateStanding::Suplente);
    }
    if sit.contains("ELEITO") {
        return Some(CandidateStanding::Elected);
    }
    None
}

#[derive(Debug, Default)]
pub struct CandidatesStreamStats {
    pub rows_read: usize,
    pub mandates_upserted: usize,
    pub territory_counts: HashMap<String, usize>,
}

const LINK_TERR_SQL: &str =
    "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
     VALUES (?1, ?2, 'primary')
     ON CONFLICT DO NOTHING";

#[allow(clippy::too_many_arguments)]
fn upsert_parliamentary_office_db(
    tx: &impl SqlExec,
    upsert_office_sql: &str,
    year: i64,
    sq: &str,
    civil: &str,
    term_status: &str,
    standing_str: &str,
    parent_house_id: &str,
    office_name: String,
    scope_level: &str,
    terr_id: &str,
    now_iso: &str,
) -> StoreResult<String> {
    let gid = format!("gab-tse-{year}-{sq}");
    let channels = json!({
        "tse_sq_candidato": sq,
        "nome_civil": (!civil.is_empty()).then_some(civil),
        "ciclo_tse": year,
        "term_status": term_status,
        "candidate_standing": standing_str,
    })
    .to_string();
    tx.execute(
        upsert_office_sql,
        &[
            SqlParam::from(&gid),
            SqlParam::from(parent_house_id),
            SqlParam::from(office_name),
            SqlParam::from(scope_level),
            SqlParam::from(&channels),
            SqlParam::from(now_iso),
        ],
    )?;
    tx.execute(
        LINK_TERR_SQL,
        &[SqlParam::from(&gid), SqlParam::from(terr_id)],
    )?;
    Ok(gid)
}

/// Streams an official `consulta_cand_{YEAR}` CSV line by line and upserts into
/// `mandates` (and `authority_units` for parliamentary offices).
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "sqlite")]
pub fn ingest_tse_candidates_stream<R: BufRead>(
    tx: &Connection,
    reader: &mut R,
    default_year: i64,
    uf_filter: Option<&str>,
    source_url: &str,
    reference_date_ymd: &str,
    now_iso: &str,
) -> StoreResult<CandidatesStreamStats> {
    ingest_tse_candidates_stream_db(
        &SqliteConnRef(tx),
        reader,
        default_year,
        uf_filter,
        source_url,
        reference_date_ymd,
        now_iso,
    )
}

/// Dual-SQL version of [`ingest_tse_candidates_stream`] operating on [`SqlExec`].
#[allow(clippy::too_many_arguments)]
pub fn ingest_tse_candidates_stream_db<R: BufRead>(
    tx: &impl SqlExec,
    reader: &mut R,
    default_year: i64,
    uf_filter: Option<&str>,
    source_url: &str,
    reference_date_ymd: &str,
    now_iso: &str,
) -> StoreResult<CandidatesStreamStats> {
    let mut lookup = TerritoryAuthorityLookup::load_db(tx)?;
    ensure_federal_houses_db(tx, now_iso)?;

    let mut raw_buf = Vec::with_capacity(4096);
    let header_bytes = reader.read_until(b'\n', &mut raw_buf).map_err(|e| {
        StoreError::BadRequest(format!("Erro ao ler cabeçalho CSV consulta_cand: {e}"))
    })?;
    if header_bytes == 0 {
        return Ok(CandidatesStreamStats::default());
    }
    let header_line = decode_tse_line(&raw_buf);
    let headers: HashMap<String, usize> = parse_tse_csv_line(&header_line)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (h.trim().trim_start_matches('\u{feff}').to_ascii_uppercase(), i))
        .collect();

    let col = |name: &str| -> StoreResult<usize> {
        headers.get(name).copied().ok_or_else(|| {
            StoreError::BadRequest(format!("Coluna TSE consulta_cand ausente: {name}"))
        })
    };

    let i_ano = headers.get("ANO_ELEICAO").copied();
    let i_uf = col("SG_UF")?;
    let i_ue = col("NM_UE")?;
    let i_cargo = col("DS_CARGO")?;
    let i_sq = col("SQ_CANDIDATO")?;
    let i_urna = headers.get("NM_URNA_CANDIDATO").copied();
    let i_nome_civil = headers.get("NM_CANDIDATO").copied();
    let i_partido = col("SG_PARTIDO")?;
    let i_sit = col("DS_SIT_TOT_TURNO")?;
    let i_genero = headers.get("DS_GENERO").copied();
    let i_raca = headers.get("DS_COR_RACA").copied();

    if i_urna.is_none() && i_nome_civil.is_none() {
        return Err(StoreError::BadRequest(String::from(
            "Colunas NM_URNA_CANDIDATO e NM_CANDIDATO ausentes no CSV TSE.",
        )));
    }

    let uf_filter_up = uf_filter.map(|s| s.trim().to_ascii_uppercase());
    let mut stats = CandidatesStreamStats::default();
    // `(territory_id, year)` -> `(total_elected, women_elected, black_or_indigenous_elected)`
    let mut repr_counts: HashMap<(String, i64), (i64, i64, i64)> = HashMap::new();

    let channels_merge_sql =
        merge_official_channels_upsert_sql(tx.is_postgres(), "authority_units");
    let upsert_office_sql = format!(
        "INSERT INTO authority_units (
            id, parent_unit_id, name, branch, unit_kind, scope_level,
            can_receive_direct_dispatch, escalation_target_id, sla_days,
            official_channels_json, active, created_at
         ) VALUES (?1, ?2, ?3, 'legislative', 'parliamentary_office', ?4, 1, ?2, 15, ?5, 1, ?6)
         ON CONFLICT(id) DO UPDATE SET
            parent_unit_id = excluded.parent_unit_id,
            name = excluded.name,
            scope_level = excluded.scope_level,
            official_channels_json = {channels_merge_sql},
            active = 1"
    );
    let upsert_mandate_sql = "INSERT INTO mandates (
            id, authority_unit_id, legislative_house_id, holder_name,
            role_title, tse_candidate_sq, party_acronym, term_start,
            term_end, status, election_year, term_status, public_source_url, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(id) DO UPDATE SET
            authority_unit_id = excluded.authority_unit_id,
            legislative_house_id = excluded.legislative_house_id,
            holder_name = excluded.holder_name,
            role_title = excluded.role_title,
            tse_candidate_sq = excluded.tse_candidate_sq,
            party_acronym = excluded.party_acronym,
            term_start = excluded.term_start,
            term_end = excluded.term_end,
            status = excluded.status,
            election_year = excluded.election_year,
            term_status = excluded.term_status,
            public_source_url = excluded.public_source_url";

    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao ler linha CSV consulta_cand: {e}"))
        })?;
        if n == 0 {
            break;
        }
        let line = decode_tse_line(&raw_buf);
        if line.trim().is_empty() {
            continue;
        }
        stats.rows_read += 1;

        let fields = parse_tse_csv_line(&line);
        let sit_raw = clean_tse_field(fields.get(i_sit));
        let cargo_raw = clean_tse_field(fields.get(i_cargo));
        let cargo_up = normalize_pt_ascii(cargo_raw).to_ascii_uppercase();
        let Some(standing) = classify_candidate_standing(sit_raw, &cargo_up) else {
            continue;
        };
        let is_suplente = standing == CandidateStanding::Suplente;

        let year = i_ano
            .and_then(|i| clean_tse_field(fields.get(i)).parse::<i64>().ok())
            .unwrap_or(default_year);
        let uf_raw = clean_tse_field(fields.get(i_uf)).to_ascii_uppercase();
        let ue_raw = clean_tse_field(fields.get(i_ue));
        let sq = clean_tse_field(fields.get(i_sq));
        let urna = i_urna.map(|i| clean_tse_field(fields.get(i))).unwrap_or("");
        let civil = i_nome_civil
            .map(|i| clean_tse_field(fields.get(i)))
            .unwrap_or("");
        let holder_name = if !urna.is_empty() { urna } else { civil };
        let partido = clean_tse_field(fields.get(i_partido));

        if sq.is_empty() || holder_name.is_empty() || cargo_up.is_empty() {
            continue;
        }

        let is_president_role = cargo_up.contains("VICE-PRESIDENTE")
            || cargo_up.contains("VICE PRESIDENTE")
            || cargo_up == "PRESIDENTE";

        if let Some(ref target_uf) = uf_filter_up
            && !is_president_role
            && uf_raw != *target_uf
        {
            continue;
        }

        let cycle = classify_mandate_cycle(year, &cargo_up, reference_date_ymd);
        let standing_str = if is_suplente { "suplente" } else { "elected" };

        let (terr_id, unit_id, house_opt, role_title) = if cargo_up.contains("VICE-PRESIDENTE")
            || cargo_up.contains("VICE PRESIDENTE")
        {
            if !lookup.known_territories.contains("br") {
                continue;
            }
            (
                String::from("br"),
                String::from("presidencia-br"),
                None,
                String::from("Vice-Presidente da República"),
            )
        } else if cargo_up == "PRESIDENTE" {
            if !lookup.known_territories.contains("br") {
                continue;
            }
            (
                String::from("br"),
                String::from("presidencia-br"),
                None,
                String::from("Presidente da República"),
            )
        } else if cargo_up.contains("VICE-GOVERNADOR") || cargo_up.contains("VICE GOVERNADOR") {
            let Some(st) = find_state_by_uf(&uf_raw) else {
                continue;
            };
            let state_tid = format!("br-{}", st.uf.to_ascii_lowercase());
            if !lookup.known_territories.contains(&state_tid) {
                continue;
            }
            let gov_id = lookup.ensure_exec_head_db(
                tx,
                &state_tid,
                format!("governo-{}", st.uf.to_ascii_lowercase()),
                &format!("Governo do Estado — {}", st.name),
                "state",
                now_iso,
            )?;
            (
                state_tid,
                gov_id,
                None,
                String::from("Vice-Governador(a) do Estado"),
            )
        } else if cargo_up.contains("GOVERNADOR") {
            let Some(st) = find_state_by_uf(&uf_raw) else {
                continue;
            };
            let state_tid = format!("br-{}", st.uf.to_ascii_lowercase());
            if !lookup.known_territories.contains(&state_tid) {
                continue;
            }
            let gov_id = lookup.ensure_exec_head_db(
                tx,
                &state_tid,
                format!("governo-{}", st.uf.to_ascii_lowercase()),
                &format!("Governo do Estado — {}", st.name),
                "state",
                now_iso,
            )?;
            let role = if st.uf == "DF" {
                "Governador(a) do Distrito Federal"
            } else {
                "Governador(a) do Estado"
            };
            (state_tid, gov_id, None, String::from(role))
        } else if cargo_up.contains("SENADOR")
            || (cargo_up.contains("SUPLENTE")
                && !cargo_up.contains("DEPUTADO")
                && !cargo_up.contains("VEREADOR"))
        {
            let Some(st) = find_state_by_uf(&uf_raw) else {
                continue;
            };
            let state_tid = format!("br-{}", st.uf.to_ascii_lowercase());
            if !lookup.known_territories.contains(&state_tid) {
                continue;
            }
            let role = if cargo_up.contains("1O") || cargo_up.contains("1 ") {
                "1º Suplente de Senador(a)"
            } else if cargo_up.contains("2O") || cargo_up.contains("2 ") {
                "2º Suplente de Senador(a)"
            } else if is_suplente {
                "Suplente de Senador(a)"
            } else {
                "Senador(a) da República"
            };
            let office_prefix = if is_suplente { "Suplente Sen." } else { "Sen." };
            let gid = upsert_parliamentary_office_db(
                tx,
                &upsert_office_sql,
                year,
                sq,
                civil,
                cycle.term_status,
                standing_str,
                "senado-br",
                format!("Gabinete {office_prefix} {holder_name} ({partido}/{})", st.uf),
                "federal",
                &state_tid,
                now_iso,
            )?;
            (
                state_tid,
                gid,
                Some(String::from("senado-br")),
                String::from(role),
            )
        } else if cargo_up.contains("DEPUTADO FEDERAL") {
            let Some(st) = find_state_by_uf(&uf_raw) else {
                continue;
            };
            let state_tid = format!("br-{}", st.uf.to_ascii_lowercase());
            if !lookup.known_territories.contains(&state_tid) {
                continue;
            }
            let role = if is_suplente {
                "Suplente de Deputado(a) Federal"
            } else {
                "Deputado(a) Federal"
            };
            let gid = upsert_parliamentary_office_db(
                tx,
                &upsert_office_sql,
                year,
                sq,
                civil,
                cycle.term_status,
                standing_str,
                "camara-deputados-br",
                format!("Gabinete Dep. Fed. {holder_name} ({partido}/{})", st.uf),
                "federal",
                &state_tid,
                now_iso,
            )?;
            (
                state_tid,
                gid,
                Some(String::from("camara-deputados-br")),
                String::from(role),
            )
        } else if cargo_up.contains("DEPUTADO ESTADUAL") || cargo_up.contains("DEPUTADO DISTRITAL")
        {
            let Some(st) = find_state_by_uf(&uf_raw) else {
                continue;
            };
            let state_tid = format!("br-{}", st.uf.to_ascii_lowercase());
            if !lookup.known_territories.contains(&state_tid) {
                continue;
            }
            let house_id = lookup.ensure_leg_house_db(
                tx,
                &state_tid,
                format!("legislativo-{}", st.uf.to_ascii_lowercase()),
                &format!("Assembleia Legislativa — {} ({})", st.leg_house, st.uf),
                "state",
                now_iso,
            )?;
            let base_role = if cargo_up.contains("DISTRITAL") {
                "Deputado(a) Distrital"
            } else {
                "Deputado(a) Estadual"
            };
            let role = if is_suplente {
                format!("Suplente de {base_role}")
            } else {
                String::from(base_role)
            };
            let gid = upsert_parliamentary_office_db(
                tx,
                &upsert_office_sql,
                year,
                sq,
                civil,
                cycle.term_status,
                standing_str,
                &house_id,
                format!("Gabinete Dep. Est. {holder_name} ({partido}/{})", st.uf),
                "state",
                &state_tid,
                now_iso,
            )?;
            (state_tid, gid, Some(house_id), role)
        } else if cargo_up.contains("VICE-PREFEITO") || cargo_up.contains("VICE PREFEITO") {
            let Some(mun_tid) = lookup.resolve_municipality(&uf_raw, ue_raw).cloned() else {
                continue;
            };
            let slug = slugify(ue_raw);
            let uf_low = uf_raw.to_ascii_lowercase();
            let pref_id = lookup.ensure_exec_head_db(
                tx,
                &mun_tid,
                format!("prefeitura-{uf_low}-{slug}"),
                &format!("Prefeitura Municipal de {ue_raw} ({uf_raw})"),
                "municipal",
                now_iso,
            )?;
            (mun_tid, pref_id, None, String::from("Vice-Prefeito(a) Municipal"))
        } else if cargo_up.contains("PREFEITO") {
            let Some(mun_tid) = lookup.resolve_municipality(&uf_raw, ue_raw).cloned() else {
                continue;
            };
            let slug = slugify(ue_raw);
            let uf_low = uf_raw.to_ascii_lowercase();
            let pref_id = lookup.ensure_exec_head_db(
                tx,
                &mun_tid,
                format!("prefeitura-{uf_low}-{slug}"),
                &format!("Prefeitura Municipal de {ue_raw} ({uf_raw})"),
                "municipal",
                now_iso,
            )?;
            (mun_tid, pref_id, None, String::from("Prefeito(a) Municipal"))
        } else if cargo_up.contains("VEREADOR") {
            let Some(mun_tid) = lookup.resolve_municipality(&uf_raw, ue_raw).cloned() else {
                continue;
            };
            let slug = slugify(ue_raw);
            let uf_low = uf_raw.to_ascii_lowercase();
            let camara_id = lookup.ensure_leg_house_db(
                tx,
                &mun_tid,
                format!("camara-{uf_low}-{slug}"),
                &format!("Câmara Municipal de {ue_raw} ({uf_raw})"),
                "municipal",
                now_iso,
            )?;
            let role = if is_suplente {
                "Suplente de Vereador(a) — Câmara Municipal"
            } else {
                "Vereador(a) — Câmara Municipal"
            };
            let gid = upsert_parliamentary_office_db(
                tx,
                &upsert_office_sql,
                year,
                sq,
                civil,
                cycle.term_status,
                standing_str,
                &camara_id,
                format!("Gabinete Ver. {holder_name} ({partido}/{uf_raw})"),
                "municipal",
                &mun_tid,
                now_iso,
            )?;
            (mun_tid, gid, Some(camara_id), String::from(role))
        } else {
            continue;
        };

        let mandate_id = format!("mand-tse-{year}-{sq}");
        let party_opt = (!partido.is_empty()).then_some(partido);

        tx.execute(
            upsert_mandate_sql,
            &[
                SqlParam::from(&mandate_id),
                SqlParam::from(&unit_id),
                SqlParam::from(house_opt),
                SqlParam::from(holder_name),
                SqlParam::from(role_title),
                SqlParam::from(sq),
                SqlParam::from(party_opt),
                SqlParam::from(cycle.term_start),
                SqlParam::from(cycle.term_end),
                SqlParam::from(cycle.status),
                SqlParam::from(year),
                SqlParam::from(cycle.term_status),
                SqlParam::from(source_url),
                SqlParam::from(now_iso),
            ],
        )?;

        stats.mandates_upserted += 1;
        if !is_suplente {
            let entry = repr_counts.entry((terr_id.clone(), year)).or_insert((0, 0, 0));
            entry.0 += 1;
            if let Some(ig) = i_genero {
                let gen_up = normalize_pt_ascii(clean_tse_field(fields.get(ig))).to_ascii_uppercase();
                if gen_up.contains("FEMININ") {
                    entry.1 += 1;
                }
            }
            if let Some(ir) = i_raca {
                let raca_up = normalize_pt_ascii(clean_tse_field(fields.get(ir))).to_ascii_uppercase();
                if raca_up.contains("PRETA")
                    || raca_up.contains("PARDA")
                    || raca_up.contains("INDIGENA")
                {
                    entry.2 += 1;
                }
            }
        }
        *stats.territory_counts.entry(terr_id).or_insert(0) += 1;
    }

    let ind_sql = crate::connectors::axis_c_common::INDICATOR_UPSERT_SQL;
    let has_gender = i_genero.is_some();
    let has_race = i_raca.is_some();
    if has_gender || has_race {
        for ((tid, yr), (total, women, bi)) in repr_counts {
            if total <= 0 {
                continue;
            }
            let yr_str = yr.to_string();
            let is_prov = i64::from(yr >= 2026);
            let (_, src_label) = provenance_meta_for_year(yr);
            if has_gender {
                let pct_x10000 = (women.saturating_mul(1_000_000) + total / 2) / total;
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(&tid),
                        SqlParam::from("tse_eleitos_mulheres_pct"),
                        SqlParam::Int(pct_x10000),
                        SqlParam::from("pct"),
                        SqlParam::Int(yr),
                        SqlParam::from(src_label),
                        SqlParam::from(source_url),
                        SqlParam::Int(is_prov),
                        SqlParam::from(&yr_str),
                        SqlParam::from(now_iso),
                    ],
                )?;
            }
            if has_race {
                let pct_x10000 = (bi.saturating_mul(1_000_000) + total / 2) / total;
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(&tid),
                        SqlParam::from("tse_eleitos_negros_indigenas_pct"),
                        SqlParam::Int(pct_x10000),
                        SqlParam::from("pct"),
                        SqlParam::Int(yr),
                        SqlParam::from(src_label),
                        SqlParam::from(source_url),
                        SqlParam::Int(is_prov),
                        SqlParam::from(&yr_str),
                        SqlParam::from(now_iso),
                    ],
                )?;
            }
        }
    }

    Ok(stats)
}

#[derive(Debug, Default)]
pub struct VotesStreamStats {
    pub rows_read: usize,
    pub votes_upserted: usize,
    pub territory_counts: HashMap<String, usize>,
}

/// Streams `votacao_candidato_munzona_{YEAR}`, aggregates electoral zones by
/// `(mandate_id, territory_id)` keeping the final round (`MAX(NR_TURNO)`), and persists into
/// `mandate_territory_votes`.
#[cfg(feature = "sqlite")]
pub fn ingest_tse_votes_stream<R: BufRead>(
    tx: &Connection,
    reader: &mut R,
    year: i64,
    uf_filter: Option<&str>,
) -> StoreResult<VotesStreamStats> {
    ingest_tse_votes_stream_db(&SqliteConnRef(tx), reader, year, uf_filter)
}

/// Dual-SQL version of [`ingest_tse_votes_stream`] operating on [`SqlExec`].
pub fn ingest_tse_votes_stream_db<R: BufRead>(
    tx: &impl SqlExec,
    reader: &mut R,
    year: i64,
    uf_filter: Option<&str>,
) -> StoreResult<VotesStreamStats> {
    // Load `SQ_CANDIDATO -> mandate_id` index only for elected mandates of this cycle
    let mut mandate_by_sq: HashMap<String, String> = HashMap::new();
    {
        let prefix_pattern = format!("mand-tse-{year}-%");
        let rows = tx.query_rows(
            "SELECT tse_candidate_sq, id
             FROM mandates
             WHERE tse_candidate_sq IS NOT NULL
               AND (election_year = ?1 OR id LIKE ?2)",
            &[SqlParam::from(year), SqlParam::from(prefix_pattern)],
        )?;
        for r in rows {
            if let (Ok(sq), Ok(mid)) = (r.get_string(0), r.get_string(1)) {
                mandate_by_sq.insert(sq, mid);
            }
        }
    }

    if mandate_by_sq.is_empty() {
        return Ok(VotesStreamStats::default());
    }

    let lookup = TerritoryAuthorityLookup::load_db(tx)?;
    let mut raw_buf = Vec::with_capacity(4096);
    let header_bytes = reader.read_until(b'\n', &mut raw_buf).map_err(|e| {
        StoreError::BadRequest(format!(
            "Erro ao ler cabeçalho CSV votacao_candidato_munzona: {e}"
        ))
    })?;
    if header_bytes == 0 {
        return Ok(VotesStreamStats::default());
    }
    let header_line = decode_tse_line(&raw_buf);
    let headers: HashMap<String, usize> = parse_tse_csv_line(&header_line)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (h.trim().trim_start_matches('\u{feff}').to_ascii_uppercase(), i))
        .collect();

    let col = |name: &str| -> StoreResult<usize> {
        headers.get(name).copied().ok_or_else(|| {
            StoreError::BadRequest(format!(
                "Coluna TSE votacao_candidato_munzona ausente: {name}"
            ))
        })
    };

    let i_uf = col("SG_UF")?;
    let i_mun = col("NM_MUNICIPIO")?;
    let i_sq = col("SQ_CANDIDATO")?;
    let i_turno = headers.get("NR_TURNO").copied();
    let i_cargo = headers
        .get("CD_CARGO")
        .or_else(|| headers.get("DS_CARGO"))
        .copied();
    let i_votes = headers
        .get("QT_VOTOS_NOMINAIS_VALIDOS")
        .or_else(|| headers.get("QT_VOTOS_NOMINAIS"))
        .copied()
        .ok_or_else(|| {
            StoreError::BadRequest(String::from(
                "Coluna QT_VOTOS_NOMINAIS_VALIDOS / QT_VOTOS_NOMINAIS ausente no CSV TSE.",
            ))
        })?;

    let uf_filter_up = uf_filter.map(|s| s.trim().to_ascii_uppercase());
    let mut stats = VotesStreamStats::default();

    // `(mandate_id, territory_id, nr_turno)` -> `(votes_sum, role_key)`
    let mut cand_votes: HashMap<(String, String, i64), (i64, String)> = HashMap::new();
    // `(territory_id, role_key, nr_turno)` -> total nominal valid votes across all candidates
    let mut role_totals: HashMap<(String, String, i64), i64> = HashMap::new();

    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf).map_err(|e| {
            StoreError::BadRequest(format!(
                "Erro ao ler linha CSV votacao_candidato_munzona: {e}"
            ))
        })?;
        if n == 0 {
            break;
        }
        let line = decode_tse_line(&raw_buf);
        if line.trim().is_empty() {
            continue;
        }
        stats.rows_read += 1;

        let fields = parse_tse_csv_line(&line);
        let uf_raw = clean_tse_field(fields.get(i_uf)).to_ascii_uppercase();
        if let Some(ref target_uf) = uf_filter_up
            && uf_raw != *target_uf
        {
            continue;
        }
        let votes: i64 = clean_tse_field(fields.get(i_votes)).parse().unwrap_or(0);
        if votes <= 0 {
            continue;
        }
        let mun_name = clean_tse_field(fields.get(i_mun));
        let Some(terr_id) = lookup.resolve_municipality(&uf_raw, mun_name) else {
            continue;
        };
        let turno: i64 = i_turno
            .and_then(|i| clean_tse_field(fields.get(i)).parse::<i64>().ok())
            .unwrap_or(1);
        let role_key = i_cargo
            .map(|i| clean_tse_field(fields.get(i)).to_owned())
            .unwrap_or_else(|| String::from("0"));

        *role_totals
            .entry((terr_id.clone(), role_key.clone(), turno))
            .or_insert(0) += votes;

        let sq = clean_tse_field(fields.get(i_sq));
        let Some(mandate_id) = mandate_by_sq.get(sq) else {
            continue;
        };

        let entry = cand_votes
            .entry((mandate_id.clone(), terr_id.clone(), turno))
            .or_insert_with(|| (0, role_key));
        entry.0 += votes;
    }

    // Deduplicate 1st vs 2nd round: keep the highest `nr_turno` per `(mandate_id, territory_id)`
    let mut best_by_pair: HashMap<(String, String), (i64, i64, String)> = HashMap::new();
    for ((mandate_id, terr_id, turno), (votes, role_key)) in cand_votes {
        let key = (mandate_id, terr_id);
        match best_by_pair.get(&key) {
            Some(&(prev_turno, _, _)) if prev_turno > turno => {}
            _ => {
                best_by_pair.insert(key, (turno, votes, role_key));
            }
        }
    }

    let source_name = format!("TSE Dados Abertos — Votação Nominal Município/Zona {year}");
    for ((mandate_id, terr_id), (turno, votes, role_key)) in best_by_pair {
        let share_ppm: i64 = role_totals
            .get(&(terr_id.clone(), role_key, turno))
            .copied()
            .filter(|&tot| tot > 0)
            .map(|tot| crate::common::share_to_ppm((votes as f64) / (tot as f64)))
            .unwrap_or(0);
        tx.execute(
            "INSERT INTO mandate_territory_votes (
                mandate_id, territory_id, election_year, nominal_votes, vote_share_ppm, source_name
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(mandate_id, territory_id, election_year) DO UPDATE SET
                nominal_votes = excluded.nominal_votes,
                vote_share_ppm = excluded.vote_share_ppm,
                source_name = excluded.source_name",
            &[
                SqlParam::from(&mandate_id),
                SqlParam::from(&terr_id),
                SqlParam::from(year),
                SqlParam::from(votes),
                SqlParam::from(share_ppm),
                SqlParam::from(&source_name),
            ],
        )?;
        stats.votes_upserted += 1;
        *stats.territory_counts.entry(terr_id).or_insert(0) += 1;
    }

    Ok(stats)
}
