//! In-memory territory and authority-unit lookup index and TSE CSV field cleaning helpers.

use std::collections::{HashMap, HashSet};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::sql_db::{SqlExec, SqlParam};

use crate::common::neighborhood_match::slugify;

fn compact_alnum(text: &str) -> String {
    normalize_pt_ascii(text)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

pub(super) fn clean_tse_field(raw: Option<&String>) -> &str {
    match raw {
        Some(s) => {
            let t = s.trim();
            if t.eq_ignore_ascii_case("#NULO#") || t.eq_ignore_ascii_case("#NE#") {
                ""
            } else {
                t
            }
        }
        None => "",
    }
}

/// Lightweight in-memory index to resolve existing municipalities and authority units without N+1 queries.
pub(super) struct TerritoryAuthorityLookup {
    /// `(UF_UPPER, normalize_pt_ascii(name))` -> `territory_id`
    mun_by_norm: HashMap<(String, String), String>,
    /// `(UF_UPPER, slugify(name))` -> `territory_id`
    mun_by_slug: HashMap<(String, String), String>,
    /// `(UF_UPPER, alphanum_compact)` -> `territory_id`
    mun_by_compact: HashMap<(String, String), String>,
    /// Set of all existing `territories.id` (country + states + municipalities)
    pub(super) known_territories: HashSet<String>,
    /// `territory_id` -> existing `executive_head` authority_unit_id
    exec_head_by_terr: HashMap<String, String>,
    /// `territory_id` -> existing `legislative_house` authority_unit_id
    leg_house_by_terr: HashMap<String, String>,
}

impl TerritoryAuthorityLookup {
    pub(super) fn load_db(db: &impl SqlExec) -> StoreResult<Self> {
        let mut mun_by_norm = HashMap::new();
        let mut mun_by_slug = HashMap::new();
        let mut mun_by_compact = HashMap::new();
        let mut known_territories = HashSet::new();
        let mut state_uf_by_id: HashMap<String, String> = HashMap::new();

        {
            let q_rows = db.query_rows(
                "SELECT id, parent_id, level, name FROM territories WHERE level IN ('country', 'state', 'municipality')",
                &[],
            )?;
            let rows: Vec<(String, Option<String>, String, String)> = q_rows
                .into_iter()
                .map(|r| {
                    Ok((
                        r.get_string(0)?,
                        r.get_opt_string(1)?,
                        r.get_string(2)?,
                        r.get_string(3)?,
                    ))
                })
                .collect::<StoreResult<Vec<_>>>()?;

            for (id, _pid, level, _name) in &rows {
                known_territories.insert(id.clone());
                if level == "state"
                    && let Some(uf) = id.strip_prefix("br-")
                {
                    state_uf_by_id.insert(id.clone(), uf.to_ascii_uppercase());
                }
            }

            for (id, pid, level, name) in rows {
                if level != "municipality" {
                    continue;
                }
                let uf = pid
                    .as_deref()
                    .and_then(|p| state_uf_by_id.get(p).cloned())
                    .or_else(|| {
                        let rest = id.strip_prefix("br-")?;
                        let code = rest.split('-').next()?;
                        (code.len() == 2).then(|| code.to_ascii_uppercase())
                    });
                let Some(uf) = uf else {
                    continue;
                };
                let norm = normalize_pt_ascii(&name);
                let slug = slugify(&name);
                let comp = compact_alnum(&name);
                mun_by_norm.insert((uf.clone(), norm), id.clone());
                mun_by_slug.insert((uf.clone(), slug), id.clone());
                mun_by_compact.insert((uf, comp), id);
            }
        }

        let mut exec_head_by_terr = HashMap::new();
        let mut leg_house_by_terr = HashMap::new();
        {
            let q_rows = db.query_rows(
                "SELECT at.territory_id, au.id, au.unit_kind
                 FROM authority_territories at
                 JOIN authority_units au ON au.id = at.authority_unit_id
                 WHERE au.unit_kind IN ('executive_head', 'legislative_house')
                 ORDER BY at.coverage_role ASC, au.id ASC",
                &[],
            )?;
            for r in q_rows {
                let tid = r.get_string(0)?;
                let uid = r.get_string(1)?;
                let kind = r.get_string(2)?;
                match kind.as_str() {
                    "executive_head" => {
                        exec_head_by_terr.entry(tid).or_insert(uid);
                    }
                    "legislative_house" => {
                        leg_house_by_terr.entry(tid).or_insert(uid);
                    }
                    _ => {}
                }
            }
        }

        Ok(Self {
            mun_by_norm,
            mun_by_slug,
            mun_by_compact,
            known_territories,
            exec_head_by_terr,
            leg_house_by_terr,
        })
    }

    pub(super) fn resolve_municipality(&self, uf_upper: &str, raw_name: &str) -> Option<&String> {
        let norm = normalize_pt_ascii(raw_name);
        if let Some(id) = self.mun_by_norm.get(&(uf_upper.to_owned(), norm)) {
            return Some(id);
        }
        let slug = slugify(raw_name);
        if let Some(id) = self.mun_by_slug.get(&(uf_upper.to_owned(), slug)) {
            return Some(id);
        }
        let comp = compact_alnum(raw_name);
        self.mun_by_compact.get(&(uf_upper.to_owned(), comp))
    }

    #[allow(clippy::too_many_arguments)]
    fn ensure_authority_unit_db(
        tx: &impl SqlExec,
        cache: &mut HashMap<String, String>,
        terr_id: &str,
        fallback_id: String,
        fallback_name: &str,
        branch: &str,
        unit_kind: &str,
        scope_level: &str,
        now: &str,
    ) -> StoreResult<String> {
        if let Some(existing) = cache.get(terr_id) {
            return Ok(existing.clone());
        }
        tx.execute(
            "INSERT INTO authority_units (
                id, parent_unit_id, name, branch, unit_kind, scope_level,
                can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at
             ) VALUES (?1, NULL, ?2, ?3, ?4, ?5, 1, 15, '{}', 1, ?6)
             ON CONFLICT DO NOTHING",
            &[
                SqlParam::from(&fallback_id),
                SqlParam::from(fallback_name),
                SqlParam::from(branch),
                SqlParam::from(unit_kind),
                SqlParam::from(scope_level),
                SqlParam::from(now),
            ],
        )?;
        tx.execute(
            "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
             VALUES (?1, ?2, 'primary')
             ON CONFLICT DO NOTHING",
            &[SqlParam::from(&fallback_id), SqlParam::from(terr_id)],
        )?;
        cache.insert(terr_id.to_owned(), fallback_id.clone());
        Ok(fallback_id)
    }

    pub(super) fn ensure_exec_head_db(
        &mut self,
        tx: &impl SqlExec,
        terr_id: &str,
        fallback_id: String,
        fallback_name: &str,
        scope_level: &str,
        now: &str,
    ) -> StoreResult<String> {
        Self::ensure_authority_unit_db(
            tx,
            &mut self.exec_head_by_terr,
            terr_id,
            fallback_id,
            fallback_name,
            "executive",
            "executive_head",
            scope_level,
            now,
        )
    }

    pub(super) fn ensure_leg_house_db(
        &mut self,
        tx: &impl SqlExec,
        terr_id: &str,
        fallback_id: String,
        fallback_name: &str,
        scope_level: &str,
        now: &str,
    ) -> StoreResult<String> {
        Self::ensure_authority_unit_db(
            tx,
            &mut self.leg_house_by_terr,
            terr_id,
            fallback_id,
            fallback_name,
            "legislative",
            "legislative_house",
            scope_level,
            now,
        )
    }
}
