//! PT-ASCII territorial normalization, slug generation, target municipality resolution,
//! and official IBGE neighborhood matching (with recursive RPA -> neighborhood subtrees).

use std::collections::{HashMap, HashSet};

use capiba_core::cpf::normalize_pt_ascii;
#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_store::error::StoreResult;
use capiba_store::sql_db::{SqlExec, SqlParam};
#[cfg(feature = "sqlite")]
use capiba_store::sql_db::SqliteConnRef;

pub fn slugify(text: &str) -> String {
    let norm = normalize_pt_ascii(text);
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in norm.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_owned()
}

pub fn title_case_pt(s: &str) -> String {
    let lower_words = ["da", "de", "do", "das", "dos", "e", "em", "no", "na"];
    s.split_whitespace()
        .enumerate()
        .map(|(i, w)| {
            let lw = w.to_lowercase();
            if i > 0 && lower_words.contains(&lw.as_str()) {
                lw
            } else {
                let mut ch = lw.chars();
                match ch.next() {
                    Some(c) => format!("{}{}", c.to_uppercase(), ch.as_str()),
                    None => String::new(),
                }
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Debug, Clone)]
pub struct TargetMunicipality {
    pub id: String,
    pub ibge7: String,
    pub ibge6: String,
    pub uf: String,
    pub name: String,
    pub is_active: bool,
}

#[derive(Debug, Default)]
pub struct TargetMunicipalities {
    pub list: Vec<TargetMunicipality>,
    pub by_ibge7: HashMap<String, usize>,
    pub by_ibge6: HashMap<String, usize>,
    pub by_uf_norm_name: HashMap<(String, String), usize>,
}

impl TargetMunicipalities {
    pub fn get_by_ibge(&self, raw: &str) -> Option<&TargetMunicipality> {
        let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 7
            && let Some(&idx) = self.by_ibge7.get(&digits[..7])
        {
            return self.list.get(idx);
        }
        if digits.len() >= 6
            && let Some(&idx) = self.by_ibge6.get(&digits[..6])
        {
            return self.list.get(idx);
        }
        None
    }

    pub fn get_by_uf_name(&self, uf: &str, name: &str) -> Option<&TargetMunicipality> {
        let key = (uf.trim().to_uppercase(), normalize_pt_ascii(name));
        self.by_uf_norm_name.get(&key).and_then(|&i| self.list.get(i))
    }

    pub fn distinct_ufs(&self) -> Vec<String> {
        let mut set: HashSet<&str> = HashSet::new();
        for m in &self.list {
            if m.uf.len() == 2 {
                set.insert(m.uf.as_str());
            }
        }
        let mut out: Vec<String> = set.into_iter().map(str::to_owned).collect();
        out.sort();
        out
    }
}

pub fn resolve_target_municipalities_db(
    db: &impl SqlExec,
    uf_filter: Option<&str>,
) -> StoreResult<TargetMunicipalities> {
    let active_ids: HashSet<String> = db
        .query_rows(
            "SELECT DISTINCT m.id
             FROM territories m
             WHERE m.level = 'municipality'
               AND (
                   EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = m.id)
                   OR EXISTS (SELECT 1 FROM territory_data_provenance p WHERE p.territory_id = m.id)
               )",
            &[],
        )?
        .into_iter()
        .filter_map(|r| r.get_string(0).ok())
        .collect();

    let mut targets = TargetMunicipalities::default();
    let uf_norm = uf_filter
        .map(|u| u.trim().to_uppercase())
        .filter(|u| u.len() == 2);

    let rows = db.query_rows(
        "SELECT id, parent_id, name, ibge_code
         FROM territories
         WHERE level = 'municipality'
         ORDER BY id ASC",
        &[],
    )?;

    for r in rows {
        let id = r.get_string(0)?;
        let parent_id = r.get_opt_string(1)?.unwrap_or_default();
        let name = r.get_string(2)?;
        let ibge_code = r.get_opt_string(3)?.unwrap_or_default();
        let uf = parent_id
            .strip_prefix("br-")
            .unwrap_or("")
            .to_uppercase();
        let is_active = active_ids.contains(&id);
        if let Some(ref want_uf) = uf_norm {
            if &uf != want_uf {
                continue;
            }
        } else if !active_ids.is_empty() && !is_active {
            continue;
        }
        let ibge7 = ibge_code.trim().to_owned();
        let ibge6 = if ibge7.len() >= 6 {
            ibge7[..6].to_owned()
        } else {
            String::new()
        };
        let idx = targets.list.len();
        if ibge7.len() == 7 {
            targets.by_ibge7.insert(ibge7.clone(), idx);
        }
        if ibge6.len() == 6 {
            targets.by_ibge6.insert(ibge6.clone(), idx);
        }
        if uf.len() == 2 {
            targets
                .by_uf_norm_name
                .insert((uf.clone(), normalize_pt_ascii(&name)), idx);
        }
        targets.list.push(TargetMunicipality {
            id,
            ibge7,
            ibge6,
            uf,
            name,
            is_active,
        });
    }
    Ok(targets)
}

#[cfg(feature = "sqlite")]
pub fn resolve_target_municipalities(
    conn: &Connection,
    uf_filter: Option<&str>,
) -> StoreResult<TargetMunicipalities> {
    resolve_target_municipalities_db(&SqliteConnRef(conn), uf_filter)
}

pub fn find_managing_authority_for_domain_db(
    db: &impl SqlExec,
    mun_tid: &str,
    domain: &str,
) -> Option<String> {
    let like_pat = format!("%{domain}%");
    db.query_opt(
        "SELECT u.id
         FROM authority_units u
         JOIN authority_territories at ON at.authority_unit_id = u.id
         WHERE at.territory_id = ?1
           AND u.active = 1
           AND u.unit_kind = 'secretariat_or_ministry'
           AND (
               u.policy_domain_code = ?2
               OR u.policy_domain_code LIKE ?3
           )
         LIMIT 1",
        &[
            SqlParam::from(mun_tid),
            SqlParam::from(domain),
            SqlParam::from(like_pat),
        ],
    )
    .ok()
    .flatten()
    .and_then(|r| r.get_string(0).ok())
}

#[cfg(feature = "sqlite")]
pub fn find_managing_authority_for_domain(
    conn: &Connection,
    mun_tid: &str,
    domain: &str,
) -> Option<String> {
    find_managing_authority_for_domain_db(&SqliteConnRef(conn), mun_tid, domain)
}

pub fn find_cmdca_for_municipality_db(db: &impl SqlExec, mun_tid: &str) -> Option<String> {
    db.query_opt(
        "SELECT u.id
         FROM authority_units u
         JOIN authority_territories at ON at.authority_unit_id = u.id
         WHERE at.territory_id = ?1
           AND u.active = 1
           AND u.unit_kind = 'rights_or_policy_council'
         ORDER BY CASE WHEN lower(u.name) LIKE '%crian%' OR lower(u.id) LIKE '%cmdca%' THEN 0 ELSE 1 END
         LIMIT 1",
        &[SqlParam::from(mun_tid)],
    )
    .ok()
    .flatten()
    .and_then(|r| r.get_string(0).ok())
}

#[cfg(feature = "sqlite")]
pub fn find_cmdca_for_municipality(conn: &Connection, mun_tid: &str) -> Option<String> {
    find_cmdca_for_municipality_db(&SqliteConnRef(conn), mun_tid)
}

pub fn normalize_bairro_key(raw: &str) -> String {
    let base = normalize_pt_ascii(raw).replace('-', " ");
    let collapsed = base.split_whitespace().collect::<Vec<_>>().join(" ");
    for prefix in [
        "bairro ",
        "b ",
        "distrito ",
        "loteamento ",
        "conjunto ",
        "conj ",
    ] {
        if let Some(stripped) = collapsed.strip_prefix(prefix)
            && !stripped.trim().is_empty()
        {
            return stripped.trim().to_owned();
        }
    }
    collapsed
}

fn match_bairro_against_map(
    municipality_id: &str,
    bairros: &HashMap<String, String>,
    raw_bairro: Option<&str>,
) -> String {
    let Some(raw) = raw_bairro.map(str::trim).filter(|s| !s.is_empty()) else {
        return municipality_id.to_owned();
    };
    if bairros.is_empty() {
        return municipality_id.to_owned();
    }

    // 1. Match exato após normalização PT-ASCII (permite casar "Zona Rural" se cadastrado no município)
    let key = normalize_bairro_key(raw);
    if let Some(tid) = bairros.get(&key) {
        return tid.clone();
    }
    if key.is_empty()
        || matches!(
            key.as_str(),
            "zona rural" | "rural" | "sede" | "nao informado"
        )
    {
        return municipality_id.to_owned();
    }

    // 2. Match inequívoco em bairros compostos separados por `-`, `/` ou `,`
    //    (ex.: "JIQUIA - VILA TAMANDARE" -> "jiquia" se apenas 1 segmento casar de forma única).
    let mut matched_ids: HashSet<&str> = HashSet::new();
    for part in raw.split(['-', '/', ',', '(', ')']) {
        let pk = normalize_bairro_key(part);
        if pk.len() >= 3
            && let Some(tid) = bairros.get(&pk)
        {
            matched_ids.insert(tid.as_str());
        }
    }
    if matched_ids.len() == 1
        && let Some(&only_tid) = matched_ids.iter().next()
    {
        return only_tid.to_owned();
    }

    municipality_id.to_owned()
}

pub fn match_official_bairro_db(
    db: &impl SqlExec,
    municipality_id: &str,
    raw_bairro: Option<&str>,
) -> String {
    let Some(raw) = raw_bairro.map(str::trim).filter(|s| !s.is_empty()) else {
        return municipality_id.to_owned();
    };
    let Ok(rows) = db.query_rows(
        "WITH RECURSIVE sub(id) AS (
             SELECT id FROM territories WHERE id = ?1
             UNION ALL
             SELECT t.id FROM territories t JOIN sub s ON t.parent_id = s.id
         )
         SELECT t.id, t.name
         FROM territories t
         JOIN sub s ON s.id = t.id
         WHERE t.level = 'neighborhood'",
        &[SqlParam::from(municipality_id)],
    ) else {
        return municipality_id.to_owned();
    };
    let mut map: HashMap<String, String> = HashMap::new();
    for r in rows {
        if let (Ok(tid), Ok(name)) = (r.get_string(0), r.get_string(1)) {
            let k = normalize_bairro_key(&name);
            if !k.is_empty() {
                map.entry(k).or_insert(tid);
            }
        }
    }
    match_bairro_against_map(municipality_id, &map, Some(raw))
}

/// Normaliza acentos/caixa via `capiba_core::cpf::normalize_pt_ascii`, casa `raw_bairro` contra
/// os bairros oficiais (`level = 'neighborhood'`) presentes em toda a subárvore de
/// `municipality_id` (incluindo estruturas de 2 níveis como Município -> RPA -> Bairro) e
/// retorna o `territory_id` exato do bairro ou `municipality_id` como fallback seguro.
#[cfg(feature = "sqlite")]
pub fn match_official_bairro(
    conn: &Connection,
    municipality_id: &str,
    raw_bairro: Option<&str>,
) -> String {
    match_official_bairro_db(&SqliteConnRef(conn), municipality_id, raw_bairro)
}

/// Índice em memória de bairros oficiais por município para match O(1) em lotes grandes.
pub struct BairroIndex {
    by_mun: HashMap<String, HashMap<String, String>>,
}

impl BairroIndex {
    pub fn load_for_municipalities_db(db: &impl SqlExec, mun_ids: &[&str]) -> StoreResult<Self> {
        let mut by_mun: HashMap<String, HashMap<String, String>> = HashMap::new();
        for &mun_id in mun_ids {
            let mut map = HashMap::new();
            let rows = db.query_rows(
                "WITH RECURSIVE sub(id) AS (
                     SELECT id FROM territories WHERE id = ?1
                     UNION ALL
                     SELECT t.id FROM territories t JOIN sub s ON t.parent_id = s.id
                 )
                 SELECT t.id, t.name
                 FROM territories t
                 JOIN sub s ON s.id = t.id
                 WHERE t.level = 'neighborhood'",
                &[SqlParam::from(mun_id)],
            )?;
            for r in rows {
                let tid = r.get_string(0)?;
                let name = r.get_string(1)?;
                let k = normalize_bairro_key(&name);
                if !k.is_empty() {
                    map.entry(k).or_insert(tid);
                }
            }
            if !map.is_empty() {
                by_mun.insert(mun_id.to_owned(), map);
            }
        }
        Ok(Self { by_mun })
    }

    #[cfg(feature = "sqlite")]
    pub fn load_for_municipalities(conn: &Connection, mun_ids: &[&str]) -> StoreResult<Self> {
        Self::load_for_municipalities_db(&SqliteConnRef(conn), mun_ids)
    }

    pub fn resolve(&self, municipality_id: &str, raw_bairro: Option<&str>) -> String {
        match self.by_mun.get(municipality_id) {
            Some(map) => match_bairro_against_map(municipality_id, map, raw_bairro),
            None => municipality_id.to_owned(),
        }
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use capiba_store::db::open_connection;

    use super::*;
    use crate::connectors::test_helpers::setup_axis_b_test_db;

    #[test]
    fn match_official_bairro_handles_recursive_rpa_and_ibge_trees() {
        let (base, db) = setup_axis_b_test_db("bairro");
        let conn = open_connection(&db).expect("open");

        // 2 níveis (Recife -> RPA 1 -> bairro)
        assert_eq!(
            match_official_bairro(&conn, "br-pe-recife", Some("  SÃO JOSÉ  ")),
            "br-pe-recife-sao-jose"
        );
        assert_eq!(
            match_official_bairro(&conn, "br-pe-recife", Some("Bairro Boa Vista")),
            "br-pe-recife-boa-vista"
        );
        assert_eq!(
            match_official_bairro(&conn, "br-pe-recife", Some("JIQUIA - VILA TAMANDARE")),
            "br-pe-recife-jiquia"
        );

        // 1 nível (Campinas -> bairro IBGE Censo 2022)
        assert_eq!(
            match_official_bairro(&conn, "br-sp-campinas", Some("CAMBUI")),
            "br-sp-campinas-ibgeb-3509502001"
        );
        assert_eq!(
            match_official_bairro(&conn, "br-sp-campinas", Some("Barao Geraldo")),
            "br-sp-campinas-ibgeb-3509502002"
        );

        // Fallbacks seguros
        assert_eq!(
            match_official_bairro(&conn, "br-sp-campinas", Some("Bairro Inexistente XYZ")),
            "br-sp-campinas"
        );
        assert_eq!(
            match_official_bairro(&conn, "br-sp-campinas", None),
            "br-sp-campinas"
        );
        assert_eq!(
            match_official_bairro(&conn, "br-sp-campinas", Some("ZONA RURAL")),
            "br-sp-campinas"
        );

        // Quando município possui território rural explícito cadastrado, casa diretamente
        let rural_map = HashMap::from([(
            String::from("zona rural"),
            String::from("br-pe-jatauba-zona-rural"),
        )]);
        assert_eq!(
            match_bairro_against_map("br-pe-jatauba", &rural_map, Some("Zona Rural")),
            "br-pe-jatauba-zona-rural"
        );
        assert_eq!(
            match_bairro_against_map("br-pe-jatauba", &rural_map, Some("Sede")),
            "br-pe-jatauba"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
