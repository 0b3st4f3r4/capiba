//! GeoPackage schema inspection, UF-level GPKG caching/reading, and atomic GeoJSON writes.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;

use crate::common::hash::sha256_file;
use crate::common::http::stream_download_to_cache;

#[cfg(feature = "sqlite")]
use super::geometry::{
    SIMPLIFY_EPSILON_DEG, SIMPLIFY_SETORES_EPSILON_DEG, decode_gpkg_geometry, simplify_and_centroid,
};

pub const IBGE_UF_GPKG_BASE_URL: &str = "https://geoftp.ibge.gov.br/organizacao_do_territorio/malhas_territoriais/malhas_de_setores_censitarios__divisoes_intramunicipais/censo_2022";

#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GpkgLayerKind {
    Bairros,
    Subdistritos,
    Distritos,
    Setores,
}

#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
impl GpkgLayerKind {
    pub(super) fn folder(self) -> &'static str {
        match self {
            Self::Bairros => "bairros",
            Self::Subdistritos => "subdistritos",
            Self::Distritos => "distritos",
            Self::Setores => "setores",
        }
    }

    fn code_candidates(self) -> &'static [&'static str] {
        match self {
            Self::Bairros => &["CD_BAIRRO", "CD_GEOCODB", "CO_BAIRRO"],
            Self::Subdistritos => &["CD_SUBDIST", "CD_DIST", "CD_GEOCODS"],
            Self::Distritos => &["CD_DIST", "CD_SUBDIST", "CD_BAIRRO", "CD_GEOCODD"],
            Self::Setores => &["CD_SETOR", "CD_GEOCODI"],
        }
    }

    fn name_candidates(self) -> &'static [&'static str] {
        match self {
            Self::Bairros => &["NM_BAIRRO", "NOME_BAIRRO", "NO_BAIRRO"],
            Self::Subdistritos => &["NM_SUBDIST", "NM_DIST", "NM_BAIRRO"],
            Self::Distritos => &["NM_DIST", "NM_DISTRIT", "NM_SUBDIST", "NM_BAIRRO"],
            Self::Setores => &["NM_FCU", "NM_AGLOM", "NM_NU", "SITUACAO", "CD_SETOR"],
        }
    }
}

#[cfg(feature = "sqlite")]
pub(super) struct GpkgSourceMeta {
    pub(super) table_name: String,
    pub(super) geom_col: String,
    pub(super) cd_mun_col: String,
    pub(super) cd_bairro_col: String,
    pub(super) nm_bairro_col: String,
    pub(super) cd_dist_col: Option<String>,
    pub(super) nm_dist_col: Option<String>,
}

#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
pub(super) struct ParsedDivisionRow {
    pub(super) mun_tid: String,
    pub(super) div_code: String,
    pub(super) div_name: String,
    pub(super) dist_code: Option<String>,
    pub(super) dist_name: Option<String>,
    pub(super) is_rural: bool,
    pub(super) lat: f64,
    pub(super) lon: f64,
    pub(super) geometry_json: Value,
}

#[cfg(feature = "sqlite")]
fn is_safe_sql_ident(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(feature = "sqlite")]
pub(super) fn inspect_gpkg_schema(
    gpkg: &Connection,
    kind: GpkgLayerKind,
) -> StoreResult<GpkgSourceMeta> {
    let table_name: String = gpkg
        .query_row(
            "SELECT table_name FROM gpkg_contents WHERE data_type = 'features' LIMIT 1",
            [],
            |r| r.get(0),
        )
        .map_err(|e| {
            StoreError::BadRequest(format!("Tabela vetorial não encontrada no GeoPackage: {e}"))
        })?;
    if !is_safe_sql_ident(&table_name) {
        return Err(StoreError::BadRequest(format!(
            "Nome de tabela GeoPackage inválido: {table_name}"
        )));
    }

    let geom_col: String = gpkg
        .query_row(
            "SELECT column_name FROM gpkg_geometry_columns WHERE table_name = ?1 LIMIT 1",
            [&table_name],
            |r| r.get(0),
        )
        .unwrap_or_else(|_| String::from("geom"));
    if !is_safe_sql_ident(&geom_col) {
        return Err(StoreError::BadRequest(format!(
            "Nome de coluna geométrica GeoPackage inválido: {geom_col}"
        )));
    }

    let mut cols_by_upper: HashMap<String, String> = HashMap::new();
    let pragma_sql = format!("PRAGMA table_info(\"{table_name}\")");
    let mut stmt = gpkg.prepare(&pragma_sql)?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
    for col in rows {
        let name = col?;
        if is_safe_sql_ident(&name) {
            cols_by_upper.insert(name.to_ascii_uppercase(), name);
        }
    }

    let pick = |candidates: &[&str]| -> Option<String> {
        candidates
            .iter()
            .find_map(|c| cols_by_upper.get(*c).cloned())
    };

    let cd_mun_col = pick(&["CD_MUN", "CD_GEOCODM", "CO_MUN"])
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna CD_MUN ausente no GeoPackage.")))?;
    let cd_bairro_col = pick(kind.code_candidates())
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna de código da divisão ausente no GeoPackage.")))?;
    let nm_bairro_col = pick(kind.name_candidates())
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna de nome da divisão ausente no GeoPackage.")))?;
    let cd_dist_col = pick(&["CD_DIST", "CD_GEOCODD", "CO_DIST"]);
    let nm_dist_col = pick(&["NM_DIST", "NM_DISTRIT", "NM_SUBDIST"]);

    Ok(GpkgSourceMeta {
        table_name,
        geom_col,
        cd_mun_col,
        cd_bairro_col,
        nm_bairro_col,
        cd_dist_col,
        nm_dist_col,
    })
}

#[cfg(feature = "sqlite")]
pub(super) fn optional_cast_expr(col: Option<&str>) -> String {
    col.map(|c| format!("CAST(\"{c}\" AS TEXT)"))
        .unwrap_or_else(|| String::from("NULL"))
}

pub(super) async fn discover_and_cache_uf_gpkg(
    client: &reqwest::Client,
    cache_dir: &Path,
    uf: &str,
    kind: GpkgLayerKind,
    online: bool,
) -> Option<(std::path::PathBuf, String, String)> {
    let uf_upper = uf.to_ascii_uppercase();
    let kind_str = kind.folder();
    let expected_name = format!("{uf_upper}_{kind_str}_CD2022.gpkg");
    let local_path = cache_dir.join(&expected_name);
    let dir_url = format!("{IBGE_UF_GPKG_BASE_URL}/{kind_str}/gpkg/UF/{uf_upper}/");
    let default_url = format!("{dir_url}{expected_name}");

    if local_path.exists()
        && std::fs::metadata(&local_path).map(|m| m.len()).unwrap_or(0) > 10_000
        && let Ok(h) = sha256_file(&local_path)
    {
        return Some((local_path, default_url, h));
    }

    // Reuse any cached file starting with `{UF}_{kind_str}_`
    if let Ok(entries) = std::fs::read_dir(cache_dir) {
        let prefix = format!("{uf_upper}_{kind_str}_");
        for ent in entries.flatten() {
            let p = ent.path();
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(".gpkg"))
                && std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0) > 10_000
                && let Ok(h) = sha256_file(&p)
            {
                return Some((p, default_url, h));
            }
        }
    }

    if !online {
        return None;
    }

    let mut urls_to_try = vec![default_url.clone()];
    if let Ok(resp) = client.get(&dir_url).send().await
        && resp.status().is_success()
        && let Ok(html) = resp.text().await
    {
        for chunk in html.split("href=\"").skip(1) {
            if let Some(href) = chunk.split('"').next()
                && href.ends_with(".gpkg")
                && !href.contains('/')
            {
                let discovered = format!("{dir_url}{href}");
                if !urls_to_try.contains(&discovered) {
                    urls_to_try.push(discovered);
                }
            }
        }
    }

    for url in urls_to_try {
        if let Ok((_, hash)) = stream_download_to_cache(client, &[url.as_str()], &local_path).await
        {
            return Some((local_path, url, hash));
        }
    }
    None
}

#[cfg(not(feature = "sqlite"))]
pub(super) fn read_divisions_from_uf_gpkg(
    _gpkg_path: &Path,
    _kind: GpkgLayerKind,
    _target_muns_by_ibge: &HashMap<String, String>,
) -> StoreResult<BTreeMap<String, Vec<ParsedDivisionRow>>> {
    Err(StoreError::BadRequest(String::from(
        "Leitura de GeoPackage IBGE (.gpkg) requer compilação com `--features sqlite`.",
    )))
}

#[cfg(feature = "sqlite")]
pub(super) fn read_divisions_from_uf_gpkg(
    gpkg_path: &Path,
    kind: GpkgLayerKind,
    target_muns_by_ibge: &HashMap<String, String>,
) -> StoreResult<BTreeMap<String, Vec<ParsedDivisionRow>>> {
    if target_muns_by_ibge.is_empty() {
        return Ok(BTreeMap::new());
    }
    let gpkg = Connection::open_with_flags(gpkg_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let meta = inspect_gpkg_schema(&gpkg, kind)?;
    let cd_dist_expr = optional_cast_expr(meta.cd_dist_col.as_deref());
    let dist_expr = optional_cast_expr(meta.nm_dist_col.as_deref());
    let mut ibges: Vec<String> = target_muns_by_ibge.keys().cloned().collect();
    ibges.sort();
    let ibges_json = serde_json::to_string(&ibges)?;
    let sql = format!(
        "SELECT CAST(\"{}\" AS TEXT), CAST(\"{}\" AS TEXT), CAST(\"{}\" AS TEXT), {cd_dist_expr}, {dist_expr}, \"{}\"
         FROM \"{}\"
         WHERE CAST(\"{}\" AS TEXT) IN (SELECT value FROM json_each(?1))",
        meta.cd_mun_col,
        meta.cd_bairro_col,
        meta.nm_bairro_col,
        meta.geom_col,
        meta.table_name,
        meta.cd_mun_col
    );

    let mut by_mun: BTreeMap<String, Vec<ParsedDivisionRow>> = BTreeMap::new();
    let mut gstmt = gpkg.prepare(&sql)?;
    let mut grows = gstmt.query([&ibges_json])?;
    while let Some(row) = grows.next()? {
        let cd_mun_raw: Option<String> = row.get(0)?;
        let div_code_raw: Option<String> = row.get(1)?;
        let div_name_raw: Option<String> = row.get(2)?;
        let dist_code: Option<String> = row.get(3)?;
        let dist_name: Option<String> = row.get(4)?;
        let blob: Option<Vec<u8>> = row.get(5)?;

        let (Some(cd_mun_s), Some(div_code_s), Some(div_name_s), Some(wkb_blob)) =
            (cd_mun_raw, div_code_raw, div_name_raw, blob)
        else {
            continue;
        };
        let cd_mun = cd_mun_s.trim();
        let div_code = div_code_s.trim();
        let div_name = div_name_s.trim();
        if cd_mun.len() != 7 || div_code.is_empty() || div_name.is_empty() {
            continue;
        }
        let Some(mun_tid) = target_muns_by_ibge.get(cd_mun) else {
            continue;
        };
        let Ok(decoded) = decode_gpkg_geometry(&wkb_blob) else {
            continue;
        };
        let Some((geometry_json, lat, lon)) = simplify_and_centroid(&decoded, SIMPLIFY_EPSILON_DEG)
        else {
            continue;
        };
        by_mun
            .entry(mun_tid.clone())
            .or_default()
            .push(ParsedDivisionRow {
                mun_tid: mun_tid.clone(),
                div_code: div_code.to_owned(),
                div_name: div_name.to_owned(),
                dist_code: dist_code.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
                dist_name: dist_name.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
                is_rural: false,
                lat,
                lon,
                geometry_json,
            });
    }
    Ok(by_mun)
}

/// Returns whether a census tract (`SITUACAO` / `CD_SIT`) represents a rural sector.
#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
pub(crate) fn is_rural_sector(situacao: Option<&str>, cd_sit: Option<&str>) -> bool {
    if let Some(sit) = situacao.map(str::trim)
        && sit.to_ascii_lowercase().contains("rural")
    {
        return true;
    }
    if let Some(code) = cd_sit.map(str::trim)
        && matches!(code, "5" | "6" | "7" | "8")
    {
        return true;
    }
    false
}

#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
pub(super) fn format_setor_name(
    cd_setor: &str,
    nm_fcu: Option<&str>,
    nm_aglom: Option<&str>,
    nm_nu: Option<&str>,
    situacao: Option<&str>,
    dist_name: Option<&str>,
    is_rural: bool,
) -> String {
    let suffix = if cd_setor.len() > 4 {
        &cd_setor[cd_setor.len() - 4..]
    } else {
        cd_setor
    };
    let clean = |v: Option<&str>| -> Option<String> {
        v.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    };
    if let Some(locality) = clean(nm_fcu)
        .or_else(|| clean(nm_aglom))
        .or_else(|| clean(nm_nu))
    {
        if is_rural {
            return format!("{locality} (Zona Rural · Setor {suffix})");
        }
        return format!("{locality} · Setor {suffix}");
    }
    if is_rural {
        if let Some(dname) = clean(dist_name) {
            return format!("Zona Rural — {dname} · Setor {suffix}");
        }
        return format!("Zona Rural · Setor {suffix}");
    }
    if let Some(sit) = clean(situacao) {
        return format!("Setor {suffix} ({sit})");
    }
    format!("Setor {suffix}")
}

#[cfg(not(feature = "sqlite"))]
pub(super) fn read_setores_from_uf_gpkg(
    _gpkg_path: &Path,
    _target_muns_by_ibge: &HashMap<String, String>,
) -> StoreResult<BTreeMap<String, Vec<ParsedDivisionRow>>> {
    Err(StoreError::BadRequest(String::from(
        "Leitura de GeoPackage IBGE (.gpkg) requer compilação com `--features sqlite`.",
    )))
}

#[cfg(feature = "sqlite")]
pub(super) fn read_setores_from_uf_gpkg(
    gpkg_path: &Path,
    target_muns_by_ibge: &HashMap<String, String>,
) -> StoreResult<BTreeMap<String, Vec<ParsedDivisionRow>>> {
    if target_muns_by_ibge.is_empty() {
        return Ok(BTreeMap::new());
    }
    let gpkg = Connection::open_with_flags(gpkg_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let meta = inspect_gpkg_schema(&gpkg, GpkgLayerKind::Setores)?;

    let mut cols_by_upper: HashMap<String, String> = HashMap::new();
    let pragma_sql = format!("PRAGMA table_info(\"{}\")", meta.table_name);
    let mut cstmt = gpkg.prepare(&pragma_sql)?;
    for col in cstmt.query_map([], |r| r.get::<_, String>(1))? {
        let name = col?;
        if is_safe_sql_ident(&name) {
            cols_by_upper.insert(name.to_ascii_uppercase(), name);
        }
    }

    let opt_expr = |cand: &str| -> String {
        cols_by_upper
            .get(cand)
            .map(|c| format!("CAST(\"{c}\" AS TEXT)"))
            .unwrap_or_else(|| String::from("NULL"))
    };
    let cd_dist_expr = optional_cast_expr(meta.cd_dist_col.as_deref());
    let dist_expr = optional_cast_expr(meta.nm_dist_col.as_deref());

    let mut ibges: Vec<String> = target_muns_by_ibge.keys().cloned().collect();
    ibges.sort();
    let ibges_json = serde_json::to_string(&ibges)?;
    let sql = format!(
        "SELECT CAST(\"{mun}\" AS TEXT), CAST(\"{code}\" AS TEXT), {fcu}, {aglom}, {nu}, {sit}, {cd_sit}, {cd_dist_expr}, {dist_expr}, \"{geom}\"
         FROM \"{tbl}\"
         WHERE CAST(\"{mun}\" AS TEXT) IN (SELECT value FROM json_each(?1))",
        mun = meta.cd_mun_col,
        code = meta.cd_bairro_col,
        fcu = opt_expr("NM_FCU"),
        aglom = opt_expr("NM_AGLOM"),
        nu = opt_expr("NM_NU"),
        sit = opt_expr("SITUACAO"),
        cd_sit = opt_expr("CD_SIT"),
        geom = meta.geom_col,
        tbl = meta.table_name,
    );

    let mut by_mun: BTreeMap<String, Vec<ParsedDivisionRow>> = BTreeMap::new();
    let mut gstmt = gpkg.prepare(&sql)?;
    let mut grows = gstmt.query([&ibges_json])?;
    while let Some(row) = grows.next()? {
        let cd_mun_raw: Option<String> = row.get(0)?;
        let cd_setor_raw: Option<String> = row.get(1)?;
        let nm_fcu: Option<String> = row.get(2)?;
        let nm_aglom: Option<String> = row.get(3)?;
        let nm_nu: Option<String> = row.get(4)?;
        let situacao: Option<String> = row.get(5)?;
        let cd_sit: Option<String> = row.get(6)?;
        let dist_code: Option<String> = row.get(7)?;
        let dist_name: Option<String> = row.get(8)?;
        let blob: Option<Vec<u8>> = row.get(9)?;

        let (Some(cd_mun_s), Some(cd_setor_s), Some(wkb_blob)) =
            (cd_mun_raw, cd_setor_raw, blob)
        else {
            continue;
        };
        let cd_mun = cd_mun_s.trim();
        let cd_setor = cd_setor_s.trim();
        if cd_mun.len() != 7 || cd_setor.is_empty() {
            continue;
        }
        let Some(mun_tid) = target_muns_by_ibge.get(cd_mun) else {
            continue;
        };
        let Ok(decoded) = decode_gpkg_geometry(&wkb_blob) else {
            continue;
        };
        let Some((geometry_json, lat, lon)) =
            simplify_and_centroid(&decoded, SIMPLIFY_SETORES_EPSILON_DEG)
        else {
            continue;
        };
        let rural = is_rural_sector(situacao.as_deref(), cd_sit.as_deref());
        let div_name = format_setor_name(
            cd_setor,
            nm_fcu.as_deref(),
            nm_aglom.as_deref(),
            nm_nu.as_deref(),
            situacao.as_deref(),
            dist_name.as_deref(),
            rural,
        );
        by_mun
            .entry(mun_tid.clone())
            .or_default()
            .push(ParsedDivisionRow {
                mun_tid: mun_tid.clone(),
                div_code: cd_setor.to_owned(),
                div_name,
                dist_code: dist_code.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
                dist_name: dist_name.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
                is_rural: rural,
                lat,
                lon,
                geometry_json,
            });
    }
    Ok(by_mun)
}

pub(super) fn write_geojson_atomic(dest: &Path, fc: &Value) -> Result<(), String> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Erro ao criar {}: {e}", parent.display()))?;
    }
    let tmp = dest.with_extension("geojson.part");
    let mut bytes = serde_json::to_vec(fc).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    std::fs::write(&tmp, &bytes).map_err(|e| format!("Erro ao gravar {}: {e}", tmp.display()))?;
    if std::fs::rename(&tmp, dest).is_err() {
        let _ = std::fs::remove_file(&tmp);
        std::fs::write(dest, &bytes)
            .map_err(|e| format!("Erro ao gravar {}: {e}", dest.display()))?;
    }
    Ok(())
}
