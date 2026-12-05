//! Conector oficial do Eixo E para malhas vetoriais intraurbanas do IBGE Censo 2022:
//! `BR_bairros_CD2022.gpkg` (53 MB em formato GeoPackage / SQLite).
//!
//! Lê as geometrias WKB (`Polygon` / `MultiPolygon`) em Rust puro (`#![forbid(unsafe_code)]`),
//! simplifica vértices via Douglas-Peucker para GeoJSON leve por município e atualiza os
//! centroides reais e a proveniência (`ibge_malhas_bairros_setores`) sem qualquer dado sintético.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::upsert_data_provenance_db;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::hash::sha256_file;

pub const IBGE_BAIRROS_GPKG_URL: &str = "https://geoftp.ibge.gov.br/organizacao_do_territorio/malhas_territoriais/malhas_de_setores_censitarios__divisoes_intramunicipais/censo_2022/bairros/gpkg/BR/BR_bairros_CD2022.gpkg";
pub const IBGE_UF_GPKG_BASE_URL: &str = "https://geoftp.ibge.gov.br/organizacao_do_territorio/malhas_territoriais/malhas_de_setores_censitarios__divisoes_intramunicipais/censo_2022";
const IBGE_BAIRROS_GPKG_FILENAME: &str = "BR_bairros_CD2022.gpkg";
const SIMPLIFY_EPSILON_DEG: f64 = 0.00035;
const SIMPLIFY_SETORES_EPSILON_DEG: f64 = 0.00045;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GpkgLayerKind {
    Bairros,
    Subdistritos,
    Distritos,
    Setores,
}

impl GpkgLayerKind {
    fn folder(self) -> &'static str {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IbgeBairrosGeoJsonReport {
    pub source_url: String,
    pub cache_path: String,
    pub payload_sha256: Option<String>,
    pub neighborhoods_parsed: usize,
    pub neighborhoods_upserted: usize,
    pub neighborhoods_centroids_updated: usize,
    pub geojson_files_written: usize,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DecodedGeometry {
    Polygon(Vec<Vec<[f64; 2]>>),
    MultiPolygon(Vec<Vec<Vec<[f64; 2]>>>),
}

fn is_safe_sql_ident(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn read_u32(bytes: &[u8], offset: usize, le: bool) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| String::from("WKB truncado ao ler u32"))?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| String::from("u32 inválido"))?;
    Ok(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

fn read_f64(bytes: &[u8], offset: usize, le: bool) -> Result<f64, String> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| String::from("WKB truncado ao ler f64"))?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| String::from("f64 inválido"))?;
    Ok(if le {
        f64::from_le_bytes(arr)
    } else {
        f64::from_be_bytes(arr)
    })
}

fn parse_wkb_rings(
    wkb: &[u8],
    cursor: &mut usize,
    le: bool,
    dims: usize,
) -> Result<Vec<Vec<[f64; 2]>>, String> {
    let num_rings = read_u32(wkb, *cursor, le)? as usize;
    *cursor += 4;
    if num_rings > 10_000 {
        return Err(format!("Número anômalo de anéis WKB: {num_rings}"));
    }
    let stride = dims * 8;
    let mut rings = Vec::with_capacity(num_rings);
    for _ in 0..num_rings {
        let num_pts = read_u32(wkb, *cursor, le)? as usize;
        *cursor += 4;
        if num_pts > 2_000_000 {
            return Err(format!("Número anômalo de vértices WKB: {num_pts}"));
        }
        let mut pts = Vec::with_capacity(num_pts);
        for _ in 0..num_pts {
            let x = read_f64(wkb, *cursor, le)?;
            let y = read_f64(wkb, *cursor + 8, le)?;
            *cursor += stride;
            pts.push([x, y]);
        }
        rings.push(pts);
    }
    Ok(rings)
}

fn parse_wkb_geometry(wkb: &[u8], cursor: &mut usize) -> Result<DecodedGeometry, String> {
    let order = *wkb
        .get(*cursor)
        .ok_or_else(|| String::from("WKB vazio"))?;
    let le = match order {
        1 => true,
        0 => false,
        other => return Err(format!("Byte order WKB desconhecido: {other}")),
    };
    *cursor += 1;

    let raw_type = read_u32(wkb, *cursor, le)?;
    *cursor += 4;

    let ewkb_z = (raw_type & 0x8000_0000) != 0;
    let ewkb_m = (raw_type & 0x4000_0000) != 0;
    let ewkb_srid = (raw_type & 0x2000_0000) != 0;
    if ewkb_srid {
        *cursor += 4;
    }

    let clean_type = raw_type & 0x1FFF_FFFF;
    let iso_band = clean_type / 1000;
    let base_type = clean_type % 1000;

    let has_z = ewkb_z || iso_band == 1 || iso_band == 3;
    let has_m = ewkb_m || iso_band == 2 || iso_band == 3;
    let dims = 2 + usize::from(has_z) + usize::from(has_m);

    match base_type {
        3 => Ok(DecodedGeometry::Polygon(parse_wkb_rings(
            wkb, cursor, le, dims,
        )?)),
        6 => {
            let num_polys = read_u32(wkb, *cursor, le)? as usize;
            *cursor += 4;
            if num_polys > 10_000 {
                return Err(format!("Número anômalo de polígonos WKB: {num_polys}"));
            }
            let mut polys = Vec::with_capacity(num_polys);
            for _ in 0..num_polys {
                match parse_wkb_geometry(wkb, cursor)? {
                    DecodedGeometry::Polygon(rings) => polys.push(rings),
                    DecodedGeometry::MultiPolygon(mut inner) => polys.append(&mut inner),
                }
            }
            Ok(DecodedGeometry::MultiPolygon(polys))
        }
        other => Err(format!("Tipo geométrico WKB não suportado: {other}")),
    }
}

/// Decodifica um BLOB padrão OGC GeoPackage (`GP` + header + WKB) em `Polygon` ou `MultiPolygon`.
pub fn decode_gpkg_geometry(blob: &[u8]) -> Result<DecodedGeometry, String> {
    if blob.len() < 8 {
        return Err(String::from("BLOB GeoPackage muito curto"));
    }
    if blob[0] != b'G' || blob[1] != b'P' {
        let mut cursor = 0;
        return parse_wkb_geometry(blob, &mut cursor);
    }
    let flags = blob[3];
    if (flags & 0x10) != 0 {
        return Err(String::from("Geometria vazia no GeoPackage"));
    }
    let env_indicator = (flags >> 1) & 0x07;
    let env_bytes = match env_indicator {
        0 => 0,
        1 => 32,
        2 | 3 => 48,
        4 => 64,
        other => return Err(format!("Indicador de envelope GPKG inválido: {other}")),
    };
    let wkb_start = 8 + env_bytes;
    if blob.len() <= wkb_start {
        return Err(String::from("GeoPackage sem payload WKB após cabeçalho"));
    }
    let mut cursor = wkb_start;
    parse_wkb_geometry(blob, &mut cursor)
}

fn perpendicular_distance_sq(p: [f64; 2], a: [f64; 2], b: [f64; 2]) -> f64 {
    let dx = b[0] - a[0];
    let dy = b[1] - a[1];
    let len_sq = dx * dx + dy * dy;
    if len_sq <= f64::EPSILON {
        let px = p[0] - a[0];
        let py = p[1] - a[1];
        return px * px + py * py;
    }
    let t = (((p[0] - a[0]) * dx + (p[1] - a[1]) * dy) / len_sq).clamp(0.0, 1.0);
    let proj_x = a[0] + t * dx;
    let proj_y = a[1] + t * dy;
    let ex = p[0] - proj_x;
    let ey = p[1] - proj_y;
    ex * ex + ey * ey
}

fn dp_recurse(pts: &[[f64; 2]], eps_sq: f64, keep: &mut [bool], start: usize, end: usize) {
    if end <= start + 1 {
        return;
    }
    let mut max_dist_sq = -1.0_f64;
    let mut max_idx = start;
    for (idx, &pt) in pts.iter().enumerate().take(end).skip(start + 1) {
        let d_sq = perpendicular_distance_sq(pt, pts[start], pts[end]);
        if d_sq > max_dist_sq {
            max_dist_sq = d_sq;
            max_idx = idx;
        }
    }
    if max_dist_sq > eps_sq && max_idx > start && max_idx < end {
        keep[max_idx] = true;
        dp_recurse(pts, eps_sq, keep, start, max_idx);
        dp_recurse(pts, eps_sq, keep, max_idx, end);
    }
}

fn round5(v: f64) -> f64 {
    (v * 100_000.0).round() / 100_000.0
}

pub fn simplify_ring(ring: &[[f64; 2]], epsilon: f64) -> Vec<[f64; 2]> {
    if ring.len() <= 5 {
        let mut out: Vec<[f64; 2]> = ring.iter().map(|&[x, y]| [round5(x), round5(y)]).collect();
        if out.len() >= 3 && out.first() != out.last() {
            out.push(out[0]);
        }
        return out;
    }

    let open = if ring.first() == ring.last() {
        &ring[..ring.len() - 1]
    } else {
        ring
    };
    if open.len() <= 4 {
        let mut out: Vec<[f64; 2]> = open.iter().map(|&[x, y]| [round5(x), round5(y)]).collect();
        if let Some(&first) = out.first() {
            out.push(first);
        }
        return out;
    }

    // Divide no ponto mais distante do primeiro vértice para evitar simplificação degenerada em anéis fechados
    let mut split_idx = open.len() / 2;
    let mut max_d2 = -1.0_f64;
    for (i, &p) in open.iter().enumerate().skip(1) {
        let dx = p[0] - open[0][0];
        let dy = p[1] - open[0][1];
        let d2 = dx * dx + dy * dy;
        if d2 > max_d2 {
            max_d2 = d2;
            split_idx = i;
        }
    }

    let eps_sq = epsilon * epsilon;
    let mut keep_a = vec![false; split_idx + 1];
    keep_a[0] = true;
    keep_a[split_idx] = true;
    dp_recurse(&open[..=split_idx], eps_sq, &mut keep_a, 0, split_idx);

    let seg_b_len = open.len() - split_idx + 1;
    let mut seg_b = Vec::with_capacity(seg_b_len);
    seg_b.extend_from_slice(&open[split_idx..]);
    seg_b.push(open[0]);
    let mut keep_b = vec![false; seg_b.len()];
    keep_b[0] = true;
    keep_b[seg_b.len() - 1] = true;
    dp_recurse(&seg_b, eps_sq, &mut keep_b, 0, seg_b.len() - 1);

    let mut simplified = Vec::new();
    for (idx, &k) in keep_a.iter().enumerate() {
        if k {
            simplified.push([round5(open[idx][0]), round5(open[idx][1])]);
        }
    }
    for (idx, &k) in keep_b.iter().enumerate().skip(1).take(seg_b.len().saturating_sub(2)) {
        if k {
            simplified.push([round5(seg_b[idx][0]), round5(seg_b[idx][1])]);
        }
    }

    let mut dedup: Vec<[f64; 2]> = Vec::with_capacity(simplified.len() + 1);
    for pt in simplified {
        if dedup.last() != Some(&pt) {
            dedup.push(pt);
        }
    }

    // Fallback seguro se a simplificação colapsar um polígono muito pequeno
    if dedup.len() < 3 {
        dedup.clear();
        for &pt in open.iter().take(64) {
            let r = [round5(pt[0]), round5(pt[1])];
            if dedup.last() != Some(&r) {
                dedup.push(r);
            }
        }
    }
    if let Some(&first) = dedup.first()
        && dedup.last() != Some(&first)
    {
        dedup.push(first);
    }
    dedup
}

fn ring_area_and_centroid(ring: &[[f64; 2]]) -> (f64, [f64; 2]) {
    if ring.len() < 3 {
        return (0.0, [0.0, 0.0]);
    }
    let mut area_acc = 0.0_f64;
    let mut cx_acc = 0.0_f64;
    let mut cy_acc = 0.0_f64;
    for w in ring.windows(2) {
        let [x0, y0] = w[0];
        let [x1, y1] = w[1];
        let cross = x0 * y1 - x1 * y0;
        area_acc += cross;
        cx_acc += (x0 + x1) * cross;
        cy_acc += (y0 + y1) * cross;
    }
    let area = area_acc * 0.5;
    if area.abs() > 1e-12 {
        (area.abs(), [cx_acc / (3.0 * area_acc), cy_acc / (3.0 * area_acc)])
    } else {
        let n = ring.len() as f64;
        let sx: f64 = ring.iter().map(|p| p[0]).sum();
        let sy: f64 = ring.iter().map(|p| p[1]).sum();
        (0.0, [sx / n, sy / n])
    }
}

fn simplify_and_centroid(geom: &DecodedGeometry, epsilon: f64) -> Option<(Value, f64, f64)> {
    match geom {
        DecodedGeometry::Polygon(rings) => {
            let mut out_rings = Vec::with_capacity(rings.len());
            for (idx, ring) in rings.iter().enumerate() {
                let simp = simplify_ring(ring, epsilon);
                if idx == 0 && simp.len() < 4 {
                    return None;
                }
                if simp.len() >= 4 {
                    out_rings.push(simp);
                }
            }
            if out_rings.is_empty() {
                return None;
            }
            let (_, [lon, lat]) = ring_area_and_centroid(&out_rings[0]);
            Some((
                json!({ "type": "Polygon", "coordinates": out_rings }),
                round5(lat),
                round5(lon),
            ))
        }
        DecodedGeometry::MultiPolygon(polys) => {
            let mut out_polys = Vec::with_capacity(polys.len());
            let mut best_area = -1.0_f64;
            let mut best_center = [0.0_f64, 0.0_f64];
            for rings in polys {
                let mut out_rings = Vec::with_capacity(rings.len());
                for (idx, ring) in rings.iter().enumerate() {
                    let simp = simplify_ring(ring, epsilon);
                    if idx == 0 && simp.len() < 4 {
                        break;
                    }
                    if simp.len() >= 4 {
                        out_rings.push(simp);
                    }
                }
                if !out_rings.is_empty() {
                    let (area, center) = ring_area_and_centroid(&out_rings[0]);
                    if area > best_area {
                        best_area = area;
                        best_center = center;
                    }
                    out_polys.push(out_rings);
                }
            }
            if out_polys.is_empty() {
                return None;
            }
            Some((
                json!({ "type": "MultiPolygon", "coordinates": out_polys }),
                round5(best_center[1]),
                round5(best_center[0]),
            ))
        }
    }
}

struct GpkgSourceMeta {
    table_name: String,
    geom_col: String,
    cd_mun_col: String,
    cd_bairro_col: String,
    nm_bairro_col: String,
    cd_dist_col: Option<String>,
    nm_dist_col: Option<String>,
}

fn inspect_gpkg_schema(gpkg: &Connection, kind: GpkgLayerKind) -> StoreResult<GpkgSourceMeta> {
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

async fn discover_and_cache_uf_gpkg(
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

    // Reutiliza qualquer arquivo cacheado que comece com `{UF}_{kind_str}_`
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

struct ParsedDivisionRow {
    mun_tid: String,
    div_code: String,
    div_name: String,
    dist_code: Option<String>,
    dist_name: Option<String>,
    is_rural: bool,
    lat: f64,
    lon: f64,
    geometry_json: Value,
}

fn read_divisions_from_uf_gpkg(
    gpkg_path: &Path,
    kind: GpkgLayerKind,
    target_muns_by_ibge: &HashMap<String, String>,
) -> StoreResult<BTreeMap<String, Vec<ParsedDivisionRow>>> {
    if target_muns_by_ibge.is_empty() {
        return Ok(BTreeMap::new());
    }
    let gpkg = Connection::open_with_flags(gpkg_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let meta = inspect_gpkg_schema(&gpkg, kind)?;
    let cd_dist_expr = meta
        .cd_dist_col
        .as_deref()
        .map(|c| format!("CAST(\"{c}\" AS TEXT)"))
        .unwrap_or_else(|| String::from("NULL"));
    let dist_expr = meta
        .nm_dist_col
        .as_deref()
        .map(|c| format!("CAST(\"{c}\" AS TEXT)"))
        .unwrap_or_else(|| String::from("NULL"));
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

fn format_setor_name(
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

fn read_setores_from_uf_gpkg(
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
    let cd_dist_expr = meta
        .cd_dist_col
        .as_deref()
        .map(|c| format!("CAST(\"{c}\" AS TEXT)"))
        .unwrap_or_else(|| String::from("NULL"));
    let dist_expr = meta
        .nm_dist_col
        .as_deref()
        .map(|c| format!("CAST(\"{c}\" AS TEXT)"))
        .unwrap_or_else(|| String::from("NULL"));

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

/// Baixa (com cache em `data/raw/ibge/BR_bairros_CD2022.gpkg`) e gera os arquivos GeoJSON
/// oficiais por município em `static_dir/municipalities/{mun_id}.geojson`, além de atualizar os
/// centroides reais dos bairros no banco Capiba (`&CivicSqlDb`) e a proveniência do Eixo E.
pub async fn sync_ibge_bairros_geojson(
    db_path: &Path,
    static_dir: &Path,
    raw_cache_dir: &Path,
    online: bool,
) -> StoreResult<IbgeBairrosGeoJsonReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_ibge_bairros_geojson_db(&db, static_dir, raw_cache_dir, online).await
}

/// Versão agnóstica de backend (`&CivicSqlDb`: SQLite ou Postgres) de `sync_ibge_bairros_geojson`.
pub async fn sync_ibge_bairros_geojson_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    raw_cache_dir: &Path,
    online: bool,
) -> StoreResult<IbgeBairrosGeoJsonReport> {
    let cache_dir = source_cache_dir(raw_cache_dir, "ibge");
    let gpkg_path = cache_dir.join(IBGE_BAIRROS_GPKG_FILENAME);

    let payload_sha256 = if gpkg_path.exists()
        && std::fs::metadata(&gpkg_path).map(|m| m.len()).unwrap_or(0) > 1_000_000
    {
        sha256_file(&gpkg_path)?
    } else if !online {
        return Ok(IbgeBairrosGeoJsonReport {
            source_url: String::from(IBGE_BAIRROS_GPKG_URL),
            cache_path: gpkg_path.display().to_string(),
            payload_sha256: None,
            neighborhoods_parsed: 0,
            neighborhoods_upserted: 0,
            neighborhoods_centroids_updated: 0,
            geojson_files_written: 0,
            detail: String::from(
                "Cache BR_bairros_CD2022.gpkg ausente em modo offline (zero dado sintético).",
            ),
        });
    } else {
        let client = build_http_client(180)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao inicializar HTTP client: {e}")))?;
        let (_, hash) = stream_download_to_cache(&client, &[IBGE_BAIRROS_GPKG_URL], &gpkg_path)
            .await
            .map_err(StoreError::BadRequest)?;
        hash
    };

    let gpkg = Connection::open_with_flags(&gpkg_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let meta = inspect_gpkg_schema(&gpkg, GpkgLayerKind::Bairros)?;

    let now = utc_now_iso();

    let mut mun_by_ibge: HashMap<String, String> = HashMap::new();
    for r in db.query_rows(
        "SELECT ibge_code, id FROM territories
         WHERE level = 'municipality' AND ibge_code IS NOT NULL",
        &[],
    )? {
        mun_by_ibge.insert(r.get_string(0)?, r.get_string(1)?);
    }

    // Indexa bairros e distritos existentes para vincular parent_id correto e não perder FKs de equipamentos.
    let mut existing_by_code: HashMap<String, String> = HashMap::new();
    let mut existing_by_mun_norm: HashMap<(String, String), String> = HashMap::new();
    let mut existing_parent_by_nb_id: HashMap<String, String> = HashMap::new();
    let mut sub_to_mun: HashMap<String, String> = HashMap::new();
    let mut district_by_mun_code: HashMap<(String, String), String> = HashMap::new();
    let mut district_by_mun_norm: HashMap<(String, String), String> = HashMap::new();
    for r in db.query_rows(
        "SELECT id, parent_id, name, ibge_code FROM territories WHERE level = 'rpa_or_district' AND parent_id IS NOT NULL",
        &[],
    )? {
        let sid = r.get_string(0)?;
        let pid = r.get_string(1)?;
        let sname = r.get_string(2)?;
        let scode = r.get_opt_string(3)?;
        sub_to_mun.insert(sid.clone(), pid.clone());
        if let Some(code) = scode.map(|c| c.trim().to_owned()).filter(|c| !c.is_empty()) {
            district_by_mun_code
                .entry((pid.clone(), code))
                .or_insert_with(|| sid.clone());
        }
        let dnorm = normalize_pt_ascii(&sname);
        if !dnorm.is_empty() {
            district_by_mun_norm.entry((pid, dnorm)).or_insert(sid);
        }
    }

    for r in db.query_rows(
        "SELECT id, parent_id, name, ibge_code FROM territories WHERE level = 'neighborhood'",
        &[],
    )? {
        let id = r.get_string(0)?;
        let parent_opt = r.get_opt_string(1)?;
        let name = r.get_string(2)?;
        let code_opt = r.get_opt_string(3)?;
        if let Some(code) = code_opt {
            existing_by_code.insert(code, id.clone());
        }
        if let Some(pid) = parent_opt {
            existing_parent_by_nb_id.insert(id.clone(), pid.clone());
            let mun_tid = sub_to_mun.get(&pid).cloned().unwrap_or(pid);
            let norm = normalize_pt_ascii(&name);
            if !norm.is_empty() {
                existing_by_mun_norm.entry((mun_tid, norm)).or_insert(id);
            }
        }
    }

    let resolve_district_tid =
        |mun_tid: &str, cd_dist: Option<&str>, nm_dist: Option<&str>| -> Option<String> {
            if let Some(code) = cd_dist.map(str::trim).filter(|s| !s.is_empty())
                && let Some(did) = district_by_mun_code.get(&(mun_tid.to_owned(), code.to_owned()))
            {
                return Some(did.clone());
            }
            if let Some(dname) = nm_dist.map(str::trim).filter(|s| !s.is_empty()) {
                let dnorm = normalize_pt_ascii(dname);
                if !dnorm.is_empty()
                    && let Some(did) = district_by_mun_norm.get(&(mun_tid.to_owned(), dnorm))
                {
                    return Some(did.clone());
                }
            }
            None
        };

    let cd_dist_expr = meta
        .cd_dist_col
        .as_deref()
        .map(|c| format!("CAST(\"{c}\" AS TEXT)"))
        .unwrap_or_else(|| String::from("NULL"));
    let dist_expr = meta
        .nm_dist_col
        .as_deref()
        .map(|c| format!("CAST(\"{c}\" AS TEXT)"))
        .unwrap_or_else(|| String::from("NULL"));
    let sql = format!(
        "SELECT CAST(\"{}\" AS TEXT), CAST(\"{}\" AS TEXT), CAST(\"{}\" AS TEXT), {cd_dist_expr}, {dist_expr}, \"{}\"
         FROM \"{}\"",
        meta.cd_mun_col, meta.cd_bairro_col, meta.nm_bairro_col, meta.geom_col, meta.table_name
    );

    let mut features_by_mun: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut parsed_count = 0usize;
    let mut upserted_count = 0usize;
    let mut centroids_updated = 0usize;
    let mut covered_muns: HashSet<String> = HashSet::new();

    let upsert_bairro_sql = "INSERT INTO territories
         (id, parent_id, level, name, ibge_code, geometry_ref, centroid_lat, centroid_lon, metadata_json, created_at)
         VALUES (?1, ?2, 'neighborhood', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET
           parent_id = EXCLUDED.parent_id,
           name = EXCLUDED.name,
           ibge_code = COALESCE(territories.ibge_code, EXCLUDED.ibge_code),
           centroid_lat = EXCLUDED.centroid_lat,
           centroid_lon = EXCLUDED.centroid_lon";
    let upd_centroid_sql =
        "UPDATE territories SET ibge_code = COALESCE(ibge_code, ?1), centroid_lat = ?2, centroid_lon = ?3 WHERE id = ?4";
    let upd_parent_sql = "UPDATE territories SET parent_id = ?1 WHERE id = ?2";

    db.in_transaction(|tx| -> StoreResult<()> {
        let mut gstmt = gpkg.prepare(&sql)?;
        let mut grows = gstmt.query([])?;
        while let Some(row) = grows.next()? {
            let cd_mun_raw: Option<String> = row.get(0)?;
            let cd_bairro_raw: Option<String> = row.get(1)?;
            let nm_bairro_raw: Option<String> = row.get(2)?;
            let cd_dist_raw: Option<String> = row.get(3)?;
            let nm_dist: Option<String> = row.get(4)?;
            let blob: Option<Vec<u8>> = row.get(5)?;

            let (Some(cd_mun_s), Some(cd_bairro_s), Some(nm_bairro_s), Some(wkb_blob)) =
                (cd_mun_raw, cd_bairro_raw, nm_bairro_raw, blob)
            else {
                continue;
            };
            let cd_mun = cd_mun_s.trim();
            let cd_bairro = cd_bairro_s.trim();
            let nm_bairro = nm_bairro_s.trim();
            if cd_mun.len() != 7 || cd_bairro.is_empty() || nm_bairro.is_empty() {
                continue;
            }
            let Some(mun_tid) = mun_by_ibge.get(cd_mun) else {
                continue;
            };

            let Ok(decoded) = decode_gpkg_geometry(&wkb_blob) else {
                continue;
            };
            let Some((geometry_json, lat, lon)) =
                simplify_and_centroid(&decoded, SIMPLIFY_EPSILON_DEG)
            else {
                continue;
            };
            parsed_count += 1;

            let cd_dist_opt = cd_dist_raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
            let nm_dist_opt = nm_dist.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
            let inferred_dist_tid =
                resolve_district_tid(mun_tid, cd_dist_opt.as_deref(), nm_dist_opt.as_deref());

            let matched_id = existing_by_code.get(cd_bairro).cloned().or_else(|| {
                let norm = normalize_pt_ascii(nm_bairro);
                existing_by_mun_norm.get(&(mun_tid.clone(), norm)).cloned()
            });
            let (tid, district_tid_opt) = if let Some(existing_id) = matched_id {
                let changed = tx.execute(
                    upd_centroid_sql,
                    &[
                        SqlParam::from(cd_bairro),
                        SqlParam::Float(lat),
                        SqlParam::Float(lon),
                        SqlParam::from(existing_id.as_str()),
                    ],
                )?;
                if changed > 0 {
                    centroids_updated += 1;
                }
                let existing_parent = existing_parent_by_nb_id.get(&existing_id).cloned();
                let resolved_dist = if let Some(ref ep) = existing_parent
                    && sub_to_mun.contains_key(ep)
                {
                    Some(ep.clone())
                } else {
                    if let Some(ref dtid) = inferred_dist_tid
                        && existing_parent.as_deref() == Some(mun_tid.as_str())
                    {
                        let _ = tx.execute(
                            upd_parent_sql,
                            &[
                                SqlParam::from(dtid.as_str()),
                                SqlParam::from(existing_id.as_str()),
                            ],
                        );
                    }
                    inferred_dist_tid.clone()
                };
                existing_by_code
                    .entry(cd_bairro.to_owned())
                    .or_insert_with(|| existing_id.clone());
                (existing_id, resolved_dist)
            } else {
                let new_id = format!("{mun_tid}-ibgeb-{cd_bairro}");
                let resolved_parent = inferred_dist_tid.as_deref().unwrap_or(mun_tid.as_str());
                let meta_json = json!({
                    "cd_bairro": cd_bairro,
                    "cd_dist": cd_dist_opt,
                    "distrito": nm_dist_opt,
                    "zone_kind": "urban",
                    "source": "IBGE Censo 2022 — Malha Oficial de Bairros (GPKG)"
                })
                .to_string();
                let geom_ref = format!("ibge:censo2022:malha_bairro:{cd_bairro}");
                tx.execute(
                    upsert_bairro_sql,
                    &[
                        SqlParam::from(new_id.as_str()),
                        SqlParam::from(resolved_parent),
                        SqlParam::from(nm_bairro),
                        SqlParam::from(cd_bairro),
                        SqlParam::from(geom_ref.as_str()),
                        SqlParam::Float(lat),
                        SqlParam::Float(lon),
                        SqlParam::from(meta_json.as_str()),
                        SqlParam::from(now.as_str()),
                    ],
                )?;
                upserted_count += 1;
                existing_by_code.insert(cd_bairro.to_owned(), new_id.clone());
                (new_id, inferred_dist_tid)
            };

            let resolved_parent_id = district_tid_opt
                .as_deref()
                .unwrap_or(mun_tid.as_str())
                .to_owned();
            features_by_mun
                .entry(mun_tid.clone())
                .or_default()
                .push(json!({
                    "type": "Feature",
                    "id": tid,
                    "properties": {
                        "id": tid,
                        "territory_id": tid,
                        "parent_id": resolved_parent_id,
                        "district_id": district_tid_opt,
                        "district_name": nm_dist_opt,
                        "name": nm_bairro,
                        "short_name": nm_bairro,
                        "ibge_code": cd_bairro,
                        "level": "neighborhood",
                        "zone_kind": "urban",
                        "layer_kind": "neighborhood",
                        "centroid_lat": lat,
                        "centroid_lon": lon,
                    },
                    "geometry": geometry_json,
                }));
        }

        // Só considera o município coberto por bairros quando existem >= 2 polígonos de bairros;
        // municípios com apenas 1 registro (ex.: Passo Fundo/RS) seguem para subdistritos/distritos/setores.
        for (mun_tid, feats) in &features_by_mun {
            if feats.len() >= 2 {
                covered_muns.insert(mun_tid.clone());
            }
        }

        for mun_tid in &covered_muns {
            let nb_cnt: i64 = tx
                .query_opt(
                    "SELECT COUNT(*) FROM territories
                     WHERE (parent_id = ?1 OR parent_id IN (SELECT id FROM territories WHERE parent_id = ?1))
                       AND level = 'neighborhood'",
                    &[SqlParam::from(mun_tid.as_str())],
                )?
                .map(|r| r.get_i64(0))
                .transpose()?
                .unwrap_or(0);
            upsert_data_provenance_db(
                tx,
                mun_tid,
                "E",
                "ibge_malhas_bairros_setores",
                "IBGE Censo 2022 — Malha Vetorial Oficial de Bairros (GPKG + Censo)",
                "ingested",
                Some(2022),
                nb_cnt,
                Some(IBGE_BAIRROS_GPKG_URL),
                Some(&payload_sha256),
                &format!("{nb_cnt} bairros oficiais com polígonos vetoriais e centroides IBGE Censo 2022."),
                &now,
            )?;
        }
        Ok(())
    })?;

    let mun_geo_dir = static_dir.join("municipalities");
    std::fs::create_dir_all(&mun_geo_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar {}: {e}", mun_geo_dir.display())))?;
    let mut files_written = 0usize;
    for (mun_tid, features) in &features_by_mun {
        if features.len() < 2 {
            continue;
        }
        let out_path = mun_geo_dir.join(format!("{mun_tid}.geojson"));
        let fc = json!({
            "type": "FeatureCollection",
            "name": mun_tid,
            "source": "IBGE Censo 2022 — BR_bairros_CD2022.gpkg",
            "features": features,
        });
        let mut f = File::create(&out_path)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao criar {}: {e}", out_path.display())))?;
        serde_json::to_writer(&mut f, &fc).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao gravar {}: {e}", out_path.display()))
        })?;
        f.write_all(b"\n")
            .map_err(|e| StoreError::BadRequest(format!("Erro ao escrever {}: {e}", out_path.display())))?;
        files_written += 1;
    }

    // Fallback oficial IBGE Censo 2022 (subdistritos -> distritos -> setores) para cidades ativas
    // + registro de distritos e setores rurais para cidades interioranas cobertas apenas na sede urbana
    let mut missing_by_uf: BTreeMap<String, HashMap<String, String>> = BTreeMap::new();
    let mut covered_rural_by_uf: BTreeMap<String, HashMap<String, String>> = BTreeMap::new();
    for r in db.query_rows(
        "SELECT DISTINCT m.id, m.ibge_code, m.parent_id
         FROM territories m
         WHERE m.level = 'municipality'
           AND m.ibge_code IS NOT NULL
           AND m.id IN (SELECT DISTINCT territory_id FROM authority_territories)",
        &[],
    )? {
        let mun_id = r.get_string(0)?;
        let ibge = r.get_string(1)?;
        let parent_id = r.get_opt_string(2)?;
            let Some(uf) = parent_id
                .as_deref()
                .and_then(|p| p.strip_prefix("br-"))
                .filter(|s| s.len() == 2)
                .map(str::to_ascii_uppercase)
            else {
                continue;
            };
            if covered_muns.contains(&mun_id) {
                covered_rural_by_uf.entry(uf).or_default().insert(ibge, mun_id);
            } else {
                missing_by_uf.entry(uf).or_default().insert(ibge, mun_id);
            }
    }

    let mut all_ufs: BTreeSet<String> = missing_by_uf.keys().cloned().collect();
    all_ufs.extend(covered_rural_by_uf.keys().cloned());

    if !all_ufs.is_empty() {
        let client = build_http_client(180)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao inicializar HTTP client: {e}")))?;

        for uf in &all_ufs {
            let muns_map = missing_by_uf.get(uf);
            let covered_map = covered_rural_by_uf.get(uf);

            // Para municípios sem camada de bairros em BR_bairros_CD2022.gpkg, compara subdistritos vs distritos
            let mut best_for_mun: HashMap<String, (GpkgLayerKind, String, String, Vec<ParsedDivisionRow>)> =
                HashMap::new();
            // Para municípios com bairros urbanos + múltiplos distritos (ex.: interior), extrai polígonos distritais
            let mut district_polys_covered: HashMap<String, Vec<ParsedDivisionRow>> = HashMap::new();

            if let Some(muns) = muns_map {
                for kind in [GpkgLayerKind::Subdistritos, GpkgLayerKind::Distritos] {
                    let Some((uf_gpkg, src_url, uf_sha)) =
                        discover_and_cache_uf_gpkg(&client, &cache_dir, uf, kind, online).await
                    else {
                        continue;
                    };
                    if let Ok(by_mun) = read_divisions_from_uf_gpkg(&uf_gpkg, kind, muns) {
                        for (mun_tid, rows) in by_mun {
                            if rows.len() <= 1 {
                                continue;
                            }
                            let replace = match best_for_mun.get(&mun_tid) {
                                None => true,
                                Some((prev_kind, _, _, prev_rows)) => {
                                    rows.len() > prev_rows.len()
                                        || (rows.len() == prev_rows.len()
                                            && *prev_kind == GpkgLayerKind::Distritos
                                            && kind == GpkgLayerKind::Subdistritos)
                                }
                            };
                            if replace {
                                best_for_mun.insert(
                                    mun_tid,
                                    (kind, src_url.clone(), uf_sha.clone(), rows),
                                );
                            }
                        }
                    }
                    if kind == GpkgLayerKind::Distritos
                        && let Some(cov) = covered_map
                        && let Ok(by_cov) = read_divisions_from_uf_gpkg(&uf_gpkg, kind, cov)
                    {
                        for (mun_tid, rows) in by_cov {
                            if rows.len() >= 2 {
                                district_polys_covered.insert(mun_tid, rows);
                            }
                        }
                    }
                }
            } else if let Some(cov) = covered_map
                && let Some((uf_gpkg, _, _)) =
                    discover_and_cache_uf_gpkg(&client, &cache_dir, uf, GpkgLayerKind::Distritos, online).await
                && let Ok(by_cov) = read_divisions_from_uf_gpkg(&uf_gpkg, GpkgLayerKind::Distritos, cov)
            {
                for (mun_tid, rows) in by_cov {
                    if rows.len() >= 2 {
                        district_polys_covered.insert(mun_tid, rows);
                    }
                }
            }

            if !best_for_mun.is_empty() {
                let mut existing_children: HashMap<String, HashMap<String, String>> = HashMap::new();
                let uf_parent = format!("br-{}", uf.to_ascii_lowercase());
                for r in db.query_rows(
                    "SELECT id, parent_id, ibge_code FROM territories
                     WHERE parent_id IN (SELECT id FROM territories WHERE parent_id = ?1)
                       AND ibge_code IS NOT NULL",
                    &[SqlParam::from(uf_parent.as_str())],
                )? {
                    let cid = r.get_string(0)?;
                    let pid = r.get_string(1)?;
                    let code = r.get_string(2)?;
                    existing_children.entry(pid).or_default().insert(code, cid);
                }

                let upsert_div_sql = "INSERT INTO territories
                     (id, parent_id, level, name, ibge_code, geometry_ref, centroid_lat, centroid_lon, metadata_json, created_at)
                     VALUES (?1, ?2, 'rpa_or_district', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(id) DO UPDATE SET
                       name = EXCLUDED.name,
                       ibge_code = COALESCE(territories.ibge_code, EXCLUDED.ibge_code),
                       centroid_lat = EXCLUDED.centroid_lat,
                       centroid_lon = EXCLUDED.centroid_lon";
                let upd_div_centroid_sql =
                    "UPDATE territories SET centroid_lat = ?1, centroid_lon = ?2 WHERE id = ?3";

                db.in_transaction(|tx2| -> StoreResult<()> {
                    for (mun_tid, (kind, src_url, uf_sha, rows)) in &best_for_mun {
                        let code_map = existing_children.get(mun_tid);
                        let mut mun_features = Vec::with_capacity(rows.len());
                        for r in rows {
                            parsed_count += 1;
                            let tid = if let Some(eid) = code_map.and_then(|m| m.get(&r.div_code)) {
                                let chg = tx2.execute(
                                    upd_div_centroid_sql,
                                    &[
                                        SqlParam::Float(r.lat),
                                        SqlParam::Float(r.lon),
                                        SqlParam::from(eid.as_str()),
                                    ],
                                )?;
                                if chg > 0 {
                                    centroids_updated += 1;
                                }
                                eid.clone()
                            } else {
                                let new_id = format!("{}-ibged-{}", r.mun_tid, r.div_code);
                                let meta_json = json!({
                                    "cd_div": r.div_code,
                                    "distrito": r.dist_name,
                                    "layer": kind.folder(),
                                    "source": "IBGE Censo 2022 — Malha Oficial Intramunicipal (GPKG)"
                                })
                                .to_string();
                                let geom_ref =
                                    format!("ibge:censo2022:{}:{}", kind.folder(), r.div_code);
                                tx2.execute(
                                    upsert_div_sql,
                                    &[
                                        SqlParam::from(new_id.as_str()),
                                        SqlParam::from(r.mun_tid.as_str()),
                                        SqlParam::from(r.div_name.as_str()),
                                        SqlParam::from(r.div_code.as_str()),
                                        SqlParam::from(geom_ref.as_str()),
                                        SqlParam::Float(r.lat),
                                        SqlParam::Float(r.lon),
                                        SqlParam::from(meta_json.as_str()),
                                        SqlParam::from(now.as_str()),
                                    ],
                                )?;
                                upserted_count += 1;
                                new_id
                            };

                            mun_features.push(json!({
                                "type": "Feature",
                                "id": tid,
                                "properties": {
                                    "id": tid,
                                    "territory_id": tid,
                                    "name": r.div_name,
                                    "short_name": r.div_name,
                                    "ibge_code": r.div_code,
                                    "level": kind.folder(),
                                    "layer_kind": "district",
                                    "centroid_lat": r.lat,
                                    "centroid_lon": r.lon,
                                },
                                "geometry": r.geometry_json,
                            }));
                        }

                        let out_path = mun_geo_dir.join(format!("{mun_tid}.geojson"));
                        let fc = json!({
                            "type": "FeatureCollection",
                            "name": mun_tid,
                            "source": format!("IBGE Censo 2022 — {} ({})", uf, kind.folder()),
                            "features": mun_features,
                        });
                        let mut f = File::create(&out_path).map_err(|e| {
                            StoreError::BadRequest(format!("Erro ao criar {}: {e}", out_path.display()))
                        })?;
                        serde_json::to_writer(&mut f, &fc).map_err(|e| {
                            StoreError::BadRequest(format!("Erro ao gravar {}: {e}", out_path.display()))
                        })?;
                        f.write_all(b"\n").map_err(|e| {
                            StoreError::BadRequest(format!(
                                "Erro ao escrever {}: {e}",
                                out_path.display()
                            ))
                        })?;
                        files_written += 1;

                        let div_cnt = rows.len() as i64;
                        upsert_data_provenance_db(
                            tx2,
                            mun_tid,
                            "E",
                            "ibge_malhas_bairros_setores",
                            "IBGE Censo 2022 — Malha Vetorial Oficial Intramunicipal (GPKG)",
                            "ingested",
                            Some(2022),
                            div_cnt,
                            Some(src_url),
                            Some(uf_sha),
                            &format!(
                                "{div_cnt} divisões oficiais ({}) com polígonos vetoriais e centroides IBGE Censo 2022.",
                                kind.folder()
                            ),
                            &now,
                        )?;
                    }
                    Ok(())
                })?;
            }

            // 3º nível oficial IBGE Censo 2022:
            // - Setores censitários completos para municípios sem bairros e distrito único (`still_missing`)
            // - Setores RURAIS + camada distrital para municípios interioranos cobertos apenas na sede urbana (`covered_map`)
            let still_missing: HashMap<String, String> = muns_map
                .map(|m| {
                    m.iter()
                        .filter(|(_, mun_tid)| !best_for_mun.contains_key(mun_tid.as_str()))
                        .map(|(ibge, mun_tid)| (ibge.clone(), mun_tid.clone()))
                        .collect()
                })
                .unwrap_or_default();

            let mut setores_targets = still_missing.clone();
            if let Some(cov) = covered_map {
                for (ibge, mun_tid) in cov {
                    setores_targets.insert(ibge.clone(), mun_tid.clone());
                }
            }

            let mut rural_features_by_covered_mun: HashMap<String, Vec<Value>> = HashMap::new();
            let mut rural_setores_count_by_mun: HashMap<String, i64> = HashMap::new();

            if !setores_targets.is_empty()
                && let Some((set_gpkg, set_url, set_sha)) =
                    discover_and_cache_uf_gpkg(&client, &cache_dir, uf, GpkgLayerKind::Setores, online).await
                && let Ok(by_mun_setores) = read_setores_from_uf_gpkg(&set_gpkg, &setores_targets)
                && !by_mun_setores.is_empty()
            {
                let upsert_setor_sql = "INSERT INTO territories
                     (id, parent_id, level, name, ibge_code, geometry_ref, centroid_lat, centroid_lon, metadata_json, created_at)
                     VALUES (?1, ?2, 'census_tract', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(id) DO UPDATE SET
                       parent_id = EXCLUDED.parent_id,
                       name = EXCLUDED.name,
                       ibge_code = COALESCE(territories.ibge_code, EXCLUDED.ibge_code),
                       centroid_lat = EXCLUDED.centroid_lat,
                       centroid_lon = EXCLUDED.centroid_lon,
                       metadata_json = EXCLUDED.metadata_json";

                db.in_transaction(|tx3| -> StoreResult<()> {
                    for (mun_tid, rows) in &by_mun_setores {
                        let is_covered_city = covered_muns.contains(mun_tid.as_str());
                        if !is_covered_city && rows.len() < 2 {
                            continue;
                        }
                        let mut mun_features = Vec::new();
                        let mut rural_cnt = 0_i64;
                        for r in rows {
                            if is_covered_city && !r.is_rural {
                                // Municípios cobertos por BR_bairros já têm bairros urbanos;
                                // adicionamos os setores RURAIS para cobrir sítios, povoados e distritos rurais!
                                continue;
                            }
                            parsed_count += 1;
                            let district_tid_opt = resolve_district_tid(
                                mun_tid,
                                r.dist_code.as_deref(),
                                r.dist_name.as_deref(),
                            );
                            let parent_tid = district_tid_opt
                                .as_deref()
                                .unwrap_or(r.mun_tid.as_str())
                                .to_owned();
                            let zone_kind = if r.is_rural { "rural" } else { "urban" };
                            let tid = format!("{}-setor-{}", r.mun_tid, r.div_code);
                            let meta_json = json!({
                                "cd_setor": r.div_code,
                                "cd_dist": r.dist_code,
                                "distrito": r.dist_name,
                                "zone_kind": zone_kind,
                                "layer": "setores",
                                "source": "IBGE Censo 2022 — Malha de Setores Censitários (GPKG)"
                            })
                            .to_string();
                            let geom_ref = format!("ibge:censo2022:setores:{}", r.div_code);
                            tx3.execute(
                                upsert_setor_sql,
                                &[
                                    SqlParam::from(tid.as_str()),
                                    SqlParam::from(parent_tid.as_str()),
                                    SqlParam::from(r.div_name.as_str()),
                                    SqlParam::from(r.div_code.as_str()),
                                    SqlParam::from(geom_ref.as_str()),
                                    SqlParam::Float(r.lat),
                                    SqlParam::Float(r.lon),
                                    SqlParam::from(meta_json.as_str()),
                                    SqlParam::from(now.as_str()),
                                ],
                            )?;
                            upserted_count += 1;
                            if r.is_rural {
                                rural_cnt += 1;
                            }

                            mun_features.push(json!({
                                "type": "Feature",
                                "id": tid,
                                "properties": {
                                    "id": tid,
                                    "territory_id": tid,
                                    "parent_id": parent_tid,
                                    "district_id": district_tid_opt,
                                    "district_name": r.dist_name,
                                    "name": r.div_name,
                                    "short_name": r.div_name,
                                    "ibge_code": r.div_code,
                                    "level": "census_tract",
                                    "zone_kind": zone_kind,
                                    "layer_kind": if r.is_rural { "rural" } else { "census_tract" },
                                    "centroid_lat": r.lat,
                                    "centroid_lon": r.lon,
                                },
                                "geometry": r.geometry_json,
                            }));
                        }

                        if is_covered_city {
                            if !mun_features.is_empty() {
                                rural_features_by_covered_mun.insert(mun_tid.clone(), mun_features);
                                rural_setores_count_by_mun.insert(mun_tid.clone(), rural_cnt);
                            }
                            continue;
                        }

                        if mun_features.is_empty() {
                            continue;
                        }

                        let out_path = mun_geo_dir.join(format!("{mun_tid}.geojson"));
                        let fc = json!({
                            "type": "FeatureCollection",
                            "name": mun_tid,
                            "source": format!("IBGE Censo 2022 — {} (setores censitários)", uf),
                            "features": mun_features,
                        });
                        let mut f = File::create(&out_path).map_err(|e| {
                            StoreError::BadRequest(format!("Erro ao criar {}: {e}", out_path.display()))
                        })?;
                        serde_json::to_writer(&mut f, &fc).map_err(|e| {
                            StoreError::BadRequest(format!("Erro ao gravar {}: {e}", out_path.display()))
                        })?;
                        f.write_all(b"\n").map_err(|e| {
                            StoreError::BadRequest(format!(
                                "Erro ao escrever {}: {e}",
                                out_path.display()
                            ))
                        })?;
                        files_written += 1;

                        let setor_cnt = rows.len() as i64;
                        upsert_data_provenance_db(
                            tx3,
                            mun_tid,
                            "E",
                            "ibge_malhas_bairros_setores",
                            "IBGE Censo 2022 — Malha Vetorial Oficial de Setores Censitários (GPKG)",
                            "ingested",
                            Some(2022),
                            setor_cnt,
                            Some(&set_url),
                            Some(&set_sha),
                            &format!(
                                "{setor_cnt} setores censitários oficiais com polígonos vetoriais e centroides IBGE Censo 2022."
                            ),
                            &now,
                        )?;
                    }
                    Ok(())
                })?;
            }

            // Consolida GeoJSON multi-camada (Distritos + Bairros Urbanos + Setores Rurais) para cidades cobertas
            let mut covered_to_rewrite: HashSet<String> =
                district_polys_covered.keys().cloned().collect();
            covered_to_rewrite.extend(rural_features_by_covered_mun.keys().cloned());

            if !covered_to_rewrite.is_empty() {
                let upd_dist_centroid_sql =
                    "UPDATE territories SET centroid_lat = ?1, centroid_lon = ?2 WHERE id = ?3";

                db.in_transaction(|tx4| -> StoreResult<()> {
                    for mun_tid in covered_to_rewrite {
                        let bairro_feats = features_by_mun.get(&mun_tid).cloned().unwrap_or_default();
                        let rural_feats = rural_features_by_covered_mun
                            .remove(&mun_tid)
                            .unwrap_or_default();
                        let dist_rows = district_polys_covered.remove(&mun_tid).unwrap_or_default();

                        let mut district_feats = Vec::with_capacity(dist_rows.len());
                        for dr in dist_rows {
                            parsed_count += 1;
                            let did = resolve_district_tid(
                                &mun_tid,
                                Some(dr.div_code.as_str()),
                                Some(dr.div_name.as_str()),
                            )
                            .unwrap_or_else(|| format!("{}-dist-{}", mun_tid, dr.div_code));
                            let changed = tx4.execute(
                                upd_dist_centroid_sql,
                                &[
                                    SqlParam::Float(dr.lat),
                                    SqlParam::Float(dr.lon),
                                    SqlParam::from(did.as_str()),
                                ],
                            )?;
                            if changed > 0 {
                                centroids_updated += 1;
                            }
                            district_feats.push(json!({
                                "type": "Feature",
                                "id": did,
                                "properties": {
                                    "id": did,
                                    "territory_id": did,
                                    "parent_id": mun_tid,
                                    "name": dr.div_name,
                                    "short_name": dr.div_name,
                                    "ibge_code": dr.div_code,
                                    "level": "rpa_or_district",
                                    "layer_kind": "district",
                                    "centroid_lat": dr.lat,
                                    "centroid_lon": dr.lon,
                                },
                                "geometry": dr.geometry_json,
                            }));
                        }

                        let mut covered_district_ids: HashSet<String> = HashSet::new();
                        for f in bairro_feats.iter().chain(rural_feats.iter()) {
                            if let Some(did) = f
                                .pointer("/properties/district_id")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                            {
                                covered_district_ids.insert(did.to_owned());
                            }
                        }

                        let mut combined_features = Vec::new();
                        combined_features.extend(bairro_feats.iter().cloned());
                        combined_features.extend(rural_feats.iter().cloned());
                        for df in &district_feats {
                            let did = df
                                .pointer("/properties/territory_id")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            if !did.is_empty() && !covered_district_ids.contains(did) {
                                combined_features.push(df.clone());
                            }
                        }

                        let out_path = mun_geo_dir.join(format!("{mun_tid}.geojson"));
                        let fc = json!({
                            "type": "FeatureCollection",
                            "name": mun_tid,
                            "source": format!("IBGE Censo 2022 — Bairros, Distritos e Zona Rural ({uf})"),
                            "layers": {
                                "districts": district_feats,
                                "neighborhoods": bairro_feats,
                                "rural": rural_feats,
                            },
                            "features": combined_features,
                        });
                        let mut f = File::create(&out_path).map_err(|e| {
                            StoreError::BadRequest(format!("Erro ao criar {}: {e}", out_path.display()))
                        })?;
                        serde_json::to_writer(&mut f, &fc).map_err(|e| {
                            StoreError::BadRequest(format!("Erro ao gravar {}: {e}", out_path.display()))
                        })?;
                        f.write_all(b"\n").map_err(|e| {
                            StoreError::BadRequest(format!(
                                "Erro ao escrever {}: {e}",
                                out_path.display()
                            ))
                        })?;

                        if let Some(&rcnt) = rural_setores_count_by_mun.get(&mun_tid)
                            && rcnt > 0
                        {
                            let nb_total = bairro_feats.len() as i64 + rcnt;
                            upsert_data_provenance_db(
                                tx4,
                                &mun_tid,
                                "E",
                                "ibge_malhas_bairros_setores",
                                "IBGE Censo 2022 — Bairros Urbanos + Setores Rurais + Distritos",
                                "ingested",
                                Some(2022),
                                nb_total,
                                Some(IBGE_BAIRROS_GPKG_URL),
                                Some(&payload_sha256),
                                &format!(
                                    "{} bairros urbanos + {rcnt} setores rurais oficiais com polígonos IBGE Censo 2022.",
                                    bairro_feats.len()
                                ),
                                &now,
                            )?;
                        }
                    }
                    Ok(())
                })?;
            }
        }
    }

    Ok(IbgeBairrosGeoJsonReport {
        source_url: String::from(IBGE_BAIRROS_GPKG_URL),
        cache_path: gpkg_path.display().to_string(),
        payload_sha256: Some(payload_sha256),
        neighborhoods_parsed: parsed_count,
        neighborhoods_upserted: upserted_count,
        neighborhoods_centroids_updated: centroids_updated,
        geojson_files_written: files_written,
        detail: format!(
            "{parsed_count} divisões decodificadas do IBGE Censo 2022; {files_written} municípios com malha GeoJSON intraurbana gerada."
        ),
    })
}

fn write_geojson_atomic(dest: &Path, fc: &Value) -> Result<(), String> {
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

/// Enriquece sob demanda o GeoJSON de um município específico com suas camadas oficiais de
/// **Distritos** (`rpa_or_district`) e **Zona Rural / Setores Censitários** (`census_tract`),
/// garantindo cobertura completa para cidades interioranas (como Jataúba/PE) mesmo quando
/// `BR_bairros_CD2022.gpkg` cobre apenas os bairros urbanos da sede.
pub async fn ensure_municipality_multilayer_geojson(
    db_path: &Path,
    static_dir: &Path,
    raw_cache_dir: &Path,
    mun_tid: &str,
    online: bool,
) -> StoreResult<Option<Value>> {
    let db_dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("data"));
    let geojson_cache_dir = db_dir.join("geojson-cache");
    let db = CivicSqlDb::open_sqlite(db_path)?;
    ensure_municipality_multilayer_geojson_in(
        &db,
        &geojson_cache_dir,
        static_dir,
        raw_cache_dir,
        mun_tid,
        online,
    )
    .await
}

/// Versão agnóstica de backend (`&CivicSqlDb`: SQLite ou Postgres) de `ensure_municipality_multilayer_geojson`.
pub async fn ensure_municipality_multilayer_geojson_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    raw_cache_dir: &Path,
    mun_tid: &str,
    online: bool,
) -> StoreResult<Option<Value>> {
    let geojson_cache_dir = raw_cache_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(raw_cache_dir)
        .join("geojson-cache");
    ensure_municipality_multilayer_geojson_in(
        db,
        &geojson_cache_dir,
        static_dir,
        raw_cache_dir,
        mun_tid,
        online,
    )
    .await
}

async fn ensure_municipality_multilayer_geojson_in(
    db: &CivicSqlDb,
    geojson_cache_dir: &Path,
    static_dir: &Path,
    raw_cache_dir: &Path,
    mun_tid: &str,
    online: bool,
) -> StoreResult<Option<Value>> {
    let safe_id = mun_tid.replace(['/', '\\', '.'], "");
    if safe_id.is_empty() {
        return Ok(None);
    }

    let cache_geo_path = geojson_cache_dir.join(format!("{safe_id}.geojson"));
    let static_geo_path = static_dir
        .join("municipalities")
        .join(format!("{safe_id}.geojson"));

    for candidate in [&cache_geo_path, &static_geo_path] {
        if let Ok(raw) = std::fs::read_to_string(candidate)
            && let Ok(v) = serde_json::from_str::<Value>(&raw)
            && (v.get("layers").is_some()
                || v.get("multilayer_checked").and_then(Value::as_bool) == Some(true))
        {
            return Ok(Some(v));
        }
    }

    let existing_fc: Option<Value> = std::fs::read_to_string(&static_geo_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());

    struct MunRow {
        level: String,
        name: String,
        ibge_code: Option<String>,
        parent_id: Option<String>,
        meta_json: String,
    }
    let mun_row: Option<MunRow> = db
        .query_opt(
            "SELECT level, name, ibge_code, parent_id, metadata_json FROM territories WHERE id = ?1",
            &[SqlParam::from(mun_tid)],
        )?
        .map(|r| -> StoreResult<MunRow> {
            Ok(MunRow {
                level: r.get_string(0)?,
                name: r.get_string(1)?,
                ibge_code: r.get_opt_string(2)?,
                parent_id: r.get_opt_string(3)?,
                meta_json: r.get_string(4)?,
            })
        })
        .transpose()?;
    let Some(mrow) = mun_row else {
        return Ok(None);
    };
    if mrow.level != "municipality" {
        return Ok(None);
    }
    let Some(ibge_code) = mrow
        .ibge_code
        .as_deref()
        .map(str::trim)
        .filter(|s| s.len() == 7 && s.chars().all(|c| c.is_ascii_digit()))
        .map(str::to_owned)
    else {
        return Ok(None);
    };
    let uf = serde_json::from_str::<Value>(&mrow.meta_json)
        .ok()
        .and_then(|v| v.get("uf").and_then(Value::as_str).map(str::to_ascii_uppercase))
        .or_else(|| {
            mrow.parent_id
                .as_deref()
                .and_then(|p| p.strip_prefix("br-"))
                .filter(|s| s.len() == 2)
                .map(str::to_ascii_uppercase)
        });
    let Some(uf) = uf else {
        return Ok(None);
    };

    struct RpaRow {
        id: String,
        name: String,
        ibge_code: Option<String>,
    }
    let mut rpas: Vec<RpaRow> = Vec::new();
    for r in db.query_rows(
        "SELECT id, name, ibge_code FROM territories WHERE parent_id = ?1 AND level = 'rpa_or_district'",
        &[SqlParam::from(mun_tid)],
    )? {
        rpas.push(RpaRow {
            id: r.get_string(0)?,
            name: r.get_string(1)?,
            ibge_code: r.get_opt_string(2)?,
        });
    }

    let existing_features: Vec<Value> = existing_fc
        .as_ref()
        .and_then(|v| v.get("features").and_then(Value::as_array))
        .cloned()
        .unwrap_or_default();
    let existing_source = existing_fc
        .as_ref()
        .and_then(|v| v.get("source").and_then(Value::as_str))
        .unwrap_or("");
    let existing_feat_count = existing_features.len();
    let existing_ids: HashSet<String> = existing_features
        .iter()
        .filter_map(|f| {
            f.pointer("/properties/territory_id")
                .or_else(|| f.pointer("/properties/id"))
                .or_else(|| f.get("id"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    let existing_ibges: HashSet<String> = existing_features
        .iter()
        .filter_map(|f| {
            f.pointer("/properties/ibge_code")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    let unmapped_ibge_rpas = rpas
        .iter()
        .filter(|r| {
            r.ibge_code
                .as_deref()
                .is_some_and(|code| !existing_ids.contains(&r.id) && !existing_ibges.contains(code))
        })
        .count();
    let has_state_geo = static_dir
        .join("states")
        .join(format!("br-{}.geojson", uf.to_ascii_lowercase()))
        .is_file();

    let needs_enrich = unmapped_ibge_rpas > 0
        || (existing_fc.is_some()
            && existing_source.contains("BR_bairros")
            && existing_feat_count < 30)
        || (existing_fc.is_none() && has_state_geo && !rpas.is_empty());

    if !needs_enrich {
        return Ok(None);
    }

    let cache_dir = source_cache_dir(raw_cache_dir, "ibge");
    let _ = std::fs::create_dir_all(&cache_dir);
    let client = build_http_client(120)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao inicializar HTTP client: {e}")))?;

    let mut target_map = HashMap::new();
    target_map.insert(ibge_code.clone(), mun_tid.to_owned());

    let mut district_rows: Vec<ParsedDivisionRow> = Vec::new();
    if let Some((dist_gpkg, _, _)) =
        discover_and_cache_uf_gpkg(&client, &cache_dir, &uf, GpkgLayerKind::Distritos, online).await
        && let Ok(mut by_mun) =
            read_divisions_from_uf_gpkg(&dist_gpkg, GpkgLayerKind::Distritos, &target_map)
        && let Some(rows) = by_mun.remove(mun_tid)
    {
        district_rows = rows;
    }

    let mut setor_rows: Vec<ParsedDivisionRow> = Vec::new();
    if let Some((set_gpkg, _, _)) =
        discover_and_cache_uf_gpkg(&client, &cache_dir, &uf, GpkgLayerKind::Setores, online).await
        && let Ok(mut by_mun) = read_setores_from_uf_gpkg(&set_gpkg, &target_map)
        && let Some(rows) = by_mun.remove(mun_tid)
    {
        setor_rows = rows;
    }

    if district_rows.is_empty() && setor_rows.is_empty() {
        return Ok(None);
    }

    let mut district_by_code: HashMap<String, String> = HashMap::new();
    let mut district_by_norm: HashMap<String, String> = HashMap::new();
    for r in &rpas {
        if let Some(ref c) = r.ibge_code {
            district_by_code.insert(c.trim().to_owned(), r.id.clone());
        }
        let n = normalize_pt_ascii(&r.name);
        if !n.is_empty() {
            district_by_norm.insert(n, r.id.clone());
        }
    }

    let now = utc_now_iso();
    let mun_norm = normalize_pt_ascii(&mrow.name);
    let mut territories_updated = false;
    let mut district_feats: Vec<Value> = Vec::new();
    let mut rural_feats: Vec<Value> = Vec::new();

    let upsert_dist_sql = "INSERT INTO territories
         (id, parent_id, level, name, ibge_code, geometry_ref, centroid_lat, centroid_lon, metadata_json, created_at)
         VALUES (?1, ?2, 'rpa_or_district', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET
           name = EXCLUDED.name,
           ibge_code = COALESCE(territories.ibge_code, EXCLUDED.ibge_code),
           centroid_lat = EXCLUDED.centroid_lat,
           centroid_lon = EXCLUDED.centroid_lon";
    let upd_dist_centroid_sql =
        "UPDATE territories SET ibge_code = COALESCE(ibge_code, ?1), centroid_lat = ?2, centroid_lon = ?3 WHERE id = ?4";
    let upd_nb_parent_sql = "UPDATE territories SET parent_id = ?1 WHERE id = ?2";
    let upsert_setor_sql = "INSERT INTO territories
         (id, parent_id, level, name, ibge_code, geometry_ref, centroid_lat, centroid_lon, metadata_json, created_at)
         VALUES (?1, ?2, 'census_tract', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET
           parent_id = EXCLUDED.parent_id,
           name = EXCLUDED.name,
           ibge_code = COALESCE(territories.ibge_code, EXCLUDED.ibge_code),
           centroid_lat = EXCLUDED.centroid_lat,
           centroid_lon = EXCLUDED.centroid_lon,
           metadata_json = EXCLUDED.metadata_json";

    db.in_transaction(|tx| -> StoreResult<()> {
        if district_rows.len() >= 2 {
            for dr in &district_rows {
                let dnorm = normalize_pt_ascii(&dr.div_name);
                let is_seat = dnorm == mun_norm;
                let zone_kind = if is_seat { "mixed" } else { "rural" };
                let did = if let Some(existing_id) = district_by_code
                    .get(&dr.div_code)
                    .or_else(|| district_by_norm.get(&dnorm))
                {
                    let _ = tx.execute(
                        upd_dist_centroid_sql,
                        &[
                            SqlParam::from(dr.div_code.as_str()),
                            SqlParam::Float(dr.lat),
                            SqlParam::Float(dr.lon),
                            SqlParam::from(existing_id.as_str()),
                        ],
                    )?;
                    existing_id.clone()
                } else {
                    let new_id = format!("{}-dist-{}", mun_tid, crate::common::bairro_match::slugify(&dr.div_name));
                    let meta_json = json!({
                        "uf": uf,
                        "short_name": dr.div_name,
                        "ibge_division_kind": "distrito",
                        "is_seat_district": is_seat,
                        "zone_kind": zone_kind,
                        "source": "IBGE Censo 2022 — Malha Oficial de Distritos (GPKG)"
                    })
                    .to_string();
                    let geom_ref = format!("ibge:censo2022:distritos:{}", dr.div_code);
                    tx.execute(
                        upsert_dist_sql,
                        &[
                            SqlParam::from(new_id.as_str()),
                            SqlParam::from(mun_tid),
                            SqlParam::from(dr.div_name.as_str()),
                            SqlParam::from(dr.div_code.as_str()),
                            SqlParam::from(geom_ref.as_str()),
                            SqlParam::Float(dr.lat),
                            SqlParam::Float(dr.lon),
                            SqlParam::from(meta_json.as_str()),
                            SqlParam::from(now.as_str()),
                        ],
                    )?;
                    territories_updated = true;
                    new_id
                };
                district_by_code
                    .entry(dr.div_code.clone())
                    .or_insert_with(|| did.clone());
                district_by_norm.entry(dnorm).or_insert_with(|| did.clone());

                district_feats.push(json!({
                    "type": "Feature",
                    "id": did,
                    "properties": {
                        "id": did,
                        "territory_id": did,
                        "parent_id": mun_tid,
                        "name": dr.div_name,
                        "short_name": dr.div_name,
                        "ibge_code": dr.div_code,
                        "level": "rpa_or_district",
                        "zone_kind": zone_kind,
                        "layer_kind": "district",
                        "centroid_lat": dr.lat,
                        "centroid_lon": dr.lon,
                    },
                    "geometry": dr.geometry_json,
                }));
            }
        }

        // Atualiza parent_id dos bairros urbanos existentes para o distrito correspondente (quando aplicável)
        let mut nb_meta_rows: Vec<(String, String, String)> = Vec::new();
        for r in tx.query_rows(
            "SELECT id, parent_id, metadata_json FROM territories
             WHERE parent_id = ?1 AND level = 'neighborhood'",
            &[SqlParam::from(mun_tid)],
        )? {
            nb_meta_rows.push((r.get_string(0)?, r.get_string(1)?, r.get_string(2)?));
        }
        let mut nb_parent_map: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
        for (nid, _cur_parent, meta_raw) in nb_meta_rows {
            let mv = serde_json::from_str::<Value>(&meta_raw).ok();
            let dname = mv
                .as_ref()
                .and_then(|v| v.get("distrito").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let dcode = mv
                .as_ref()
                .and_then(|v| v.get("cd_dist").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let resolved = dcode
                .as_deref()
                .and_then(|c| district_by_code.get(c))
                .or_else(|| {
                    dname
                        .as_deref()
                        .and_then(|n| district_by_norm.get(&normalize_pt_ascii(n)))
                })
                .cloned();
            if let Some(ref did) = resolved {
                let _ = tx.execute(
                    upd_nb_parent_sql,
                    &[SqlParam::from(did.as_str()), SqlParam::from(nid.as_str())],
                )?;
                territories_updated = true;
            }
            nb_parent_map.insert(nid, (resolved, dname));
        }

        // Setores rurais (quando já há bairros urbanos) ou setores completos
        let has_urban_bairros = existing_feat_count >= 2;
        for r in &setor_rows {
            if has_urban_bairros && !r.is_rural {
                continue;
            }
            let prefix_dist = if r.div_code.len() >= 9 {
                Some(&r.div_code[..9])
            } else {
                None
            };
            let did_opt = r
                .dist_code
                .as_deref()
                .and_then(|c| district_by_code.get(c))
                .or_else(|| prefix_dist.and_then(|c| district_by_code.get(c)))
                .or_else(|| {
                    r.dist_name
                        .as_deref()
                        .and_then(|n| district_by_norm.get(&normalize_pt_ascii(n)))
                })
                .cloned();
            let parent_tid = did_opt.as_deref().unwrap_or(mun_tid).to_owned();
            let zone_kind = if r.is_rural { "rural" } else { "urban" };
            let tid = format!("{}-setor-{}", mun_tid, r.div_code);
            let meta_json = json!({
                "cd_setor": r.div_code,
                "cd_dist": r.dist_code.as_deref().or(prefix_dist),
                "distrito": r.dist_name,
                "zone_kind": zone_kind,
                "layer": "setores",
                "source": "IBGE Censo 2022 — Malha de Setores Censitários (GPKG)"
            })
            .to_string();
            let geom_ref = format!("ibge:censo2022:setores:{}", r.div_code);
            tx.execute(
                upsert_setor_sql,
                &[
                    SqlParam::from(tid.as_str()),
                    SqlParam::from(parent_tid.as_str()),
                    SqlParam::from(r.div_name.as_str()),
                    SqlParam::from(r.div_code.as_str()),
                    SqlParam::from(geom_ref.as_str()),
                    SqlParam::Float(r.lat),
                    SqlParam::Float(r.lon),
                    SqlParam::from(meta_json.as_str()),
                    SqlParam::from(now.as_str()),
                ],
            )?;
            territories_updated = true;

            rural_feats.push(json!({
                "type": "Feature",
                "id": tid,
                "properties": {
                    "id": tid,
                    "territory_id": tid,
                    "parent_id": parent_tid,
                    "district_id": did_opt,
                    "district_name": r.dist_name,
                    "name": r.div_name,
                    "short_name": r.div_name,
                    "ibge_code": r.div_code,
                    "level": "census_tract",
                    "zone_kind": zone_kind,
                    "layer_kind": if r.is_rural { "rural" } else { "census_tract" },
                    "centroid_lat": r.lat,
                    "centroid_lon": r.lon,
                },
                "geometry": r.geometry_json,
            }));
        }

        // Enriquece também as properties dos bairros urbanos preservados com parent_id / district_id
        let _ = nb_parent_map;
        Ok(())
    })?;

    // Recarrega mapa de distritos dos bairros após commit para enriquecer properties
    let mut nb_lookup: HashMap<String, (String, Option<String>)> = HashMap::new();
    for r in db.query_rows(
        "SELECT t.id, t.parent_id, p.name
         FROM territories t
         LEFT JOIN territories p ON p.id = t.parent_id AND p.level = 'rpa_or_district'
         WHERE (t.parent_id = ?1 OR t.parent_id IN (SELECT id FROM territories WHERE parent_id = ?1))
           AND t.level = 'neighborhood'",
        &[SqlParam::from(mun_tid)],
    )? {
        nb_lookup.insert(r.get_string(0)?, (r.get_string(1)?, r.get_opt_string(2)?));
    }

    let enriched_bairros: Vec<Value> = existing_features
        .into_iter()
        .map(|mut feat| {
            let tid = feat
                .pointer("/properties/territory_id")
                .or_else(|| feat.pointer("/properties/id"))
                .or_else(|| feat.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if let Some(props) = feat.get_mut("properties").and_then(Value::as_object_mut) {
                if let Some((pid, pname)) = nb_lookup.get(&tid) {
                    props.insert(String::from("parent_id"), Value::String(pid.clone()));
                    if let Some(dn) = pname {
                        props.insert(String::from("district_id"), Value::String(pid.clone()));
                        props.insert(String::from("district_name"), Value::String(dn.clone()));
                    }
                }
                props
                    .entry(String::from("zone_kind"))
                    .or_insert_with(|| Value::String(String::from("urban")));
                props
                    .entry(String::from("layer_kind"))
                    .or_insert_with(|| Value::String(String::from("neighborhood")));
            }
            feat
        })
        .collect();

    let mut covered_district_ids: HashSet<String> = HashSet::new();
    for f in enriched_bairros.iter().chain(rural_feats.iter()) {
        if let Some(did) = f
            .pointer("/properties/district_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            covered_district_ids.insert(did.to_owned());
        }
    }

    let mut combined_features = Vec::new();
    combined_features.extend(enriched_bairros.iter().cloned());
    combined_features.extend(rural_feats.iter().cloned());
    for df in &district_feats {
        let did = df
            .pointer("/properties/territory_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !did.is_empty() && !covered_district_ids.contains(did) {
            combined_features.push(df.clone());
        }
    }

    let fc = json!({
        "type": "FeatureCollection",
        "name": mun_tid,
        "multilayer_checked": true,
        "territories_updated": territories_updated,
        "source": format!("IBGE Censo 2022 — Distritos, Bairros Urbanos e Zona Rural ({uf})"),
        "layers": {
            "districts": district_feats,
            "neighborhoods": enriched_bairros,
            "rural": rural_feats,
        },
        "features": combined_features,
    });

    let _ = write_geojson_atomic(&cache_geo_path, &fc);
    let _ = write_geojson_atomic(&static_geo_path, &fc);

    Ok(Some(fc))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuralBatchReport {
    pub municipalities_scanned: usize,
    pub municipalities_enriched: usize,
    pub district_features_total: usize,
    pub rural_and_tract_features_total: usize,
    pub notes: Vec<String>,
}

/// Materializa em lote, agrupado por UF (reutilizando 1 download GPKG por estado),
/// as camadas oficiais de Distritos (`rpa_or_district`) e Setores Censitários Urbano/Rural
/// (`census_tract`) para os municípios ativos ou filtrados por UF, gravando proveniência
/// auditável `ibge_malhas_bairros_setores = 'ingested'`.
pub async fn sync_ibge_multilayer_rural_batch(
    db_path: &Path,
    static_dir: &Path,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    online: bool,
) -> StoreResult<RuralBatchReport> {
    let db_dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("data"));
    let geojson_cache_dir = db_dir.join("geojson-cache");
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_ibge_multilayer_rural_batch_in(
        &db,
        &geojson_cache_dir,
        static_dir,
        raw_cache_dir,
        uf_filter,
        limit,
        online,
    )
    .await
}

/// Versão agnóstica de backend (`&CivicSqlDb`: SQLite ou Postgres) de `sync_ibge_multilayer_rural_batch`.
pub async fn sync_ibge_multilayer_rural_batch_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    online: bool,
) -> StoreResult<RuralBatchReport> {
    let geojson_cache_dir = raw_cache_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(raw_cache_dir)
        .join("geojson-cache");
    sync_ibge_multilayer_rural_batch_in(
        db,
        &geojson_cache_dir,
        static_dir,
        raw_cache_dir,
        uf_filter,
        limit,
        online,
    )
    .await
}

async fn sync_ibge_multilayer_rural_batch_in(
    db: &CivicSqlDb,
    geojson_cache_dir: &Path,
    static_dir: &Path,
    raw_cache_dir: &Path,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    online: bool,
) -> StoreResult<RuralBatchReport> {
    db.init_schema()?;
    let targets = crate::common::bairro_match::resolve_target_municipalities_db(db, uf_filter)?;

    let mut ordered = targets.list;
    ordered.sort_by(|a, b| a.uf.cmp(&b.uf).then(a.id.cmp(&b.id)));
    if let Some(n) = limit.filter(|&v| v > 0) {
        ordered.truncate(n);
    }

    let mut report = RuralBatchReport {
        municipalities_scanned: ordered.len(),
        ..Default::default()
    };
    let now = utc_now_iso();

    for mun in ordered {
        match ensure_municipality_multilayer_geojson_in(
            db,
            geojson_cache_dir,
            static_dir,
            raw_cache_dir,
            &mun.id,
            online,
        )
        .await
        {
            Ok(Some(fc)) => {
                let districts = fc
                    .pointer("/layers/districts")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                let rural = fc
                    .pointer("/layers/rural")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                let total_feats = fc
                    .get("features")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                if districts > 0 || rural > 0 || total_feats > 0 {
                    report.municipalities_enriched += 1;
                    report.district_features_total += districts;
                    report.rural_and_tract_features_total += rural;
                    let _ = upsert_data_provenance_db(
                        db,
                        &mun.id,
                        "E",
                        "ibge_malhas_bairros_setores",
                        "IBGE Malhas de Bairros (~1.150 cidades) e Setores Censitários Urbano/Rural",
                        "ingested",
                        Some(2022),
                        total_feats as i64,
                        Some("https://www.ibge.gov.br/geociencias/organizacao-do-territorio/malhas-territoriais.html"),
                        None,
                        &format!(
                            "Sincronização batch multicamada: {districts} distritos e {rural} setores urbanos/rurais."
                        ),
                        &now,
                    );
                }
            }
            Ok(None) => {}
            Err(err) => {
                report.notes.push(format!("{}/{}: {err}", mun.name, mun.uf));
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_gpkg_polygon_blob(ring: &[[f64; 2]]) -> Vec<u8> {
        let mut buf = Vec::new();
        // OGC GeoPackage header: "GP", version=0, flags=0x01 (little-endian, no envelope), srs_id=4674
        buf.extend_from_slice(b"GP");
        buf.push(0);
        buf.push(0x01);
        buf.extend_from_slice(&4674_i32.to_le_bytes());
        // WKB Polygon (le=1, type=3, 1 ring)
        buf.push(1);
        buf.extend_from_slice(&3_u32.to_le_bytes());
        buf.extend_from_slice(&1_u32.to_le_bytes());
        buf.extend_from_slice(&(ring.len() as u32).to_le_bytes());
        for &[x, y] in ring {
            buf.extend_from_slice(&x.to_le_bytes());
            buf.extend_from_slice(&y.to_le_bytes());
        }
        buf
    }

    #[test]
    fn decodes_gpkg_polygon_and_multipolygon_and_computes_centroid() {
        let ring = [
            [-38.50, -12.97],
            [-38.48, -12.97],
            [-38.48, -12.95],
            [-38.50, -12.95],
            [-38.50, -12.97],
        ];
        let blob = make_gpkg_polygon_blob(&ring);
        let decoded = decode_gpkg_geometry(&blob).expect("decode polygon");
        let (gj, lat, lon) = simplify_and_centroid(&decoded, SIMPLIFY_EPSILON_DEG).expect("geojson");
        assert_eq!(gj["type"], "Polygon");
        assert!((lat - (-12.96)).abs() < 0.002, "lat={lat}");
        assert!((lon - (-38.49)).abs() < 0.002, "lon={lon}");

        // MultiPolygon WKB ISO Z (type = 1006 -> 3 dims)
        let mut mp = Vec::new();
        mp.extend_from_slice(b"GP");
        mp.push(0);
        mp.push(0x03); // flags: le + 32B envelope
        mp.extend_from_slice(&4674_i32.to_le_bytes());
        mp.extend_from_slice(&[0u8; 32]); // envelope
        mp.push(1);
        mp.extend_from_slice(&1006_u32.to_le_bytes()); // MultiPolygonZ
        mp.extend_from_slice(&1_u32.to_le_bytes()); // 1 poly
        mp.push(1);
        mp.extend_from_slice(&1003_u32.to_le_bytes()); // PolygonZ
        mp.extend_from_slice(&1_u32.to_le_bytes()); // 1 ring
        mp.extend_from_slice(&(ring.len() as u32).to_le_bytes());
        for &[x, y] in &ring {
            mp.extend_from_slice(&x.to_le_bytes());
            mp.extend_from_slice(&y.to_le_bytes());
            mp.extend_from_slice(&10.0_f64.to_le_bytes());
        }
        let decoded_mp = decode_gpkg_geometry(&mp).expect("decode multipolygonZ");
        let (gj_mp, _, _) =
            simplify_and_centroid(&decoded_mp, SIMPLIFY_EPSILON_DEG).expect("multipolygon geojson");
        assert_eq!(gj_mp["type"], "MultiPolygon");
    }

    #[test]
    fn douglas_peucker_preserves_closed_ring_with_minimum_vertices() {
        let mut ring = Vec::new();
        for i in 0..=20 {
            ring.push([-38.50 + (i as f64) * 0.001, -12.97]);
        }
        for i in 1..=20 {
            ring.push([-38.48, -12.97 + (i as f64) * 0.001]);
        }
        for i in 1..=20 {
            ring.push([-38.48 - (i as f64) * 0.001, -12.95]);
        }
        for i in 1..=20 {
            ring.push([-38.50, -12.95 - (i as f64) * 0.001]);
        }
        let simp = simplify_ring(&ring, SIMPLIFY_EPSILON_DEG);
        assert!(simp.len() >= 5 && simp.len() <= 10, "len={}", simp.len());
        assert_eq!(simp.first(), simp.last());
    }

    #[test]
    fn formats_official_census_tract_names_cleanly() {
        assert_eq!(
            format_setor_name(
                "355220505000012",
                Some("Comunidade Vila Nova"),
                None,
                None,
                Some("Urbana"),
                None,
                false
            ),
            "Comunidade Vila Nova · Setor 0012"
        );
        assert_eq!(
            format_setor_name(
                "120040105000045",
                None,
                Some("Vila Belo Jardim"),
                None,
                Some("Rural"),
                Some("Jataúba"),
                true
            ),
            "Vila Belo Jardim (Zona Rural · Setor 0045)"
        );
        assert_eq!(
            format_setor_name(
                "260800810000002",
                None,
                None,
                None,
                Some("Rural"),
                Some("Passagem do Tó"),
                true
            ),
            "Zona Rural — Passagem do Tó · Setor 0002"
        );
        assert_eq!(
            format_setor_name("120040105000099", None, None, None, Some("Urbana"), None, false),
            "Setor 0099 (Urbana)"
        );
        assert_eq!(
            format_setor_name("0099", None, None, None, None, None, false),
            "Setor 0099"
        );
    }

    #[test]
    fn detects_rural_sectors_by_situacao_or_code() {
        assert!(is_rural_sector(Some("Rural"), None));
        assert!(is_rural_sector(Some("Área Rural (Exclusive Aglomerado)"), None));
        assert!(is_rural_sector(None, Some("8")));
        assert!(is_rural_sector(None, Some("5")));
        assert!(!is_rural_sector(Some("Urbana"), Some("1")));
        assert!(!is_rural_sector(None, None));
    }
}
