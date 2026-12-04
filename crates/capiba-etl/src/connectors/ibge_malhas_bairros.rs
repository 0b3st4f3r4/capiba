//! Conector oficial do Eixo E para malhas vetoriais intraurbanas do IBGE Censo 2022:
//! `BR_bairros_CD2022.gpkg` (53 MB em formato GeoPackage / SQLite).
//!
//! Lê as geometrias WKB (`Polygon` / `MultiPolygon`) em Rust puro (`#![forbid(unsafe_code)]`),
//! simplifica vértices via Douglas-Peucker para GeoJSON leve por município e atualiza os
//! centroides reais e a proveniência (`ibge_malhas_bairros_setores`) sem qualquer dado sintético.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::db::open_connection;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::territory_repo::upsert_data_provenance;
use rusqlite::{Connection, OpenFlags, params, params_from_iter};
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
    let nm_dist_col = pick(&["NM_DIST", "NM_DISTRIT", "NM_SUBDIST"]);

    Ok(GpkgSourceMeta {
        table_name,
        geom_col,
        cd_mun_col,
        cd_bairro_col,
        nm_bairro_col,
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
    dist_name: Option<String>,
    lat: f64,
    lon: f64,
    geometry_json: Value,
}

fn read_divisions_from_uf_gpkg(
    gpkg_path: &Path,
    kind: GpkgLayerKind,
    target_muns_by_ibge: &HashMap<String, String>,
) -> StoreResult<BTreeMap<String, Vec<ParsedDivisionRow>>> {
    let gpkg = Connection::open_with_flags(gpkg_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let meta = inspect_gpkg_schema(&gpkg, kind)?;
    let dist_expr = meta
        .nm_dist_col
        .as_deref()
        .map(|c| format!("CAST(\"{c}\" AS TEXT)"))
        .unwrap_or_else(|| String::from("NULL"));
    let sql = format!(
        "SELECT CAST(\"{}\" AS TEXT), CAST(\"{}\" AS TEXT), CAST(\"{}\" AS TEXT), {dist_expr}, \"{}\"
         FROM \"{}\"",
        meta.cd_mun_col, meta.cd_bairro_col, meta.nm_bairro_col, meta.geom_col, meta.table_name
    );

    let mut by_mun: BTreeMap<String, Vec<ParsedDivisionRow>> = BTreeMap::new();
    let mut gstmt = gpkg.prepare(&sql)?;
    let mut grows = gstmt.query([])?;
    while let Some(row) = grows.next()? {
        let cd_mun_raw: Option<String> = row.get(0)?;
        let div_code_raw: Option<String> = row.get(1)?;
        let div_name_raw: Option<String> = row.get(2)?;
        let dist_name: Option<String> = row.get(3)?;
        let blob: Option<Vec<u8>> = row.get(4)?;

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
                dist_name: dist_name.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
                lat,
                lon,
                geometry_json,
            });
    }
    Ok(by_mun)
}

fn format_setor_name(
    cd_setor: &str,
    nm_fcu: Option<&str>,
    nm_aglom: Option<&str>,
    nm_nu: Option<&str>,
    situacao: Option<&str>,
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
        return format!("{locality} · Setor {suffix}");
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
    let dist_expr = meta
        .nm_dist_col
        .as_deref()
        .map(|c| format!("CAST(\"{c}\" AS TEXT)"))
        .unwrap_or_else(|| String::from("NULL"));

    let mut ibges: Vec<String> = target_muns_by_ibge.keys().cloned().collect();
    ibges.sort();
    let ph = vec!["?"; ibges.len()].join(",");
    let sql = format!(
        "SELECT CAST(\"{mun}\" AS TEXT), CAST(\"{code}\" AS TEXT), {fcu}, {aglom}, {nu}, {sit}, {dist_expr}, \"{geom}\"
         FROM \"{tbl}\"
         WHERE CAST(\"{mun}\" AS TEXT) IN ({ph})",
        mun = meta.cd_mun_col,
        code = meta.cd_bairro_col,
        fcu = opt_expr("NM_FCU"),
        aglom = opt_expr("NM_AGLOM"),
        nu = opt_expr("NM_NU"),
        sit = opt_expr("SITUACAO"),
        geom = meta.geom_col,
        tbl = meta.table_name,
    );

    let mut by_mun: BTreeMap<String, Vec<ParsedDivisionRow>> = BTreeMap::new();
    let mut gstmt = gpkg.prepare(&sql)?;
    let mut grows = gstmt.query(params_from_iter(ibges.iter()))?;
    while let Some(row) = grows.next()? {
        let cd_mun_raw: Option<String> = row.get(0)?;
        let cd_setor_raw: Option<String> = row.get(1)?;
        let nm_fcu: Option<String> = row.get(2)?;
        let nm_aglom: Option<String> = row.get(3)?;
        let nm_nu: Option<String> = row.get(4)?;
        let situacao: Option<String> = row.get(5)?;
        let dist_name: Option<String> = row.get(6)?;
        let blob: Option<Vec<u8>> = row.get(7)?;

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
        let div_name = format_setor_name(
            cd_setor,
            nm_fcu.as_deref(),
            nm_aglom.as_deref(),
            nm_nu.as_deref(),
            situacao.as_deref(),
        );
        by_mun
            .entry(mun_tid.clone())
            .or_default()
            .push(ParsedDivisionRow {
                mun_tid: mun_tid.clone(),
                div_code: cd_setor.to_owned(),
                div_name,
                dist_name: dist_name.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
                lat,
                lon,
                geometry_json,
            });
    }
    Ok(by_mun)
}

/// Baixa (com cache em `data/raw/ibge/BR_bairros_CD2022.gpkg`) e gera os arquivos GeoJSON
/// oficiais por município em `static_dir/municipalities/{mun_id}.geojson`, além de atualizar os
/// centroides reais dos bairros no banco SQLite e a proveniência do Eixo E.
pub async fn sync_ibge_bairros_geojson(
    db_path: &Path,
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

    let mut conn = open_connection(db_path)?;
    let now = utc_now_iso();

    let mut mun_by_ibge: HashMap<String, String> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT ibge_code, id FROM territories
             WHERE level = 'municipality' AND ibge_code IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for r in rows {
            let (ibge, tid) = r?;
            mun_by_ibge.insert(ibge, tid);
        }
    }

    // Indexa bairros existentes por `ibge_code` e também por `(mun_tid, nome_normalizado)`
    // para casar bairros pré-cadastrados sem duplicar linhas nem perder FKs de equipamentos.
    let mut existing_by_code: HashMap<String, String> = HashMap::new();
    let mut existing_by_mun_norm: HashMap<(String, String), String> = HashMap::new();
    {
        let mut sub_to_mun: HashMap<String, String> = HashMap::new();
        let mut s_sub = conn.prepare(
            "SELECT id, parent_id FROM territories WHERE level = 'rpa_or_district' AND parent_id IS NOT NULL",
        )?;
        for (sid, pid) in s_sub
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .flatten()
        {
            sub_to_mun.insert(sid, pid);
        }

        let mut stmt = conn.prepare(
            "SELECT id, parent_id, name, ibge_code FROM territories WHERE level = 'neighborhood'",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        for r in rows {
            let (id, parent_opt, name, code_opt) = r?;
            if let Some(code) = code_opt {
                existing_by_code.insert(code, id.clone());
            }
            if let Some(pid) = parent_opt {
                let mun_tid = sub_to_mun.get(&pid).cloned().unwrap_or(pid);
                let norm = normalize_pt_ascii(&name);
                if !norm.is_empty() {
                    existing_by_mun_norm.entry((mun_tid, norm)).or_insert(id);
                }
            }
        }
    }

    let dist_expr = meta
        .nm_dist_col
        .as_deref()
        .map(|c| format!("CAST(\"{c}\" AS TEXT)"))
        .unwrap_or_else(|| String::from("NULL"));
    let sql = format!(
        "SELECT CAST(\"{}\" AS TEXT), CAST(\"{}\" AS TEXT), CAST(\"{}\" AS TEXT), {dist_expr}, \"{}\"
         FROM \"{}\"",
        meta.cd_mun_col, meta.cd_bairro_col, meta.nm_bairro_col, meta.geom_col, meta.table_name
    );

    let mut features_by_mun: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut parsed_count = 0usize;
    let mut upserted_count = 0usize;
    let mut centroids_updated = 0usize;
    let mut covered_muns: HashSet<String> = HashSet::new();

    let tx = conn.transaction()?;
    {
        let mut upsert_stmt = tx.prepare(
            "INSERT INTO territories
             (id, parent_id, level, name, ibge_code, geometry_ref, centroid_lat, centroid_lon, metadata_json, created_at)
             VALUES (?1, ?2, 'neighborhood', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               ibge_code = COALESCE(territories.ibge_code, excluded.ibge_code),
               centroid_lat = excluded.centroid_lat,
               centroid_lon = excluded.centroid_lon",
        )?;
        let mut upd_centroid_stmt = tx.prepare(
            "UPDATE territories SET ibge_code = COALESCE(ibge_code, ?1), centroid_lat = ?2, centroid_lon = ?3 WHERE id = ?4",
        )?;

        let mut gstmt = gpkg.prepare(&sql)?;
        let mut grows = gstmt.query([])?;
        while let Some(row) = grows.next()? {
            let cd_mun_raw: Option<String> = row.get(0)?;
            let cd_bairro_raw: Option<String> = row.get(1)?;
            let nm_bairro_raw: Option<String> = row.get(2)?;
            let nm_dist: Option<String> = row.get(3)?;
            let blob: Option<Vec<u8>> = row.get(4)?;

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

            let matched_id = existing_by_code.get(cd_bairro).cloned().or_else(|| {
                let norm = normalize_pt_ascii(nm_bairro);
                existing_by_mun_norm.get(&(mun_tid.clone(), norm)).cloned()
            });
            let tid = if let Some(existing_id) = matched_id {
                let changed = upd_centroid_stmt.execute(params![cd_bairro, lat, lon, existing_id])?;
                if changed > 0 {
                    centroids_updated += 1;
                }
                existing_by_code.entry(cd_bairro.to_owned()).or_insert_with(|| existing_id.clone());
                existing_id
            } else {
                let new_id = format!("{mun_tid}-ibgeb-{cd_bairro}");
                let meta_json = json!({
                    "cd_bairro": cd_bairro,
                    "distrito": nm_dist,
                    "source": "IBGE Censo 2022 — Malha Oficial de Bairros (GPKG)"
                })
                .to_string();
                upsert_stmt.execute(params![
                    new_id,
                    mun_tid,
                    nm_bairro,
                    cd_bairro,
                    format!("ibge:censo2022:malha_bairro:{cd_bairro}"),
                    lat,
                    lon,
                    meta_json,
                    now
                ])?;
                upserted_count += 1;
                existing_by_code.insert(cd_bairro.to_owned(), new_id.clone());
                new_id
            };

            features_by_mun
                .entry(mun_tid.clone())
                .or_default()
                .push(json!({
                    "type": "Feature",
                    "id": tid,
                    "properties": {
                        "id": tid,
                        "territory_id": tid,
                        "name": nm_bairro,
                        "short_name": nm_bairro,
                        "ibge_code": cd_bairro,
                        "level": "neighborhood",
                        "centroid_lat": lat,
                        "centroid_lon": lon,
                    },
                    "geometry": geometry_json,
                }));
        }
    }

    // Só considera o município coberto por bairros quando existem >= 2 polígonos de bairros;
    // municípios com apenas 1 registro (ex.: Passo Fundo/RS) seguem para subdistritos/distritos/setores.
    for (mun_tid, feats) in &features_by_mun {
        if feats.len() >= 2 {
            covered_muns.insert(mun_tid.clone());
        }
    }

    for mun_tid in &covered_muns {
        let nb_cnt: i64 = tx.query_row(
            "SELECT COUNT(*) FROM territories WHERE parent_id = ?1 AND level = 'neighborhood'",
            [mun_tid],
            |r| r.get(0),
        )?;
        upsert_data_provenance(
            &tx,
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
    tx.commit()?;

    let mun_geo_dir = static_dir.join("municipalities");
    std::fs::create_dir_all(&mun_geo_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar {}: {e}", mun_geo_dir.display())))?;
    let mut files_written = 0usize;
    for (mun_tid, features) in features_by_mun {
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

    // Fallback oficial IBGE Censo 2022 (subdistritos -> distritos) para cidades ativas sem camada
    // de bairros em BR_bairros_CD2022.gpkg (ex.: São Paulo 96 distritos, Brasília 33 RAs, Campinas, Goiânia, etc.)
    let mut missing_by_uf: BTreeMap<String, HashMap<String, String>> = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT m.id, m.ibge_code, m.parent_id
             FROM territories m
             WHERE m.level = 'municipality'
               AND m.ibge_code IS NOT NULL
               AND m.id IN (SELECT DISTINCT territory_id FROM authority_territories)",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })?;
        for r in rows {
            let (mun_id, ibge, parent_id) = r?;
            if covered_muns.contains(&mun_id) {
                continue;
            }
            if let Some(uf) = parent_id
                .as_deref()
                .and_then(|p| p.strip_prefix("br-"))
                .filter(|s| s.len() == 2)
                .map(str::to_ascii_uppercase)
            {
                missing_by_uf.entry(uf).or_default().insert(ibge, mun_id);
            }
        }
    }

    if !missing_by_uf.is_empty() {
        let client = build_http_client(180)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao inicializar HTTP client: {e}")))?;

        for (uf, muns_map) in &missing_by_uf {
            // Para cada município da UF faltante, compara subdistritos vs distritos e usa a camada oficial mais granular (> 1 divisão)
            let mut best_for_mun: HashMap<String, (GpkgLayerKind, String, String, Vec<ParsedDivisionRow>)> =
                HashMap::new();

            for kind in [GpkgLayerKind::Subdistritos, GpkgLayerKind::Distritos] {
                let Some((uf_gpkg, src_url, uf_sha)) =
                    discover_and_cache_uf_gpkg(&client, &cache_dir, uf, kind, online).await
                else {
                    continue;
                };
                let Ok(by_mun) = read_divisions_from_uf_gpkg(&uf_gpkg, kind, muns_map) else {
                    continue;
                };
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

            if !best_for_mun.is_empty() {
                let mut existing_children: HashMap<String, HashMap<String, String>> = HashMap::new();
                {
                    let mut stmt = conn.prepare(
                        "SELECT id, parent_id, ibge_code FROM territories
                         WHERE parent_id IN (SELECT id FROM territories WHERE parent_id = ?1)
                           AND ibge_code IS NOT NULL",
                    )?;
                    let uf_parent = format!("br-{}", uf.to_ascii_lowercase());
                    let rows = stmt.query_map([&uf_parent], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    })?;
                    for r in rows {
                        let (cid, pid, code) = r?;
                        existing_children.entry(pid).or_default().insert(code, cid);
                    }
                }

                let tx2 = conn.transaction()?;
                {
                    let mut upsert_div = tx2.prepare(
                        "INSERT INTO territories
                         (id, parent_id, level, name, ibge_code, geometry_ref, centroid_lat, centroid_lon, metadata_json, created_at)
                         VALUES (?1, ?2, 'rpa_or_district', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                         ON CONFLICT(id) DO UPDATE SET
                           name = excluded.name,
                           ibge_code = COALESCE(territories.ibge_code, excluded.ibge_code),
                           centroid_lat = excluded.centroid_lat,
                           centroid_lon = excluded.centroid_lon",
                    )?;
                    let mut upd_div_centroid = tx2.prepare(
                        "UPDATE territories SET centroid_lat = ?1, centroid_lon = ?2 WHERE id = ?3",
                    )?;

                    for (mun_tid, (kind, src_url, uf_sha, rows)) in &best_for_mun {
                        let code_map = existing_children.get(mun_tid);
                        let mut mun_features = Vec::with_capacity(rows.len());
                        for r in rows {
                            parsed_count += 1;
                            let tid = if let Some(eid) = code_map.and_then(|m| m.get(&r.div_code)) {
                                let chg = upd_div_centroid.execute(params![r.lat, r.lon, eid])?;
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
                                upsert_div.execute(params![
                                    new_id,
                                    r.mun_tid,
                                    r.div_name,
                                    r.div_code,
                                    format!("ibge:censo2022:{}:{}", kind.folder(), r.div_code),
                                    r.lat,
                                    r.lon,
                                    meta_json,
                                    now
                                ])?;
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
                        upsert_data_provenance(
                            &tx2,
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
                }
                tx2.commit()?;
            }

            // 3º nível oficial IBGE Censo 2022: Setores Censitários para municípios ativos com distrito único
            let still_missing: HashMap<String, String> = muns_map
                .iter()
                .filter(|(_, mun_tid)| !best_for_mun.contains_key(mun_tid.as_str()))
                .map(|(ibge, mun_tid)| (ibge.clone(), mun_tid.clone()))
                .collect();

            if !still_missing.is_empty()
                && let Some((set_gpkg, set_url, set_sha)) =
                    discover_and_cache_uf_gpkg(&client, &cache_dir, uf, GpkgLayerKind::Setores, online).await
                && let Ok(by_mun_setores) = read_setores_from_uf_gpkg(&set_gpkg, &still_missing)
                && !by_mun_setores.is_empty()
            {
                let tx3 = conn.transaction()?;
                {
                    let mut upsert_setor = tx3.prepare(
                        "INSERT INTO territories
                         (id, parent_id, level, name, ibge_code, geometry_ref, centroid_lat, centroid_lon, metadata_json, created_at)
                         VALUES (?1, ?2, 'census_tract', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                         ON CONFLICT(id) DO UPDATE SET
                           name = excluded.name,
                           ibge_code = COALESCE(territories.ibge_code, excluded.ibge_code),
                           centroid_lat = excluded.centroid_lat,
                           centroid_lon = excluded.centroid_lon",
                    )?;

                    for (mun_tid, rows) in &by_mun_setores {
                        if rows.len() < 2 {
                            continue;
                        }
                        let mut mun_features = Vec::with_capacity(rows.len());
                        for r in rows {
                            parsed_count += 1;
                            let tid = format!("{}-setor-{}", r.mun_tid, r.div_code);
                            let meta_json = json!({
                                "cd_setor": r.div_code,
                                "distrito": r.dist_name,
                                "layer": "setores",
                                "source": "IBGE Censo 2022 — Malha de Setores Censitários (GPKG)"
                            })
                            .to_string();
                            upsert_setor.execute(params![
                                tid,
                                r.mun_tid,
                                r.div_name,
                                r.div_code,
                                format!("ibge:censo2022:setores:{}", r.div_code),
                                r.lat,
                                r.lon,
                                meta_json,
                                now
                            ])?;
                            upserted_count += 1;

                            mun_features.push(json!({
                                "type": "Feature",
                                "id": tid,
                                "properties": {
                                    "id": tid,
                                    "territory_id": tid,
                                    "name": r.div_name,
                                    "short_name": r.div_name,
                                    "ibge_code": r.div_code,
                                    "level": "census_tract",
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
                        upsert_data_provenance(
                            &tx3,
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
                }
                tx3.commit()?;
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
                Some("Urbana")
            ),
            "Comunidade Vila Nova · Setor 0012"
        );
        assert_eq!(
            format_setor_name(
                "120040105000045",
                None,
                Some("Vila Belo Jardim"),
                None,
                Some("Rural")
            ),
            "Vila Belo Jardim · Setor 0045"
        );
        assert_eq!(
            format_setor_name("120040105000099", None, None, None, Some("Urbana")),
            "Setor 0099 (Urbana)"
        );
        assert_eq!(
            format_setor_name("0099", None, None, None, None),
            "Setor 0099"
        );
    }
}
