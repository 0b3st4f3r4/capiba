//! Pure-Rust OGC GeoPackage / WKB geometry decoding, Douglas-Peucker simplification, and centroids.

use serde_json::{Value, json};

#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
pub(super) const SIMPLIFY_EPSILON_DEG: f64 = 0.00035;
#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
pub(super) const SIMPLIFY_SETORES_EPSILON_DEG: f64 = 0.00045;

#[derive(Debug, Clone, PartialEq)]
pub enum DecodedGeometry {
    Polygon(Vec<Vec<[f64; 2]>>),
    MultiPolygon(Vec<Vec<Vec<[f64; 2]>>>),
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

/// Decodes a standard OGC GeoPackage BLOB (`GP` + header + WKB) into `Polygon` or `MultiPolygon`.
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

/// Simplifies a closed coordinate ring using Douglas-Peucker while preserving ring closure.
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

    // Split at the point farthest from the first vertex to avoid degenerate simplification on closed rings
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

    // Safe fallback if simplification collapses a very small polygon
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

#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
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

#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
pub(super) fn simplify_and_centroid(geom: &DecodedGeometry, epsilon: f64) -> Option<(Value, f64, f64)> {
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
