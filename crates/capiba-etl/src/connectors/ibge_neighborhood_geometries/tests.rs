use super::geometry::{SIMPLIFY_EPSILON_DEG, decode_gpkg_geometry, simplify_and_centroid, simplify_ring};
use super::gpkg::{format_setor_name, is_rural_sector};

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
