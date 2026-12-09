//! Pure parsing, classification, ephemeral hashing, and streaming CSV helpers for CNES bulk ZIP ingestion.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::hash::{BuildHasher, Hash, Hasher};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use serde_json::{Value, json};

use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, digits_only, normalize_header_key,
    parse_delimited_line,
};
use crate::common::hash::sha256_hex;
use crate::common::neighborhood_match::{TargetMunicipality, title_case_pt};

use super::{CnesFacility, classify_cnes_unit_type, format_cnes_address};

pub(super) fn classify_cnes_bulk_facility_type(tp_unidade: i64, name: &str) -> &'static str {
    classify_cnes_unit_type(tp_unidade, None, name).unwrap_or("other")
}

#[allow(clippy::too_many_arguments)]
pub(super) fn infer_bulk_cnes_sphere(
    nat_jur: &str,
    esfera: &str,
    gestao: &str,
    razao: &str,
    has_sus_beds_or_equip: bool,
    has_sus_workload: bool,
    tp_unidade: i64,
    facility_type: &str,
) -> Option<(&'static str, bool)> {
    let nat = digits_only(nat_jur);
    let esf = esfera.trim().to_ascii_uppercase();
    // Non-profit/philanthropic entities (CONCLA 3xxx): admitted only with verified SUS link
    // in SUS beds/equipment or SUS workload ('S').
    if nat.starts_with('3') && nat.len() >= 4 {
        return (has_sus_beds_or_equip || has_sus_workload).then_some(("community_nonprofit", false));
    }
    // Private entities (CONCLA 2xxx): admitted exclusively with active SUS beds/equipment OR
    // SUS workload in eligible care facility types, excluding isolated offices (tp_unidade == 22)
    // and `ubs`. Stored as `community_nonprofit` (schema CHECK) with `cnes_sphere_detail =
    // "private_sus_contracted"` in `metadata_json`.
    if nat.starts_with('2') {
        let sus_contracted = nat.len() >= 4
            && tp_unidade != 22
            && facility_type != "ubs"
            && (has_sus_beds_or_equip
                || (has_sus_workload
                    && matches!(tp_unidade, 5 | 7 | 20 | 21 | 36 | 39 | 62 | 70 | 73)));
        return sus_contracted.then_some(("community_nonprofit", true));
    }
    // Accept public administration (CONCLA 1xxx) or explicit public sphere 1/2/3 (M/E/F).
    let is_public_nat = nat.starts_with('1') && nat.len() >= 4;
    let is_public_esf = matches!(esf.as_str(), "1" | "2" | "3" | "M" | "E" | "F");
    if !is_public_nat && !is_public_esf {
        return None;
    }
    if matches!(
        nat.as_str(),
        "1015" | "1040" | "1074" | "1104" | "1139" | "1163" | "1201" | "1236" | "1252"
    ) || matches!(esf.as_str(), "3" | "F")
    {
        return Some(("federal", false));
    }
    if matches!(
        nat.as_str(),
        "1023" | "1058" | "1082" | "1112" | "1147" | "1171" | "1210" | "1260"
    ) || matches!(esf.as_str(), "2" | "E")
    {
        return Some(("state", false));
    }
    if matches!(
        nat.as_str(),
        "1031" | "1066" | "1120" | "1155" | "1180" | "1228" | "1244" | "1279"
    ) || matches!(esf.as_str(), "1" | "M")
    {
        return Some(("municipal", false));
    }
    let norm = normalize_pt_ascii(razao).to_uppercase();
    if norm.contains("EBSERH") || norm.contains("MINISTERIO") || norm.contains("UNIVERSIDADE FEDERAL") {
        Some(("federal", false))
    } else if gestao.eq_ignore_ascii_case("E")
        || norm.contains("SECRETARIA ESTADUAL")
        || norm.contains("ESTADO ")
    {
        Some(("state", false))
    } else {
        Some(("municipal", false))
    }
}

pub(super) fn is_valid_cnes_id(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() {
        return false;
    }
    let up = t.to_ascii_uppercase();
    if matches!(
        up.as_str(),
        "NAO INFORMADO" | "NÃO INFORMADO" | "NULL" | "NONE" | "N/A" | "-" | "NA"
    ) {
        return false;
    }
    if t.bytes().all(|b| b == b'0') || t.bytes().all(|b| b == b'9') {
        return false;
    }
    true
}

fn generate_ephemeral_run_salt() -> String {
    let mut h1 = std::collections::hash_map::RandomState::new().build_hasher();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0_u128, |d| d.as_nanos());
    nanos.hash(&mut h1);
    std::process::id().hash(&mut h1);
    let seed = format!("{nanos}:{}:{}", std::process::id(), h1.finish());
    sha256_hex(seed.as_bytes())
}

fn hash_ephemeral_u128(run_salt: &str, val: &str) -> u128 {
    let hex = sha256_hex(format!("{run_salt}:{val}").as_bytes());
    u128::from_str_radix(&hex[..32], 16).unwrap_or(0)
}

fn find_cnes_zip_entry(archive: &mut zip::ZipArchive<File>, prefix: &str) -> Option<usize> {
    let p_low = prefix.to_ascii_lowercase();
    (0..archive.len())
        .filter_map(|i| {
            let e = archive.by_index(i).ok()?;
            let name = e.name().ok()?.to_ascii_lowercase();
            let base = name.rsplit('/').next().unwrap_or(&name);
            (base.starts_with(&p_low) && base.ends_with(".csv")).then_some((i, e.size()))
        })
        .max_by_key(|&(_, sz)| sz)
        .map(|(i, _)| i)
}

fn col_str<'a>(hdr: &HashMap<String, usize>, cols: &'a [String], name: &str) -> &'a str {
    hdr.get(name)
        .and_then(|&i| cols.get(i))
        .map(|s| s.trim())
        .unwrap_or("")
}

fn stream_csv_lines<R: Read, F: FnMut(&HashMap<String, usize>, &[String]) -> StoreResult<()>>(
    reader: R,
    mut on_row: F,
) -> StoreResult<usize> {
    let mut buf_reader = BufReader::with_capacity(131_072, reader);
    let mut header_bytes = Vec::new();
    let hn = buf_reader
        .read_until(b'\n', &mut header_bytes)
        .map_err(|e| StoreError::BadRequest(format!("Erro cabeçalho CSV CNES bulk: {e}")))?;
    if hn == 0 {
        return Ok(0);
    }
    let header_line = decode_latin1_or_utf8(&header_bytes);
    let delim = detect_csv_delimiter(&header_line);
    let headers: HashMap<String, usize> = parse_delimited_line(header_line.trim_end(), delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();

    let mut line_bytes = Vec::with_capacity(2048);
    let mut rows = 0_usize;
    loop {
        line_bytes.clear();
        let n = buf_reader
            .read_until(b'\n', &mut line_bytes)
            .map_err(|e| StoreError::BadRequest(format!("Erro leitura CSV CNES bulk: {e}")))?;
        if n == 0 {
            break;
        }
        let line = decode_latin1_or_utf8(&line_bytes);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        rows += 1;
        let cols = parse_delimited_line(trimmed, delim);
        on_row(&headers, &cols)?;
    }
    Ok(rows)
}

#[derive(Default)]
pub(super) struct CnesMunCapacity {
    pub facilities_count: usize,
    pub privados_sus_conveniados: usize,
    pub samu_unidades_sediadas: usize,
    pub samu_centrais_regulacao: usize,
    pub leitos_total: i64,
    pub leitos_sus: i64,
    pub leitos_uti_sus: i64,
    pub leitos_uti_total: i64,
    pub leitos_uti_adulto_sus: i64,
    pub leitos_uti_pediatrico_sus: i64,
    pub leitos_uti_neonatal_sus: i64,
    pub carga_horaria_amb_h: i64,
    pub carga_horaria_hosp_h: i64,
    pub carga_horaria_outros_h: i64,
    pub equip_respiradores_sus: i64,
    pub equip_tomografos_sus: i64,
    pub equip_dialise_sus: i64,
    pub profissionais_hashes: HashSet<u128>,
    pub equipes_hashes: HashSet<u128>,
}

pub(super) struct ParsedCnesBulkRow {
    pub mun_id: String,
    pub uf: String,
    pub city_name: String,
    pub facility: CnesFacility,
    pub extra_meta: Option<Value>,
}

pub(super) struct CnesBulkZipEntries {
    pub estab_idx: usize,
    pub leito_idx: Option<usize>,
    pub carga_idx: Option<usize>,
    pub equipe_idx: Option<usize>,
    pub tb_equip_idx: Option<usize>,
    pub rl_equip_idx: Option<usize>,
}

impl CnesBulkZipEntries {
    pub(super) fn locate(archive: &mut zip::ZipArchive<File>) -> StoreResult<Self> {
        let estab_idx = find_cnes_zip_entry(archive, "tbEstabelecimento").ok_or_else(|| {
            StoreError::BadRequest(String::from(
                "Arquivo tbEstabelecimento*.csv ausente no ZIP CNES.",
            ))
        })?;
        Ok(Self {
            estab_idx,
            leito_idx: find_cnes_zip_entry(archive, "rlEstabComplementar")
                .or_else(|| find_cnes_zip_entry(archive, "rlEstabLeito")),
            carga_idx: find_cnes_zip_entry(archive, "tbCargaHorariaSus"),
            equipe_idx: find_cnes_zip_entry(archive, "tbEquipe")
                .or_else(|| find_cnes_zip_entry(archive, "rlEstabEquipe")),
            tb_equip_idx: find_cnes_zip_entry(archive, "tbEquipamento"),
            rl_equip_idx: find_cnes_zip_entry(archive, "rlEstabEquipamento"),
        })
    }
}

pub(super) struct CnesSusLinkFlags {
    pub sus_beds_or_equip_units: HashSet<String>,
    pub sus_workload_units: HashSet<String>,
}

pub(super) struct ParsedEstablishmentsResult {
    pub rows_read_estabelecimentos: usize,
    pub unit_to_mun: HashMap<String, String>,
    pub facilities_out: Vec<ParsedCnesBulkRow>,
    pub cap_by_mun: HashMap<String, CnesMunCapacity>,
    pub private_sus_facilities_ingested: usize,
    pub private_2xxx_excluded: usize,
}

pub(super) struct WorkloadScanResult {
    pub rows_read: usize,
    pub has_carga_amb_col: bool,
    pub has_carga_hosp_col: bool,
    pub has_carga_outros_col: bool,
}

fn classify_uti_bed_age_group(co_leito: &str, ds_leito: &str) -> Option<&'static str> {
    match co_leito.trim() {
        "74" | "75" | "76" | "85" | "86" => return Some("adulto"),
        "77" | "78" | "79" => return Some("pediatrico"),
        "80" | "81" | "82" => return Some("neonatal"),
        _ => {}
    }
    let norm = normalize_pt_ascii(ds_leito);
    if norm.contains("neonat") {
        Some("neonatal")
    } else if norm.contains("pediatr") {
        Some("pediatrico")
    } else if norm.contains("adult") || norm.contains("coronari") {
        Some("adulto")
    } else {
        None
    }
}

fn classify_critical_equipment(co_equip: &str, ds_equip: &str) -> Option<&'static str> {
    let norm = normalize_pt_ascii(ds_equip);
    if norm.contains("respirador") || norm.contains("ventilador") {
        return Some("respiradores");
    }
    if norm.contains("tomograf") {
        return Some("tomografos");
    }
    if norm.contains("dialis") {
        return Some("dialise");
    }
    let code_trim = co_equip.trim().trim_start_matches('0');
    match code_trim {
        "65" => Some("respiradores"),
        "3" => Some("tomografos"),
        "83" | "84" => Some("dialise"),
        _ => None,
    }
}

fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    const R_KM: f64 = 6371.0;
    let dlat = (lat2 - lat1).to_radians();
    let dlon = (lon2 - lon1).to_radians();
    let a = (dlat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (dlon / 2.0).sin().powi(2);
    2.0 * R_KM * a.sqrt().min(1.0).asin()
}

pub(super) fn infer_cnes_period_from_filename(path: &Path) -> (i64, Option<String>) {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let digits: String = name.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 4
        && let Ok(yr) = digits[..4].parse::<i64>()
        && (2020..=2035).contains(&yr)
    {
        let period = if digits.len() >= 6
            && let Ok(mm) = digits[4..6].parse::<u32>()
            && (1..=12).contains(&mm)
        {
            Some(format!("{yr}-{mm:02}"))
        } else {
            Some(yr.to_string())
        };
        return (yr, period);
    }
    (2026, None)
}

fn is_valid_ibge6(digits: &str) -> bool {
    digits.len() >= 6 && digits[..6].bytes().any(|b| b != b'0')
}

/// Pre-scans SUS beds, equipment, and workload tables in the ZIP before filtering
/// `tbEstabelecimento`, enabling CONCLA 3xxx and 2xxx SUS-contracted eligibility rules.
pub(super) fn prescan_sus_links_in_zip(
    archive: &mut zip::ZipArchive<File>,
    entries: &CnesBulkZipEntries,
) -> StoreResult<CnesSusLinkFlags> {
    let mut sus_beds_or_equip_units: HashSet<String> = HashSet::new();
    let mut sus_workload_units: HashSet<String> = HashSet::new();

    if let Some(idx) = entries.leito_idx {
        let entry = archive.by_index(idx).map_err(|e| {
            StoreError::BadRequest(format!(
                "Erro pré-varredura rlEstabComplementar/rlEstabLeito: {e}"
            ))
        })?;
        let _ = stream_csv_lines(entry, |hdr, cols| {
            let co_unidade = col_str(hdr, cols, "co_unidade");
            let qt_sus = col_str(hdr, cols, "qt_sus").parse::<i64>().unwrap_or(0);
            if !co_unidade.is_empty() && qt_sus > 0 {
                sus_beds_or_equip_units.insert(co_unidade.to_owned());
            }
            Ok(())
        })?;
    }

    if let Some(idx) = entries.rl_equip_idx {
        let entry = archive.by_index(idx).map_err(|e| {
            StoreError::BadRequest(format!("Erro pré-varredura rlEstabEquipamento: {e}"))
        })?;
        let _ = stream_csv_lines(entry, |hdr, cols| {
            let co_unidade = col_str(hdr, cols, "co_unidade");
            let ind_sus = col_str(hdr, cols, "ind_sus");
            let qt_uso = col_str(hdr, cols, "qt_uso").parse::<i64>().unwrap_or(0);
            if !co_unidade.is_empty()
                && qt_uso > 0
                && (ind_sus == "1" || ind_sus.eq_ignore_ascii_case("S"))
            {
                sus_beds_or_equip_units.insert(co_unidade.to_owned());
            }
            Ok(())
        })?;
    }

    if let Some(idx) = entries.carga_idx {
        let entry = archive.by_index(idx).map_err(|e| {
            StoreError::BadRequest(format!("Erro pré-varredura tbCargaHorariaSus: {e}"))
        })?;
        let _ = stream_csv_lines(entry, |hdr, cols| {
            let co_unidade = col_str(hdr, cols, "co_unidade");
            let sus_flag = col_str(hdr, cols, "tp_sus_nao_sus");
            if !co_unidade.is_empty() && sus_flag.eq_ignore_ascii_case("S") {
                sus_workload_units.insert(co_unidade.to_owned());
            }
            Ok(())
        })?;
    }

    Ok(CnesSusLinkFlags {
        sus_beds_or_equip_units,
        sus_workload_units,
    })
}

/// Streams and classifies `tbEstabelecimento` rows from the CNES bulk ZIP archive.
pub(super) fn parse_establishments_from_zip(
    archive: &mut zip::ZipArchive<File>,
    estab_idx: usize,
    mun_by_ibge6: &HashMap<&str, &TargetMunicipality>,
    centroids_by_ibge6: &HashMap<String, (f64, f64)>,
    sus_flags: &CnesSusLinkFlags,
) -> StoreResult<ParsedEstablishmentsResult> {
    let mut unit_to_mun: HashMap<String, String> = HashMap::new();
    let mut facilities_out: Vec<ParsedCnesBulkRow> = Vec::new();
    let mut cap_by_mun: HashMap<String, CnesMunCapacity> = HashMap::new();
    let mut private_sus_facilities_ingested = 0_usize;
    let mut private_2xxx_excluded = 0_usize;

    let entry = archive
        .by_index(estab_idx)
        .map_err(|e| StoreError::BadRequest(format!("Erro tbEstabelecimento: {e}")))?;
    let rows_read_estabelecimentos = stream_csv_lines(entry, |hdr, cols| {
        if !col_str(hdr, cols, "co_motivo_desab").is_empty() {
            return Ok(());
        }
        let co_mun = digits_only(col_str(hdr, cols, "co_municipio"));
        let codufmun = digits_only(col_str(hdr, cols, "codufmun"));
        let co_mun_gestor = digits_only(col_str(hdr, cols, "co_municipio_gestor"));
        let (ibge6, used_gestor_fallback) = if is_valid_ibge6(&co_mun) {
            (&co_mun[..6], false)
        } else if is_valid_ibge6(&codufmun) {
            (&codufmun[..6], false)
        } else if is_valid_ibge6(&co_mun_gestor) {
            (&co_mun_gestor[..6], true)
        } else {
            ("", false)
        };
        let Some(&mun) = mun_by_ibge6.get(ibge6) else {
            return Ok(());
        };
        let co_unidade = col_str(hdr, cols, "co_unidade");
        let nat = col_str(hdr, cols, "co_natureza_jur");
        let esf = col_str(hdr, cols, "co_esfera_administrativa");
        let gestao = col_str(hdr, cols, "tp_gestao");
        let razao = col_str(hdr, cols, "no_razao_social");
        let co_cnes = digits_only(col_str(hdr, cols, "co_cnes"));
        if co_cnes.is_empty() {
            return Ok(());
        }
        let raw_name = {
            let f = col_str(hdr, cols, "no_fantasia");
            if f.is_empty() { razao } else { f }
        };
        let name = if raw_name.is_empty() {
            format!("Unidade SUS {co_cnes}")
        } else {
            title_case_pt(raw_name)
        };
        let tp_unidade = col_str(hdr, cols, "tp_unidade").parse::<i64>().unwrap_or(0);
        let facility_type = classify_cnes_bulk_facility_type(tp_unidade, &name);
        let has_sus_beds_or_equip =
            !co_unidade.is_empty() && sus_flags.sus_beds_or_equip_units.contains(co_unidade);
        let has_sus_workload =
            !co_unidade.is_empty() && sus_flags.sus_workload_units.contains(co_unidade);
        let Some((sphere, is_private_sus_contracted)) = infer_bulk_cnes_sphere(
            nat,
            esf,
            gestao,
            razao,
            has_sus_beds_or_equip,
            has_sus_workload,
            tp_unidade,
            facility_type,
        ) else {
            if digits_only(nat).starts_with('2') {
                private_2xxx_excluded += 1;
            }
            return Ok(());
        };

        let street = col_str(hdr, cols, "no_logradouro");
        let num = col_str(hdr, cols, "nu_endereco");
        let bairro_raw = col_str(hdr, cols, "no_bairro");
        let bairro = (!bairro_raw.is_empty() && !bairro_raw.eq_ignore_ascii_case("NAO INFORMADO"))
            .then(|| title_case_pt(bairro_raw));
        let address = format_cnes_address(
            street,
            num,
            bairro.as_deref(),
            "Rede Pública SUS (CNES Bulk)",
        );
        let lat = col_str(hdr, cols, "nu_latitude")
            .replace(',', ".")
            .parse::<f64>()
            .ok()
            .filter(|v| (-35.0..=6.0).contains(v));
        let lon = col_str(hdr, cols, "nu_longitude")
            .replace(',', ".")
            .parse::<f64>()
            .ok()
            .filter(|v| (-75.0..=-32.0).contains(v));

        let mut meta_map = serde_json::Map::new();
        if gestao.eq_ignore_ascii_case("E")
            && is_valid_ibge6(&co_mun_gestor)
            && let (Some(flat), Some(flon)) = (lat, lon)
            && let Some(&(glat, glon)) = centroids_by_ibge6.get(&co_mun_gestor[..6])
        {
            let dist_km = haversine_km(flat, flon, glat, glon);
            if dist_km > 50.0 {
                meta_map.insert(String::from("gestor_location_divergence"), json!(true));
                meta_map.insert(String::from("tp_gestao"), json!("E"));
                meta_map.insert(String::from("co_municipio_gestor"), json!(&co_mun_gestor[..6]));
                meta_map.insert(
                    String::from("gestor_centroid_distance_km"),
                    json!((dist_km * 10.0).round() / 10.0),
                );
                meta_map.insert(
                    String::from("resolved_via_gestor_fallback"),
                    json!(used_gestor_fallback),
                );
                meta_map.insert(
                    String::from("gestor_divergence_note"),
                    json!(format!(
                        "Coordenadas ({flat:.4}, {flon:.4}) divergem {dist_km:.1} km do município gestor {} sob tp_gestao='E'",
                        &co_mun_gestor[..6]
                    )),
                );
            }
        }
        if is_private_sus_contracted {
            meta_map.insert(String::from("cnes_sphere_detail"), json!("private_sus_contracted"));
            meta_map.insert(String::from("private_sus_contracted"), json!(true));
            meta_map.insert(String::from("co_natureza_jur"), json!(digits_only(nat)));
        }
        let extra_meta = (!meta_map.is_empty()).then_some(Value::Object(meta_map));

        if !co_unidade.is_empty() {
            unit_to_mun.insert(co_unidade.to_owned(), mun.id.clone());
        }
        let mun_cap = cap_by_mun.entry(mun.id.clone()).or_default();
        mun_cap.facilities_count += 1;
        if is_private_sus_contracted {
            mun_cap.privados_sus_conveniados += 1;
            private_sus_facilities_ingested += 1;
        }
        if tp_unidade == 42 {
            mun_cap.samu_unidades_sediadas += 1;
        } else if tp_unidade == 76 {
            mun_cap.samu_centrais_regulacao += 1;
        }
        facilities_out.push(ParsedCnesBulkRow {
            mun_id: mun.id.clone(),
            uf: mun.uf.clone(),
            city_name: mun.name.clone(),
            facility: CnesFacility {
                cnes_code: co_cnes,
                name,
                facility_type,
                managing_sphere: sphere,
                address,
                neighborhood: bairro,
                lat,
                lon,
            },
            extra_meta,
        });
        Ok(())
    })?;

    Ok(ParsedEstablishmentsResult {
        rows_read_estabelecimentos,
        unit_to_mun,
        facilities_out,
        cap_by_mun,
        private_sus_facilities_ingested,
        private_2xxx_excluded,
    })
}

/// Streams `rlEstabComplementar`/`rlEstabLeito` and aggregates total, SUS, and UTI bed counts.
pub(super) fn parse_beds_from_zip(
    archive: &mut zip::ZipArchive<File>,
    leito_idx: Option<usize>,
    unit_to_mun: &HashMap<String, String>,
    cap_by_mun: &mut HashMap<String, CnesMunCapacity>,
) -> StoreResult<(usize, bool)> {
    let Some(idx) = leito_idx else {
        return Ok((0, false));
    };
    let mut has_typed_uti_cols = false;
    let entry = archive.by_index(idx).map_err(|e| {
        StoreError::BadRequest(format!("Erro rlEstabComplementar/rlEstabLeito: {e}"))
    })?;
    let rows_read = stream_csv_lines(entry, |hdr, cols| {
        if !has_typed_uti_cols
            && (hdr.contains_key("co_leito")
                || hdr.contains_key("ds_leito")
                || hdr.contains_key("no_leito"))
        {
            has_typed_uti_cols = true;
        }
        let co_unidade = col_str(hdr, cols, "co_unidade");
        let Some(mun_id) = unit_to_mun.get(co_unidade) else {
            return Ok(());
        };
        let qt_exist = col_str(hdr, cols, "qt_exist").parse::<i64>().unwrap_or(0).max(0);
        let qt_sus = col_str(hdr, cols, "qt_sus").parse::<i64>().unwrap_or(0).max(0);
        let tp_leito = {
            let t = col_str(hdr, cols, "co_tipo_leito");
            if t.is_empty() { col_str(hdr, cols, "tp_leito") } else { t }
        };
        let co_leito = col_str(hdr, cols, "co_leito");
        let ds_leito = {
            let d = col_str(hdr, cols, "ds_leito");
            if d.is_empty() { col_str(hdr, cols, "no_leito") } else { d }
        };
        let is_uti = tp_leito == "3"
            || matches!(
                co_leito,
                "74" | "75" | "76" | "77" | "78" | "79" | "80" | "81" | "82" | "83" | "85" | "86"
            )
            || normalize_pt_ascii(ds_leito).contains("uti");
        let entry_cap = cap_by_mun.entry(mun_id.clone()).or_default();
        entry_cap.leitos_total += qt_exist;
        entry_cap.leitos_sus += qt_sus;
        if is_uti {
            entry_cap.leitos_uti_sus += qt_sus;
            entry_cap.leitos_uti_total += qt_exist;
            match classify_uti_bed_age_group(co_leito, ds_leito) {
                Some("adulto") => entry_cap.leitos_uti_adulto_sus += qt_sus,
                Some("pediatrico") => entry_cap.leitos_uti_pediatrico_sus += qt_sus,
                Some("neonatal") => entry_cap.leitos_uti_neonatal_sus += qt_sus,
                _ => {}
            }
        }
        Ok(())
    })?;
    Ok((rows_read, has_typed_uti_cols))
}

/// Streams `tbCargaHorariaSus` to aggregate unique SUS professionals, teams, and contracted hours.
pub(super) fn parse_workload_from_zip(
    archive: &mut zip::ZipArchive<File>,
    carga_idx: Option<usize>,
    unit_to_mun: &HashMap<String, String>,
    run_salt: &str,
    cap_by_mun: &mut HashMap<String, CnesMunCapacity>,
) -> StoreResult<WorkloadScanResult> {
    let Some(idx) = carga_idx else {
        return Ok(WorkloadScanResult {
            rows_read: 0,
            has_carga_amb_col: false,
            has_carga_hosp_col: false,
            has_carga_outros_col: false,
        });
    };
    let mut has_carga_amb_col = false;
    let mut has_carga_hosp_col = false;
    let mut has_carga_outros_col = false;
    let amb_names = [
        "qt_carga_horaria_amb",
        "qt_carga_horaria_ambulatorial",
        "carga_horaria_amb",
    ];
    let hosp_names = [
        "qt_carga_horaria_hosp",
        "qt_carga_horaria_hospitalar",
        "carga_horaria_hosp",
    ];
    let outros_names = [
        "qt_carga_horaria_outros",
        "qt_carga_horaria_outras",
        "carga_horaria_outros",
    ];

    let entry = archive
        .by_index(idx)
        .map_err(|e| StoreError::BadRequest(format!("Erro tbCargaHorariaSus: {e}")))?;
    let rows_read = stream_csv_lines(entry, |hdr, cols| {
        let get_any = |names: &[&str]| -> Option<&str> {
            names.iter().find_map(|&n| {
                hdr.get(n)
                    .and_then(|&i| cols.get(i))
                    .map(|s| s.trim())
            })
        };
        if !has_carga_amb_col && amb_names.iter().any(|n| hdr.contains_key(*n)) {
            has_carga_amb_col = true;
        }
        if !has_carga_hosp_col && hosp_names.iter().any(|n| hdr.contains_key(*n)) {
            has_carga_hosp_col = true;
        }
        if !has_carga_outros_col && outros_names.iter().any(|n| hdr.contains_key(*n)) {
            has_carga_outros_col = true;
        }
        let co_unidade = col_str(hdr, cols, "co_unidade");
        let Some(mun_id) = unit_to_mun.get(co_unidade) else {
            return Ok(());
        };
        let sus_flag = col_str(hdr, cols, "tp_sus_nao_sus");
        if !sus_flag.is_empty() && !sus_flag.eq_ignore_ascii_case("S") {
            return Ok(());
        }
        let entry_cap = cap_by_mun.entry(mun_id.clone()).or_default();
        let prof_id = col_str(hdr, cols, "co_profissional_sus");
        if is_valid_cnes_id(prof_id) {
            entry_cap
                .profissionais_hashes
                .insert(hash_ephemeral_u128(run_salt, prof_id));
        }
        let eq_id = col_str(hdr, cols, "co_equipe");
        if is_valid_cnes_id(eq_id) {
            entry_cap
                .equipes_hashes
                .insert(hash_ephemeral_u128(run_salt, eq_id));
        }
        if let Some(amb_raw) = get_any(&amb_names)
            && let Ok(h) = amb_raw.parse::<i64>()
            && h > 0
        {
            entry_cap.carga_horaria_amb_h += h;
        }
        if let Some(hosp_raw) = get_any(&hosp_names)
            && let Ok(h) = hosp_raw.parse::<i64>()
            && h > 0
        {
            entry_cap.carga_horaria_hosp_h += h;
        }
        if let Some(outros_raw) = get_any(&outros_names)
            && let Ok(h) = outros_raw.parse::<i64>()
            && h > 0
        {
            entry_cap.carga_horaria_outros_h += h;
        }
        Ok(())
    })?;

    Ok(WorkloadScanResult {
        rows_read,
        has_carga_amb_col,
        has_carga_hosp_col,
        has_carga_outros_col,
    })
}

/// Streams `tbEquipamento` and `rlEstabEquipamento` to count critical SUS-linked equipment.
pub(super) fn parse_equipment_from_zip(
    archive: &mut zip::ZipArchive<File>,
    tb_equip_idx: Option<usize>,
    rl_equip_idx: Option<usize>,
    unit_to_mun: &HashMap<String, String>,
    cap_by_mun: &mut HashMap<String, CnesMunCapacity>,
) -> StoreResult<usize> {
    let mut equip_names_by_code: HashMap<String, String> = HashMap::new();
    if let Some(idx) = tb_equip_idx {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro tbEquipamento: {e}")))?;
        let _ = stream_csv_lines(entry, |hdr, cols| {
            let cod = col_str(hdr, cols, "co_equipamento");
            let desc = {
                let d = col_str(hdr, cols, "ds_equipamento");
                if d.is_empty() { col_str(hdr, cols, "no_equipamento") } else { d }
            };
            if !cod.is_empty() && !desc.is_empty() {
                equip_names_by_code.insert(cod.to_owned(), desc.to_owned());
                let trimmed = cod.trim_start_matches('0');
                if !trimmed.is_empty() {
                    equip_names_by_code.insert(trimmed.to_owned(), desc.to_owned());
                }
            }
            Ok(())
        })?;
    }

    let Some(idx) = rl_equip_idx else {
        return Ok(0);
    };
    let entry = archive
        .by_index(idx)
        .map_err(|e| StoreError::BadRequest(format!("Erro rlEstabEquipamento: {e}")))?;
    stream_csv_lines(entry, |hdr, cols| {
        let co_unidade = col_str(hdr, cols, "co_unidade");
        let Some(mun_id) = unit_to_mun.get(co_unidade) else {
            return Ok(());
        };
        let sus_qty = if hdr.contains_key("qt_sus") {
            col_str(hdr, cols, "qt_sus").parse::<i64>().unwrap_or(0).max(0)
        } else {
            let sus_flag = {
                let s = col_str(hdr, cols, "ind_sus");
                if s.is_empty() { col_str(hdr, cols, "tp_sus_nao_sus") } else { s }
            };
            if !sus_flag.is_empty()
                && !sus_flag.eq_ignore_ascii_case("S")
                && sus_flag != "1"
            {
                0
            } else {
                let uso = col_str(hdr, cols, "qt_uso").parse::<i64>().unwrap_or(0).max(0);
                if uso > 0 {
                    uso
                } else {
                    let ex = col_str(hdr, cols, "qt_existente");
                    if ex.is_empty() { col_str(hdr, cols, "qt_exist") } else { ex }
                        .parse::<i64>()
                        .unwrap_or(0)
                        .max(0)
                }
            }
        };
        if sus_qty <= 0 {
            return Ok(());
        }
        let co_equip = {
            let c = col_str(hdr, cols, "co_equipamento");
            if c.is_empty() { col_str(hdr, cols, "co_tipo_equipamento") } else { c }
        };
        let ds_equip = {
            let d = col_str(hdr, cols, "ds_equipamento");
            if !d.is_empty() {
                d
            } else {
                equip_names_by_code
                    .get(co_equip)
                    .or_else(|| equip_names_by_code.get(co_equip.trim_start_matches('0')))
                    .map(String::as_str)
                    .unwrap_or("")
            }
        };
        if let Some(kind) = classify_critical_equipment(co_equip, ds_equip) {
            let entry_cap = cap_by_mun.entry(mun_id.clone()).or_default();
            match kind {
                "respiradores" => entry_cap.equip_respiradores_sus += sus_qty,
                "tomografos" => entry_cap.equip_tomografos_sus += sus_qty,
                "dialise" => entry_cap.equip_dialise_sus += sus_qty,
                _ => {}
            }
        }
        Ok(())
    })
}

/// Streams `tbEquipe` / `rlEstabEquipe` to count unique active ESF/SUS teams per municipality.
///
/// When `tbEquipe` yields valid team records, those canonical deduplicated team IDs replace
/// provisional `co_equipe` entries gathered from `tbCargaHorariaSus`, preventing 2x double-counting
/// between `seq_equipe`/`co_ine` and `co_equipe`.
pub(super) fn parse_teams_from_zip(
    archive: &mut zip::ZipArchive<File>,
    equipe_idx: Option<usize>,
    unit_to_mun: &HashMap<String, String>,
    mun_by_ibge6: &HashMap<&str, &TargetMunicipality>,
    run_salt: &str,
    cap_by_mun: &mut HashMap<String, CnesMunCapacity>,
) -> StoreResult<()> {
    let Some(idx) = equipe_idx else {
        return Ok(());
    };
    let entry = archive
        .by_index(idx)
        .map_err(|e| StoreError::BadRequest(format!("Erro tbEquipe: {e}")))?;
    let mut team_hashes_by_mun: HashMap<String, HashSet<u128>> = HashMap::new();
    let _ = stream_csv_lines(entry, |hdr, cols| {
        let cu = col_str(hdr, cols, "co_unidade");
        let mun_opt = if let Some(mid) = unit_to_mun.get(cu) {
            Some(mid.as_str())
        } else {
            let ib6 = digits_only(col_str(hdr, cols, "co_municipio"));
            mun_by_ibge6.get(ib6.as_str()).map(|m| m.id.as_str())
        };
        let Some(mun_id) = mun_opt else {
            return Ok(());
        };
        let dt_desat = col_str(hdr, cols, "dt_desativacao");
        if !dt_desat.is_empty() && is_valid_cnes_id(dt_desat) {
            return Ok(());
        }
        let ine = {
            let c1 = col_str(hdr, cols, "co_ine");
            if is_valid_cnes_id(c1) {
                c1
            } else {
                let c2 = col_str(hdr, cols, "cd_ine");
                if is_valid_cnes_id(c2) {
                    c2
                } else {
                    col_str(hdr, cols, "nu_ine")
                }
            }
        };
        let co_eq = col_str(hdr, cols, "co_equipe");
        let seq = col_str(hdr, cols, "seq_equipe");
        let canonical = if is_valid_cnes_id(ine) {
            format!("ine:{ine}")
        } else if is_valid_cnes_id(co_eq) {
            format!("eq:{co_eq}")
        } else if is_valid_cnes_id(seq) {
            let area = col_str(hdr, cols, "co_area");
            if is_valid_cnes_id(area) {
                format!("seq:{area}:{seq}")
            } else {
                format!("seq:{seq}")
            }
        } else {
            return Ok(());
        };
        team_hashes_by_mun
            .entry(mun_id.to_owned())
            .or_default()
            .insert(hash_ephemeral_u128(run_salt, &canonical));
        Ok(())
    })?;
    if !team_hashes_by_mun.is_empty() {
        for cap in cap_by_mun.values_mut() {
            cap.equipes_hashes.clear();
        }
        for (mun_id, hashes) in team_hashes_by_mun {
            cap_by_mun.entry(mun_id).or_default().equipes_hashes = hashes;
        }
    }
    Ok(())
}

/// Convenience wrapper generating an ephemeral per-run salt for hashing professional/team IDs.
pub(super) fn new_ephemeral_run_salt() -> String {
    generate_ephemeral_run_salt()
}
