#![forbid(unsafe_code)]

//! Curador Local do Banco de Imagens Hero (`web/assets/hero/`).
//!
//! Baixa miniaturas livres oficiais (Wikidata P1585/P18 + Wikipedia PT + Wikimedia Commons 960px),
//! valida magic bytes (`JPEG`/`PNG`/`WebP`) e filtra brasões/bandeiras/mapas para popular
//! `web/assets/hero/cities/<ibge7>.<ext>` e `web/assets/hero/manifest.json` para as 27 capitais/UFs.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::http::{apply_env_ca_roots, build_http_client, percent_encode_query};
use crate::national::orchestrator::BRAZIL_STATES;

const MAX_HERO_BYTES: usize = 2_621_440;
const WIKIMEDIA_THUMB_WIDTH: u32 = 960;
const MAX_CREDIT_CHARS: usize = 80;
const ALLOWED_IMAGE_HOSTS: [&str; 2] = ["upload.wikimedia.org", "thumb.wikimedia.org"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeroBankSyncReport {
    pub output_dir: String,
    pub capitals_targeted: usize,
    pub capitals_ready: usize,
    pub capitals_downloaded: usize,
    pub capitals_reused: usize,
    pub ufs_mapped: usize,
    pub failed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ManifestEntry {
    file: String,
    city_name: String,
    uf: String,
    credit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    license: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    height: Option<u32>,
}

struct CommonsCandidate {
    thumb_url: String,
    credit: Option<String>,
    license: Option<String>,
    page_url: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
}

fn is_unsuitable_filename(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    let bad_exts = [".svg", ".tif", ".tiff", ".pdf", ".ogg", ".ogv", ".webm", ".gif"];
    if bad_exts.iter().any(|ext| lower.ends_with(ext)) {
        return true;
    }
    let bad_terms = [
        "brasao",
        "brasão",
        "bandeira",
        "flag",
        "coat_of_arms",
        "coat of arms",
        "wappen",
        "escudo",
        "locator",
        "location_map",
        "location map",
        "map_of",
        "mapa",
        "municip_",
        "mesorregi",
        "microrregi",
        "regiao_imediata",
        "região_imediata",
        "blank_",
        "no_image",
        "placeholder",
        "sin_imagen",
        "silhouette",
    ];
    bad_terms.iter().any(|term| lower.contains(term))
}

fn is_allowed_url(raw: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(raw.trim()) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    matches!(
        parsed.host_str(),
        Some(h) if ALLOWED_IMAGE_HOSTS.iter().any(|allowed| h.eq_ignore_ascii_case(allowed))
    )
}

pub fn detect_hero_ext(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some("jpg");
    }
    if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1A\n" {
        return Some("png");
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("webp");
    }
    None
}

fn strip_html_for_credit(raw: &str) -> Option<String> {
    let mut plain = String::with_capacity(raw.len());
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                plain.push(' ');
            }
            _ if !in_tag => plain.push(ch),
            _ => {}
        }
    }
    let decoded = plain
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&nbsp;", " ");

    let normalized: String = decoded.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return None;
    }
    let count = trimmed.chars().count();
    if count <= MAX_CREDIT_CHARS {
        return Some(trimmed.to_owned());
    }
    let mut out: String = trimmed.chars().take(MAX_CREDIT_CHARS - 1).collect();
    out.push('…');
    Some(out)
}

async fn get_json(client: &reqwest::Client, url: &str) -> Result<Value, String> {
    let resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {} em {url}", resp.status()));
    }
    resp.json::<Value>().await.map_err(|e| e.to_string())
}

async fn fetch_commons_candidate(
    client: &reqwest::Client,
    file_name: &str,
) -> Result<Option<CommonsCandidate>, String> {
    let clean = file_name
        .trim()
        .trim_start_matches("File:")
        .trim_start_matches("Arquivo:")
        .trim();
    if is_unsuitable_filename(clean) {
        return Ok(None);
    }
    let enc = percent_encode_query(&format!("File:{clean}"));
    let url = format!(
        "https://commons.wikimedia.org/w/api.php?action=query&titles={enc}&prop=imageinfo&iiprop=url%7Cextmetadata%7Csize%7Cmime&iiurlwidth={WIKIMEDIA_THUMB_WIDTH}&format=json"
    );
    let val = get_json(client, &url).await?;
    let Some(pages) = val.pointer("/query/pages").and_then(Value::as_object) else {
        return Ok(None);
    };
    for page in pages.values() {
        let Some(ii) = page
            .get("imageinfo")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        else {
            continue;
        };
        let mime = ii.get("mime").and_then(Value::as_str).unwrap_or("");
        if !matches!(mime, "image/jpeg" | "image/png" | "image/webp") {
            continue;
        }
        let thumb_url = ii
            .get("thumburl")
            .and_then(Value::as_str)
            .or_else(|| ii.get("url").and_then(Value::as_str))
            .map(str::trim)
            .unwrap_or("");
        if !is_allowed_url(thumb_url) {
            continue;
        }
        let width = ii
            .get("thumbwidth")
            .and_then(Value::as_u64)
            .or_else(|| ii.get("width").and_then(Value::as_u64))
            .and_then(|n| u32::try_from(n).ok());
        let height = ii
            .get("thumbheight")
            .and_then(Value::as_u64)
            .or_else(|| ii.get("height").and_then(Value::as_u64))
            .and_then(|n| u32::try_from(n).ok());
        if let (Some(w), Some(h)) = (width, height)
            && h > w.saturating_mul(2)
        {
            continue;
        }
        let ext = ii.get("extmetadata");
        let credit = ext
            .and_then(|m| m.get("Artist"))
            .and_then(|a| a.get("value"))
            .and_then(Value::as_str)
            .and_then(strip_html_for_credit);
        let license = ext
            .and_then(|m| m.get("LicenseShortName"))
            .and_then(|l| l.get("value"))
            .and_then(Value::as_str)
            .and_then(strip_html_for_credit);
        let page_url = ii
            .get("descriptionurl")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|u| u.starts_with("https://"))
            .map(str::to_owned);

        return Ok(Some(CommonsCandidate {
            thumb_url: thumb_url.to_owned(),
            credit,
            license,
            page_url,
            width,
            height,
        }));
    }
    Ok(None)
}

async fn resolve_capital_media(
    api_client: &reqwest::Client,
    img_client: &reqwest::Client,
    ibge_code: &str,
    city_name: &str,
    state_name: &str,
) -> Result<(Vec<u8>, &'static str, CommonsCandidate), String> {
    let encoded_stmt = percent_encode_query(&format!("haswbstatement:P1585={ibge_code}"));
    let search_url = format!(
        "https://www.wikidata.org/w/api.php?action=query&list=search&srsearch={encoded_stmt}&format=json&srlimit=1"
    );
    let mut p18_files: Vec<String> = Vec::new();
    let mut ptwiki_title: Option<String> = None;

    if let Ok(search_val) = get_json(api_client, &search_url).await
        && let Some(qid) = search_val
            .pointer("/query/search/0/title")
            .and_then(Value::as_str)
    {
        let ent_url = format!(
            "https://www.wikidata.org/w/api.php?action=wbgetentities&ids={}&props=claims|sitelinks&sitefilter=ptwiki&format=json",
            percent_encode_query(qid)
        );
        if let Ok(ent_val) = get_json(api_client, &ent_url).await
            && let Some(entity) = ent_val.get("entities").and_then(|e| e.get(qid))
        {
            if let Some(claims) = entity.pointer("/claims/P18").and_then(Value::as_array) {
                for c in claims.iter().take(4) {
                    if let Some(fname) = c
                        .pointer("/mainsnak/datavalue/value")
                        .and_then(Value::as_str)
                    {
                        p18_files.push(fname.to_owned());
                    }
                }
            }
            ptwiki_title = entity
                .pointer("/sitelinks/ptwiki/title")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
    }

    let mut candidate: Option<CommonsCandidate> = None;
    for f in p18_files {
        if let Ok(Some(c)) = fetch_commons_candidate(api_client, &f).await {
            candidate = Some(c);
            break;
        }
    }

    if candidate.is_none() {
        let mut attempts = Vec::new();
        if let Some(t) = ptwiki_title {
            attempts.push(t);
        }
        attempts.push(format!("{city_name} ({state_name})"));
        attempts.push(city_name.to_owned());
        for title in attempts {
            let enc = percent_encode_query(&title);
            let wp_url = format!(
                "https://pt.wikipedia.org/w/api.php?action=query&titles={enc}&redirects=1&prop=pageimages&piprop=name&pithumbsize={WIKIMEDIA_THUMB_WIDTH}&pilicense=free&format=json"
            );
            if let Ok(val) = get_json(api_client, &wp_url).await
                && let Some(pages) = val.pointer("/query/pages").and_then(Value::as_object)
            {
                for page in pages.values() {
                    if let Some(name) = page.get("pageimage").and_then(Value::as_str)
                        && let Ok(Some(c)) = fetch_commons_candidate(api_client, name).await
                    {
                        candidate = Some(c);
                        break;
                    }
                }
            }
            if candidate.is_some() {
                break;
            }
        }
    }

    let chosen = candidate.ok_or_else(|| format!("Nenhuma imagem elegível encontrada para {city_name}"))?;
    let resp = img_client
        .get(&chosen.thumb_url)
        .send()
        .await
        .map_err(|e| format!("Falha ao baixar {}: {e}", chosen.thumb_url))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {} ao baixar thumbnail", resp.status()));
    }
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?.to_vec();
    if bytes.is_empty() || bytes.len() > MAX_HERO_BYTES {
        return Err(format!("Tamanho inválido: {} bytes", bytes.len()));
    }
    let ext = detect_hero_ext(&bytes)
        .ok_or_else(|| String::from("Formato binário não é JPEG/PNG/WebP"))?;
    Ok((bytes, ext, chosen))
}

/// Baixa/atualiza o banco curado local das 27 capitais brasileiras (e mapeamento das 27 UFs)
/// em `<output_dir>/cities/<ibge7>.<ext>` + `<output_dir>/manifest.json`.
pub async fn sync_capitals_hero_bank(output_dir: &Path) -> Result<HeroBankSyncReport, String> {
    let cities_dir = output_dir.join("cities");
    std::fs::create_dir_all(&cities_dir)
        .map_err(|e| format!("Erro ao criar {}: {e}", cities_dir.display()))?;

    let manifest_path = output_dir.join("manifest.json");
    let existing_manifest: Option<Value> = std::fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());

    let api_client = build_http_client(20).map_err(|e| e.to_string())?;
    let img_builder = apply_env_ca_roots(
        reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent("CapibaCivicTech/0.2 (https://github.com/0b3st4f3r4/capiba)")
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 3 {
                    return attempt.stop();
                }
                if is_allowed_url(attempt.url().as_str()) {
                    attempt.follow()
                } else {
                    attempt.stop()
                }
            })),
    );
    let img_client = img_builder.build().map_err(|e| e.to_string())?;

    let mut cities_map: BTreeMap<String, ManifestEntry> = BTreeMap::new();
    let mut ufs_map: BTreeMap<String, ManifestEntry> = BTreeMap::new();
    let mut downloaded = 0_usize;
    let mut reused = 0_usize;
    let mut failed: Vec<String> = Vec::new();

    for st in BRAZIL_STATES {
        let ibge = st.capital_ibge;
        let existing_entry = existing_manifest
            .as_ref()
            .and_then(|m| m.pointer(&format!("/cities/{ibge}")))
            .and_then(|v| serde_json::from_value::<ManifestEntry>(v.clone()).ok())
            .filter(|e| output_dir.join(&e.file).is_file());

        if let Some(entry) = existing_entry {
            cities_map.insert(ibge.to_owned(), entry.clone());
            ufs_map.insert(st.uf.to_owned(), entry);
            reused += 1;
            continue;
        }

        let mut last_err = None;
        let mut ok_res = None;
        for attempt in 0..2 {
            match resolve_capital_media(&api_client, &img_client, ibge, st.capital, st.name).await {
                Ok(res) => {
                    ok_res = Some(res);
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt == 0 {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                }
            }
        }

        match ok_res {
            Some((bytes, ext, chosen)) => {
                let rel_file = format!("cities/{ibge}.{ext}");
                let abs_file = output_dir.join(&rel_file);
                std::fs::write(&abs_file, &bytes)
                    .map_err(|e| format!("Falha ao gravar {}: {e}", abs_file.display()))?;
                let entry = ManifestEntry {
                    file: rel_file,
                    city_name: st.capital.to_owned(),
                    uf: st.uf.to_owned(),
                    credit: chosen
                        .credit
                        .unwrap_or_else(|| format!("Wikimedia Commons · {}", st.capital)),
                    license: chosen.license,
                    page_url: chosen.page_url,
                    width: chosen.width,
                    height: chosen.height,
                };
                cities_map.insert(ibge.to_owned(), entry.clone());
                ufs_map.insert(st.uf.to_owned(), entry);
                downloaded += 1;
            }
            None => {
                failed.push(format!(
                    "{}/{} ({}): {}",
                    st.capital,
                    st.uf,
                    ibge,
                    last_err.unwrap_or_else(|| String::from("erro desconhecido"))
                ));
            }
        }

        tokio::time::sleep(Duration::from_millis(180)).await;
    }

    let manifest_json = json!({
        "version": 1,
        "description": "Banco curado local para imagens de fundo do hero por codigo IBGE (7 digitos) e fallback por UF (27 capitais).",
        "cities": cities_map,
        "ufs": ufs_map,
    });
    let pretty = serde_json::to_vec_pretty(&manifest_json)
        .map_err(|e| format!("Falha ao serializar manifest.json: {e}"))?;
    std::fs::write(&manifest_path, pretty)
        .map_err(|e| format!("Falha ao gravar manifest.json: {e}"))?;

    Ok(HeroBankSyncReport {
        output_dir: output_dir.display().to_string(),
        capitals_targeted: BRAZIL_STATES.len(),
        capitals_ready: cities_map.len(),
        capitals_downloaded: downloaded,
        capitals_reused: reused,
        ufs_mapped: ufs_map.len(),
        failed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsuitable_filenames_and_allows_clean_photos() {
        for bad in [
            "",
            "   ",
            "Recife.svg",
            "Foto.GIF",
            "Brasao_Recife.jpg",
            "Bandeira_SP.png",
            "Mapa_PE_2024.jpg",
            "Location_map_Brasil.png",
            "no_image_placeholder.webp",
        ] {
            assert!(is_unsuitable_filename(bad), "should reject {bad}");
        }

        for good in [
            "Recife_skyline_2024.jpg",
            "Marco_Zero_Pernambuco.png",
            "Olinda_Centro_Historico.webp",
        ] {
            assert!(!is_unsuitable_filename(good), "should accept {good}");
        }
    }

    #[test]
    fn host_whitelist_requires_https_wikimedia_hosts() {
        assert!(is_allowed_url(
            "https://upload.wikimedia.org/wikipedia/commons/a/a1/Recife.jpg"
        ));
        assert!(is_allowed_url(
            "https://thumb.wikimedia.org/wikipedia/commons/thumb/a/a1/Recife.jpg/960px-Recife.jpg"
        ));
        assert!(!is_allowed_url(
            "http://upload.wikimedia.org/wikipedia/commons/a/a1/Recife.jpg"
        ));
        assert!(!is_allowed_url("https://evil.example/Recife.jpg"));
        assert!(!is_allowed_url("not a valid url"));
    }

    #[test]
    fn detect_hero_ext_checks_magic_bytes_strictly() {
        assert_eq!(detect_hero_ext(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("jpg"));
        assert_eq!(
            detect_hero_ext(b"\x89PNG\r\n\x1A\n\x00\x00"),
            Some("png")
        );
        assert_eq!(detect_hero_ext(b"RIFF\x12\x34\x56\x78WEBPdata"), Some("webp"));
        assert_eq!(detect_hero_ext(b"<svg></svg>"), None);
        assert_eq!(detect_hero_ext(b"\xFF\xD8"), None);
    }

    #[test]
    fn strip_html_for_credit_decodes_entities_collapses_spaces_and_truncates() {
        assert_eq!(strip_html_for_credit("  <b></b>  "), None);
        assert_eq!(
            strip_html_for_credit("<a href=\"#\">João &amp; Maria&#39;s&nbsp;Photo</a>"),
            Some(String::from("João & Maria's Photo"))
        );

        let long = format!("<p>{}</p>", "a".repeat(MAX_CREDIT_CHARS + 15));
        let truncated = strip_html_for_credit(&long).expect("non-empty");
        assert_eq!(truncated.chars().count(), MAX_CREDIT_CHARS);
        assert!(truncated.ends_with('…'));
    }
}
