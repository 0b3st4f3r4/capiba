#![forbid(unsafe_code)]

//! Banco híbrido soberano de imagens para o hero territorial de cada município (5.570 cidades).
//!
//! Prioridade de resolução (tudo servido via mesma origem `'self'` para preservar CSP `img-src 'self'`
//! e privacidade cidadã sem vazamento de IP para terceiros):
//! 1. Curadoria local (`<static_data_dir>/hero/` ou `web/assets/hero/cities/` + `manifest.json`)
//! 2. Cache persistente em disco (`<dir_do_db>/hero-cache/`) com TTL (30d acerto / 7d ausência)
//! 3. Proxy backend sob demanda (Wikidata P1585 -> P18 -> ptwiki pageimages -> Wikimedia Commons 960px)
//! 4. Fallback vetorial editorial offline por bioma/UF no frontend (sem falha visual)

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use capiba_etl::brazil::BRAZIL_STATES;
use capiba_etl::common::http::{build_http_client, percent_encode_query};
use capiba_store::env_file::get_env_var;
use capiba_store::error::StoreError;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ApiResult;
use crate::state::AppState;

const MAX_HERO_IMAGE_BYTES: usize = 2_621_440; // 2.5 MiB
const HERO_CACHE_OK_TTL_SECS: u64 = 30 * 24 * 3600;
const HERO_CACHE_MISS_TTL_SECS: u64 = 7 * 24 * 3600;
const WIKIMEDIA_THUMB_WIDTH: u32 = 960;
const MAX_CREDIT_CHARS: usize = 80;
const HERO_DISCOVERY_STRATEGY_VERSION: u8 = 2;

const ALLOWED_IMAGE_HOSTS: [&str; 2] = ["upload.wikimedia.org", "thumb.wikimedia.org"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeroImageMetaResp {
    pub territory_id: String,
    pub ibge_code: Option<String>,
    pub city_name: String,
    pub uf: Option<String>,
    pub available: bool,
    pub source: String,
    pub image_url: Option<String>,
    pub credit: Option<String>,
    pub license: Option<String>,
    pub page_url: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedHeroMeta {
    status: String, // "ok" | "miss"
    content_type: Option<String>,
    credit: Option<String>,
    license: Option<String>,
    page_url: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    fetched_at: u64,
    #[serde(default)]
    strategy_version: u8,
}

#[derive(Debug, Clone)]
struct ResolvedHeroMunicipality {
    municipality_id: String,
    city_name: String,
    uf: Option<String>,
    state_name: Option<String>,
    ibge_code: Option<String>,
}

struct LocalCuratedHero {
    bytes: Vec<u8>,
    content_type: &'static str,
    credit: String,
    license: Option<String>,
    page_url: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
}

static CITY_FETCH_LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

fn city_fetch_lock(key: &str) -> Arc<tokio::sync::Mutex<()>> {
    let map = CITY_FETCH_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = match map.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.len() > 4096 {
        guard.retain(|_, lock| Arc::strong_count(lock) > 1);
    }
    guard
        .entry(key.to_owned())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn sanitize_cache_key(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(80)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

pub fn is_unsuitable_city_image_filename(name: &str) -> bool {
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
        "crystal_clear",
        "crystal clear",
        "codex_icon",
        "codex icon",
        "disambig",
        "red_pog",
        "red pog",
        "ambox",
        "commons-logo",
        "wikibooks",
        "wikisource",
        "wikinews",
        "wiktionary",
        "nuvola",
        "question_book",
        "symbol_",
        "padlock",
        "edit-clear",
        "gnome-",
        "tango",
        "stub",
        "icon_",
        "_icon",
        "logo",
        "hino",
        "localizacao",
        "localização",
        "pe-mapa",
        "-mapa-",
    ];
    bad_terms.iter().any(|term| lower.contains(term))
}

pub fn is_allowed_image_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    matches!(
        parsed.host_str(),
        Some(host) if ALLOWED_IMAGE_HOSTS.iter().any(|allowed| host.eq_ignore_ascii_case(allowed))
    )
}

pub fn detect_image_content_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some("image/jpeg");
    }
    if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1A\n" {
        return Some("image/png");
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

pub fn strip_html_for_credit(raw: &str) -> Option<String> {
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
    let mut out: String = trimmed.chars().take(MAX_CREDIT_CHARS.saturating_sub(1)).collect();
    out.push('…');
    Some(out)
}

fn infer_content_type_from_ext(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "webp" => Some("image/webp"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "png" => Some("image/png"),
        _ => None,
    }
}

fn hero_cache_dir(state: &AppState) -> PathBuf {
    state
        .db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("data"))
        .join("hero-cache")
}

fn remote_fetch_enabled(state: &AppState) -> bool {
    if state.search.online_server_override == Some(false) {
        return false;
    }
    if let Some(raw) = get_env_var("CAPIBA_HERO_REMOTE_FETCH") {
        let lower = raw.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "0" | "false" | "no" | "off") {
            return false;
        }
    }
    true
}

fn state_name_for_uf(uf: &str) -> Option<&'static str> {
    BRAZIL_STATES
        .iter()
        .find(|s| s.uf.eq_ignore_ascii_case(uf))
        .map(|s| s.name)
}

async fn resolve_territory_for_hero(
    state: &AppState,
    territory_id: &str,
) -> ApiResult<ResolvedHeroMunicipality> {
    let tid = territory_id.trim();
    if tid.is_empty() {
        return Err(StoreError::BadRequest(String::from("territory_id vazio.")).into());
    }
    let info = state
        .oltp
        .resolve_municipality_info(tid)
        .await?
        .ok_or_else(|| {
            StoreError::NotFound(format!("Território não encontrado para imagem hero: {tid}"))
        })?;
    let state_name = info
        .state_name
        .or_else(|| info.uf.as_deref().and_then(state_name_for_uf).map(str::to_owned));
    Ok(ResolvedHeroMunicipality {
        municipality_id: info.municipality_id,
        city_name: info.city_name,
        uf: info.uf,
        state_name,
        ibge_code: info.ibge_code,
    })
}

fn find_local_curated_hero(
    state: &AppState,
    info: &ResolvedHeroMunicipality,
    requested_tid: &str,
) -> Option<LocalCuratedHero> {
    let manifest_path = state
        .web_dir
        .join("assets")
        .join("hero")
        .join("manifest.json");
    let manifest = fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());

    let mut candidate_keys: Vec<String> = Vec::new();
    if let Some(ref ibge) = info.ibge_code
        && let Some(k) = sanitize_cache_key(ibge)
    {
        candidate_keys.push(k);
    }
    if let Some(k) = sanitize_cache_key(&info.municipality_id)
        && !candidate_keys.contains(&k)
    {
        candidate_keys.push(k);
    }
    if let Some(k) = sanitize_cache_key(requested_tid)
        && !candidate_keys.contains(&k)
    {
        candidate_keys.push(k);
    }

    let search_dirs = [
        state.static_data_dir.join("hero"),
        state.web_dir.join("assets").join("hero").join("cities"),
    ];
    let exts = ["webp", "jpg", "jpeg", "png"];

    for dir in &search_dirs {
        for key in &candidate_keys {
            for ext in exts {
                let path = dir.join(format!("{key}.{ext}"));
                let Ok(bytes) = fs::read(&path) else {
                    continue;
                };
                if bytes.is_empty() || bytes.len() > MAX_HERO_IMAGE_BYTES {
                    continue;
                }
                let Some(content_type) =
                    detect_image_content_type(&bytes).or_else(|| infer_content_type_from_ext(&path))
                else {
                    continue;
                };
                let entry = manifest
                    .as_ref()
                    .and_then(|m| m.get("cities"))
                    .and_then(|c| c.get(key.as_str()));
                let credit = entry
                    .and_then(|e| e.get("credit").and_then(Value::as_str))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Banco curado Capiba")
                    .to_owned();
                let license = entry
                    .and_then(|e| e.get("license").and_then(Value::as_str))
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty());
                let page_url = entry
                    .and_then(|e| e.get("page_url").and_then(Value::as_str))
                    .map(|s| s.trim().to_owned())
                    .filter(|s| s.starts_with("https://"));
                let width = entry
                    .and_then(|e| e.get("width").and_then(Value::as_u64))
                    .and_then(|n| u32::try_from(n).ok());
                let height = entry
                    .and_then(|e| e.get("height").and_then(Value::as_u64))
                    .and_then(|n| u32::try_from(n).ok());

                return Some(LocalCuratedHero {
                    bytes,
                    content_type,
                    credit,
                    license,
                    page_url,
                    width,
                    height,
                });
            }
        }
    }
    None
}

fn cache_key_for(info: &ResolvedHeroMunicipality) -> Option<String> {
    info.ibge_code
        .as_deref()
        .and_then(sanitize_cache_key)
        .or_else(|| sanitize_cache_key(&info.municipality_id))
}

fn meta_path(cache_dir: &Path, key: &str) -> PathBuf {
    cache_dir.join(format!("{key}.meta.json"))
}

fn img_path(cache_dir: &Path, key: &str) -> PathBuf {
    cache_dir.join(format!("{key}.img"))
}

fn read_cached_hero(
    cache_dir: &Path,
    key: &str,
    include_bytes: bool,
    info: &ResolvedHeroMunicipality,
    requested_tid: &str,
) -> Option<(HeroImageMetaResp, Option<Vec<u8>>, bool)> {
    let mp = meta_path(cache_dir, key);
    let raw_meta = fs::read_to_string(&mp).ok()?;
    let cached: CachedHeroMeta = serde_json::from_str(&raw_meta).ok()?;
    let age = now_epoch_secs().saturating_sub(cached.fetched_at);

    if cached.status == "miss" {
        if cached.strategy_version < HERO_DISCOVERY_STRATEGY_VERSION {
            return None;
        }
        let fresh = age < HERO_CACHE_MISS_TTL_SECS;
        if !fresh {
            return None;
        }
        return Some((
            HeroImageMetaResp {
                territory_id: requested_tid.to_owned(),
                ibge_code: info.ibge_code.clone(),
                city_name: info.city_name.clone(),
                uf: info.uf.clone(),
                available: false,
                source: String::from("biome-fallback"),
                image_url: None,
                credit: None,
                license: None,
                page_url: None,
                width: None,
                height: None,
            },
            None,
            true,
        ));
    }

    if cached.status != "ok" {
        return None;
    }

    let ip = img_path(cache_dir, key);
    if !ip.is_file() {
        return None;
    }
    let bytes = if include_bytes {
        let b = fs::read(&ip).ok()?;
        if b.is_empty() || detect_image_content_type(&b).is_none() {
            return None;
        }
        Some(b)
    } else {
        None
    };

    let fresh = age < HERO_CACHE_OK_TTL_SECS;
    if !fresh {
        return None;
    }

    let encoded_tid = percent_encode_query(requested_tid);
    Some((
        HeroImageMetaResp {
            territory_id: requested_tid.to_owned(),
            ibge_code: info.ibge_code.clone(),
            city_name: info.city_name.clone(),
            uf: info.uf.clone(),
            available: true,
            source: String::from("wikimedia-cache"),
            image_url: Some(format!("/api/territories/{encoded_tid}/hero-image")),
            credit: cached.credit,
            license: cached.license,
            page_url: cached.page_url,
            width: cached.width,
            height: cached.height,
        },
        bytes,
        true,
    ))
}

fn write_atomic_bytes(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Falha ao criar cache hero {}: {e}", parent.display()))?;
    }
    let tmp = dest.with_extension("part");
    if let Err(e) = fs::write(&tmp, bytes) {
        return Err(format!("Falha ao gravar arquivo temporário {}: {e}", tmp.display()));
    }
    if fs::rename(&tmp, dest).is_err() {
        let _ = fs::remove_file(&tmp);
        fs::write(dest, bytes)
            .map_err(|e| format!("Falha ao gravar cache {}: {e}", dest.display()))?;
    }
    Ok(())
}

fn write_cached_miss(cache_dir: &Path, key: &str) {
    let miss = CachedHeroMeta {
        status: String::from("miss"),
        content_type: None,
        credit: None,
        license: None,
        page_url: None,
        width: None,
        height: None,
        fetched_at: now_epoch_secs(),
        strategy_version: HERO_DISCOVERY_STRATEGY_VERSION,
    };
    if let Ok(json_bytes) = serde_json::to_vec(&miss) {
        let _ = write_atomic_bytes(&meta_path(cache_dir, key), &json_bytes);
    }
}

fn write_cached_hit(cache_dir: &Path, key: &str, bytes: &[u8], meta: &CachedHeroMeta) {
    if write_atomic_bytes(&img_path(cache_dir, key), bytes).is_ok()
        && let Ok(json_bytes) = serde_json::to_vec(meta)
    {
        let _ = write_atomic_bytes(&meta_path(cache_dir, key), &json_bytes);
    }
}

fn build_wikimedia_image_client(timeout_secs: u64) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("CapibaCivicTech/0.2 (https://github.com/capiba)")
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 3 {
                return attempt.stop();
            }
            if is_allowed_image_url(attempt.url().as_str()) {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }));

    for var in [
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
    ] {
        if let Some(path) = get_env_var(var)
            && let Ok(bytes) = fs::read(&path)
        {
            if let Ok(certs) = reqwest::Certificate::from_pem_bundle(&bytes) {
                for cert in certs {
                    builder = builder.add_root_certificate(cert);
                }
            } else if let Ok(cert) = reqwest::Certificate::from_pem(&bytes) {
                builder = builder.add_root_certificate(cert);
            }
            break;
        }
    }

    builder.build().map_err(|e| e.to_string())
}

async fn get_json_no_throw(client: &reqwest::Client, url: &str) -> Result<Value, String> {
    let resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {} em {url}", resp.status()));
    }
    resp.json::<Value>().await.map_err(|e| e.to_string())
}

struct CommonsCandidate {
    thumb_url: String,
    credit: Option<String>,
    license: Option<String>,
    page_url: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
}

async fn fetch_commons_image_info(
    client: &reqwest::Client,
    file_name: &str,
) -> Result<Option<CommonsCandidate>, String> {
    let clean_name = file_name
        .trim()
        .trim_start_matches("File:")
        .trim_start_matches("Arquivo:")
        .trim();
    if is_unsuitable_city_image_filename(clean_name) {
        return Ok(None);
    }
    let encoded_title = percent_encode_query(&format!("File:{clean_name}"));
    let url = format!(
        "https://commons.wikimedia.org/w/api.php?action=query&titles={encoded_title}&prop=imageinfo&iiprop=url%7Cextmetadata%7Csize%7Cmime&iiurlwidth={WIKIMEDIA_THUMB_WIDTH}&format=json"
    );
    let val = get_json_no_throw(client, &url).await?;
    let Some(pages) = val
        .get("query")
        .and_then(|q| q.get("pages"))
        .and_then(Value::as_object)
    else {
        return Ok(None);
    };

    for page in pages.values() {
        let Some(ii) = page
            .get("imageinfo")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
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
        if !is_allowed_image_url(thumb_url) {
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
            // Evita retratos muito verticais para fundo horizontal do hero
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

struct WikidataCityMedia {
    p18_files: Vec<String>,
    ptwiki_title: Option<String>,
    commons_category: Option<String>,
    coords: Option<(f64, f64)>,
}

async fn lookup_wikidata_city_media(
    client: &reqwest::Client,
    ibge_code: &str,
) -> Result<WikidataCityMedia, String> {
    let encoded_stmt = percent_encode_query(&format!("haswbstatement:P1585={ibge_code}"));
    let search_url = format!(
        "https://www.wikidata.org/w/api.php?action=query&list=search&srsearch={encoded_stmt}&format=json&srlimit=1"
    );
    let search_val = get_json_no_throw(client, &search_url).await?;
    let Some(qid) = search_val
        .get("query")
        .and_then(|q| q.get("search"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("title"))
        .and_then(Value::as_str)
    else {
        return Ok(WikidataCityMedia {
            p18_files: Vec::new(),
            ptwiki_title: None,
            commons_category: None,
            coords: None,
        });
    };

    let entities_url = format!(
        "https://www.wikidata.org/w/api.php?action=wbgetentities&ids={}&props=claims|sitelinks&sitefilter=ptwiki&format=json",
        percent_encode_query(qid)
    );
    let ent_val = get_json_no_throw(client, &entities_url).await?;
    let Some(entity) = ent_val.get("entities").and_then(|e| e.get(qid)) else {
        return Ok(WikidataCityMedia {
            p18_files: Vec::new(),
            ptwiki_title: None,
            commons_category: None,
            coords: None,
        });
    };

    let mut p18_files = Vec::new();
    if let Some(claims) = entity
        .get("claims")
        .and_then(|c| c.get("P18"))
        .and_then(Value::as_array)
    {
        for claim in claims.iter().take(4) {
            if let Some(file_name) = claim
                .get("mainsnak")
                .and_then(|m| m.get("datavalue"))
                .and_then(|d| d.get("value"))
                .and_then(Value::as_str)
            {
                p18_files.push(file_name.to_owned());
            }
        }
    }

    let commons_category = entity
        .get("claims")
        .and_then(|c| c.get("P373"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("mainsnak"))
        .and_then(|m| m.get("datavalue"))
        .and_then(|d| d.get("value"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let coords = entity
        .get("claims")
        .and_then(|c| c.get("P625"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("mainsnak"))
        .and_then(|m| m.get("datavalue"))
        .and_then(|d| d.get("value"))
        .and_then(|v| {
            let lat = v.get("latitude").and_then(Value::as_f64)?;
            let lon = v.get("longitude").and_then(Value::as_f64)?;
            Some((lat, lon))
        });

    let ptwiki_title = entity
        .get("sitelinks")
        .and_then(|s| s.get("ptwiki"))
        .and_then(|p| p.get("title"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    Ok(WikidataCityMedia {
        p18_files,
        ptwiki_title,
        commons_category,
        coords,
    })
}

async fn lookup_ptwiki_article_images(
    client: &reqwest::Client,
    title: &str,
) -> Result<Vec<String>, String> {
    let encoded_title = percent_encode_query(title);
    let url = format!(
        "https://pt.wikipedia.org/w/api.php?action=query&titles={encoded_title}&redirects=1&prop=images&imlimit=15&format=json"
    );
    let val = get_json_no_throw(client, &url).await?;
    let Some(pages) = val
        .get("query")
        .and_then(|q| q.get("pages"))
        .and_then(Value::as_object)
    else {
        return Ok(Vec::new());
    };
    let mut files = Vec::new();
    for page in pages.values() {
        if let Some(imgs) = page.get("images").and_then(Value::as_array) {
            for img in imgs {
                if let Some(raw_title) = img.get("title").and_then(Value::as_str) {
                    let clean = raw_title
                        .trim()
                        .trim_start_matches("Ficheiro:")
                        .trim_start_matches("File:")
                        .trim_start_matches("Arquivo:")
                        .trim();
                    if !clean.is_empty() && !is_unsuitable_city_image_filename(clean) {
                        files.push(clean.to_owned());
                    }
                }
            }
        }
    }
    Ok(files)
}

async fn lookup_commons_category_files(
    client: &reqwest::Client,
    category_name: &str,
) -> Result<Vec<String>, String> {
    let clean_cat = category_name
        .trim()
        .trim_start_matches("Category:")
        .trim();
    if clean_cat.is_empty() {
        return Ok(Vec::new());
    }
    let encoded_cat = percent_encode_query(&format!("Category:{clean_cat}"));
    let url = format!(
        "https://commons.wikimedia.org/w/api.php?action=query&list=categorymembers&cmtitle={encoded_cat}&cmtype=file&cmlimit=15&format=json"
    );
    let val = get_json_no_throw(client, &url).await?;
    let Some(members) = val
        .get("query")
        .and_then(|q| q.get("categorymembers"))
        .and_then(Value::as_array)
    else {
        return Ok(Vec::new());
    };
    let mut files = Vec::new();
    for member in members {
        if let Some(raw_title) = member.get("title").and_then(Value::as_str) {
            let clean = raw_title
                .trim()
                .trim_start_matches("File:")
                .trim_start_matches("Arquivo:")
                .trim();
            if !clean.is_empty() && !is_unsuitable_city_image_filename(clean) {
                files.push(clean.to_owned());
            }
        }
    }
    Ok(files)
}

async fn lookup_commons_geosearch_files(
    client: &reqwest::Client,
    lat: f64,
    lon: f64,
) -> Result<Vec<String>, String> {
    let url = format!(
        "https://commons.wikimedia.org/w/api.php?action=query&list=geosearch&gsnamespace=6&gscoord={lat:.5}%7C{lon:.5}&gsradius=3500&gslimit=10&format=json"
    );
    let val = get_json_no_throw(client, &url).await?;
    let Some(items) = val
        .get("query")
        .and_then(|q| q.get("geosearch"))
        .and_then(Value::as_array)
    else {
        return Ok(Vec::new());
    };
    let mut files = Vec::new();
    for item in items {
        if let Some(raw_title) = item.get("title").and_then(Value::as_str) {
            let clean = raw_title
                .trim()
                .trim_start_matches("File:")
                .trim_start_matches("Arquivo:")
                .trim();
            if !clean.is_empty() && !is_unsuitable_city_image_filename(clean) {
                files.push(clean.to_owned());
            }
        }
    }
    Ok(files)
}

async fn lookup_ptwiki_pageimage(
    client: &reqwest::Client,
    title: &str,
) -> Result<Option<String>, String> {
    let encoded_title = percent_encode_query(title);
    let url = format!(
        "https://pt.wikipedia.org/w/api.php?action=query&titles={encoded_title}&redirects=1&prop=pageimages&piprop=name|thumbnail&pithumbsize={WIKIMEDIA_THUMB_WIDTH}&pilicense=free&format=json"
    );
    let val = get_json_no_throw(client, &url).await?;
    let Some(pages) = val
        .get("query")
        .and_then(|q| q.get("pages"))
        .and_then(Value::as_object)
    else {
        return Ok(None);
    };
    for page in pages.values() {
        if let Some(name) = page.get("pageimage").and_then(Value::as_str)
            && !is_unsuitable_city_image_filename(name)
        {
            return Ok(Some(name.to_owned()));
        }
    }
    Ok(None)
}

async fn download_allowed_image_bytes(
    client: &reqwest::Client,
    url: &str,
) -> Result<(Vec<u8>, &'static str), String> {
    if !is_allowed_image_url(url) {
        return Err(String::from("URL da imagem fora da allowlist Wikimedia HTTPS."));
    }
    let resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {} ao baixar thumbnail", resp.status()));
    }
    if let Some(len) = resp.content_length()
        && len > MAX_HERO_IMAGE_BYTES as u64
    {
        return Err(format!("Imagem acima do limite ({len} bytes)."));
    }
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if bytes.is_empty() || bytes.len() > MAX_HERO_IMAGE_BYTES {
        return Err(format!("Tamanho inválido de imagem ({} bytes).", bytes.len()));
    }
    let slice = bytes.to_vec();
    let Some(mime) = detect_image_content_type(&slice) else {
        return Err(String::from("Formato binário não é JPEG/PNG/WebP válido."));
    };
    Ok((slice, mime))
}

async fn fetch_wikimedia_hero(
    info: &ResolvedHeroMunicipality,
) -> Result<Option<(Vec<u8>, CachedHeroMeta)>, String> {
    let api_client = build_http_client(8).map_err(|e| e.to_string())?;
    let img_client = build_wikimedia_image_client(8)?;

    let mut ptwiki_title: Option<String> = None;
    let mut commons_category: Option<String> = None;
    let mut coords: Option<(f64, f64)> = None;
    let mut candidate: Option<CommonsCandidate> = None;

    // Camada 1: Wikidata P18 (coleta também sitelink ptwiki, P373 Commons category e P625 coords)
    if let Some(ref ibge) = info.ibge_code
        && let Ok(wd) = lookup_wikidata_city_media(&api_client, ibge).await
    {
        ptwiki_title = wd.ptwiki_title;
        commons_category = wd.commons_category;
        coords = wd.coords;
        for file_name in wd.p18_files {
            if let Ok(Some(found)) = fetch_commons_image_info(&api_client, &file_name).await {
                candidate = Some(found);
                break;
            }
        }
    }

    let mut title_attempts: Vec<String> = Vec::new();
    if let Some(t) = ptwiki_title {
        title_attempts.push(t);
    }
    if let Some(ref st) = info.state_name {
        title_attempts.push(format!("{} ({st})", info.city_name));
    }
    title_attempts.push(info.city_name.clone());

    // Camada 2: ptwiki pageimage
    if candidate.is_none() {
        for title in &title_attempts {
            if let Ok(Some(pageimage)) = lookup_ptwiki_pageimage(&api_client, title).await
                && let Ok(Some(found)) = fetch_commons_image_info(&api_client, &pageimage).await
            {
                candidate = Some(found);
                break;
            }
        }
    }

    // Camada 3: ptwiki prop=images embutidas no artigo do município
    if candidate.is_none() {
        for title in &title_attempts {
            if let Ok(files) = lookup_ptwiki_article_images(&api_client, title).await {
                for file_name in files.into_iter().take(6) {
                    if let Ok(Some(found)) = fetch_commons_image_info(&api_client, &file_name).await
                        && found.width.unwrap_or(0) >= 480
                    {
                        candidate = Some(found);
                        break;
                    }
                }
            }
            if candidate.is_some() {
                break;
            }
        }
    }

    // Camada 4: Wikimedia Commons Category via P373
    if candidate.is_none()
        && let Some(ref cat) = commons_category
        && let Ok(files) = lookup_commons_category_files(&api_client, cat).await
    {
        for file_name in files.into_iter().take(6) {
            if let Ok(Some(found)) = fetch_commons_image_info(&api_client, &file_name).await
                && found.width.unwrap_or(0) >= 480
                && found.width.unwrap_or(0) * 4 >= found.height.unwrap_or(0) * 3
            {
                candidate = Some(found);
                break;
            }
        }
    }

    // Camada 5: Wikimedia Commons geosearch pelas coordenadas oficiais P625
    if candidate.is_none()
        && let Some((lat, lon)) = coords
        && let Ok(files) = lookup_commons_geosearch_files(&api_client, lat, lon).await
    {
        for file_name in files.into_iter().take(6) {
            if let Ok(Some(found)) = fetch_commons_image_info(&api_client, &file_name).await
                && found.width.unwrap_or(0) >= 600
                && found.width.unwrap_or(0) >= found.height.unwrap_or(0)
            {
                candidate = Some(found);
                break;
            }
        }
    }

    let Some(chosen) = candidate else {
        return Ok(None);
    };

    let (bytes, mime) = download_allowed_image_bytes(&img_client, &chosen.thumb_url).await?;
    let meta = CachedHeroMeta {
        status: String::from("ok"),
        content_type: Some(String::from(mime)),
        credit: chosen.credit,
        license: chosen.license,
        page_url: chosen.page_url,
        width: chosen.width,
        height: chosen.height,
        fetched_at: now_epoch_secs(),
        strategy_version: HERO_DISCOVERY_STRATEGY_VERSION,
    };
    Ok(Some((bytes, meta)))
}

async fn resolve_hero_image(
    state: &AppState,
    territory_id: &str,
    include_bytes: bool,
) -> ApiResult<(HeroImageMetaResp, Option<(Vec<u8>, String)>)> {
    let info = resolve_territory_for_hero(state, territory_id).await?;
    let encoded_tid = percent_encode_query(territory_id);
    let local_image_url = format!("/api/territories/{encoded_tid}/hero-image");

    // 1. Curadoria local
    if let Some(local) = find_local_curated_hero(state, &info, territory_id) {
        let meta = HeroImageMetaResp {
            territory_id: territory_id.to_owned(),
            ibge_code: info.ibge_code,
            city_name: info.city_name,
            uf: info.uf,
            available: true,
            source: String::from("local-curated"),
            image_url: Some(local_image_url),
            credit: Some(local.credit),
            license: local.license,
            page_url: local.page_url,
            width: local.width,
            height: local.height,
        };
        let payload = if include_bytes {
            Some((local.bytes, String::from(local.content_type)))
        } else {
            None
        };
        return Ok((meta, payload));
    }

    let cache_dir = hero_cache_dir(state);
    let cache_key = cache_key_for(&info).unwrap_or_else(|| String::from("brasil"));

    // 2. Cache em disco (hit ou miss recente)
    if let Some((meta, cached_bytes, _fresh)) =
        read_cached_hero(&cache_dir, &cache_key, include_bytes, &info, territory_id)
    {
        let payload = cached_bytes.and_then(|bytes| {
            let ct = detect_image_content_type(&bytes)?;
            Some((bytes, String::from(ct)))
        });
        return Ok((meta, payload));
    }

    // 3. Descoberta remota soberana (se habilitada) com lock por cidade
    if !remote_fetch_enabled(state) || info.municipality_id == "br" || info.municipality_id.starts_with("br-") && info.municipality_id.len() == 5 {
        return Ok((
            HeroImageMetaResp {
                territory_id: territory_id.to_owned(),
                ibge_code: info.ibge_code,
                city_name: info.city_name,
                uf: info.uf,
                available: false,
                source: String::from("biome-fallback"),
                image_url: None,
                credit: None,
                license: None,
                page_url: None,
                width: None,
                height: None,
            },
            None,
        ));
    }

    let lock = city_fetch_lock(&cache_key);
    let _guard = lock.lock().await;

    // Revalida cache após adquirir o lock (outro request paralelo pode ter populado)
    if let Some((meta, cached_bytes, _fresh)) =
        read_cached_hero(&cache_dir, &cache_key, include_bytes, &info, territory_id)
    {
        let payload = cached_bytes.and_then(|bytes| {
            let ct = detect_image_content_type(&bytes)?;
            Some((bytes, String::from(ct)))
        });
        return Ok((meta, payload));
    }

    match fetch_wikimedia_hero(&info).await {
        Ok(Some((bytes, cached_meta))) => {
            write_cached_hit(&cache_dir, &cache_key, &bytes, &cached_meta);
            let ct = cached_meta
                .content_type
                .clone()
                .unwrap_or_else(|| String::from("image/jpeg"));
            let meta = HeroImageMetaResp {
                territory_id: territory_id.to_owned(),
                ibge_code: info.ibge_code,
                city_name: info.city_name,
                uf: info.uf,
                available: true,
                source: String::from("wikimedia-live"),
                image_url: Some(local_image_url),
                credit: cached_meta.credit,
                license: cached_meta.license,
                page_url: cached_meta.page_url,
                width: cached_meta.width,
                height: cached_meta.height,
            };
            let payload = if include_bytes { Some((bytes, ct)) } else { None };
            Ok((meta, payload))
        }
        Ok(None) => {
            write_cached_miss(&cache_dir, &cache_key);
            Ok((
                HeroImageMetaResp {
                    territory_id: territory_id.to_owned(),
                    ibge_code: info.ibge_code,
                    city_name: info.city_name,
                    uf: info.uf,
                    available: false,
                    source: String::from("biome-fallback"),
                    image_url: None,
                    credit: None,
                    license: None,
                    page_url: None,
                    width: None,
                    height: None,
                },
                None,
            ))
        }
        Err(_) => {
            // Em erro transitório de rede, NÃO grava "miss" permanente para permitir retry futuro
            Ok((
                HeroImageMetaResp {
                    territory_id: territory_id.to_owned(),
                    ibge_code: info.ibge_code,
                    city_name: info.city_name,
                    uf: info.uf,
                    available: false,
                    source: String::from("biome-fallback"),
                    image_url: None,
                    credit: None,
                    license: None,
                    page_url: None,
                    width: None,
                    height: None,
                },
                None,
            ))
        }
    }
}

pub async fn territory_hero_image_meta_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
) -> ApiResult<Json<HeroImageMetaResp>> {
    let (meta, _) = resolve_hero_image(&state, &territory_id, false).await?;
    Ok(Json(meta))
}

pub async fn territory_hero_image_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
) -> ApiResult<Response> {
    let (meta, payload) = resolve_hero_image(&state, &territory_id, true).await?;
    let Some((bytes, content_type)) = payload else {
        return Err(StoreError::NotFound(format!(
            "Imagem hero indisponível para {territory_id}; usar fallback por bioma."
        ))
        .into());
    };

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=604800, stale-while-revalidate=2592000"),
        )
        .body(Body::from(bytes))
        .map_err(|e| StoreError::BadRequest(format!("Erro ao montar resposta de imagem: {e}")))?;

    if let Ok(ct_val) = HeaderValue::from_str(&content_type) {
        resp.headers_mut().insert(CONTENT_TYPE, ct_val);
    }
    if let Ok(src_val) = HeaderValue::from_str(&meta.source) {
        resp.headers_mut().insert("x-capiba-hero-source", src_val);
    }
    Ok(resp.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsuitable_city_image_filenames() {
        assert!(is_unsuitable_city_image_filename("Brasao_de_Recife.svg"));
        assert!(is_unsuitable_city_image_filename("Bandeira_SP.png"));
        assert!(is_unsuitable_city_image_filename("Pernambuco_Municip_Recife.svg"));
        assert!(is_unsuitable_city_image_filename("Locator_map_Brasil.jpg"));
        assert!(is_unsuitable_city_image_filename("coat_of_arms_olinda.png"));
        assert!(is_unsuitable_city_image_filename("Crystal Clear app demo.png"));
        assert!(is_unsuitable_city_image_filename("Codex icon map color-base.svg"));
        assert!(is_unsuitable_city_image_filename("Red pog.svg"));
        assert!(is_unsuitable_city_image_filename("PE-mapa-Jataúba.png"));
        assert!(!is_unsuitable_city_image_filename(
            "Recife - Início da Avenida Boa Viagem.jpg"
        ));
        assert!(!is_unsuitable_city_image_filename("Ouro_Preto_MG_panorama.webp"));
    }

    #[test]
    fn invalidates_legacy_miss_cache_and_respects_current_strategy() {
        let dir = std::env::temp_dir().join(format!(
            "capiba_hero_cache_strat_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("cache dir");

        let info = ResolvedHeroMunicipality {
            municipality_id: String::from("br-pe-jatauba"),
            city_name: String::from("Jataúba"),
            uf: Some(String::from("PE")),
            state_name: Some(String::from("Pernambuco")),
            ibge_code: Some(String::from("2608008")),
        };

        let legacy_miss = serde_json::json!({
            "status": "miss",
            "content_type": null,
            "credit": null,
            "license": null,
            "page_url": null,
            "width": null,
            "height": null,
            "fetched_at": now_epoch_secs()
        });
        fs::write(
            meta_path(&dir, "2608008"),
            serde_json::to_vec(&legacy_miss).expect("json"),
        )
        .expect("write legacy miss");
        assert!(
            read_cached_hero(&dir, "2608008", false, &info, "br-pe-jatauba").is_none(),
            "miss legado (strategy_version=0) deve ser invalidado"
        );

        write_cached_miss(&dir, "2608008");
        let fresh_miss = read_cached_hero(&dir, "2608008", false, &info, "br-pe-jatauba");
        assert!(
            fresh_miss.is_some(),
            "miss da estratégia atual deve ser respeitado pelo TTL"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_wikimedia_https_allowlist() {
        assert!(is_allowed_image_url(
            "https://thumb.wikimedia.org/wikipedia/commons/thumb/b/b9/Recife.jpg/960px-Recife.jpg"
        ));
        assert!(is_allowed_image_url(
            "https://upload.wikimedia.org/wikipedia/commons/b/b9/Recife.jpg"
        ));
        assert!(!is_allowed_image_url(
            "http://upload.wikimedia.org/wikipedia/commons/b/b9/Recife.jpg"
        ));
        assert!(!is_allowed_image_url("https://evil.example.com/Recife.jpg"));
        assert!(!is_allowed_image_url("https://169.254.169.254/latest/meta-data"));
        assert!(!is_allowed_image_url("not-a-url"));
    }

    #[test]
    fn validates_image_magic_bytes() {
        assert_eq!(
            detect_image_content_type(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00]),
            Some("image/jpeg")
        );
        assert_eq!(
            detect_image_content_type(b"\x89PNG\r\n\x1A\n\x00\x00"),
            Some("image/png")
        );
        assert_eq!(
            detect_image_content_type(b"RIFF\x12\x00\x00\x00WEBPdata"),
            Some("image/webp")
        );
        assert_eq!(detect_image_content_type(b"<svg></svg>"), None);
        assert_eq!(detect_image_content_type(b""), None);
    }

    #[test]
    fn strips_html_and_truncates_credit_safely() {
        let raw = r#"<a rel="nofollow" href="http://x">Portal da Copa/ME</a> &amp; Equipe"#;
        assert_eq!(
            strip_html_for_credit(raw).as_deref(),
            Some("Portal da Copa/ME & Equipe")
        );
        let long = format!("<b>{}</b>", "á".repeat(100));
        let cleaned = strip_html_for_credit(&long).expect("cleaned");
        assert_eq!(cleaned.chars().count(), MAX_CREDIT_CHARS);
        assert!(cleaned.ends_with('…'));
    }

    #[test]
    fn sanitizes_cache_keys() {
        assert_eq!(sanitize_cache_key("2611606").as_deref(), Some("2611606"));
        assert_eq!(
            sanitize_cache_key("../../etc/passwd").as_deref(),
            Some("etcpasswd")
        );
        assert_eq!(sanitize_cache_key("///..."), None);
    }
}
