#![forbid(unsafe_code)]

//! OAuth2 / OIDC + PKCE (S256) client for official Gov.br Single Sign-On integration.

use std::sync::OnceLock;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use capiba_store::auth_repo::{GovBrClaimsInput, GovBrOidcStatus};
use capiba_store::env_file::EnvSource;
use capiba_store::error::StoreError;
use reqwest::Url;
use serde_json::Value;

const GOVBR_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

fn shared_govbr_client(is_loopback_endpoint: bool) -> Result<&'static reqwest::Client, StoreError> {
    static LOOPBACK_CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    static REMOTE_CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    let slot = if is_loopback_endpoint {
        &LOOPBACK_CLIENT
    } else {
        &REMOTE_CLIENT
    };
    let res = slot.get_or_init(|| {
        let mut builder = reqwest::Client::builder().timeout(GOVBR_HTTP_TIMEOUT);
        if is_loopback_endpoint {
            builder = builder.no_proxy();
        }
        builder.build().map_err(|e| e.to_string())
    });
    res.as_ref()
        .map_err(|e| StoreError::Crypto(format!("Falha HTTP Gov.br: {e}")))
}

#[derive(Clone, Debug)]
pub struct GovBrConfig {
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub redirect_uri: Option<String>,
    pub authorize_url: String,
    pub token_url: String,
    pub userinfo_url: String,
    pub scopes: String,
    pub frontend_url: String,
    pub enabled: bool,
}

fn derive_sibling_endpoint(authorize_url: &str, endpoint_name: &str, default_url: &str) -> String {
    let Ok(mut parsed) = Url::parse(authorize_url) else {
        return String::from(default_url);
    };
    let path = parsed.path().trim_end_matches('/');
    let next_path = if let Some(prefix) = path.strip_suffix("/authorize") {
        format!("{prefix}/{endpoint_name}")
    } else {
        format!("/{endpoint_name}")
    };
    parsed.set_path(&next_path);
    parsed.set_query(None);
    parsed.to_string()
}

impl Default for GovBrConfig {
    fn default() -> Self {
        Self {
            client_id: None,
            client_secret: None,
            redirect_uri: None,
            authorize_url: String::from("https://sso.acesso.gov.br/authorize"),
            token_url: String::from("https://sso.acesso.gov.br/token"),
            userinfo_url: String::from("https://sso.acesso.gov.br/userinfo"),
            scopes: String::from("openid email profile govbr_confiabilidades"),
            frontend_url: String::from("/"),
            enabled: false,
        }
    }
}

impl GovBrConfig {
    pub fn from_env_source(env: &EnvSource) -> Self {
        let client_id = env
            .get("CAPIBA_GOVBR_CLIENT_ID")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let client_secret = env
            .get("CAPIBA_GOVBR_CLIENT_SECRET")
            .filter(|s| !s.is_empty());
        let redirect_uri = env
            .get("CAPIBA_GOVBR_REDIRECT_URI")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let authorize_url = env
            .get("CAPIBA_GOVBR_AUTHORIZE_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| String::from("https://sso.acesso.gov.br/authorize"));
        let token_url = env
            .get("CAPIBA_GOVBR_TOKEN_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                derive_sibling_endpoint(&authorize_url, "token", "https://sso.acesso.gov.br/token")
            });
        let userinfo_url = env
            .get("CAPIBA_GOVBR_USERINFO_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                derive_sibling_endpoint(
                    &authorize_url,
                    "userinfo",
                    "https://sso.acesso.gov.br/userinfo",
                )
            });
        let scopes = env
            .get("CAPIBA_GOVBR_SCOPES")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| String::from("openid email profile govbr_confiabilidades"));
        let frontend_url = env
            .get("CAPIBA_GOVBR_FRONTEND_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| String::from("/"));

        let enabled = client_id.is_some() && redirect_uri.is_some();

        Self {
            client_id,
            client_secret,
            redirect_uri,
            authorize_url,
            token_url,
            userinfo_url,
            scopes,
            frontend_url,
            enabled,
        }
    }

    pub fn to_status(&self) -> GovBrOidcStatus {
        GovBrOidcStatus {
            enabled: self.enabled,
            authorize_url: self.authorize_url.clone(),
            sovereign_cpf_login_always_enabled: true,
            note: if self.enabled {
                String::from("Integração Login Único Gov.br (OIDC + PKCE) habilitada.")
            } else {
                String::from(
                    "Modo independente ativo: login soberano por CPF/e-mail + 2FA habilitado; configure CAPIBA_GOVBR_CLIENT_ID e CAPIBA_GOVBR_REDIRECT_URI mediante parceria institucional.",
                )
            },
        }
    }

    pub fn build_authorize_url(
        &self,
        state: &str,
        nonce: &str,
        code_challenge: &str,
    ) -> Result<String, StoreError> {
        let client_id = self.client_id.as_deref().ok_or_else(|| StoreError::Auth {
            status: 503,
            message: String::from("Login Único Gov.br não configurado neste servidor."),
        })?;
        let redirect_uri = self.redirect_uri.as_deref().ok_or_else(|| StoreError::Auth {
            status: 503,
            message: String::from("Redirect URI do Gov.br não configurada neste servidor."),
        })?;

        let mut url = Url::parse(&self.authorize_url).map_err(|e| StoreError::Auth {
            status: 500,
            message: format!("URL de autorização do Gov.br inválida: {e}"),
        })?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("scope", &self.scopes)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("code_challenge", code_challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(url.to_string())
    }

    pub async fn exchange_code_and_fetch_claims(
        &self,
        code: &str,
        code_verifier: &str,
        expected_nonce: &str,
    ) -> Result<GovBrClaimsInput, StoreError> {
        let client_id = self.client_id.as_deref().ok_or_else(|| StoreError::Auth {
            status: 503,
            message: String::from("Login Único Gov.br não configurado neste servidor."),
        })?;
        let redirect_uri = self.redirect_uri.as_deref().ok_or_else(|| StoreError::Auth {
            status: 503,
            message: String::from("Redirect URI do Gov.br não configurada neste servidor."),
        })?;

        let is_loopback_endpoint = [&self.token_url, &self.userinfo_url].iter().any(|raw| {
            Url::parse(raw)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .is_some_and(|h| {
                    let clean = h.trim_matches(['[', ']']);
                    clean.eq_ignore_ascii_case("localhost")
                        || clean
                            .parse::<std::net::IpAddr>()
                            .is_ok_and(|ip| ip.is_loopback())
                })
        });
        let client = shared_govbr_client(is_loopback_endpoint)?;

        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", code_verifier),
        ];
        if self.client_secret.is_none() {
            form.push(("client_id", client_id));
        }

        let mut token_req = client.post(&self.token_url).form(&form);
        if let Some(ref secret) = self.client_secret {
            token_req = token_req.basic_auth(client_id, Some(secret));
        }

        let token_resp = token_req.send().await.map_err(|e| StoreError::Auth {
            status: 502,
            message: format!("Falha ao consultar endpoint de token do Gov.br: {e}"),
        })?;
        if !token_resp.status().is_success() {
            return Err(StoreError::Auth {
                status: 502,
                message: format!(
                    "Gov.br rejeitou troca de código OAuth (HTTP {}).",
                    token_resp.status()
                ),
            });
        }

        let token_json: Value = token_resp.json().await.map_err(|e| StoreError::Auth {
            status: 502,
            message: format!("Resposta de token do Gov.br inválida: {e}"),
        })?;

        let id_claims = token_json
            .get("id_token")
            .and_then(Value::as_str)
            .and_then(decode_jwt_payload_claims);

        if let Some(ref claims) = id_claims
            && let Some(token_nonce) = claims.get("nonce").and_then(Value::as_str)
            && token_nonce != expected_nonce
        {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from("Nonce do id_token Gov.br não corresponde à sessão."),
            });
        }

        let access_token = token_json
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let userinfo_claims = if let Some(at) = access_token {
            let ui_resp = client
                .get(&self.userinfo_url)
                .bearer_auth(at)
                .send()
                .await
                .map_err(|e| StoreError::Auth {
                    status: 502,
                    message: format!("Falha ao consultar userinfo do Gov.br: {e}"),
                })?;
            if ui_resp.status().is_success() {
                ui_resp.json::<Value>().await.ok()
            } else if id_claims.is_none() {
                return Err(StoreError::Auth {
                    status: 502,
                    message: format!(
                        "Gov.br userinfo retornou HTTP {}.",
                        ui_resp.status()
                    ),
                });
            } else {
                None
            }
        } else {
            None
        };

        let pick_str = |keys: &[&str]| -> Option<String> {
            for k in keys {
                if let Some(v) = userinfo_claims
                    .as_ref()
                    .and_then(|c| c.get(*k))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return Some(v.to_owned());
                }
                if let Some(v) = id_claims
                    .as_ref()
                    .and_then(|c| c.get(*k))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return Some(v.to_owned());
                }
            }
            None
        };

        let sub = pick_str(&["sub"]).ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Gov.br não retornou o identificador 'sub' do cidadão."),
        })?;
        let cpf_raw = pick_str(&["cpf", "sub"]).ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Gov.br não retornou o CPF do cidadão."),
        })?;
        let display_name = pick_str(&["name", "social_name", "given_name"])
            .unwrap_or_else(|| String::from("Cidadão Gov.br"));
        let email = pick_str(&["email"]);
        let email_verified = userinfo_claims
            .as_ref()
            .and_then(|c| c.get("email_verified"))
            .and_then(Value::as_bool)
            .or_else(|| {
                id_claims
                    .as_ref()
                    .and_then(|c| c.get("email_verified"))
                    .and_then(Value::as_bool)
            })
            .unwrap_or(false);
        let govbr_level = extract_govbr_level(userinfo_claims.as_ref(), id_claims.as_ref());

        Ok(GovBrClaimsInput {
            cpf_raw,
            govbr_sub: sub,
            govbr_level,
            display_name,
            email,
            email_verified,
        })
    }
}

fn decode_jwt_payload_claims(jwt: &str) -> Option<Value> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64.as_bytes()).ok()?;
    serde_json::from_slice::<Value>(&bytes).ok()
}

fn extract_govbr_level(userinfo: Option<&Value>, id_claims: Option<&Value>) -> Option<String> {
    for src in [userinfo, id_claims].into_iter().flatten() {
        for key in ["govbr_level", "nivel", "acr"] {
            if let Some(raw) = src.get(key).and_then(Value::as_str) {
                let norm = raw.trim().to_ascii_lowercase();
                if norm.contains("ouro") || norm == "3" {
                    return Some(String::from("ouro"));
                }
                if norm.contains("prata") || norm == "2" {
                    return Some(String::from("prata"));
                }
                if norm.contains("bronze") || norm == "1" {
                    return Some(String::from("bronze"));
                }
                if !norm.is_empty() {
                    return Some(norm);
                }
            }
        }
    }
    None
}
