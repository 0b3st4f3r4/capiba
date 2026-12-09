#![forbid(unsafe_code)]

//! Anti-Retaliation Temporal Vault (`temporal_vault_seals`) routes:
//! anonymous SHA-256 evidence sealing (ZERO login, ZERO PII, ZERO file contents)
//! with bitemporal mirroring in `CustodyLedger` and PQC cryptographic verification.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use capiba_store::error::StoreError;
use capiba_store::ledger_repo::verify_checkpoint_hybrid_sig_with_epochs;
use capiba_store::sql_db::SqlParam;
use capiba_store::vault_repo::{
    SealVaultInput, is_valid_external_anchor_ref, verify_stored_vault_author_signature,
};
use serde::Deserialize;
use serde_json::Value;

use crate::dto::SealVaultReq;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct SealVaultApiReq {
    #[serde(flatten)]
    pub inner: SealVaultReq,
    #[serde(default)]
    pub valid_ts: Option<u64>,
}

/// `POST /api/vault/seal`: seals an evidence SHA-256 hash in the Anti-Retaliation Temporal Vault
/// without citizen login or PII, mirroring the receipt digest onto the bitemporal `CustodyLedger` tape.
pub async fn seal_vault_handler(
    State(state): State<AppState>,
    Json(req): Json<SealVaultApiReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let eff_valid_ts = req.valid_ts.unwrap_or(now_ts);
    if eff_valid_ts > now_ts {
        return Err(ApiError(StoreError::BadRequest(format!(
            "Violação bitemporal no cofre temporal: valid_ts ({eff_valid_ts}) > tx_ts ({now_ts})."
        ))));
    }

    let kp = Arc::clone(&state.keypair);
    let body = req.inner;
    let input = SealVaultInput {
        evidence_sha256: body.evidence_sha256,
        territory_id: body.territory_id,
        category: body.category,
        sealing_pubkey_hex: body.sealing_pubkey_hex,
        sealing_signature_hex: body.sealing_signature_hex,
        nonce: body.nonce,
        protective_mode: body.protective_mode,
    };

    let had_territory = input
        .territory_id
        .as_deref()
        .is_some_and(|t| !t.trim().is_empty());
    let receipt = state
        .oltp
        .seal_temporal_vault_evidence(kp, &input)
        .await?;
    if input.protective_mode && had_territory {
        let salt_valid = receipt
            .seal_salt_hex
            .as_deref()
            .is_some_and(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()));
        if !receipt.blinded || receipt.territory_id.is_some() || !salt_valid {
            return Err(ApiError(StoreError::Crypto(String::from(
                "Falha de invariante de cegamento/seal_salt_hex no cofre em modo protetivo.",
            ))));
        }
    }
    let custody_payload = format!(
        "capiba:vault-custody:v1|seal_id={}|evidence_sha256={}|receipt_sha256={}|ledger_seq={}",
        receipt.seal_id, receipt.evidence_sha256, receipt.receipt_sha256, receipt.ledger_seq,
    );
    let custody = Arc::clone(&state.custody_ledger);
    let seal_id_owned = receipt.seal_id.clone();
    let custody_rec = tokio::task::spawn_blocking(move || {
        custody.append_control_indexed_vault_seal(
            &seal_id_owned,
            eff_valid_ts,
            now_ts,
            custody_payload.as_bytes(),
        )
    })
    .await
    .map_err(|e| ApiError(StoreError::Crypto(format!("Falha de tarefa Custódia: {e}"))))?
    .map_err(|e| {
        ApiError(StoreError::Crypto(format!(
            "Falha ao espelhar recibo do cofre no CustodyLedger: {e}"
        )))
    })?;

    let mut out = serde_json::to_value(&receipt)
        .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro ao serializar recibo: {e}"))))?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert(String::from("custody_seq"), Value::from(custody_rec.seq));
        obj.insert(String::from("valid_ts"), Value::from(custody_rec.valid_ts));
        obj.insert(String::from("tx_ts"), Value::from(custody_rec.tx_ts));
    }

    Ok((StatusCode::CREATED, Json(out)))
}

#[derive(Deserialize, Default)]
pub struct VaultVerifyQuery {
    pub territory_id: Option<String>,
    pub seal_salt_hex: Option<String>,
}

/// `GET /api/vault/verify/{seal_id}`: verifies the temporal vault receipt integrity,
/// author `sealing_signature_hex`, hybrid PQC signature (`ed25519+ml-dsa-65`),
/// `audit_ledger` anchor, real external anchor, and `CustodyLedger` mirror.
pub async fn verify_vault_handler(
    State(state): State<AppState>,
    AxumPath(seal_id): AxumPath<String>,
    Query(q): Query<VaultVerifyQuery>,
) -> ApiResult<Json<Value>> {
    let kp = Arc::clone(&state.keypair);
    let mut verification = state
        .oltp
        .verify_temporal_vault_seal(Arc::clone(&kp), &seal_id)
        .await?;

    let unblind_pair = match (
        q.territory_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        q.seal_salt_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(tid), Some(salt)) => Some((tid.to_owned(), salt.to_owned())),
        _ => None,
    };

    let db = state.civic_sql_db()?;
    let seal_id_for_db = verification.seal_id.clone();
    let ev_sha_for_db = verification.evidence_sha256.clone();
    let terr_for_db = verification.territory_id.clone();
    let cat_for_db = verification.category.clone();
    let pk_for_db = verification.sealing_pubkey_hex.clone();
    let unblind_for_db = unblind_pair.clone();
    let author_signature_valid = tokio::task::spawn_blocking(move || -> Result<bool, StoreError> {
        let row_opt = db.query_opt(
            "SELECT sealing_signature_hex, receipt_json FROM temporal_vault_seals WHERE id = ?1",
            &[SqlParam::from(seal_id_for_db.as_str())],
        )?;
        let Some(row) = row_opt else {
            return Ok(false);
        };
        let sig_hex = row.get_string(0)?;
        let receipt_json = row.get_string(1)?;
        let parsed: Value = serde_json::from_str(&receipt_json).unwrap_or(Value::Null);
        let Some(payload) = parsed.get("payload") else {
            return Ok(false);
        };
        let unblind_ref = unblind_for_db
            .as_ref()
            .map(|(t, s)| (t.as_str(), s.as_str()));
        Ok(verify_stored_vault_author_signature(
            payload,
            &ev_sha_for_db,
            terr_for_db.as_deref(),
            &cat_for_db,
            &pk_for_db,
            &sig_hex,
            unblind_ref,
        ))
    })
    .await
    .map_err(|e| ApiError(StoreError::Crypto(format!("Falha ao verificar assinatura do cofre: {e}"))))??;

    if !author_signature_valid {
        verification.valid = false;
        verification.reason = format!(
            "{} Assinatura Ed25519 do autor (sealing_signature_hex) inválida ou divergente.",
            verification.reason
        );
    }

    let checkpoints = state.oltp.list_checkpoints(5_000).await.unwrap_or_default();
    let pqc_epochs = state.oltp.list_pqc_key_epochs().await.unwrap_or_default();
    let kp_anchor = Arc::clone(&kp);
    let target_seq = verification.ledger_seq;
    let verified_external_anchors: Vec<String> = tokio::task::spawn_blocking(move || {
        checkpoints
            .into_iter()
            .filter(|cp| target_seq >= cp.seq_start && target_seq <= cp.seq_end)
            .filter_map(|cp| {
                let anchor_ref = cp.external_anchor_ref.clone()?;
                if is_valid_external_anchor_ref(&anchor_ref)
                    && verify_checkpoint_hybrid_sig_with_epochs(&cp, &kp_anchor, &pqc_epochs)
                        == Some(true)
                {
                    Some(anchor_ref)
                } else {
                    None
                }
            })
            .collect()
    })
    .await
    .map_err(|e| ApiError(StoreError::Crypto(format!("Falha ao validar âncora externa: {e}"))))?;
    verification.externally_anchored = !verified_external_anchors.is_empty();

    let expected_payload = format!(
        "capiba:vault-custody:v1|seal_id={}|evidence_sha256={}|receipt_sha256={}|ledger_seq={}",
        verification.seal_id,
        verification.evidence_sha256,
        verification.receipt_sha256,
        verification.ledger_seq,
    );
    enum CustodyCheck {
        Mirrored(u64, u64, u64, Vec<u64>),
        LegacyAbsent,
        Tampered(String),
    }

    let custody = Arc::clone(&state.custody_ledger);
    let seal_id_owned = verification.seal_id.clone();
    let custody_check = tokio::task::spawn_blocking(move || -> CustodyCheck {
        match custody.lookup_vault_seal_record(&seal_id_owned) {
            Ok(Some(rec)) => {
                if rec.payload == expected_payload.as_bytes() {
                    return match custody.reopen_seqs_for_control_seq(rec.seq) {
                        Ok(reopen_seqs) => {
                            CustodyCheck::Mirrored(rec.seq, rec.valid_ts, rec.tx_ts, reopen_seqs)
                        }
                        Err(err) => CustodyCheck::Tampered(format!(
                            "falha de integridade em REOPEN_LOG: {err:?}"
                        )),
                    };
                }
                return CustodyCheck::Tampered(format!(
                    "payload divergente no CustodyLedger (seq={})",
                    rec.seq
                ));
            }
            Err(err) => {
                return CustodyCheck::Tampered(format!(
                    "falha de integridade/HMAC ao consultar CustodyLedger: {err:?}"
                ));
            }
            Ok(None) => {}
        }
        let heads = match custody.heads() {
            Ok(h) => h,
            Err(err) => {
                return CustodyCheck::Tampered(format!(
                    "falha ao ler cabeçalhos do CustodyLedger: {err:?}"
                ));
            }
        };
        let start = heads.control_active_seq.saturating_sub(2047).max(1);
        let seal_marker = format!("seal_id={seal_id_owned}|");
        for seq in (start..=heads.control_active_seq).rev() {
            match custody.read_control(seq) {
                Ok(rec) => {
                    if rec.payload == expected_payload.as_bytes() {
                        return match custody.reopen_seqs_for_control_seq(rec.seq) {
                            Ok(reopen_seqs) => CustodyCheck::Mirrored(
                                rec.seq,
                                rec.valid_ts,
                                rec.tx_ts,
                                reopen_seqs,
                            ),
                            Err(err) => CustodyCheck::Tampered(format!(
                                "falha de integridade em REOPEN_LOG: {err:?}"
                            )),
                        };
                    }
                    if String::from_utf8_lossy(&rec.payload).contains(&seal_marker) {
                        return CustodyCheck::Tampered(format!(
                            "registro no CustodyLedger diverge do recibo SQLite/PG (seq={seq})"
                        ));
                    }
                }
                Err(err) => {
                    return CustodyCheck::Tampered(format!(
                        "falha de integridade ao ler CustodyLedger seq={seq}: {err:?}"
                    ));
                }
            }
        }
        CustodyCheck::LegacyAbsent
    })
    .await
    .map_err(|e| ApiError(StoreError::Crypto(format!("Falha de tarefa Custódia: {e}"))))?;

    let mut out = serde_json::to_value(&verification)
        .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro ao serializar verificação: {e}"))))?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert(
            String::from("author_signature_valid"),
            Value::from(author_signature_valid),
        );
        obj.insert(
            String::from("external_anchor_verified"),
            Value::from(verification.externally_anchored),
        );
        obj.insert(
            String::from("external_anchor_refs"),
            Value::from(verified_external_anchors),
        );
        match custody_check {
            CustodyCheck::Mirrored(seq, vts, tts, reopen_seqs) => {
                obj.insert(String::from("custody_mirrored"), Value::from(true));
                obj.insert(String::from("custody_tampered"), Value::from(false));
                obj.insert(String::from("custody_seq"), Value::from(seq));
                obj.insert(String::from("custody_valid_ts"), Value::from(vts));
                obj.insert(String::from("custody_tx_ts"), Value::from(tts));
                obj.insert(String::from("reopen_count"), Value::from(reopen_seqs.len()));
                obj.insert(String::from("reopen_seqs"), Value::from(reopen_seqs));
            }
            CustodyCheck::LegacyAbsent => {
                obj.insert(String::from("custody_mirrored"), Value::from(false));
                obj.insert(String::from("custody_tampered"), Value::from(false));
            }
            CustodyCheck::Tampered(detail) => {
                obj.insert(String::from("valid"), Value::from(false));
                obj.insert(String::from("custody_mirrored"), Value::from(false));
                obj.insert(String::from("custody_tampered"), Value::from(true));
                let updated_reason = match obj.get("reason").and_then(Value::as_str) {
                    Some(prev) => format!("{prev} Adulteração em custódia: {detail}."),
                    None => format!("Adulteração em custódia: {detail}."),
                };
                obj.insert(String::from("reason"), Value::from(updated_reason));
            }
        }
    }

    Ok(Json(out))
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use ed25519_dalek::{Signer, SigningKey};
    use std::path::PathBuf;

    #[tokio::test]
    async fn dec150_vault_verify_preserves_legacy_absent_and_flags_custody_tamper() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_vault_route_dec150_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
        let state = AppState::new_with_paths(
            tmp.join("pub.db"),
            tmp.join("id.db"),
            tmp.join("custody.redb"),
            tmp.join("static"),
            web_dir,
            String::from("test-salt"),
            String::from("test-pepper"),
            "test-seed-vault-dec150",
        )
        .expect("AppState");

        let author_sk = SigningKey::from_bytes(&[55_u8; 32]);
        let author_pk_hex = hex::encode(author_sk.verifying_key().to_bytes());
        let mk_seal = |ev_ch: &str, nonce: &str| {
            let ev_sha = ev_ch.repeat(64);
            let msg = capiba_store::vault_repo::temporal_vault_sealing_message(
                &ev_sha,
                None,
                "denuncia",
                nonce,
            );
            let sig_hex = hex::encode(author_sk.sign(msg.as_bytes()).to_bytes());
            SealVaultInput {
                evidence_sha256: ev_sha,
                territory_id: None,
                category: String::from("denuncia"),
                sealing_pubkey_hex: author_pk_hex.clone(),
                sealing_signature_hex: sig_hex,
                nonce: String::from(nonce),
                protective_mode: false,
            }
        };

        // 1. Legacy seal in OLTP only (absent from CustodyLedger) preserves valid=true
        let legacy_rec = state
            .oltp
            .seal_temporal_vault_evidence(Arc::clone(&state.keypair), &mk_seal("a", "n1"))
            .await
            .expect("legacy seal");
        let Json(legacy_ver) = verify_vault_handler(
            State(state.clone()),
            AxumPath(legacy_rec.seal_id.clone()),
            Query(VaultVerifyQuery::default()),
        )
        .await
        .map_err(|e| e.0)
        .expect("verify legacy");
        assert_eq!(legacy_ver["valid"], true);
        assert_eq!(legacy_ver["custody_mirrored"], false);
        assert_eq!(legacy_ver["custody_tampered"], false);

        // 2. Seal with mismatching CustodyLedger payload forces valid=false & custody_tampered=true
        let (st, Json(tamper_seal)) = seal_vault_handler(
            State(state.clone()),
            Json(SealVaultApiReq {
                inner: SealVaultReq {
                    evidence_sha256: "b".repeat(64),
                    territory_id: None,
                    category: String::from("denuncia"),
                    sealing_pubkey_hex: author_pk_hex.clone(),
                    sealing_signature_hex: hex::encode(
                        author_sk
                            .sign(
                                capiba_store::vault_repo::temporal_vault_sealing_message(
                                    &"b".repeat(64),
                                    None,
                                    "denuncia",
                                    "n2",
                                )
                                .as_bytes(),
                            )
                            .to_bytes(),
                    ),
                    nonce: String::from("n2"),
                    protective_mode: false,
                },
                valid_ts: Some(100),
            }),
        )
        .await
        .map_err(|e| e.0)
        .expect("seal vault ok");
        assert_eq!(st, StatusCode::CREATED);
        let seal_id = tamper_seal["seal_id"].as_str().unwrap().to_owned();
        // Overwrite indexed custody entry with wrong payload for same seal_id
        state
            .custody_ledger
            .append_control_indexed_vault_seal(&seal_id, 200, 200, b"tampered-payload")
            .expect("overwrite mismatch");
        let Json(tampered_ver) = verify_vault_handler(
            State(state),
            AxumPath(seal_id),
            Query(VaultVerifyQuery::default()),
        )
        .await
        .map_err(|e| e.0)
        .expect("verify tampered");
        assert_eq!(tampered_ver["valid"], false);
        assert_eq!(tampered_ver["custody_mirrored"], false);
        assert_eq!(tampered_ver["custody_tampered"], true);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn protective_mode_requires_v2_signature_and_propagates_seal_salt_hex() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_vault_route_v2_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
        let db_path = tmp.join("pub.db");
        let static_dir = tmp.join("static");
        capiba_etl::run_offline_fixture(&db_path, &static_dir).expect("fixture");
        let state = AppState::new_with_paths(
            db_path,
            tmp.join("id.db"),
            tmp.join("custody.redb"),
            static_dir,
            web_dir,
            String::from("test-salt"),
            String::from("test-pepper"),
            "test-seed-vault-v2",
        )
        .expect("AppState");

        let author_sk = SigningKey::from_bytes(&[77_u8; 32]);
        let author_pk_hex = hex::encode(author_sk.verifying_key().to_bytes());
        let ev_sha = "c".repeat(64);

        // 1. v1 signature with protective_mode=true MUST be rejected (MITM downgrade protection)
        let v1_msg = capiba_store::vault_repo::temporal_vault_sealing_message(
            &ev_sha,
            Some("br-pe-recife"),
            "retaliacao_ameaca",
            "n-v1-rej",
        );
        let v1_sig = hex::encode(author_sk.sign(v1_msg.as_bytes()).to_bytes());
        let v1_err = seal_vault_handler(
            State(state.clone()),
            Json(SealVaultApiReq {
                inner: SealVaultReq {
                    evidence_sha256: ev_sha.clone(),
                    territory_id: Some(String::from("br-pe-recife")),
                    category: String::from("retaliacao_ameaca"),
                    sealing_pubkey_hex: author_pk_hex.clone(),
                    sealing_signature_hex: v1_sig,
                    nonce: String::from("n-v1-rej"),
                    protective_mode: true,
                },
                valid_ts: None,
            }),
        )
        .await;
        assert!(matches!(v1_err, Err(ApiError(StoreError::Auth { status: 401, .. }))));

        // 2. v2 signature with protective_mode=true succeeds & returns CSPRNG seal_salt_hex
        let v2_msg = capiba_store::vault_repo::temporal_vault_sealing_message_v2(
            &ev_sha,
            Some("br-pe-recife"),
            "retaliacao_ameaca",
            "n-v2-ok",
            true,
        );
        let v2_sig = hex::encode(author_sk.sign(v2_msg.as_bytes()).to_bytes());
        let (st, Json(v2_res)) = seal_vault_handler(
            State(state.clone()),
            Json(SealVaultApiReq {
                inner: SealVaultReq {
                    evidence_sha256: ev_sha,
                    territory_id: Some(String::from("br-pe-recife")),
                    category: String::from("retaliacao_ameaca"),
                    sealing_pubkey_hex: author_pk_hex,
                    sealing_signature_hex: v2_sig,
                    nonce: String::from("n-v2-ok"),
                    protective_mode: true,
                },
                valid_ts: None,
            }),
        )
        .await
        .map_err(|e| e.0)
        .expect("v2 seal ok");
        assert_eq!(st, StatusCode::CREATED);
        assert_eq!(v2_res["blinded"], true);
        assert!(v2_res["territory_id"].is_null());
        assert!(v2_res["territory_commitment"].as_str().is_some_and(|s| s.len() == 64));
        let salt_hex = v2_res["seal_salt_hex"].as_str().expect("seal_salt_hex");
        assert_eq!(salt_hex.len(), 64);

        let seal_id = v2_res["seal_id"].as_str().expect("seal_id").to_owned();
        let Json(ver_res) = verify_vault_handler(
            State(state.clone()),
            AxumPath(seal_id.clone()),
            Query(VaultVerifyQuery::default()),
        )
        .await
        .map_err(|e| e.0)
        .expect("verify v2");
        assert_eq!(ver_res["valid"], true);
        assert_eq!(ver_res["author_signature_valid"], true);
        assert!(ver_res.get("seal_salt_hex").is_none());
        assert!(ver_res["territory_id"].is_null());

        // Unblinding verification with valid territory_id + seal_salt_hex succeeds; wrong salt fails!
        let Json(unblind_ok) = verify_vault_handler(
            State(state.clone()),
            AxumPath(seal_id.clone()),
            Query(VaultVerifyQuery {
                territory_id: Some(String::from("br-pe-recife")),
                seal_salt_hex: Some(salt_hex.to_owned()),
            }),
        )
        .await
        .map_err(|e| e.0)
        .expect("verify unblind ok");
        assert_eq!(unblind_ok["valid"], true);
        assert_eq!(unblind_ok["author_signature_valid"], true);

        let Json(unblind_bad) = verify_vault_handler(
            State(state),
            AxumPath(seal_id),
            Query(VaultVerifyQuery {
                territory_id: Some(String::from("br-pe-recife")),
                seal_salt_hex: Some("00".repeat(32)),
            }),
        )
        .await
        .map_err(|e| e.0)
        .expect("verify unblind bad");
        assert_eq!(unblind_bad["valid"], false);
        assert_eq!(unblind_bad["author_signature_valid"], false);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
