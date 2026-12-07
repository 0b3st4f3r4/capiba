#![forbid(unsafe_code)]

//! Bronze Layer — Immutable Content-Addressed Storage (SHA-256 CAS).

use std::path::{Path, PathBuf};

use capiba_core::sha256::sha256_hex;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::ports::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::error::{LakehouseError, LakehouseResult};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BronzeObjectRef {
    pub axis: String,
    pub source_code: String,
    pub sha256_hex: String,
    pub byte_len: u64,
    pub relative_path: String,
    pub stored_at: String,
}

pub trait BronzeCasPort: Send + Sync + std::fmt::Debug {
    fn put_immutable_sync(
        &self,
        axis: &str,
        source_code: &str,
        bytes: &[u8],
    ) -> LakehouseResult<BronzeObjectRef>;

    fn put_immutable<'a>(
        &'a self,
        axis: &'a str,
        source_code: &'a str,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, LakehouseResult<BronzeObjectRef>>;

    fn get_verified<'a>(&'a self, sha256_hex: &'a str)
        -> BoxFuture<'a, LakehouseResult<Vec<u8>>>;

    fn list_objects<'a>(&'a self) -> BoxFuture<'a, LakehouseResult<Vec<BronzeObjectRef>>>;
}

#[derive(Clone, Debug)]
pub struct LocalFsBronzeCas {
    root_dir: PathBuf,
}

impl LocalFsBronzeCas {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn sanitize_segment(raw: &str) -> LakehouseResult<String> {
        let clean: String = raw
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if clean.is_empty() {
            return Err(LakehouseError::BadRequest(String::from(
                "Segmento de eixo/fonte Bronze inválido.",
            )));
        }
        Ok(clean)
    }

    fn validate_sha256_hex(raw: &str) -> LakehouseResult<String> {
        capiba_core::sha256::parse_sha256_hex(raw).ok_or_else(|| {
            LakehouseError::BadRequest(String::from(
                "Digest SHA-256 inválido (esperado hex de 64 caracteres).",
            ))
        })
    }

    pub fn put_immutable_sync(
        &self,
        axis: &str,
        source_code: &str,
        bytes: &[u8],
    ) -> LakehouseResult<BronzeObjectRef> {
        let axis_clean = Self::sanitize_segment(axis)?;
        let source_clean = Self::sanitize_segment(source_code)?;
        let digest = sha256_hex(bytes);
        let prefix = &digest[..2];
        let rel_dir = PathBuf::from("bronze")
            .join(&axis_clean)
            .join(&source_clean)
            .join(prefix);
        let abs_dir = self.root_dir.join(&rel_dir);
        std::fs::create_dir_all(&abs_dir)?;

        let rel_blob = rel_dir.join(format!("{digest}.blob"));
        let abs_blob = self.root_dir.join(&rel_blob);
        let abs_meta = abs_dir.join(format!("{digest}.meta.json"));

        if abs_meta.exists()
            && abs_blob.exists()
            && let Ok(raw_meta) = std::fs::read_to_string(&abs_meta)
            && let Ok(existing) = serde_json::from_str::<BronzeObjectRef>(&raw_meta)
        {
            return Ok(existing);
        }

        if !abs_blob.exists() {
            let tmp_blob = abs_dir.join(format!(".{digest}.blob.tmp"));
            std::fs::write(&tmp_blob, bytes)?;
            std::fs::rename(&tmp_blob, &abs_blob)?;
        }

        let obj_ref = BronzeObjectRef {
            axis: axis_clean,
            source_code: source_clean,
            sha256_hex: digest.clone(),
            byte_len: bytes.len() as u64,
            relative_path: rel_blob.to_string_lossy().replace('\\', "/"),
            stored_at: utc_now_iso(),
        };
        let meta_json = serde_json::to_string_pretty(&obj_ref)?;
        let tmp_meta = abs_dir.join(format!(".{digest}.meta.tmp"));
        std::fs::write(&tmp_meta, meta_json)?;
        std::fs::rename(&tmp_meta, &abs_meta)?;

        // Lightweight hash index for direct O(1) lookup by sha256_hex
        let index_dir = self.root_dir.join("bronze").join("_by_sha256");
        std::fs::create_dir_all(&index_dir)?;
        let idx_file = index_dir.join(format!("{digest}.json"));
        if !idx_file.exists() {
            std::fs::write(&idx_file, serde_json::to_string(&obj_ref)?)?;
        }

        Ok(obj_ref)
    }

    pub fn get_verified_sync(&self, sha256_hex_raw: &str) -> LakehouseResult<Vec<u8>> {
        let digest = Self::validate_sha256_hex(sha256_hex_raw)?;
        let idx_file = self
            .root_dir
            .join("bronze")
            .join("_by_sha256")
            .join(format!("{digest}.json"));
        if !idx_file.exists() {
            return Err(LakehouseError::NotFound(format!(
                "Objeto Bronze não encontrado: {digest}"
            )));
        }
        let obj_ref: BronzeObjectRef = serde_json::from_str(&std::fs::read_to_string(&idx_file)?)?;
        let blob_path = self.root_dir.join(&obj_ref.relative_path);
        let bytes = std::fs::read(&blob_path)?;
        let actual = sha256_hex(&bytes);
        if actual != digest {
            return Err(LakehouseError::IntegrityMismatch(format!(
                "Adulteração detectada em {digest}: hash real={actual}"
            )));
        }
        Ok(bytes)
    }

    pub fn list_objects_sync(&self) -> LakehouseResult<Vec<BronzeObjectRef>> {
        let index_dir = self.root_dir.join("bronze").join("_by_sha256");
        if !index_dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&index_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json")
                && let Ok(raw) = std::fs::read_to_string(&path)
                && let Ok(obj) = serde_json::from_str::<BronzeObjectRef>(&raw)
            {
                out.push(obj);
            }
        }
        out.sort_by(|a, b| a.sha256_hex.cmp(&b.sha256_hex));
        Ok(out)
    }
}

impl BronzeCasPort for LocalFsBronzeCas {
    fn put_immutable_sync(
        &self,
        axis: &str,
        source_code: &str,
        bytes: &[u8],
    ) -> LakehouseResult<BronzeObjectRef> {
        LocalFsBronzeCas::put_immutable_sync(self, axis, source_code, bytes)
    }

    fn put_immutable<'a>(
        &'a self,
        axis: &'a str,
        source_code: &'a str,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, LakehouseResult<BronzeObjectRef>> {
        let cas = self.clone();
        let axis_s = axis.to_owned();
        let source_s = source_code.to_owned();
        let data = bytes.to_vec();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || cas.put_immutable_sync(&axis_s, &source_s, &data))
                .await
                .map_err(|e| LakehouseError::BadRequest(format!("Bronze task error: {e}")))?
        })
    }

    fn get_verified<'a>(
        &'a self,
        sha256_hex: &'a str,
    ) -> BoxFuture<'a, LakehouseResult<Vec<u8>>> {
        let cas = self.clone();
        let digest = sha256_hex.to_owned();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || cas.get_verified_sync(&digest))
                .await
                .map_err(|e| LakehouseError::BadRequest(format!("Bronze task error: {e}")))?
        })
    }

    fn list_objects<'a>(&'a self) -> BoxFuture<'a, LakehouseResult<Vec<BronzeObjectRef>>> {
        let cas = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || cas.list_objects_sync())
                .await
                .map_err(|e| LakehouseError::BadRequest(format!("Bronze task error: {e}")))?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bronze_cas_deduplicates_and_detects_tampering() {
        let dir = std::env::temp_dir().join(format!("capiba_bronze_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cas = LocalFsBronzeCas::new(dir.clone());

        let payload = br#"{"siconfi":"loa-2025"}"#;
        let r1 = cas.put_immutable("A", "siconfi_loa", payload).await.unwrap();
        let r2 = cas.put_immutable("A", "siconfi_loa", payload).await.unwrap();
        assert_eq!(r1.sha256_hex, r2.sha256_hex);

        let loaded = cas.get_verified(&r1.sha256_hex).await.unwrap();
        assert_eq!(loaded, payload);
        assert_eq!(cas.list_objects().await.unwrap().len(), 1);

        // Simulate on-disk tampering
        std::fs::write(dir.join(&r1.relative_path), b"tampered").unwrap();
        let err = cas.get_verified(&r1.sha256_hex).await.unwrap_err();
        assert!(matches!(err, LakehouseError::IntegrityMismatch(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
