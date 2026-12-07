#![forbid(unsafe_code)]

//! Bronze Layer on S3/R2/Magalu Object Storage (`feature = "s3-object-store"`).
//!
//! Implements [`BronzeCasPort`] over any [`object_store::ObjectStore`] backend
//! (Amazon S3, Cloudflare R2, Magalu Cloud Object Storage, MinIO, or [`InMemory`]),
//! preserving immutable SHA-256 addressing and cryptographic verification on read.

use std::sync::Arc;

use bytes::Bytes;
use capiba_core::sha256::sha256_hex;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::ports::BoxFuture;
use object_store::aws::AmazonS3Builder;
use object_store::memory::InMemory;
use object_store::path::Path as ObjectPath;
use object_store::{Error as ObjectStoreError, ObjectStore, PutMode, PutOptions};

use crate::bronze::{BronzeCasPort, BronzeObjectRef};
use crate::error::{LakehouseError, LakehouseResult};

fn map_os_err(op: &str, err: ObjectStoreError) -> LakehouseError {
    match err {
        ObjectStoreError::NotFound { path, .. } => {
            LakehouseError::NotFound(format!("Objeto Bronze S3 não encontrado ({op}): {path}"))
        }
        other => LakehouseError::Io(std::io::Error::other(format!(
            "object_store {op}: {other}"
        ))),
    }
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

fn validate_sha256_hex(digest: &str) -> LakehouseResult<String> {
    capiba_core::sha256::parse_sha256_hex(digest).ok_or_else(|| {
        LakehouseError::BadRequest(format!("Digest SHA-256 Bronze inválido: {digest}"))
    })
}

fn normalize_prefix(prefix: &str) -> String {
    prefix.trim().trim_matches('/').to_owned()
}

/// Immutable Bronze CAS storage backed by `object_store::ObjectStore`.
#[derive(Clone, Debug)]
pub struct ObjectStoreBronzeCas {
    store: Arc<dyn ObjectStore>,
    prefix: String,
}

impl ObjectStoreBronzeCas {
    #[must_use]
    pub fn new(store: Arc<dyn ObjectStore>, prefix: impl Into<String>) -> Self {
        Self {
            store,
            prefix: normalize_prefix(&prefix.into()),
        }
    }

    #[must_use]
    pub fn in_memory(prefix: impl Into<String>) -> Self {
        Self::new(Arc::new(InMemory::new()), prefix)
    }

    /// Constructs an adapter compatible with AWS S3, Cloudflare R2, Magalu Cloud, and MinIO.
    pub fn from_s3_config(
        bucket: &str,
        region: &str,
        endpoint: Option<&str>,
        access_key_id: Option<&str>,
        secret_access_key: Option<&str>,
        prefix: impl Into<String>,
    ) -> LakehouseResult<Self> {
        let mut builder = AmazonS3Builder::new()
            .with_bucket_name(bucket.trim())
            .with_region(region.trim());
        if let Some(ep) = endpoint.map(str::trim).filter(|s| !s.is_empty()) {
            builder = builder
                .with_endpoint(ep)
                .with_allow_http(ep.starts_with("http://"))
                .with_virtual_hosted_style_request(false);
        }
        if let Some(ak) = access_key_id.map(str::trim).filter(|s| !s.is_empty()) {
            builder = builder.with_access_key_id(ak);
        }
        if let Some(sk) = secret_access_key.map(str::trim).filter(|s| !s.is_empty()) {
            builder = builder.with_secret_access_key(sk);
        }
        let store = builder
            .build()
            .map_err(|e| LakehouseError::BadRequest(format!("Falha ao configurar S3 Bronze: {e}")))?;
        Ok(Self::new(Arc::new(store), prefix))
    }

    #[must_use]
    pub fn store(&self) -> &Arc<dyn ObjectStore> {
        &self.store
    }

    fn key(&self, rel: &str) -> ObjectPath {
        let clean_rel = rel.trim_start_matches('/');
        if self.prefix.is_empty() {
            ObjectPath::from(clean_rel)
        } else {
            ObjectPath::from(format!("{}/{clean_rel}", self.prefix))
        }
    }

    fn index_prefix(&self) -> ObjectPath {
        self.key("bronze/_by_sha256")
    }

    async fn put_if_absent(&self, path: &ObjectPath, bytes: Bytes) -> LakehouseResult<()> {
        let opts = PutOptions {
            mode: PutMode::Create,
            ..PutOptions::default()
        };
        match self.store.put_opts(path, bytes.into(), opts).await {
            Ok(_) | Err(ObjectStoreError::AlreadyExists { .. }) => Ok(()),
            Err(e) => Err(map_os_err("put_opts", e)),
        }
    }
}

impl BronzeCasPort for ObjectStoreBronzeCas {
    fn put_immutable_sync(
        &self,
        axis: &str,
        source_code: &str,
        bytes: &[u8],
    ) -> LakehouseResult<BronzeObjectRef> {
        match tokio::runtime::Handle::try_current() {
            Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| {
                    h.block_on(self.put_immutable(axis, source_code, bytes))
                })
            }
            _ => std::thread::scope(|s| {
                s.spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(LakehouseError::Io)?;
                    rt.block_on(self.put_immutable(axis, source_code, bytes))
                })
                .join()
                .map_err(|_| LakehouseError::BadRequest(String::from("Bronze S3 sync worker panic")))?
            }),
        }
    }

    fn put_immutable<'a>(
        &'a self,
        axis: &'a str,
        source_code: &'a str,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, LakehouseResult<BronzeObjectRef>> {
        let axis_s = axis.to_owned();
        let source_s = source_code.to_owned();
        let payload = Bytes::copy_from_slice(bytes);
        Box::pin(async move {
            let axis_clean = sanitize_segment(&axis_s)?;
            let source_clean = sanitize_segment(&source_s)?;
            let digest = sha256_hex(&payload);
            let rel_blob =
                format!("bronze/axis={axis_clean}/source={source_clean}/sha256={digest}.bin");
            let rel_meta = format!(
                "bronze/axis={axis_clean}/source={source_clean}/sha256={digest}.meta.json"
            );
            let rel_idx = format!("bronze/_by_sha256/{digest}.json");

            let obj_ref = BronzeObjectRef {
                axis: axis_clean,
                source_code: source_clean,
                sha256_hex: digest,
                byte_len: payload.len() as u64,
                relative_path: rel_blob.clone(),
                stored_at: utc_now_iso(),
            };
            let meta_bytes = Bytes::from(serde_json::to_vec_pretty(&obj_ref)?);
            let idx_bytes = Bytes::from(serde_json::to_vec(&obj_ref)?);

            self.put_if_absent(&self.key(&rel_blob), payload).await?;
            self.put_if_absent(&self.key(&rel_meta), meta_bytes).await?;
            self.put_if_absent(&self.key(&rel_idx), idx_bytes).await?;
            Ok(obj_ref)
        })
    }

    fn get_verified<'a>(
        &'a self,
        sha256_hex_raw: &'a str,
    ) -> BoxFuture<'a, LakehouseResult<Vec<u8>>> {
        let raw = sha256_hex_raw.to_owned();
        Box::pin(async move {
            let digest = validate_sha256_hex(&raw)?;
            let idx_path = self.key(&format!("bronze/_by_sha256/{digest}.json"));
            let idx_res = self
                .store
                .get(&idx_path)
                .await
                .map_err(|e| map_os_err("get_index", e))?;
            let idx_bytes = idx_res
                .bytes()
                .await
                .map_err(|e| map_os_err("read_index", e))?;
            let obj_ref: BronzeObjectRef = serde_json::from_slice(&idx_bytes)?;

            let blob_path = self.key(&obj_ref.relative_path);
            let blob_res = self
                .store
                .get(&blob_path)
                .await
                .map_err(|e| map_os_err("get_blob", e))?;
            let blob_bytes = blob_res
                .bytes()
                .await
                .map_err(|e| map_os_err("read_blob", e))?;

            let actual = sha256_hex(&blob_bytes);
            if actual != digest {
                return Err(LakehouseError::IntegrityMismatch(format!(
                    "Adulteração detectada em Bronze S3 {digest}: hash real={actual}"
                )));
            }
            Ok(blob_bytes.to_vec())
        })
    }

    fn list_objects<'a>(&'a self) -> BoxFuture<'a, LakehouseResult<Vec<BronzeObjectRef>>> {
        Box::pin(async move {
            let prefix = self.index_prefix();
            let listed = self
                .store
                .list_with_delimiter(Some(&prefix))
                .await
                .map_err(|e| map_os_err("list_with_delimiter", e))?;
            let mut out = Vec::new();
            for meta in listed.objects {
                if meta.location.as_ref().ends_with(".json") {
                    let res = self
                        .store
                        .get(&meta.location)
                        .await
                        .map_err(|e| map_os_err("get_list_meta", e))?;
                    let raw = res
                        .bytes()
                        .await
                        .map_err(|e| map_os_err("read_list_meta", e))?;
                    if let Ok(obj) = serde_json::from_slice::<BronzeObjectRef>(&raw) {
                        out.push(obj);
                    }
                }
            }
            out.sort_by(|a, b| a.sha256_hex.cmp(&b.sha256_hex));
            Ok(out)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn object_store_bronze_cas_roundtrip_and_tamper_detection() {
        let cas = ObjectStoreBronzeCas::in_memory("capiba-test");
        let payload = br#"{"pncp":"contrato-2026"}"#;

        let r1 = cas.put_immutable("C", "pncp_contracts", payload).await.unwrap();
        let r2 = cas.put_immutable("C", "pncp_contracts", payload).await.unwrap();
        assert_eq!(r1.sha256_hex, r2.sha256_hex);

        let loaded = cas.get_verified(&r1.sha256_hex).await.unwrap();
        assert_eq!(loaded, payload);

        let listed = cas.list_objects().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].sha256_hex, r1.sha256_hex);

        // Overwrite blob directly in ObjectStore to simulate bucket tampering
        let blob_path = cas.key(&r1.relative_path);
        cas.store()
            .put(&blob_path, Bytes::from_static(b"corrupted").into())
            .await
            .unwrap();
        let err = cas.get_verified(&r1.sha256_hex).await.unwrap_err();
        assert!(matches!(err, LakehouseError::IntegrityMismatch(_)));
    }
}
