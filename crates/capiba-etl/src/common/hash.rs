//! Helpers criptográficos SHA-256 (memória e streaming em arquivos/lotes).

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use capiba_core::sha256::{Sha256, hex_encode, sha256};
use capiba_store::error::{StoreError, StoreResult};

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&sha256(bytes))
}

pub fn sha256_file(path: &Path) -> StoreResult<String> {
    let mut f = File::open(path).map_err(|e| {
        StoreError::BadRequest(format!(
            "Erro ao abrir {} para SHA-256: {e}",
            path.display()
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = f.read(&mut buf).map_err(|e| {
            StoreError::BadRequest(format!("Erro de leitura em {}: {e}", path.display()))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

pub fn hash_multiple_files(paths: &[PathBuf]) -> StoreResult<String> {
    let mut sorted = paths.to_vec();
    sorted.sort();
    let mut hasher = Sha256::new();
    for p in &sorted {
        if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            hasher.update(name.as_bytes());
        }
        let mut f = File::open(p).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao abrir {} para hash: {e}", p.display()))
        })?;
        let mut buf = [0u8; 65_536];
        loop {
            let n = f.read(&mut buf).map_err(|e| {
                StoreError::BadRequest(format!("Erro ao ler {} para hash: {e}", p.display()))
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
    }
    Ok(hex_encode(&hasher.finalize()))
}
