//! Utilitários compartilhados do pipeline ETL do Capiba:
//! HTTP/TLS/cache streaming, SHA-256, parsing CSV/ZIP/HTML, matching de bairros oficiais
//! e registro padronizado de proveniência oficial.

pub mod bairro_match;
pub mod csv;
pub mod hash;
pub mod http;
pub mod provenance;
