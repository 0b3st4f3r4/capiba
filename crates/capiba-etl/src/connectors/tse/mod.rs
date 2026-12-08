//! Official multi-cycle TSE connector (2020, 2022, 2024, and 2026) — streaming ZIP/CSV,
//! constitutional temporal classification, alternates, campaign finance (Zero-PII), and Axis D batch importer.

mod accounts;
mod candidates_votes;
mod download;
mod lookup;
mod sync;
#[cfg(all(test, feature = "sqlite"))]
mod tests;

pub use accounts::{
    TseAccountsAccumulator, TseAccountsCrossRefReport, import_tse_accounts_db,
    persist_tse_accounts_crossref_db,
};
pub use candidates_votes::{
    CandidatesStreamStats, MandateCycleMeta, VotesStreamStats, classify_mandate_cycle,
    current_reference_date_ymd, ingest_tse_candidates_stream_db, ingest_tse_votes_stream_db,
    provenance_meta_for_year,
};
#[cfg(feature = "sqlite")]
pub use candidates_votes::{ingest_tse_candidates_stream, ingest_tse_votes_stream};
pub use download::{
    TSE_CDN_ACCOUNTS_BASE, TSE_CDN_CAND_BASE, TSE_CDN_VOTES_BASE, TSE_MIRROR_ENV_VAR,
    build_tse_mirror_urls, tse_accounts_url, tse_cand_url, tse_votes_url,
};
pub use sync::{
    TseCycleReport, TseDumpSyncInput, TseDumpSyncReport, TseSyncReport,
    import_tse_candidates_csv_db, sync_tse_cycles_db, sync_tse_dump_db,
};
#[cfg(feature = "sqlite")]
pub use sync::{import_tse_candidates_csv, sync_tse_cycles, sync_tse_dump};
