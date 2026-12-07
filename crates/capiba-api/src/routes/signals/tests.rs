#![forbid(unsafe_code)]

//! Unit tests for signal routing and dispatch-pack helpers.

use serde_json::json;

use super::queries::{format_ppm_pct, format_top_legislators_section};
use super::workflow::extract_authority_pubkeys;

#[test]
fn format_ppm_pct_handles_some_and_none() {
    assert_eq!(format_ppm_pct(Some(125_000)), "12.5% (125000 ppm)");
    assert_eq!(format_ppm_pct(None), "N/D");
}

#[test]
fn format_top_legislators_section_reports_empty_state() {
    let rendered = format_top_legislators_section(&[]);
    assert!(rendered.contains("top_legislators = []"));
    assert!(rendered.contains("sync-tse-dump"));
}

#[test]
fn extract_authority_pubkeys_filters_valid_hex_keys() {
    let valid_hex = "ab".repeat(32);
    let channels = json!({
        "public_key_hex": valid_hex.to_uppercase(),
        "ed25519_pubkey_hex": "not-a-hex-key",
        "public_key_pem": "-----BEGIN PUBLIC KEY-----"
    });
    assert_eq!(extract_authority_pubkeys(&channels), vec![valid_hex]);
}
