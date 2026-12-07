use super::PG_SIGNAL_SUMMARY_SELECT;

#[test]
fn pg_signal_summary_select_projects_expected_columns() {
    assert!(PG_SIGNAL_SUMMARY_SELECT.contains("s.protocol_code"));
    assert!(PG_SIGNAL_SUMMARY_SELECT.contains("s.trust_tier"));
    assert!(PG_SIGNAL_SUMMARY_SELECT.contains("s.algedonic_score_x100"));
}
