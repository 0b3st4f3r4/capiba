    use super::{
        AlgedoniaConfig, BurstAnomalyKind, assess_signal_vital_halt, classify_burst_counts,
        generate_protocol_code,
    };
    use chrono::{Duration, Utc};
    use std::collections::HashSet;

    #[test]
    fn classify_burst_distinguishes_single_reporter_quarantine_from_organic_multi_author_review() {
        let cfg = AlgedoniaConfig::default(); // limit = 5, cross = 15
        assert_eq!(classify_burst_counts(4, 4, 1, 1, cfg), BurstAnomalyKind::None);
        // Same noisy reporter >= 5 -> strict single_reporter_quarantine
        assert_eq!(
            classify_burst_counts(5, 1, 5, 5, cfg),
            BurstAnomalyKind::SingleReporterQuarantine
        );
        // 5 distinct citizens -> multi_author_organic_review eligible for OSC/council verification
        assert_eq!(
            classify_burst_counts(5, 5, 1, 1, cfg),
            BurstAnomalyKind::MultiAuthorOrganicReview
        );
    }

    #[test]
    fn dec144_assess_signal_vital_halt_floors_severity4_remaining_3h() {
        let now = Utc::now();
        let sla_3h = (now + Duration::hours(3)).to_rfc3339();
        let (sla_overdue, halt_triggered) =
            assess_signal_vital_halt("saude", 4, Some(&sla_3h), now);
        assert!(!sla_overdue);
        assert!(
            halt_triggered,
            "severity 4 vital signal with 3h remaining SLA must still trigger vital_halt"
        );
    }

    #[test]
    fn generate_protocol_code_has_at_least_48_bits_entropy_and_prefix() {
        let now = Utc::now();
        let mut seen = HashSet::with_capacity(2_000);
        for _ in 0..2_000 {
            let code = generate_protocol_code(now);
            let parts: Vec<&str> = code.split('-').collect();
            assert_eq!(parts.len(), 3);
            assert_eq!(parts[0], "CAP");
            assert_eq!(parts[1].len(), 4);
            assert_eq!(parts[2].len(), 12);
            assert!(parts[2].chars().all(|c| c.is_ascii_hexdigit()));
            assert!(seen.insert(code));
        }
    }
