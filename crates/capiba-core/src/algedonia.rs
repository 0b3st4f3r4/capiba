//! Regras determinísticas de pontuação algedônica e camadas de confiança (sem float).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgedoniaConfig {
    pub citizen_corroboration_threshold: i64,
    pub alert_score_x100_threshold: i64, // 800 == 8.00
    pub burst_window_minutes: i64,
    pub burst_max_unverified_signals: i64,
    pub citizen_score_cap: i64,
}

impl Default for AlgedoniaConfig {
    fn default() -> Self {
        Self {
            citizen_corroboration_threshold: 3,
            alert_score_x100_threshold: 800,
            burst_window_minutes: 60,
            burst_max_unverified_signals: 5,
            citizen_score_cap: 10,
        }
    }
}

/// Calcula o score algedônico em centésimos inteiros (`800` = `8.00`, zero float).
///
/// Fórmula: `severity * (100 + 50 * min(citizens, cap) + 200 * orgs) * (100 + sla_overdue_pct) / 100`
pub fn compute_algedonic_score_x100(
    severity: i64,
    citizen_corroborations: i64,
    org_corroborations: i64,
    sla_overdue_pct: i64,
    citizen_score_cap: i64,
) -> i64 {
    let capped_citizens = citizen_corroborations.clamp(0, citizen_score_cap);
    let orgs = org_corroborations.max(0);
    let corr_x100 = 100 + (50 * capped_citizens) + (200 * orgs);
    let sla_x100 = 100 + sla_overdue_pct.max(0);
    (severity * corr_x100 * sla_x100) / 100
}

/// Avalia a próxima camada de confiança protegendo contra enxames de bots (`flagged_anomaly`).
pub fn evaluate_next_trust_tier(
    current_tier: &str,
    citizen_corroborations: i64,
    org_corroborations: i64,
    score_x100: i64,
    cfg: AlgedoniaConfig,
) -> &'static str {
    let promoted = match current_tier {
        "flagged_anomaly" => {
            if org_corroborations >= 1 {
                "corroborated"
            } else {
                "flagged_anomaly"
            }
        }
        "logged" => {
            if org_corroborations >= 1
                || citizen_corroborations >= cfg.citizen_corroboration_threshold
            {
                "corroborated"
            } else {
                "logged"
            }
        }
        "corroborated" => "corroborated",
        "alert_ready" => return "alert_ready",
        "dispatched" => return "dispatched",
        "response_under_review" => return "response_under_review",
        "escalated" => return "escalated",
        "resolved_confirmed" => return "resolved_confirmed",
        _ => "logged",
    };

    if promoted == "corroborated" && score_x100 >= cfg.alert_score_x100_threshold {
        "alert_ready"
    } else {
        promoted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_anomaly_only_clears_with_verified_org() {
        let cfg = AlgedoniaConfig::default();
        let score = compute_algedonic_score_x100(4, 3, 0, 0, cfg.citizen_score_cap);
        assert_eq!(score, 1000); // 10.00
        assert_eq!(evaluate_next_trust_tier("logged", 3, 0, score, cfg), "alert_ready");
        assert_eq!(
            evaluate_next_trust_tier("flagged_anomaly", 5, 0, score, cfg),
            "flagged_anomaly"
        );
        assert_eq!(
            evaluate_next_trust_tier("flagged_anomaly", 0, 1, compute_algedonic_score_x100(4, 0, 1, 0, 10), cfg),
            "alert_ready"
        );
    }
}
