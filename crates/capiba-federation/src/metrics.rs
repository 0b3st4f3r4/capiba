//! Contention-free host observability using atomic counters (`AtomicU64`) and OpenMetrics 1.0 rendering.
//!
//! No counter or reader acquires any execution-kernel lock, guaranteeing telemetry polling cannot
//! induce timing stalls or denial-of-service in `Regime III-B`.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Contention-free host metrics registry backed exclusively by `AtomicU64`.
#[derive(Debug, Default)]
pub struct LockFreeMetrics {
    /// Total durable `redb` two-phase checkpoints completed.
    pub redb_checkpoints_total: AtomicU64,
    /// Number of currently healthy active peers / anchors.
    pub anchors_active: AtomicU64,
    /// Total configured peers / anchors in the cluster.
    pub anchors_configured: AtomicU64,
    /// Current solar conductance scale emitted by the watchdog (`0..=1_000_000`).
    pub solar_kappa_scale_millionths: AtomicU64,
    /// Observed fleet brownout fraction scaled in millionths (`0..=1_000_000`).
    pub fleet_brownout_ratio_millionths: AtomicU64,
    /// Total local autonomous `Regime III-B` halts executed.
    pub local_halt_triggers_total: AtomicU64,
    /// Whether local autonomous `Regime III-B` halt is currently active (unlatches on recovery).
    pub local_halt_active: AtomicBool,
    /// Total non-urgent DTN bundles shed under queue saturation (`CapacityFull`).
    pub dtn_shed_total: AtomicU64,
    /// Total HTTP requests completed across all routes.
    pub http_requests_total: AtomicU64,
    /// Total HTTP 2xx responses emitted.
    pub http_responses_2xx_total: AtomicU64,
    /// Total HTTP 4xx responses emitted.
    pub http_responses_4xx_total: AtomicU64,
    /// Total HTTP 5xx responses emitted.
    pub http_responses_5xx_total: AtomicU64,
    /// Cumulative HTTP request latency in integer milliseconds.
    pub http_request_duration_ms_sum: AtomicU64,
    /// Current number of HTTP requests in flight.
    pub http_inflight_requests: AtomicU64,
    /// Total database/storage error events observed by runtime workers.
    pub db_errors_total: AtomicU64,
    /// Total background scheduler ticks completed.
    pub scheduler_ticks_total: AtomicU64,
}

/// Consistent point-in-time copy of host metric counters for off-shift reporting.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MetricsSnapshot {
    /// Durable `redb` checkpoints recorded.
    pub redb_checkpoints_total: u64,
    /// Active peers observed.
    pub anchors_active: u64,
    /// Total configured peers.
    pub anchors_configured: u64,
    /// Current solar conductance scale in millionths.
    pub solar_kappa_scale_millionths: u64,
    /// Fleet brownout ratio in millionths.
    pub fleet_brownout_ratio_millionths: u64,
    /// Local autonomous survival halt triggers.
    pub local_halt_triggers_total: u64,
    /// Whether a local survival halt is currently active.
    pub local_halt_active: bool,
    /// Total non-urgent DTN bundles shed under saturation.
    pub dtn_shed_total: u64,
    /// Total HTTP requests completed.
    pub http_requests_total: u64,
    /// Total HTTP 2xx responses.
    pub http_responses_2xx_total: u64,
    /// Total HTTP 4xx responses.
    pub http_responses_4xx_total: u64,
    /// Total HTTP 5xx responses.
    pub http_responses_5xx_total: u64,
    /// Cumulative HTTP request duration in milliseconds.
    pub http_request_duration_ms_sum: u64,
    /// In-flight HTTP requests gauge.
    pub http_inflight_requests: u64,
    /// Total database error events recorded.
    pub db_errors_total: u64,
    /// Total background scheduler ticks completed.
    pub scheduler_ticks_total: u64,
}

impl From<MetricsSnapshot> for capiba_stoch::disclosure::MetricsSnapshot {
    fn from(s: MetricsSnapshot) -> Self {
        Self {
            redb_checkpoints_total: s.redb_checkpoints_total,
            anchors_active: s.anchors_active,
            anchors_configured: s.anchors_configured,
            solar_kappa_scale_millionths: s.solar_kappa_scale_millionths,
            fleet_brownout_ratio_millionths: s.fleet_brownout_ratio_millionths,
            local_halt_triggers_total: s.local_halt_triggers_total,
        }
    }
}

impl LockFreeMetrics {
    /// Constructs a zeroed lock-free metrics registry (nominal solar scale = `1_000_000`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            redb_checkpoints_total: AtomicU64::new(0),
            anchors_active: AtomicU64::new(0),
            anchors_configured: AtomicU64::new(0),
            solar_kappa_scale_millionths: AtomicU64::new(1_000_000),
            fleet_brownout_ratio_millionths: AtomicU64::new(0),
            local_halt_triggers_total: AtomicU64::new(0),
            local_halt_active: AtomicBool::new(false),
            dtn_shed_total: AtomicU64::new(0),
            http_requests_total: AtomicU64::new(0),
            http_responses_2xx_total: AtomicU64::new(0),
            http_responses_4xx_total: AtomicU64::new(0),
            http_responses_5xx_total: AtomicU64::new(0),
            http_request_duration_ms_sum: AtomicU64::new(0),
            http_inflight_requests: AtomicU64::new(0),
            db_errors_total: AtomicU64::new(0),
            scheduler_ticks_total: AtomicU64::new(0),
        }
    }

    /// Lock-free recording of one completed HTTP response status and integer millisecond duration.
    pub fn record_http_response(&self, status_code: u16, elapsed_ms: u64) {
        self.http_requests_total.fetch_add(1, Ordering::Relaxed);
        self.http_request_duration_ms_sum
            .fetch_add(elapsed_ms, Ordering::Relaxed);
        match status_code {
            200..=299 => {
                self.http_responses_2xx_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.http_responses_4xx_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            500..=599 => {
                self.http_responses_5xx_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Atomically reads all metric gauges and counters without locking.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            redb_checkpoints_total: self.redb_checkpoints_total.load(Ordering::Relaxed),
            anchors_active: self.anchors_active.load(Ordering::Relaxed),
            anchors_configured: self.anchors_configured.load(Ordering::Relaxed),
            solar_kappa_scale_millionths: self
                .solar_kappa_scale_millionths
                .load(Ordering::Relaxed),
            fleet_brownout_ratio_millionths: self
                .fleet_brownout_ratio_millionths
                .load(Ordering::Relaxed),
            local_halt_triggers_total: self.local_halt_triggers_total.load(Ordering::Relaxed),
            local_halt_active: self.local_halt_active.load(Ordering::Acquire),
            dtn_shed_total: self.dtn_shed_total.load(Ordering::Relaxed),
            http_requests_total: self.http_requests_total.load(Ordering::Relaxed),
            http_responses_2xx_total: self.http_responses_2xx_total.load(Ordering::Relaxed),
            http_responses_4xx_total: self.http_responses_4xx_total.load(Ordering::Relaxed),
            http_responses_5xx_total: self.http_responses_5xx_total.load(Ordering::Relaxed),
            http_request_duration_ms_sum: self.http_request_duration_ms_sum.load(Ordering::Relaxed),
            http_inflight_requests: self.http_inflight_requests.load(Ordering::Relaxed),
            db_errors_total: self.db_errors_total.load(Ordering::Relaxed),
            scheduler_ticks_total: self.scheduler_ticks_total.load(Ordering::Relaxed),
        }
    }

    /// Formats metrics in OpenMetrics 1.0 text exposition format without blocking execution.
    #[must_use]
    pub fn render_openmetrics(&self) -> String {
        let s = self.snapshot();
        format!(
            concat!(
                "# TYPE stoch_redb_checkpoints_total counter\n",
                "stoch_redb_checkpoints_total {}\n",
                "# TYPE stoch_anchors_active gauge\n",
                "stoch_anchors_active {}\n",
                "# TYPE stoch_anchors_configured gauge\n",
                "stoch_anchors_configured {}\n",
                "# TYPE stoch_solar_kappa_scale_millionths gauge\n",
                "stoch_solar_kappa_scale_millionths {}\n",
                "# TYPE stoch_fleet_brownout_ratio_millionths gauge\n",
                "stoch_fleet_brownout_ratio_millionths {}\n",
                "# TYPE stoch_local_halt_triggers_total counter\n",
                "stoch_local_halt_triggers_total {}\n",
                "# TYPE stoch_local_halt_active gauge\n",
                "stoch_local_halt_active {}\n",
                "# TYPE stoch_dtn_shed_total counter\n",
                "stoch_dtn_shed_total {}\n",
                "# TYPE capiba_http_requests_total counter\n",
                "capiba_http_requests_total {}\n",
                "# TYPE capiba_http_responses_total counter\n",
                "capiba_http_responses_total{{class=\"2xx\"}} {}\n",
                "capiba_http_responses_total{{class=\"4xx\"}} {}\n",
                "capiba_http_responses_total{{class=\"5xx\"}} {}\n",
                "# TYPE capiba_http_request_duration_ms_sum counter\n",
                "capiba_http_request_duration_ms_sum {}\n",
                "# TYPE capiba_http_inflight_requests gauge\n",
                "capiba_http_inflight_requests {}\n",
                "# TYPE capiba_db_errors_total counter\n",
                "capiba_db_errors_total {}\n",
                "# TYPE capiba_scheduler_ticks_total counter\n",
                "capiba_scheduler_ticks_total {}\n",
                "# EOF\n",
            ),
            s.redb_checkpoints_total,
            s.anchors_active,
            s.anchors_configured,
            s.solar_kappa_scale_millionths,
            s.fleet_brownout_ratio_millionths,
            s.local_halt_triggers_total,
            u8::from(s.local_halt_active),
            s.dtn_shed_total,
            s.http_requests_total,
            s.http_responses_2xx_total,
            s.http_responses_4xx_total,
            s.http_responses_5xx_total,
            s.http_request_duration_ms_sum,
            s.http_inflight_requests,
            s.db_errors_total,
            s.scheduler_ticks_total,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_http_red_metrics_and_renders_valid_openmetrics() {
        let m = LockFreeMetrics::new();
        m.record_http_response(200, 12);
        m.record_http_response(404, 5);
        m.record_http_response(503, 45);
        m.scheduler_ticks_total.fetch_add(2, Ordering::Relaxed);
        let text = m.render_openmetrics();
        assert!(text.contains("capiba_http_requests_total 3\n"));
        assert!(text.contains("capiba_http_responses_total{class=\"2xx\"} 1\n"));
        assert!(text.contains("capiba_http_responses_total{class=\"4xx\"} 1\n"));
        assert!(text.contains("capiba_http_responses_total{class=\"5xx\"} 1\n"));
        assert!(text.contains("capiba_http_request_duration_ms_sum 62\n"));
        assert!(text.contains("capiba_scheduler_ticks_total 2\n"));
        assert!(text.ends_with("# EOF\n"));
    }
}
