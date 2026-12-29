//! Prometheus metrics exporter
//!
//! Provides HTTP endpoint for Prometheus metrics scraping.
//! Exports metrics about backend health, cache statistics, and
//! session management.

#[cfg(feature = "observability")]
use crate::state::SharedSessionManager;
#[cfg(feature = "observability")]
use axum::{
    Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
#[cfg(feature = "observability")]
use std::sync::Arc;
#[cfg(feature = "observability")]
use std::time::SystemTime;
#[cfg(feature = "observability")]
use tower_http::trace::TraceLayer;

/// Prometheus metrics in text format
#[cfg(feature = "observability")]
#[derive(Debug, Clone)]
pub struct PrometheusMetrics {
    /// Metrics content in Prometheus text format
    pub content: String,
}

#[cfg(feature = "observability")]
impl PrometheusMetrics {
    /// Create new Prometheus metrics
    pub fn new() -> Self {
        Self {
            content: String::new(),
        }
    }

    /// Add a metric line
    fn add_metric(&mut self, name: &str, value: impl std::fmt::Display, help: &str) {
        self.content
            .push_str(&format!("# HELP {} {}\n", name, help));
        self.content.push_str(&format!("# TYPE {} gauge\n", name));
        self.content.push_str(&format!("{} {}\n", name, value));
    }

    /// Add a counter metric
    fn add_counter(&mut self, name: &str, value: impl std::fmt::Display, help: &str) {
        self.content
            .push_str(&format!("# HELP {} {}\n", name, help));
        self.content.push_str(&format!("# TYPE {} counter\n", name));
        self.content.push_str(&format!("{} {}\n", name, value));
    }

    /// Add a counter metric with labels; `series` is one `(labels, value)` per line.
    fn add_counter_with_labels(
        &mut self,
        name: &str,
        series: &[(&[(&str, &str)], u64)],
        help: &str,
    ) {
        self.content
            .push_str(&format!("# HELP {} {}\n", name, help));
        self.content.push_str(&format!("# TYPE {} counter\n", name));
        for (labels, value) in series {
            let label_str = labels
                .iter()
                .map(|(k, v)| format!("{}=\"{}\"", k, v))
                .collect::<Vec<_>>()
                .join(",");
            self.content
                .push_str(&format!("{}{{{}}} {}\n", name, label_str, value));
        }
    }

    /// Add a metric with labels
    fn add_metric_with_labels(
        &mut self,
        name: &str,
        labels: &[(&str, &str)],
        value: impl std::fmt::Display,
        help: &str,
    ) {
        self.content
            .push_str(&format!("# HELP {} {}\n", name, help));
        self.content.push_str(&format!("# TYPE {} gauge\n", name));

        let label_str = labels
            .iter()
            .map(|(k, v)| format!("{}=\"{}\"", k, v))
            .collect::<Vec<_>>()
            .join(",");

        self.content
            .push_str(&format!("{}{{{}}} {}\n", name, label_str, value));
    }
}

#[cfg(feature = "observability")]
impl Default for PrometheusMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Metrics server state
#[cfg(feature = "observability")]
#[derive(Clone)]
pub struct MetricsState {
    session_manager: Arc<SharedSessionManager>,
    start_time: SystemTime,
}

#[cfg(feature = "observability")]
impl MetricsState {
    /// Create new metrics state
    pub fn new(session_manager: Arc<SharedSessionManager>) -> Self {
        Self {
            session_manager,
            start_time: SystemTime::now(),
        }
    }

    /// Collect all metrics
    async fn collect_metrics(&self) -> PrometheusMetrics {
        let mut metrics = PrometheusMetrics::new();

        // Backend health metrics
        self.collect_backend_metrics(&mut metrics).await;

        // Cache metrics
        self.collect_cache_metrics(&mut metrics);

        // Uptime metric
        self.collect_uptime_metrics(&mut metrics);

        // EAP session store evictions
        Self::collect_eap_session_metrics(&mut metrics);

        // Retransmissions answered from the reply cache
        Self::collect_retransmission_metrics(&mut metrics);

        // Accounting-Requests not answered because the record was not stored
        Self::collect_accounting_metrics(&mut metrics);

        // Admission drops (rate limits, concurrency caps, unknown clients)
        Self::collect_rate_limit_metrics(&mut metrics);

        metrics
    }

    /// EAP conversations evicted from the session store (idle timeout or
    /// capacity), process-wide counters kept by `eap_auth`.
    fn collect_eap_session_metrics(metrics: &mut PrometheusMetrics) {
        use std::sync::atomic::Ordering;
        let idle = crate::eap_auth::EAP_SESSIONS_EVICTED_IDLE.load(Ordering::Relaxed);
        let capacity = crate::eap_auth::EAP_SESSIONS_EVICTED_CAPACITY.load(Ordering::Relaxed);
        metrics.add_counter_with_labels(
            "radius_eap_sessions_evicted_total",
            &[
                (&[("reason", "idle")], idle),
                (&[("reason", "capacity")], capacity),
            ],
            "EAP conversations evicted from the session store, by reason",
        );
    }

    /// Retransmitted Access-Requests and Accounting-Requests answered from
    /// the reply cache (RFC 5080 §2.2.2), process-wide counter kept by
    /// `cache`.
    fn collect_retransmission_metrics(metrics: &mut PrometheusMetrics) {
        use std::sync::atomic::Ordering;
        metrics.add_counter(
            "radius_retransmissions_replayed_total",
            crate::cache::RETRANSMISSIONS_REPLAYED.load(Ordering::Relaxed),
            "Retransmitted Access-Requests and Accounting-Requests answered with the cached reply",
        );
    }

    /// Accounting-Requests left unanswered because the record could not be
    /// stored (RFC 2866 §2), process-wide counter kept by `server`. No
    /// labels: one series to alert on.
    fn collect_accounting_metrics(metrics: &mut PrometheusMetrics) {
        use std::sync::atomic::Ordering;
        metrics.add_counter(
            "radius_accounting_records_not_stored_total",
            crate::server::ACCOUNTING_RECORDS_NOT_STORED.load(Ordering::Relaxed),
            "Accounting-Requests not answered because the record could not be stored (RFC 2866 §2)",
        );
    }

    /// Requests and connections dropped at admission, and the rate limiter's
    /// source map. Process-wide counters kept by `ratelimit` and `server`.
    /// No per-IP labels (cardinality, and source addresses stay out of the
    /// metrics endpoint).
    fn collect_rate_limit_metrics(metrics: &mut PrometheusMetrics) {
        use crate::ratelimit as rl;
        use std::sync::atomic::Ordering;
        let load = |c: &std::sync::atomic::AtomicU64| c.load(Ordering::Relaxed);
        metrics.add_counter_with_labels(
            "radius_requests_dropped_total",
            &[
                (
                    &[("reason", "per_source_rate")],
                    load(&rl::REQUESTS_DROPPED_PER_SOURCE_RATE),
                ),
                (
                    &[("reason", "global_rate")],
                    load(&rl::REQUESTS_DROPPED_GLOBAL_RATE),
                ),
                (
                    &[("reason", "tracker_full")],
                    load(&rl::REQUESTS_DROPPED_TRACKER_FULL),
                ),
                (
                    &[("reason", "inflight")],
                    load(&rl::REQUESTS_DROPPED_INFLIGHT),
                ),
                (
                    &[("reason", "unauthorized_client")],
                    load(&crate::server::UNAUTHORIZED_CLIENT_DROPS),
                ),
                (
                    &[("reason", "missing_message_authenticator")],
                    load(&crate::server::MISSING_MESSAGE_AUTHENTICATOR_DROPS),
                ),
            ],
            "Requests silently discarded before processing, by reason",
        );
        metrics.add_counter_with_labels(
            "radius_radsec_connections_refused_total",
            &[
                (
                    &[("reason", "connection_limit")],
                    load(&rl::RADSEC_CONNECTIONS_REFUSED),
                ),
                (
                    &[("reason", "global_connection_limit")],
                    load(&rl::RADSEC_CONNECTIONS_REFUSED_GLOBAL),
                ),
            ],
            "RadSec TCP connections refused at accept by a connection cap, by reason",
        );
        metrics.add_counter_with_labels(
            "radius_radsec_handshake_failures_total",
            &[
                (
                    &[("reason", "timeout")],
                    load(&rl::RADSEC_HANDSHAKE_TIMEOUTS),
                ),
                (
                    &[("reason", "tls_error")],
                    load(&rl::RADSEC_HANDSHAKE_TLS_ERRORS),
                ),
                (
                    &[("reason", "fips_params")],
                    load(&rl::RADSEC_HANDSHAKE_FIPS_PARAMS),
                ),
                (
                    &[("reason", "no_client_cert")],
                    load(&rl::RADSEC_HANDSHAKE_NO_CLIENT_CERT),
                ),
            ],
            "Accepted RadSec connections closed because the TLS handshake failed, by reason",
        );
        metrics.add_counter_with_labels(
            "radius_radsec_connections_closed_total",
            &[
                (
                    &[("reason", "rate_limit_timeout")],
                    load(&rl::RADSEC_CLOSED_RATE_LIMIT),
                ),
                (
                    &[("reason", "tracker_full")],
                    load(&rl::RADSEC_CLOSED_TRACKER_FULL),
                ),
                (&[("reason", "idle_timeout")], load(&rl::RADSEC_CLOSED_IDLE)),
                (
                    &[("reason", "write_timeout")],
                    load(&rl::RADSEC_CLOSED_WRITE_TIMEOUT),
                ),
                (
                    &[("reason", "accounting_not_stored")],
                    load(&rl::RADSEC_CLOSED_ACCOUNTING_NOT_STORED),
                ),
                (
                    &[("reason", "protocol_fault")],
                    load(&rl::RADSEC_CLOSED_PROTOCOL_FAULT),
                ),
            ],
            "Established RadSec connections closed by the server (its limits, an accounting record not stored, or a malformed or unauthentic packet), by reason",
        );
        metrics.add_counter(
            "radius_radsec_frames_delayed_total",
            load(&rl::RADSEC_FRAMES_DELAYED),
            "RadSec request frames admitted after waiting for a rate-limit token (TCP backpressure)",
        );
        metrics.add_counter(
            "radius_rate_limit_inline_sweeps_total",
            load(&rl::RATE_LIMIT_INLINE_SWEEPS),
            "Idle-bucket sweeps run because the rate limiter's source map was at its cap",
        );
        metrics.add_metric(
            "radius_rate_limit_tracked_sources",
            rl::RATE_LIMIT_TRACKED_SOURCES.load(Ordering::Relaxed),
            "Source IPs tracked by the request rate limiter, as of the last sweep",
        );
    }

    /// Collect backend health metrics
    async fn collect_backend_metrics(&self, metrics: &mut PrometheusMetrics) {
        let backend_up = match self.session_manager.health_check().await {
            Ok(_) => 1,
            Err(_) => 0,
        };

        metrics.add_metric_with_labels(
            "radius_backend_up",
            &[("backend", "memory")],
            backend_up,
            "Backend connectivity status (1 = up, 0 = down)",
        );
    }

    /// Collect cache statistics metrics
    fn collect_cache_metrics(&self, metrics: &mut PrometheusMetrics) {
        let cache_stats = self.session_manager.cache_stats();

        metrics.add_metric(
            "radius_cache_entries",
            cache_stats.entries,
            "Number of entries in local cache",
        );
    }

    /// Collect uptime metrics
    fn collect_uptime_metrics(&self, metrics: &mut PrometheusMetrics) {
        let uptime = self.start_time.elapsed().unwrap_or_default().as_secs();

        metrics.add_counter("radius_uptime_seconds", uptime, "Server uptime in seconds");
    }
}

/// Metrics endpoint handler
#[cfg(feature = "observability")]
async fn metrics_handler(State(state): State<MetricsState>) -> Response {
    let metrics = state.collect_metrics().await;

    (
        StatusCode::OK,
        [("Content-Type", "text/plain; version=0.0.4")],
        metrics.content,
    )
        .into_response()
}

/// Create metrics HTTP server
#[cfg(feature = "observability")]
pub fn create_metrics_server(session_manager: Arc<SharedSessionManager>) -> Router {
    let state = MetricsState::new(session_manager);

    Router::new()
        .route("/metrics", get(metrics_handler))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Start metrics HTTP server on the specified address
#[cfg(feature = "observability")]
pub async fn start_metrics_server(
    session_manager: Arc<SharedSessionManager>,
    addr: std::net::SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    let app = create_metrics_server(session_manager);

    tracing::info!("Starting metrics server on {}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}

#[cfg(all(test, feature = "observability"))]
mod tests {
    use super::*;
    use crate::state::MemoryStateBackend;

    #[test]
    fn test_prometheus_metrics_creation() {
        let metrics = PrometheusMetrics::new();
        assert_eq!(metrics.content, "");
    }

    #[test]
    fn test_add_metric() {
        let mut metrics = PrometheusMetrics::new();
        metrics.add_metric("test_metric", 42, "A test metric");

        assert!(metrics.content.contains("# HELP test_metric A test metric"));
        assert!(metrics.content.contains("# TYPE test_metric gauge"));
        assert!(metrics.content.contains("test_metric 42"));
    }

    #[test]
    fn eap_eviction_counters_are_exported_by_reason() {
        let mut metrics = PrometheusMetrics::new();
        MetricsState::collect_eap_session_metrics(&mut metrics);
        assert!(
            metrics
                .content
                .contains("# TYPE radius_eap_sessions_evicted_total counter")
        );
        assert!(
            metrics
                .content
                .contains("radius_eap_sessions_evicted_total{reason=\"idle\"} ")
        );
        assert!(
            metrics
                .content
                .contains("radius_eap_sessions_evicted_total{reason=\"capacity\"} ")
        );
    }

    #[test]
    fn accounting_not_stored_counter_is_exported() {
        let mut metrics = PrometheusMetrics::new();
        MetricsState::collect_accounting_metrics(&mut metrics);
        let c = &metrics.content;
        assert!(c.contains("# TYPE radius_accounting_records_not_stored_total counter"));
        assert!(c.contains("radius_accounting_records_not_stored_total "));
        assert!(c.contains("(RFC 2866 §2)"));
    }

    #[test]
    fn rate_limit_counters_are_exported_by_reason() {
        let mut metrics = PrometheusMetrics::new();
        MetricsState::collect_rate_limit_metrics(&mut metrics);
        let c = &metrics.content;
        assert!(c.contains("# TYPE radius_requests_dropped_total counter"));
        for reason in [
            "per_source_rate",
            "global_rate",
            "tracker_full",
            "inflight",
            "unauthorized_client",
            "missing_message_authenticator",
        ] {
            assert!(
                c.contains(&format!(
                    "radius_requests_dropped_total{{reason=\"{reason}\"}} "
                )),
                "missing reason {reason}:\n{c}"
            );
        }
        assert!(c.contains("# TYPE radius_radsec_connections_refused_total counter"));
        for reason in ["connection_limit", "global_connection_limit"] {
            assert!(c.contains(&format!(
                "radius_radsec_connections_refused_total{{reason=\"{reason}\"}} "
            )));
        }
        // A handshake that fails or times out was accepted, not refused.
        assert!(!c.contains("reason=\"handshake_timeout\""));
        assert!(c.contains("# TYPE radius_radsec_handshake_failures_total counter"));
        for reason in ["timeout", "tls_error", "fips_params", "no_client_cert"] {
            assert!(c.contains(&format!(
                "radius_radsec_handshake_failures_total{{reason=\"{reason}\"}} "
            )));
        }
        assert!(c.contains("# TYPE radius_radsec_connections_closed_total counter"));
        for reason in [
            "rate_limit_timeout",
            "tracker_full",
            "idle_timeout",
            "write_timeout",
            "accounting_not_stored",
            "protocol_fault",
        ] {
            assert!(c.contains(&format!(
                "radius_radsec_connections_closed_total{{reason=\"{reason}\"}} "
            )));
        }
        assert!(c.contains("# TYPE radius_radsec_frames_delayed_total counter"));
        assert!(c.contains("# TYPE radius_rate_limit_inline_sweeps_total counter"));
        assert!(c.contains("# TYPE radius_rate_limit_tracked_sources gauge"));
        // No per-source labels.
        assert!(!c.contains("client_ip"));
    }

    #[test]
    fn test_add_counter() {
        let mut metrics = PrometheusMetrics::new();
        metrics.add_counter("test_counter", 100, "A test counter");

        assert!(
            metrics
                .content
                .contains("# HELP test_counter A test counter")
        );
        assert!(metrics.content.contains("# TYPE test_counter counter"));
        assert!(metrics.content.contains("test_counter 100"));
    }

    #[test]
    fn test_add_metric_with_labels() {
        let mut metrics = PrometheusMetrics::new();
        metrics.add_metric_with_labels(
            "test_labeled",
            &[("label1", "value1"), ("label2", "value2")],
            99,
            "A labeled metric",
        );

        assert!(
            metrics
                .content
                .contains("# HELP test_labeled A labeled metric")
        );
        assert!(metrics.content.contains("# TYPE test_labeled gauge"));
        assert!(
            metrics
                .content
                .contains("test_labeled{label1=\"value1\",label2=\"value2\"} 99")
        );
    }

    #[tokio::test]
    async fn test_metrics_state_creation() {
        let backend = Arc::new(MemoryStateBackend::new());
        let session_manager = Arc::new(SharedSessionManager::new(backend));
        let state = MetricsState::new(session_manager);

        assert!(state.start_time <= SystemTime::now());
    }

    #[tokio::test]
    async fn test_collect_backend_metrics() {
        let backend = Arc::new(MemoryStateBackend::new());
        let session_manager = Arc::new(SharedSessionManager::new(backend));
        let state = MetricsState::new(session_manager);

        let mut metrics = PrometheusMetrics::new();
        state.collect_backend_metrics(&mut metrics).await;

        assert!(metrics.content.contains("radius_backend_up"));
        assert!(metrics.content.contains("backend=\"memory\""));
        assert!(metrics.content.contains(" 1")); // MemoryStateBackend is always up
    }

    #[tokio::test]
    async fn test_collect_cache_metrics() {
        let backend = Arc::new(MemoryStateBackend::new());
        let session_manager = Arc::new(SharedSessionManager::new(backend));
        let state = MetricsState::new(session_manager);

        let mut metrics = PrometheusMetrics::new();
        state.collect_cache_metrics(&mut metrics);

        assert!(metrics.content.contains("radius_cache_entries"));
        assert!(metrics.content.contains(" 0")); // Empty cache initially
    }

    #[tokio::test]
    async fn test_collect_uptime_metrics() {
        let backend = Arc::new(MemoryStateBackend::new());
        let session_manager = Arc::new(SharedSessionManager::new(backend));
        let state = MetricsState::new(session_manager);

        let mut metrics = PrometheusMetrics::new();
        state.collect_uptime_metrics(&mut metrics);

        assert!(metrics.content.contains("radius_uptime_seconds"));
        // Uptime should be >= 0
        assert!(metrics.content.contains("radius_uptime_seconds"));
    }

    #[tokio::test]
    async fn test_collect_all_metrics() {
        let backend = Arc::new(MemoryStateBackend::new());
        let session_manager = Arc::new(SharedSessionManager::new(backend));
        let state = MetricsState::new(session_manager);

        let metrics = state.collect_metrics().await;

        // Should contain all metric types
        assert!(metrics.content.contains("radius_backend_up"));
        assert!(metrics.content.contains("radius_cache_entries"));
        assert!(metrics.content.contains("radius_uptime_seconds"));
    }
}
