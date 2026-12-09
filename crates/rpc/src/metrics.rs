//! Prometheus metrics for RPC admission and queueing
//!
//! This module defines Prometheus metrics and provides a collector for exposition.

use prometheus::{Counter, Gauge, Histogram, HistogramOpts, Opts, Registry};

/// Prometheus metrics for admission control.
#[derive(Clone)]
pub struct AdmissionMetrics {
    requests_total: Counter,
    requests_admitted_total: Counter,
    requests_rejected_queue_full_total: Counter,
    requests_rejected_queue_timeout_total: Counter,
    queue_length: Gauge,
    in_flight_requests: Gauge,
    admission_latency_seconds: Histogram,
}

impl AdmissionMetrics {
    /// Create new metrics and register them into the given registry.
    pub fn new(registry: &Registry) -> Self {
        let requests_total = Counter::with_opts(Opts::new(
            "rpc_admission_requests_total",
            "Total number of requests that attempted admission",
        ))
        .expect("valid counter opts");
        registry
            .register(Box::new(requests_total.clone()))
            .expect("register requests_total failed");

        let requests_admitted_total = Counter::with_opts(Opts::new(
            "rpc_admission_requests_admitted_total",
            "Total number of requests admitted",
        ))
        .expect("valid counter opts");
        registry
            .register(Box::new(requests_admitted_total.clone()))
            .expect("register requests_admitted_total failed");

        let requests_rejected_queue_full_total = Counter::with_opts(Opts::new(
            "rpc_admission_requests_rejected_queue_full_total",
            "Total number of requests rejected because queue was full",
        ))
        .expect("valid counter opts");
        registry
            .register(Box::new(requests_rejected_queue_full_total.clone()))
            .expect("register requests_rejected_queue_full_total failed");

        let requests_rejected_queue_timeout_total = Counter::with_opts(Opts::new(
            "rpc_admission_requests_rejected_queue_timeout_total",
            "Total number of requests rejected due to queue wait timeout",
        ))
        .expect("valid counter opts");
        registry
            .register(Box::new(requests_rejected_queue_timeout_total.clone()))
            .expect("register requests_rejected_queue_timeout_total failed");

        let queue_length = Gauge::with_opts(Opts::new(
            "rpc_admission_queue_length",
            "Current number of queued requests waiting for admission",
        ))
        .expect("valid gauge opts");
        registry
            .register(Box::new(queue_length.clone()))
            .expect("register queue_length failed");

        let in_flight_requests = Gauge::with_opts(Opts::new(
            "rpc_admission_in_flight_requests",
            "Current number of in-flight (admitted) requests",
        ))
        .expect("valid gauge opts");
        registry
            .register(Box::new(in_flight_requests.clone()))
            .expect("register in_flight_requests failed");

        let admission_latency_seconds = Histogram::with_opts(
            HistogramOpts::new(
                "rpc_admission_latency_seconds",
                "Histogram of admission latency (seconds from request arrival to work slot acquisition)",
            )
            .buckets(vec![0.1, 0.5, 1.0, 2.0, 5.0, 10.0])
        ).expect("valid histogram opts");
        registry
            .register(Box::new(admission_latency_seconds.clone()))
            .expect("register admission_latency_seconds failed");

        Self {
            requests_total,
            requests_admitted_total,
            requests_rejected_queue_full_total,
            requests_rejected_queue_timeout_total,
            queue_length,
            in_flight_requests,
            admission_latency_seconds,
        }
    }

    /// Record a request arrival (increment total counter).
    pub fn inc_requests_total(&self) {
        self.requests_total.inc();
    }

    /// Record admission (increment admitted counter).
    pub fn inc_admitted(&self) {
        self.requests_admitted_total.inc();
    }

    /// Record rejection due to full queue.
    pub fn inc_rejected_queue_full(&self) {
        self.requests_rejected_queue_full_total.inc();
    }

    /// Record rejection due to timeout.
    pub fn inc_rejected_queue_timeout(&self) {
        self.requests_rejected_queue_timeout_total.inc();
    }

    /// Set current queue length gauge.
    pub fn set_queue_length(&self, len: usize) {
        self.queue_length.set(len as f64);
    }

    /// Set current in-flight requests gauge.
    pub fn set_in_flight(&self, count: usize) {
        self.in_flight_requests.set(count as f64);
    }

    /// Observe admission latency (Duration).
    pub fn observe_admission_latency(&self, latency: std::time::Duration) {
        self.admission_latency_seconds
            .observe(latency.as_secs_f64());
    }
}

/// Collector for Prometheus metrics exposure.
///
/// Wraps admission control metrics and provides a Prometheus registry.
/// Used by the HTTP server to serve `/metrics`.
pub struct MetricsCollector {
    /// Admission control metrics.
    pub metrics: AdmissionMetrics,
    /// Registry holding metric registrations (kept alive to maintain registration).
    #[allow(dead_code)]
    registry: Registry,
}

impl MetricsCollector {
    /// Create a new metrics collector with a fresh Prometheus registry.
    pub fn new() -> Self {
        let registry = Registry::new();
        let metrics = AdmissionMetrics::new(&registry);
        Self { metrics, registry }
    }
}
