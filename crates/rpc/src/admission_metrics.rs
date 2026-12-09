//! Admission-time metrics collection for RPC server.
//! When `admission-metrics` is enabled, per-request lifecycle timings, reject
//! reasons, and queue depth are recorded as JSONL to
//! `output/admission-metrics/<YYYYMMDD>.jsonl`. When disabled, all types and
//! functions are zero-cost stubs.

#[cfg(feature = "admission-metrics")]
use std::env;
#[cfg(feature = "admission-metrics")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "admission-metrics")]
use std::sync::{Mutex, OnceLock};
#[cfg(feature = "admission-metrics")]
use std::io::Write as _;
#[cfg(feature = "admission-metrics")]
use std::time::{Instant, SystemTime, UNIX_EPOCH};
#[cfg(feature = "admission-metrics")]
use serde_json::json;

/// Dummy mode: zero-sized type.
#[cfg(not(feature = "admission-metrics"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestContext;

#[cfg(not(feature = "admission-metrics"))]
impl RequestContext {
    pub fn new(_request_id: u64, _content_length: Option<u64>) -> Self {
        Self
    }
    pub fn record_parse_us(&mut self) {}
    pub fn record_bucket_decision_us(&mut self, _bucket: &str) {}
    pub fn record_rate_limited(&mut self) {}
    pub fn record_queue_ms(&mut self, _ms: u64) {}
    pub fn record_admit(&mut self) {}
    pub fn record_reject(&mut self, _reason: &str) {}
}

/// Real mode implementation.
#[cfg(feature = "admission-metrics")]
#[derive(Debug, Clone)]
pub struct RequestContext {
    request_id: u64,
    content_length: Option<u64>,
    parse_start: Instant,
    parse_end: Option<Instant>,
    queue_ms: Option<u64>,
    reject_reason: Option<String>,
    metrics: &'static AdmissionMetricsState,
}

/// Standardized rejection reason tags for metrics.
/// These are always defined; their usage in code paths is gated by feature flags.
pub const QUEUE_FULL: &str = "queue_full";
pub const QUEUE_TIMEOUT: &str = "queue_timeout";
pub const PAYLOAD_OVERSIZED: &str = "payload_oversized";
pub const INVALID_CONTENT_LENGTH: &str = "invalid_content_length";
pub const RATE_LIMITED: &str = "rate_limited";

#[cfg(feature = "admission-metrics")]
impl RequestContext {
    pub fn new(request_id: u64, content_length: Option<u64>) -> Self {
        let output_dir = std::env::var("ADMISSION_METRICS_DIR")
            .unwrap_or_else(|_| "output/admission-metrics".to_string());
        let metrics = METRICS.get_or_init(|| AdmissionMetricsState::new(output_dir));
        Self {
            request_id,
            content_length,
            parse_start: Instant::now(),
            parse_end: None,
            queue_ms: None,
            reject_reason: None,
            metrics,
        }
    }

    pub fn record_parse_us(&mut self) {
        self.parse_end = Some(Instant::now());
    }

    pub fn record_bucket_decision_us(&mut self, _bucket: &str) {}

    pub fn record_rate_limited(&mut self) {
        self.reject_reason = Some(RATE_LIMITED.to_string());
    }

    pub fn record_queue_ms(&mut self, ms: u64) {
        self.queue_ms = Some(ms);
    }

    pub fn record_admit(&mut self) {
        // Placeholder for future bucket/admit tagging.
        #[cfg(all(test, unix))]
        self.observe_test_event("admission", "admitted");
    }

    pub fn record_reject(&mut self, reason: &str) {
        self.reject_reason = Some(reason.to_string());
        #[cfg(all(test, unix))]
        self.observe_test_event("admission", reason);
    }

    #[cfg(all(test, unix))]
    pub(crate) fn observe_test_event(&self, stage: &str, outcome: &str) {
        crate::http_server::honest_admission::observe(self.request_id, stage, outcome);
    }
}

#[cfg(feature = "admission-metrics")]
impl Drop for RequestContext {
    fn drop(&mut self) {
        self.metrics.rotate_if_needed();
        let parse_us = if let Some(end) = self.parse_end {
            end.duration_since(self.parse_start).as_micros() as u64
        } else {
            0
        };
        let queue_ms = self.queue_ms.unwrap_or(0);
        let outcome = if self.reject_reason.is_some() {
            "rejected"
        } else {
            "admitted"
        };
        let record = json!({
            "request_id": self.request_id,
            "content_length": self.content_length,
            "parse_us": parse_us,
            "queue_ms": queue_ms,
            "outcome": outcome,
            "reject_reason": self.reject_reason,
        });
        let mut guard = self.metrics.writer.lock().unwrap();
        if let Some(w) = guard.as_mut() {
            let _ = writeln!(w, "{}", record);
        }
    }
}

#[cfg(feature = "admission-metrics")]
#[derive(Debug)]
struct AdmissionMetricsState {
    writer: Mutex<Option<std::fs::File>>,
    output_dir: String,
    current_date: AtomicUsize,
}

#[cfg(feature = "admission-metrics")]
impl AdmissionMetricsState {
    fn new(output_dir: String) -> Self {
        let date = Self::today_tag();
        std::fs::create_dir_all(&output_dir).expect("create output dir");
        let path = format!("{}/{}.jsonl", output_dir, date);
        let file = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)
            .expect("open metrics log");
        Self {
            writer: Mutex::new(Some(file)),
            output_dir,
            current_date: AtomicUsize::new(date),
        }
    }

    fn today_tag() -> usize {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("wall clock")
            .as_secs();
        (ts / 86_400) as usize
    }

    fn rotate_if_needed(&self) {
        let today = Self::today_tag();
        let cur = self.current_date.load(Ordering::Relaxed);
        if today != cur {
            let path = format!("{}/{}.jsonl", self.output_dir, today);
            let file = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&path)
                .expect("open rotated metrics log");
            let mut guard = self.writer.lock().unwrap();
            *guard = Some(file);
            self.current_date.store(today, Ordering::Relaxed);
        }
    }
}

#[cfg(feature = "admission-metrics")]
static METRICS: OnceLock<AdmissionMetricsState> = OnceLock::new();

#[cfg(feature = "admission-metrics")]
pub fn init(output_dir: String) {
    METRICS.get_or_init(|| AdmissionMetricsState::new(output_dir));
}

#[cfg(not(feature = "admission-metrics"))]
pub fn init(_output_dir: String) {}
