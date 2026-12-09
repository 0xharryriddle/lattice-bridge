//! Admission control middleware for RPC server.
//! Provides Content-Length validation, request ID generation, and per-request
//! context creation. Feature-gated by `admission-metrics`; when disabled, acts
//! as a no-op pass-through (except Content-Length enforcement).

use std::sync::Arc;

#[cfg(feature = "admission-metrics")]
use tracing::instrument;

use crate::admission_metrics::{self, RequestContext, PAYLOAD_OVERSIZED};

use axum::body::Body;
use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::IntoResponse,
    Json,
};
use serde_json::json;

use crate::http_server::AppState;

/// Maximum allowed request payload size.
const MAX_HTTP_BODY_BYTES: u64 = 5 * 1024 * 1024;

/// Real middleware when feature is enabled.
#[cfg(feature = "admission-metrics")]
#[instrument(name = "admission", skip(state, req))]
pub async fn admission_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request<Body>,
    next: Next,
) -> impl IntoResponse {
    // Enforce Content-Length limit.
    let headers = req.headers();
    let content_length = match headers.get("content-length") {
        Some(cl) => match cl.to_str().ok().and_then(|s| s.parse::<u64>().ok()) {
            Some(len) if len > MAX_HTTP_BODY_BYTES => {
                let mut ctx = admission_metrics::RequestContext::new(0, Some(len));
                ctx.record_reject(PAYLOAD_OVERSIZED);
                drop(ctx);
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(json!({ "error": "payload_too_large", "max_bytes": MAX_HTTP_BODY_BYTES })),
                )
                    .into_response();
            }
            Some(len) => len,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_content_length" })),
                )
                    .into_response();
            }
        },
        None => 0,
    };

    // Generate unique request ID.
    let request_id = state.next_request_id();

    // Create per-request context.
    let ctx = RequestContext::new(request_id, Some(content_length));

    // Insert context into request extensions for handlers.
    req.extensions_mut().insert(ctx);

    let response = next.run(req).await;
    #[cfg(all(test, unix))]
    let response = crate::http_server::honest_admission::observe_response(request_id, response).await;
    response
}

/// No-op middleware when feature is disabled; still enforces Content-Length.
#[cfg(not(feature = "admission-metrics"))]
pub async fn admission_middleware(
    _state: State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> impl IntoResponse {
    let headers = req.headers();
    if let Some(cl) = headers.get("content-length") {
        if let Ok(s) = cl.to_str() {
            if let Ok(len) = s.parse::<u64>() {
                if len > MAX_HTTP_BODY_BYTES {
                    return (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        Json(json!({ "error": "payload_too_large", "max_bytes": MAX_HTTP_BODY_BYTES })),
                    )
                        .into_response();
                }
            } else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_content_length" })),
                )
                    .into_response();
            }
        } else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_content_length" })),
            )
                .into_response();
        }
    }
    next.run(req).await
}
