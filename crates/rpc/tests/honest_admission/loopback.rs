use super::{worker_router, HttpServerConfig};
use anyhow::{ensure, Context};
use axum::{body::{to_bytes, Body}, extract::Request, middleware::Next, response::Response};
use sha3::{Digest, Sha3_256};
use std::{fs::File, io::Write, net::SocketAddr, os::fd::OwnedFd, path::PathBuf, process::Stdio,
          sync::{Arc, Mutex}, time::Duration};
use tokio::{net::{TcpListener, TcpStream}, process::Command, sync::oneshot, time::timeout};

tokio::task_local! { static EVENTS: Arc<Mutex<File>>; }

pub(crate) fn observe(id: u64, stage: &str, value: &str) {
    let _ = EVENTS.try_with(|events| {
        let row = serde_json::json!({"server_request_id": id, "stage": stage, "value": value});
        writeln!(events.lock().expect("event writer poisoned"), "{row}").expect("write event");
    });
}

pub(crate) async fn observe_response(id: u64, response: Response) -> Response {
    if EVENTS.try_with(|_| ()).is_err() {
        return response;
    }
    // Bound the worker-issued ID to *these bytes*. No HTTP field is added or changed.
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, 64 * 1024).await.expect("tiny arithmetic response");
    observe(id, "response_sha3_256", &hex::encode(Sha3_256::digest(&bytes)));
    Response::from_parts(parts, Body::from(bytes))
}

#[tokio::test]
#[ignore = "bounded local evidence run; set HONEST_ADMISSION_DIR to a fresh absolute path"]
async fn honest_verify_loopback() -> anyhow::Result<()> {
    let dir = PathBuf::from(std::env::var_os("HONEST_ADMISSION_DIR").context("missing capture path")?);
    ensure!(dir.is_absolute(), "use an absolute capture path");
    std::fs::create_dir(&dir).context("capture must be a new directory; never append to a run")?;
    crate::admission_metrics::init(dir.join("server").to_str().context("non-UTF8 path")?.into());

    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let events = Arc::new(Mutex::new(File::create_new(dir.join("worker-events.jsonl"))?));
    let app = worker_router(HttpServerConfig { bind_addr: addr, ..Default::default() })
        .layer(axum::middleware::from_fn(move |request: Request, next: Next| {
            EVENTS.scope(events.clone(), next.run(request))
        }));
    let (shutdown, signal) = oneshot::channel::<()>();
    let worker = tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(async { let _ = signal.await; })
            .await
    });
    // Pass only a connected socket, never a host/port the client could retarget.
    let socket = TcpStream::connect(addr).await?.into_std()?;
    socket.set_nonblocking(false)?;
    let run = timeout(Duration::from_secs(60), Command::new("python3")
        .args(["-I", "-B", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/honest_admission/client.py")])
        .arg(&dir)
        .stdin(Stdio::from(OwnedFd::from(socket)))
        .kill_on_drop(true)
        .status()).await;
    let _ = shutdown.send(());
    timeout(Duration::from_secs(2), worker).await???;
    ensure!(run??.success(), "honest verification failed; inspect {}", dir.display());
    Ok(())
}
