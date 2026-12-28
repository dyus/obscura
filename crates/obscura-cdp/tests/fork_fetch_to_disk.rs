//! The `Fork.fetchToDisk` contract at the CDP boundary: the immediate job
//! answer, the one completion event delivered through the connection sender
//! in a quiet connection, cancellation and its ownership, the closed set of
//! method errors, and the sink job's absence from the page's own network
//! bookkeeping. The loopback opt-in and the sink root are turned on per test
//! through `EnvOverride`, never for the whole suite.
//!
//! The sink exists only in the stealth build, and so does this file: the
//! cfg compiles the module away in the plain suites.
#![cfg(feature = "stealth")]

use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use obscura_cdp::dispatch::{dispatch, CdpContext};
use obscura_cdp::types::CdpRequest;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_tungstenite::{connect_async, tungstenite::Message};

const MIB: u64 = 1024 * 1024;
const CHUNK: u64 = 64 * 1024;
/// The document the sink job signs against lives in the page the session
/// points at; the fixture target on loopback is its own origin.
const PAGE_URL: &str = "about:blank";

struct EnvOverride {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
}

impl EnvOverride {
    fn set(key: &'static str, value: &str) -> Self {
        let previous = std::env::var_os(key);
        std::env::set_var(key, value);
        Self { key, previous }
    }

    fn remove(key: &'static str) -> Self {
        let previous = std::env::var_os(key);
        std::env::remove_var(key);
        Self { key, previous }
    }
}

impl Drop for EnvOverride {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var(self.key, value),
            None => std::env::remove_var(self.key),
        }
    }
}

/// A usable sink root plus the loopback opt-in, per test process. The
/// directory lives under the system temp path and is removed on drop; this
/// crate has no temp-dir helper of its own to borrow.
struct SinkRoot {
    _env: EnvOverride,
    _allow: EnvOverride,
    dir: RootDir,
}

struct RootDir(std::path::PathBuf);

impl RootDir {
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for RootDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sink_root() -> SinkRoot {
    let dir = std::env::temp_dir().join(format!(
        "obscura-fork-sink-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create sink root");
    let env = EnvOverride::set("OBSCURA_SINK_DIR", dir.to_str().unwrap());
    let allow = EnvOverride::set("OBSCURA_ALLOW_PRIVATE_NETWORK", "1");
    SinkRoot {
        _env: env,
        _allow: allow,
        dir: RootDir(dir),
    }
}

fn pattern_chunk(offset: u64, len: usize) -> Vec<u8> {
    (0..len as u64)
        .map(|step| ((offset + step) % 251) as u8)
        .collect()
}

fn file_matches_pattern(path: &std::path::Path, len: u64) -> bool {
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut buffer = vec![0u8; CHUNK as usize];
    let mut offset = 0u64;
    loop {
        let Ok(read) = file.read(&mut buffer) else {
            return false;
        };
        if read == 0 {
            break;
        }
        if buffer[..read] != pattern_chunk(offset, read)[..] {
            return false;
        }
        offset += read as u64;
    }
    offset == len
}

#[derive(Default)]
struct ServerState {
    closed: AtomicBool,
}

struct Server {
    origin: String,
    state: Arc<ServerState>,
}

impl Server {
    async fn closed_within(&self, seconds: u64) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
        while tokio::time::Instant::now() < deadline {
            if self.state.closed.load(Ordering::Relaxed) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.state.closed.load(Ordering::Relaxed)
    }
}

async fn serve() -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let state = Arc::new(ServerState::default());
    let task_state = state.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let state = task_state.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buffer = [0u8; 4096];
                loop {
                    let Ok(read) = socket.read(&mut buffer).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    head.extend_from_slice(&buffer[..read]);
                    if head.windows(4).any(|part| part == b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&head);
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                route(&mut socket, &path, &state).await;
            });
        }
    });
    Server { origin, state }
}

async fn send_pattern(
    socket: &mut tokio::net::TcpStream,
    total: u64,
    pause_ms: u64,
    state: &ServerState,
) {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
    );
    if socket.write_all(head.as_bytes()).await.is_err() {
        state.closed.store(true, Ordering::Relaxed);
        return;
    }
    let mut offset = 0u64;
    while offset < total {
        let len = (total - offset).min(CHUNK) as usize;
        if pause_ms > 0 {
            tokio::time::sleep(Duration::from_millis(pause_ms)).await;
        }
        if socket.write_all(&pattern_chunk(offset, len)).await.is_err() {
            state.closed.store(true, Ordering::Relaxed);
            return;
        }
        offset += len as u64;
    }
}

async fn route(socket: &mut tokio::net::TcpStream, path: &str, state: &ServerState) {
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match segments.first().copied().unwrap_or("") {
        "body" => {
            let mib: u64 = segments.get(1).and_then(|v| v.parse().ok()).unwrap_or(1);
            send_pattern(socket, mib * MIB, 0, state).await;
        }
        // 2 MiB at one chunk per 100 ms: long enough for a job to be
        // cancelled mid-body from the test.
        "paced" => send_pattern(socket, 2 * MIB, 100, state).await,
        "empty" => {
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
        "err" => {
            let _ = socket
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
                )
                .await;
        }
        _ => {
            let _ = socket
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    }
}

async fn cdp(
    ctx: &mut CdpContext,
    id: u64,
    method: &str,
    params: Value,
    session: Option<&str>,
) -> Result<Value, String> {
    let response = dispatch(
        &CdpRequest {
            id,
            method: method.to_string(),
            params,
            session_id: session.map(str::to_string),
        },
        ctx,
    )
    .await;
    match response.error {
        Some(error) => Err(error.message),
        None => Ok(response.result.unwrap_or_else(|| json!({}))),
    }
}

/// A page with a stealth transport, the way Puppeteer opens one.
async fn created_and_attached(ctx: &mut CdpContext) -> (String, String) {
    let created = cdp(
        ctx,
        900,
        "Target.createTarget",
        json!({"url": PAGE_URL}),
        None,
    )
    .await
    .expect("createTarget");
    let target_id = created["targetId"].as_str().expect("targetId").to_string();
    let attached = cdp(
        ctx,
        901,
        "Target.attachToTarget",
        json!({"targetId": target_id, "flatten": true}),
        None,
    )
    .await
    .expect("attachToTarget");
    let session = attached["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_string();
    (target_id, session)
}

fn stealth_ctx() -> CdpContext {
    CdpContext::new_with_full_options(None, true, None)
}

/// The connection sender a background job pushes its event through. The
/// test plays the server side: it holds the receiving half.
fn wired_ctx(ctx: &mut CdpContext) -> mpsc::UnboundedReceiver<String> {
    let (tx, rx) = mpsc::unbounded_channel::<String>();
    ctx.connection_reply_tx = Some(tx);
    rx
}

async fn next_event(rx: &mut mpsc::UnboundedReceiver<String>) -> Value {
    let raw = tokio::time::timeout(Duration::from_secs(15), rx.recv())
        .await
        .expect("event arrives without any further command")
        .expect("channel open");
    serde_json::from_str(&raw).expect("event is JSON")
}

async fn fetch_to_disk(
    ctx: &mut CdpContext,
    id: u64,
    url: &str,
    path: &std::path::Path,
    session: Option<&str>,
    timeout_ms: u64,
    max_bytes: Option<u64>,
) -> Result<Value, String> {
    let mut params = json!({
        "url": url,
        "path": path.to_str().unwrap(),
        "timeoutMs": timeout_ms,
    });
    if let Some(max_bytes) = max_bytes {
        params["maxBytes"] = json!(max_bytes);
    }
    cdp(ctx, id, "Fork.fetchToDisk", params, session).await
}

fn expect_error(name: &str, result: &Result<Value, String>) -> String {
    match result {
        Ok(value) => panic!("{name} must be a method error, got {value}"),
        Err(message) => message.clone(),
    }
}

// --- the answer and the one event ---

#[tokio::test(flavor = "current_thread")]
async fn answers_a_job_and_delivers_one_done_event() {
    let root = sink_root();
    let server = serve().await;
    let mut ctx = stealth_ctx();
    let (_, session) = created_and_attached(&mut ctx).await;
    let mut rx = wired_ctx(&mut ctx);

    let path = root.dir.path().join("part.bin");
    let answer = fetch_to_disk(
        &mut ctx,
        1,
        &format!("{}/body/2", server.origin),
        &path,
        Some(&session),
        30_000,
        None,
    )
    .await
    .expect("fetchToDisk answers");
    let job = answer["job"].as_str().expect("job is a string").to_string();
    assert!(!job.is_empty() && job.chars().all(|c| c.is_ascii_digit()));

    let event = next_event(&mut rx).await;
    assert_eq!(event["method"], "Fork.fetchToDiskDone");
    assert_eq!(event["sessionId"], session.as_str());
    let params = &event["params"];
    assert_eq!(params["job"], job.as_str());
    assert_eq!(params["sessionId"], session.as_str());
    assert_eq!(params["status"], "done");
    assert_eq!(params["path"], path.to_str().unwrap());
    assert_eq!(params["bytesWritten"], 2 * MIB);
    assert_eq!(params["httpStatus"], 200);
    assert!(params["headers"].is_object());
    assert!(params["finalUrl"].is_string());
    assert!(params.get("error").is_none());
    assert!(
        params.get("bodyHead").is_none(),
        "a 2xx body streams into the file; the event carries no body head"
    );
    // Closed before the event: by the time the event is read the file is
    // complete on disk.
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 2 * MIB);
    assert!(file_matches_pattern(&path, 2 * MIB));
    // Exactly one event.
    assert!(
        tokio::time::timeout(Duration::from_millis(300), async {
            while let Some(raw) = rx.recv().await {
                let event: Value = serde_json::from_str(&raw).unwrap();
                assert_ne!(event["method"], "Fork.fetchToDiskDone");
            }
        })
        .await
        .is_err(),
        "no second completion event"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn http_error_event_carries_status_headers_and_error() {
    let root = sink_root();
    let server = serve().await;
    let mut ctx = stealth_ctx();
    let (_, session) = created_and_attached(&mut ctx).await;
    let mut rx = wired_ctx(&mut ctx);

    let path = root.dir.path().join("bad.bin");
    fetch_to_disk(
        &mut ctx,
        1,
        &format!("{}/err", server.origin),
        &path,
        Some(&session),
        30_000,
        None,
    )
    .await
    .expect("fetchToDisk answers");

    let event = next_event(&mut rx).await;
    assert_eq!(event["params"]["status"], "http_error");
    assert_eq!(event["params"]["httpStatus"], 502);
    assert!(event["params"]["headers"].is_object());
    assert_eq!(
        event["params"]["bodyHead"], "no",
        "the head of the refused body"
    );
    assert!(event["params"]["error"].is_string());
    assert!(!path.exists(), "a non-2xx answer leaves no file");
}

// --- the closed set of method errors ---

#[tokio::test(flavor = "current_thread")]
async fn bad_params_and_invalid_path_are_method_errors() {
    let root = sink_root();
    let mut ctx = stealth_ctx();
    let (_, session) = created_and_attached(&mut ctx).await;
    let dir = root.dir.path();

    let missing = expect_error(
        "missing url",
        &cdp(
            &mut ctx,
            1,
            "Fork.fetchToDisk",
            json!({"path": "/x", "timeoutMs": 1000}),
            Some(&session),
        )
        .await,
    );
    assert!(missing.starts_with("bad_params"), "{missing}");
    let unparseable = expect_error(
        "unparseable url",
        &cdp(
            &mut ctx,
            2,
            "Fork.fetchToDisk",
            json!({"url": "not a url", "path": "/x", "timeoutMs": 1000}),
            Some(&session),
        )
        .await,
    );
    assert!(unparseable.starts_with("bad_params"), "{unparseable}");
    let no_path = expect_error(
        "missing path",
        &cdp(
            &mut ctx,
            3,
            "Fork.fetchToDisk",
            json!({"url": "http://x/", "timeoutMs": 1000}),
            Some(&session),
        )
        .await,
    );
    assert!(no_path.starts_with("bad_params"), "{no_path}");
    let no_timeout = expect_error(
        "missing timeoutMs",
        &cdp(
            &mut ctx,
            4,
            "Fork.fetchToDisk",
            json!({"url": "http://x/", "path": "/x"}),
            Some(&session),
        )
        .await,
    );
    assert!(no_timeout.starts_with("bad_params"), "{no_timeout}");
    let bad_timeout = expect_error(
        "timeoutMs is not a number",
        &cdp(
            &mut ctx,
            5,
            "Fork.fetchToDisk",
            json!({"url": "http://x/", "path": "/x", "timeoutMs": "soon"}),
            Some(&session),
        )
        .await,
    );
    assert!(bad_timeout.starts_with("bad_params"), "{bad_timeout}");
    let bad_max = expect_error(
        "maxBytes is not a number",
        &cdp(
            &mut ctx,
            6,
            "Fork.fetchToDisk",
            json!({"url": "http://x/", "path": "/x", "timeoutMs": 1000, "maxBytes": "big"}),
            Some(&session),
        )
        .await,
    );
    assert!(bad_max.starts_with("bad_params"), "{bad_max}");
    let no_session = expect_error(
        "sessionId missing",
        &fetch_to_disk(
            &mut ctx,
            7,
            "http://x/",
            &dir.join("a.bin"),
            None,
            1000,
            None,
        )
        .await,
    );
    assert!(no_session.starts_with("bad_params"), "{no_session}");
    let unknown_session = expect_error(
        "sessionId unknown",
        &fetch_to_disk(
            &mut ctx,
            8,
            "http://x/",
            &dir.join("b.bin"),
            Some("no-such-session"),
            1000,
            None,
        )
        .await,
    );
    assert!(
        unknown_session.starts_with("bad_params"),
        "{unknown_session}"
    );

    let relative = expect_error(
        "relative path",
        &fetch_to_disk(
            &mut ctx,
            9,
            "http://x/",
            std::path::Path::new("relative.bin"),
            Some(&session),
            1000,
            None,
        )
        .await,
    );
    assert!(relative.starts_with("invalid_path"), "{relative}");
    let missing_dir = expect_error(
        "missing directory",
        &fetch_to_disk(
            &mut ctx,
            10,
            "http://x/",
            &dir.join("not-there/f.bin"),
            Some(&session),
            1000,
            None,
        )
        .await,
    );
    assert!(missing_dir.starts_with("invalid_path"), "{missing_dir}");
    let outside = std::env::temp_dir();
    let outside_path = expect_error(
        "outside the root",
        &fetch_to_disk(
            &mut ctx,
            11,
            "http://x/",
            &outside.join("obscura-fork-outside/f.bin"),
            Some(&session),
            1000,
            None,
        )
        .await,
    );
    assert!(outside_path.starts_with("invalid_path"), "{outside_path}");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/hosts", dir.join("out.bin")).unwrap();
        let symlink_out = expect_error(
            "symlink out of the root",
            &fetch_to_disk(
                &mut ctx,
                12,
                "http://x/",
                &dir.join("out.bin"),
                Some(&session),
                1000,
                None,
            )
            .await,
        );
        assert!(symlink_out.starts_with("invalid_path"), "{symlink_out}");
    }

    // Unknown Fork method: an error, not a hang.
    let unknown = expect_error(
        "unknown method",
        &cdp(
            &mut ctx,
            13,
            "Fork.fetchToDiskNothing",
            json!({}),
            Some(&session),
        )
        .await,
    );
    assert!(unknown.contains("Unknown Fork method"), "{unknown}");

    // Nothing was written anywhere in the root.
    let leftovers: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy() != "out.bin")
        .collect();
    assert!(
        leftovers.is_empty(),
        "method errors write nothing: {leftovers:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn sink_disabled_without_the_environment() {
    let _without = EnvOverride::remove("OBSCURA_SINK_DIR");
    let _allow = EnvOverride::set("OBSCURA_ALLOW_PRIVATE_NETWORK", "1");
    let mut ctx = stealth_ctx();
    let (_, session) = created_and_attached(&mut ctx).await;
    let error = fetch_to_disk(
        &mut ctx,
        1,
        "http://127.0.0.1:1/x",
        std::path::Path::new("/tmp/f.bin"),
        Some(&session),
        1000,
        None,
    )
    .await
    .expect_err("no sink root");
    assert!(error.starts_with("sink_disabled"), "{error}");
}

#[tokio::test(flavor = "current_thread")]
async fn broken_root_answers_sink_unavailable() {
    let _broken = EnvOverride::set("OBSCURA_SINK_DIR", "/no-such-sink-root-anywhere");
    let _allow = EnvOverride::set("OBSCURA_ALLOW_PRIVATE_NETWORK", "1");
    let mut ctx = stealth_ctx();
    let (_, session) = created_and_attached(&mut ctx).await;
    let error = fetch_to_disk(
        &mut ctx,
        1,
        "http://127.0.0.1:1/x",
        std::path::Path::new("/tmp/f.bin"),
        Some(&session),
        1000,
        None,
    )
    .await
    .expect_err("broken root");
    assert!(error.starts_with("sink_unavailable"), "{error}");
}

// --- cancellation and its ownership ---

async fn cancel_job(ctx: &mut CdpContext, id: u64, job: &str) -> Result<bool, String> {
    let answer = cdp(ctx, id, "Fork.fetchToDiskCancel", json!({"job": job}), None).await?;
    Ok(answer["cancelled"].as_bool().expect("cancelled is a bool"))
}

#[tokio::test(flavor = "current_thread")]
async fn cancel_from_another_connection_answers_false() {
    let root = sink_root();
    let server = serve().await;
    let mut ctx = stealth_ctx();
    let (_, session) = created_and_attached(&mut ctx).await;
    let mut rx = wired_ctx(&mut ctx);
    let path = root.dir.path().join("owned.bin");
    let answer = fetch_to_disk(
        &mut ctx,
        1,
        &format!("{}/body/2", server.origin),
        &path,
        Some(&session),
        30_000,
        None,
    )
    .await
    .expect("fetchToDisk answers");
    let job = answer["job"].as_str().unwrap().to_string();

    // Another connection's table does not know this job.
    let mut other = stealth_ctx();
    let cancelled = cancel_job(&mut other, 1, &job)
        .await
        .expect("cancel answers");
    assert!(!cancelled);

    // The job was untouched: it runs to done on its own connection.
    let event = next_event(&mut rx).await;
    assert_eq!(event["params"]["status"], "done");
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 2 * MIB);
}

#[tokio::test(flavor = "current_thread")]
async fn cancel_mid_body_stops_the_job_and_a_repeat_answers_false() {
    let root = sink_root();
    let server = serve().await;
    let mut ctx = stealth_ctx();
    let (_, session) = created_and_attached(&mut ctx).await;
    let mut rx = wired_ctx(&mut ctx);
    let path = root.dir.path().join("stopped.bin");
    let answer = fetch_to_disk(
        &mut ctx,
        1,
        &format!("{}/paced", server.origin),
        &path,
        Some(&session),
        60_000,
        None,
    )
    .await
    .expect("fetchToDisk answers");
    let job = answer["job"].as_str().unwrap().to_string();

    // Cancel after the first byte, so the partial-file contract is on
    // display: the fixture delivers its first chunk 100 ms in.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !path.exists() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(path.exists(), "the fixture never delivered a byte");

    assert!(cancel_job(&mut ctx, 2, &job).await.expect("cancel answers"));
    let event = next_event(&mut rx).await;
    assert_eq!(event["params"]["status"], "cancelled");
    assert!(event["params"]["error"].is_string());
    let written = event["params"]["bytesWritten"].as_u64().unwrap();
    assert!(0 < written && written < 2 * MIB, "{written}");
    assert_eq!(std::fs::metadata(&path).unwrap().len(), written);
    assert!(file_matches_pattern(&path, written));
    assert!(
        server.closed_within(5).await,
        "the cancelled job stopped its request"
    );

    // The entry left the table: a repeat, and a cancel of the finished job,
    // are false.
    assert!(!cancel_job(&mut ctx, 3, &job).await.expect("cancel answers"));
}

#[tokio::test(flavor = "current_thread")]
async fn cancel_without_job_is_bad_params() {
    let mut ctx = stealth_ctx();
    let error = cdp(&mut ctx, 1, "Fork.fetchToDiskCancel", json!({}), None)
        .await
        .expect_err("no job");
    assert!(error.starts_with("bad_params"), "{error}");
}

// --- parallel jobs and the quiet-connection delivery ---

#[tokio::test(flavor = "current_thread")]
async fn parallel_jobs_deliver_events_without_further_commands() {
    let root = sink_root();
    let server = serve().await;
    let mut ctx = stealth_ctx();
    let (_, session) = created_and_attached(&mut ctx).await;
    let mut rx = wired_ctx(&mut ctx);

    let fast = root.dir.path().join("fast.bin");
    let slow = root.dir.path().join("slow.bin");
    let first = fetch_to_disk(
        &mut ctx,
        1,
        &format!("{}/body/1", server.origin),
        &fast,
        Some(&session),
        30_000,
        None,
    )
    .await
    .expect("first job answers");
    let second = fetch_to_disk(
        &mut ctx,
        2,
        &format!("{}/paced", server.origin),
        &slow,
        Some(&session),
        60_000,
        None,
    )
    .await
    .expect("second job answers");
    assert_ne!(first["job"], second["job"], "job ids never repeat");

    // No command is sent from here: both events still arrive, the second
    // well after the dispatch returned.
    let mut statuses = Vec::new();
    statuses.push(
        next_event(&mut rx).await["params"]["status"]
            .as_str()
            .unwrap()
            .to_string(),
    );
    statuses.push(
        next_event(&mut rx).await["params"]["status"]
            .as_str()
            .unwrap()
            .to_string(),
    );
    statuses.sort();
    assert_eq!(statuses, ["done", "done"]);
    assert_eq!(std::fs::metadata(&fast).unwrap().len(), MIB);
    assert_eq!(std::fs::metadata(&slow).unwrap().len(), 2 * MIB);
}

#[tokio::test(flavor = "current_thread")]
async fn job_ids_never_repeat_across_calls() {
    let root = sink_root();
    let server = serve().await;
    let mut ctx = stealth_ctx();
    let (_, session) = created_and_attached(&mut ctx).await;
    let mut rx = wired_ctx(&mut ctx);
    let mut seen = Vec::new();
    for id in 1..=3u64 {
        let path = root.dir.path().join(format!("n{id}.bin"));
        let answer = fetch_to_disk(
            &mut ctx,
            id,
            &format!("{}/empty", server.origin),
            &path,
            Some(&session),
            30_000,
            None,
        )
        .await
        .expect("job answers");
        seen.push(answer["job"].as_str().unwrap().to_string());
    }
    let unique: std::collections::BTreeSet<_> = seen.iter().collect();
    assert_eq!(unique.len(), seen.len(), "{seen:?}");
    for _ in 0..3 {
        let event = next_event(&mut rx).await;
        assert_eq!(event["params"]["status"], "done");
        assert_eq!(event["params"]["bytesWritten"], 0);
    }
}

// --- the sink never enters the page's network bookkeeping ---

#[tokio::test(flavor = "current_thread")]
async fn the_page_network_events_do_not_see_the_sink_job() {
    let root = sink_root();
    let server = serve().await;
    let mut ctx = stealth_ctx();
    let (_, session) = created_and_attached(&mut ctx).await;
    let mut rx = wired_ctx(&mut ctx);
    let path = root.dir.path().join("quiet.bin");
    fetch_to_disk(
        &mut ctx,
        1,
        &format!("{}/body/1", server.origin),
        &path,
        Some(&session),
        30_000,
        None,
    )
    .await
    .expect("job answers");
    let event = next_event(&mut rx).await;
    assert_eq!(event["params"]["status"], "done");
    let page = ctx.get_session_page(&Some(session.clone())).expect("page");
    let sink_url = format!("{}/body/1", server.origin);
    assert!(
        page.network_events
            .iter()
            .all(|event| !event.url.contains(&sink_url)),
        "the sink request must bypass the page"
    );
}

// --- the connection close releases its jobs (the real server) ---

#[tokio::test]
async fn closing_the_connection_cancels_its_sink_jobs() {
    let root = sink_root();
    let server = serve().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cdp_port = listener.local_addr().unwrap().port();
    drop(listener);
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            tokio::task::spawn_local(async move {
                let _ = obscura_cdp::start_with_serve_options_and_limit(
                    cdp_port,
                    "127.0.0.1",
                    None,
                    // stealth: pages get a transport the sink can use
                    true,
                    None,
                    false,
                    None,
                    true,
                    128,
                )
                .await;
            });
            let address = format!("ws://127.0.0.1:{cdp_port}/devtools/browser");
            // The accept thread comes up on its own; retry the dial.
            let mut established: Option<_> = None;
            let mut last: Option<tokio_tungstenite::tungstenite::Error> = None;
            for _ in 0..100 {
                match connect_async(&address).await {
                    Ok(conn) => {
                        established = Some(conn);
                        break;
                    }
                    Err(error) => last = Some(error),
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let (ws, _) = match established {
                Some(conn) => conn,
                None => panic!("CDP websocket: {}", last.expect("dial attempted")),
            };
            let (mut sender, mut receiver) = ws.split();
            sender
                .send(Message::text(
                    json!({"id": 1, "method": "Target.createTarget", "params": {"url": PAGE_URL}})
                        .to_string(),
                ))
                .await
                .unwrap();
            sender
                .send(Message::text(
                    json!({"id": 2, "method": "Fork.fetchToDisk", "params": {}}).to_string(),
                ))
                .await
                .unwrap();
            let mut target_id: Option<String> = None;
            let mut job_answered = false;
            while !job_answered {
                let raw = tokio::time::timeout(Duration::from_secs(15), receiver.next())
                    .await
                    .expect("reply in time")
                    .expect("socket open");
                let Ok(text) = raw.and_then(|message| message.into_text()) else {
                    continue;
                };
                let reply: Value = serde_json::from_str(&text).unwrap();
                if reply["id"] == 1 {
                    target_id = reply["result"]["targetId"].as_str().map(str::to_string);
                }
                // The sink is reached without a session first: this call
                // must fail with bad_params, not hang the connection.
                if reply["id"] == 2 {
                    assert!(
                        reply["error"]["message"]
                            .as_str()
                            .is_some_and(|message| message.starts_with("bad_params")),
                        "no session: {reply}"
                    );
                    job_answered = true;
                }
            }
            let target_id = target_id.expect("target created");
            sender
                .send(Message::text(
                    json!({"id": 3, "method": "Target.attachToTarget",
                           "params": {"targetId": target_id, "flatten": true}})
                    .to_string(),
                ))
                .await
                .unwrap();
            let mut session_id: Option<String> = None;
            while session_id.is_none() {
                let raw = tokio::time::timeout(Duration::from_secs(15), receiver.next())
                    .await
                    .expect("reply in time")
                    .expect("socket open");
                let Ok(text) = raw.and_then(|message| message.into_text()) else {
                    continue;
                };
                let reply: Value = serde_json::from_str(&text).unwrap();
                if reply["id"] == 3 {
                    session_id = reply["result"]["sessionId"].as_str().map(str::to_string);
                }
            }
            // Start a slow sink job, then drop the connection mid-body.
            let path = root.dir.path().join("closing.bin");
            sender
                .send(Message::text(
                    json!({"id": 4, "sessionId": session_id,
                           "method": "Fork.fetchToDisk",
                           "params": {"url": format!("{}/paced", server.origin),
                                      "path": path.to_str().unwrap(),
                                      "timeoutMs": 60_000}})
                    .to_string(),
                ))
                .await
                .unwrap();
            loop {
                let raw = tokio::time::timeout(Duration::from_secs(15), receiver.next())
                    .await
                    .expect("reply in time")
                    .expect("socket open");
                let Ok(text) = raw.and_then(|message| message.into_text()) else {
                    continue;
                };
                let reply: Value = serde_json::from_str(&text).unwrap();
                if reply["id"] == 4 {
                    assert!(reply["result"]["job"].is_string(), "job answer: {reply}");
                    break;
                }
            }
            // Close after the first byte: the fixture delivers its first
            // chunk 100 ms in, and the partial-file contract is the point.
            let closing = root.dir.path().join("closing.bin");
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while !closing.exists() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(closing.exists(), "the fixture never delivered a byte");
            sender.close().await.expect("close the CDP connection");
        })
        .await;

    // The processor noticed the close and cancelled the job: the fixture
    // sees its connection go away while it is still writing.
    assert!(
        server.closed_within(5).await,
        "the job of a closed connection must be cancelled"
    );
    let written = std::fs::metadata(root.dir.path().join("closing.bin"))
        .unwrap()
        .len();
    assert!(
        0 < written && written < 2 * MIB,
        "partial file stays: {written}"
    );
}
