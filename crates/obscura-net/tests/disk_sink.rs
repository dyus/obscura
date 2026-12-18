//! The disk sink against a local HTTP/1.1 server: the write loop, the
//! timeout held by the job, the size limit counted in written bytes, the
//! file semantics (created new at the first byte, `O_EXCL`), cancellation,
//! and the path validation against the canonical root. The loopback opt-in
//! is turned on per test through `EnvOverride`, never for the whole suite.
//!
//! The sink exists only in the stealth build, and so does this file: the
//! cfg compiles the whole target away in the plain suite.
#![cfg(feature = "stealth")]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use obscura_net::cookies::CookieJar;
use obscura_net::disk_sink::SinkJobSpec;
use obscura_net::disk_sink::SinkStatus;
use obscura_net::disk_sink::{cancel_channel, resolve_sink_path, run_sink_job, SinkPathError};
use obscura_net::StealthHttpClient;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

const MIB: u64 = 1024 * 1024;
/// The chunk the fixture server sends; the write window of the sink is one
/// such chunk.
const CHUNK: u64 = 64 * 1024;
/// The document the job signs itself against: an https page elsewhere, so
/// the target on loopback is cross-site like a real driver fetch.
const DOCUMENT: &str = "https://page.example/watch?v=sink";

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

/// One sink root per test process: the root state is a per-process
/// OnceLock, and nextest runs every test in its own process, so the
/// override below is what each test sees.
struct SinkRoot {
    _env: EnvOverride,
    _allow: EnvOverride,
    dir: tempfile::TempDir,
}

fn sink_root() -> SinkRoot {
    let dir = tempfile::tempdir().expect("temp sink root");
    let env = EnvOverride::set("OBSCURA_SINK_DIR", dir.path().to_str().unwrap());
    let allow = EnvOverride::set("OBSCURA_ALLOW_PRIVATE_NETWORK", "1");
    SinkRoot {
        _env: env,
        _allow: allow,
        dir,
    }
}

fn client() -> Arc<StealthHttpClient> {
    // The private-network flag stays off on the client: the env override of
    // the test is what lifts the SSRF refusals, the way the driver turns it
    // on for the engine.
    Arc::new(StealthHttpClient::with_proxy(
        Arc::new(CookieJar::new()),
        None,
        false,
    ))
}

fn job_spec(
    origin: &str,
    route: &str,
    path: PathBuf,
    timeout_ms: u64,
    max_bytes: Option<u64>,
) -> SinkJobSpec {
    SinkJobSpec {
        url: Url::parse(&format!("{origin}/{route}")).expect("fixture url"),
        document: Some(Url::parse(DOCUMENT).expect("document url")),
        path,
        timeout: Duration::from_millis(timeout_ms),
        max_bytes,
    }
}

/// The deterministic body of the fixture: a 251-byte saw that repeats, so a
/// test can regenerate any slice without holding the body in memory.
fn pattern_chunk(offset: u64, len: usize) -> Vec<u8> {
    (0..len as u64)
        .map(|step| ((offset + step) % 251) as u8)
        .collect()
}

/// Stream-compare a written file against the pattern. Reads in chunk-sized
/// buffers so even the 64 MiB RSS check never allocates the body.
fn file_matches_pattern(path: &Path, len: u64) -> bool {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(_) => return false,
    };
    let mut buffer = vec![0u8; CHUNK as usize];
    let mut offset = 0u64;
    loop {
        let read = match file.read(&mut buffer) {
            Ok(read) => read,
            Err(_) => return false,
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
    /// The fixture noticed the client half of a body connection going away:
    /// a write failed after the sink aborted the request.
    closed: AtomicBool,
    /// The raw request heads the fixture received, in arrival order.
    requests: std::sync::Mutex<Vec<String>>,
}

struct Server {
    origin: String,
    state: Arc<ServerState>,
}

impl Server {
    /// Wait until the fixture saw the connection close, bounded.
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

    /// The last raw request head the fixture received.
    fn last_request(&self) -> String {
        self.state
            .requests
            .lock()
            .expect("request log lock")
            .last()
            .cloned()
            .expect("the fixture saw the request")
    }
}

async fn serve() -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let state = Arc::new(ServerState::default());
    let task_state = state.clone();
    // Detached: the accept loop lives as long as the test runtime does.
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
                    if head.len() > 64 * 1024 {
                        return;
                    }
                }
                let request = String::from_utf8_lossy(&head);
                state
                    .requests
                    .lock()
                    .expect("request log lock")
                    .push(request.to_string());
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
        // /body/{mib}: the whole body as fast as the socket takes it.
        "body" => {
            let mib: u64 = segments.get(1).and_then(|v| v.parse().ok()).unwrap_or(1);
            send_pattern(socket, mib * MIB, 0, state).await;
        }
        // /paced: 2 MiB at 64 KiB per 100 ms, so a short timeout lands
        // after the first byte and cancellation lands mid-body.
        "paced" => send_pattern(socket, 2 * MIB, 100, state).await,
        // /drip: 4 MiB at 64 KiB per 10 ms, so the too_large abort lands
        // while the fixture is still writing.
        "drip" => send_pattern(socket, 4 * MIB, 10, state).await,
        // /trickle: 16 chunks 2 s apart, so the body takes ~32 s, past the
        // 30 s client wall the sink must not inherit (KTD9).
        "trickle" => send_pattern(socket, 16 * CHUNK, 2000, state).await,
        "empty" => {
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
        "err" => {
            let _ = socket
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno")
                .await;
        }
        // /refused: the refusal shape the driver has to classify, a short
        // text body (`w3: <code>`).
        "refused" => {
            let _ = socket
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nw3: banned\n")
                .await;
        }
        // /bigrefused: a refusal whose body passes the event's 4096-byte cap.
        "bigrefused" => {
            let body = "ab".repeat(2500);
            let head = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(body.as_bytes()).await;
        }
        // /redirect/{n}: n hops, then a 16 KiB body.
        "redirect" => {
            let n: u32 = segments.get(1).and_then(|v| v.parse().ok()).unwrap_or(0);
            if n == 0 {
                send_pattern(socket, 16 * 1024, 0, state).await;
            } else {
                let head = format!(
                    "HTTP/1.1 302 Found\r\nLocation: /redirect/{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    n - 1
                );
                let _ = socket.write_all(head.as_bytes()).await;
            }
        }
        // /drop: a 4 MiB promise, 256 KiB delivered, connection gone.
        "drop" => {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                4 * MIB
            );
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(&pattern_chunk(0, 256 * 1024)).await;
            // Drop with the body unfinished: the client must see a
            // truncated body, not a clean end.
        }
        // /stall: never sends headers within the test's lifetime.
        "stall" => {
            tokio::time::sleep(Duration::from_secs(30)).await;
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

fn vm_hwm_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|rest| rest.trim().trim_end_matches(" kB").trim().parse().ok())
}

// --- the write loop and the event facts ---

#[tokio::test]
async fn body_written_byte_equal_and_fully_reported() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("part.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "body/32", path.clone(), 60_000, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::Done, "{:?}", outcome.error);
    assert_eq!(outcome.bytes_written, 32 * MIB);
    assert_eq!(outcome.http_status, Some(200));
    assert_eq!(
        outcome.final_url.as_ref().map(Url::as_str),
        Some(format!("{}/body/32", server.origin).as_str())
    );
    assert!(outcome
        .headers
        .as_ref()
        .is_some_and(|headers| headers.contains_key("content-length")));
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 32 * MIB);
    assert!(file_matches_pattern(&path, 32 * MIB));
}

#[tokio::test]
async fn empty_body_reports_done_without_a_file() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("empty.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "empty", path.clone(), 10_000, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::Done, "{:?}", outcome.error);
    assert_eq!(outcome.bytes_written, 0);
    assert!(!path.exists(), "an empty body must leave no file");
}

// The one deadline of a job is its timeoutMs: a body that takes longer than
// the 30 s client wall must still complete when the job allows it.
#[tokio::test]
async fn a_body_slower_than_the_client_wall_completes_within_its_job_deadline() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("trickled.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "trickle", path.clone(), 60_000, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::Done, "{:?}", outcome.error);
    assert_eq!(outcome.bytes_written, 16 * CHUNK);
    assert!(file_matches_pattern(&path, 16 * CHUNK));
}

#[tokio::test]
async fn non_2xx_leaves_no_file_and_carries_the_response() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("no.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "err", path.clone(), 10_000, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::HttpError);
    assert_eq!(outcome.http_status, Some(500));
    assert!(outcome.headers.is_some());
    assert_eq!(outcome.body_head.as_deref(), Some("no"));
    assert!(outcome.error.is_some());
    assert!(!path.exists(), "a non-2xx answer must leave no file");
}

#[tokio::test]
async fn a_refused_answer_reports_http_error_with_the_body_head_and_no_file() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("refused.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "refused", path.clone(), 10_000, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::HttpError);
    assert_eq!(outcome.http_status, Some(403));
    assert_eq!(outcome.body_head.as_deref(), Some("w3: banned\n"));
    assert!(outcome.headers.is_some());
    assert!(!path.exists(), "a refused answer writes no file");
}

#[tokio::test]
async fn a_refused_body_longer_than_the_cap_is_cut_at_4096_bytes() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("bigrefused.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "bigrefused", path.clone(), 10_000, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::HttpError);
    let body_head = outcome.body_head.expect("the refused body's head");
    assert_eq!(body_head.len(), 4096, "cut at the cap");
    assert_eq!(body_head, "ab".repeat(2048), "the first bytes");
    assert!(!path.exists());
}

#[tokio::test]
async fn the_sink_request_carries_no_cookie_and_no_storage_access() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("wire.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "body/1", path.clone(), 30_000, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::Done, "{:?}", outcome.error);
    let request = server.last_request();
    let lines: Vec<String> = request
        .lines()
        .map(|line| line.to_ascii_lowercase())
        .collect();
    assert!(
        lines.iter().any(|line| line.starts_with("sec-fetch-site:")),
        "the fixture saw the profiled head: {request}"
    );
    assert!(
        !lines.iter().any(|line| line.starts_with("cookie:")),
        "credentials default: no cookie travels to the CDN: {request}"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.starts_with("sec-fetch-storage-access:")),
        "credentials not include: no storage-access header: {request}"
    );
}

#[tokio::test]
async fn connection_refused_is_network_error_without_a_file() {
    let root = sink_root();
    // A port nothing listens on any more.
    let port = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let path = root.dir.path().join("refused.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(
            &format!("http://127.0.0.1:{port}"),
            "x",
            path.clone(),
            10_000,
            None,
        ),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::NetworkError);
    assert_eq!(outcome.http_status, None);
    assert!(!path.exists());
    assert!(outcome
        .error
        .as_deref()
        .is_some_and(|error| error.contains("refused")));
}

// --- the deadline, held by the job ---

#[tokio::test]
async fn timeout_before_headers_leaves_no_file() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("stalled.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "stall", path.clone(), 400, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::Timeout, "{:?}", outcome.error);
    assert!(
        !path.exists(),
        "a timeout before the first byte leaves no file"
    );
}

#[tokio::test]
async fn timeout_after_the_first_byte_keeps_the_partial_file_and_closes_the_socket() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("paced.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "paced", path.clone(), 400, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::Timeout);
    assert!(path.exists(), "the file exists from the first byte on");
    let written = outcome.bytes_written;
    assert!(0 < written && written < 2 * MIB, "{written}");
    assert_eq!(std::fs::metadata(&path).unwrap().len(), written);
    assert!(file_matches_pattern(&path, written), "partial file prefix");
    assert!(
        server.closed_within(5).await,
        "the aborted future must close the socket"
    );
}

// --- failures inside the body ---

#[tokio::test]
async fn mid_body_disconnect_is_network_error_with_a_partial_file() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("dropped.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "drop", path.clone(), 30_000, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(
        outcome.status,
        SinkStatus::NetworkError,
        "{:?}",
        outcome.error
    );
    assert!(
        path.exists(),
        "a disconnect after the first byte keeps the partial file"
    );
    let written = outcome.bytes_written;
    assert!(0 < written && written <= 256 * 1024 + CHUNK);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), written);
    assert!(file_matches_pattern(&path, written));
    assert_eq!(outcome.http_status, Some(200), "the response head arrived");
}

// --- the size limit, counted in written bytes ---

#[tokio::test]
async fn existing_file_answers_path_exists_and_is_untouched() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("taken.bin");
    std::fs::write(&path, b"keep-me").unwrap();
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "body/1", path.clone(), 10_000, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::PathExists);
    assert_eq!(outcome.bytes_written, 0);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"keep-me",
        "content untouched"
    );
}

#[tokio::test]
async fn too_large_counts_written_bytes_and_aborts_the_request() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("big.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "drip", path.clone(), 60_000, Some(MIB)),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::TooLarge);
    let written = outcome.bytes_written;
    // The chunk that crosses the limit was already written when the check
    // ran: over the limit by up to one chunk, far below the body's size.
    assert!(written > MIB && written <= MIB + CHUNK, "{written}");
    assert!(written < 4 * MIB);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), written);
    assert!(file_matches_pattern(&path, written));
    assert!(
        server.closed_within(5).await,
        "too_large must interrupt the request"
    );
}

#[tokio::test]
async fn limit_default_comes_from_the_environment() {
    let root = sink_root();
    let server = serve().await;
    let _env = EnvOverride::set("OBSCURA_FETCH_MAX_BODY_BYTES", "262144");
    let path = root.dir.path().join("envcapped.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "drip", path.clone(), 60_000, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::TooLarge);
    assert!(outcome.bytes_written > 256 * 1024 && outcome.bytes_written <= 256 * 1024 + CHUNK);
}

#[tokio::test]
async fn max_bytes_above_the_body_leaves_the_body_whole() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("small.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(
            &server.origin,
            "body/1",
            path.clone(),
            30_000,
            Some(2 * MIB),
        ),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::Done, "{:?}", outcome.error);
    assert_eq!(outcome.bytes_written, MIB);
    assert!(file_matches_pattern(&path, MIB));
}

// --- redirects, followed and limited like the fetch route ---

#[tokio::test]
async fn redirects_are_followed_to_the_body() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("redirected.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "redirect/3", path.clone(), 30_000, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::Done, "{:?}", outcome.error);
    assert_eq!(outcome.bytes_written, 16 * 1024);
    assert_eq!(
        outcome.final_url.as_ref().map(Url::as_str),
        Some(format!("{}/redirect/0", server.origin).as_str())
    );
    assert!(file_matches_pattern(&path, 16 * 1024));
}

#[tokio::test]
async fn exhausting_the_redirects_is_network_error_without_a_file() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("loop.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "redirect/25", path.clone(), 30_000, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::NetworkError);
    assert!(outcome
        .error
        .as_deref()
        .is_some_and(|error| error.contains("too many redirects")));
    assert!(!path.exists());
}

// --- cancellation ---

#[tokio::test]
async fn cancel_mid_body_keeps_the_partial_file_and_stops_the_request() {
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("cancelled.bin");
    let (cancel, receiver) = cancel_channel();
    let job = tokio::spawn(run_sink_job(
        client(),
        job_spec(&server.origin, "paced", path.clone(), 60_000, None),
        receiver,
    ));
    // Wait for the first byte to be on disk, then cancel.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !path.exists() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(path.exists(), "the fixture never delivered a byte");
    cancel.send(true).expect("cancel sender alive");
    let outcome = job.await.expect("job task");
    assert_eq!(outcome.status, SinkStatus::Cancelled);
    let written = outcome.bytes_written;
    assert!(0 < written && written < 2 * MIB, "{written}");
    assert_eq!(std::fs::metadata(&path).unwrap().len(), written);
    assert!(file_matches_pattern(&path, written));
    assert!(
        server.closed_within(5).await,
        "a cancelled job must stop its request"
    );
}

// --- the process memory of a large body ---

#[tokio::test]
async fn rss_of_a_64_mib_job_stays_far_below_the_body() {
    // Measured through VmHWM (peak RSS), which exists on Linux only;
    // elsewhere the assertion is skipped, the byte equality below is not.
    let Some(before) = vm_hwm_kib() else {
        return;
    };
    let root = sink_root();
    let server = serve().await;
    let path = root.dir.path().join("huge.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "body/64", path.clone(), 120_000, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::Done, "{:?}", outcome.error);
    // Read the peak before anything else allocates: the comparison below
    // must not inflate it.
    let after = vm_hwm_kib().unwrap();
    let growth_mib = after.saturating_sub(before) / 1024;
    // The write window is one 64 KiB chunk; the headroom covers the HTTP
    // connection buffers and allocator arenas of the fixture and the
    // client, all of them independent of the body size. The point the
    // assertion makes: nothing collected the 64 MiB.
    assert!(
        growth_mib < 16,
        "peak RSS grew by {growth_mib} MiB over a 64 MiB body"
    );
    assert_eq!(outcome.bytes_written, 64 * MIB);
    assert!(file_matches_pattern(&path, 64 * MIB));
}

// --- the SSRF guard of the stealth client applies here too ---

#[tokio::test]
async fn loopback_is_refused_without_the_opt_in() {
    let root_env = sink_root();
    let _no_allow = EnvOverride::remove("OBSCURA_ALLOW_PRIVATE_NETWORK");
    let server = serve().await;
    let path = root_env.dir.path().join("blocked.bin");
    let outcome = run_sink_job(
        client(),
        job_spec(&server.origin, "body/1", path.clone(), 10_000, None),
        cancel_channel().1,
    )
    .await;
    assert_eq!(outcome.status, SinkStatus::NetworkError);
    assert!(outcome
        .error
        .as_deref()
        .is_some_and(|error| error.to_lowercase().contains("blocked")));
    assert!(!path.exists());
}

// --- path validation against the canonical root ---

fn validation_root() -> (tempfile::TempDir, EnvOverride, EnvOverride) {
    let root = sink_root();
    (root.dir, root._env, root._allow)
}

#[tokio::test]
async fn valid_paths_resolve_inside_the_root() {
    let (dir, _env, _allow) = validation_root();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    resolve_sink_path(dir.path().join("top.bin").to_str().unwrap()).expect("top level");
    resolve_sink_path(dir.path().join("sub/deep.bin").to_str().unwrap()).expect("one level");
}

#[tokio::test]
async fn relative_paths_are_method_errors() {
    let (dir, _env, _allow) = validation_root();
    let error = resolve_sink_path("relative.bin").expect_err("relative");
    assert!(matches!(error, SinkPathError::InvalidPath(_)), "{error}");
    let _ = dir;
}

#[tokio::test]
async fn missing_directories_are_method_errors() {
    let (dir, _env, _allow) = validation_root();
    let error = resolve_sink_path(dir.path().join("not-there/f.bin").to_str().unwrap())
        .expect_err("missing directory");
    assert!(matches!(error, SinkPathError::InvalidPath(_)), "{error}");
}

#[tokio::test]
async fn paths_outside_the_root_are_method_errors() {
    let (dir, _env, _allow) = validation_root();
    let outside = tempfile::tempdir().unwrap();
    std::fs::create_dir(outside.path().join("sub")).unwrap();
    let error = resolve_sink_path(outside.path().join("sub/f.bin").to_str().unwrap())
        .expect_err("another root");
    assert!(matches!(error, SinkPathError::InvalidPath(_)), "{error}");
    // The textual escape through the parent chain, with a directory that
    // exists so the canonicalization itself succeeds.
    std::fs::create_dir(dir.path().join("inner")).unwrap();
    let error = resolve_sink_path(dir.path().join("inner/../../escaped.bin").to_str().unwrap())
        .expect_err("parent escape");
    assert!(matches!(error, SinkPathError::InvalidPath(_)), "{error}");
}

#[tokio::test]
async fn symlinks_out_of_the_root_are_method_errors() {
    let (dir, _env, _allow) = validation_root();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/hosts", dir.path().join("out.bin")).unwrap();
        let error = resolve_sink_path(dir.path().join("out.bin").to_str().unwrap())
            .expect_err("symlink to an outside file");
        assert!(matches!(error, SinkPathError::InvalidPath(_)), "{error}");
        // The dangling variant: the target's directory does not exist.
        std::os::unix::fs::symlink(
            "/no-such-sink-directory/f.bin",
            dir.path().join("dangling.bin"),
        )
        .unwrap();
        let error = resolve_sink_path(dir.path().join("dangling.bin").to_str().unwrap())
            .expect_err("dangling symlink out");
        assert!(matches!(error, SinkPathError::InvalidPath(_)), "{error}");
    }
}

// --- the root states ---

// The root state is a per-process OnceLock, and nextest gives each test its
// own process, so each state gets its own test.

#[tokio::test]
async fn root_unset_answers_sink_disabled() {
    let _without = EnvOverride::remove("OBSCURA_SINK_DIR");
    let _allow = EnvOverride::set("OBSCURA_ALLOW_PRIVATE_NETWORK", "1");
    let error = resolve_sink_path("/tmp/whatever.bin").expect_err("no env");
    assert!(matches!(error, SinkPathError::SinkDisabled), "{error}");
}

#[tokio::test]
async fn broken_root_answers_sink_unavailable() {
    let _broken = EnvOverride::set("OBSCURA_SINK_DIR", "/no-such-sink-root-anywhere");
    let _allow = EnvOverride::set("OBSCURA_ALLOW_PRIVATE_NETWORK", "1");
    let error = resolve_sink_path("/tmp/whatever.bin").expect_err("broken root");
    assert!(matches!(error, SinkPathError::SinkUnavailable), "{error}");
}
