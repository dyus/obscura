//! The disk sink: one response body streamed into a file inside the sink
//! root, straight out of the stealth client, chunk by chunk, with nothing
//! collected in memory. The CDP domain `Fork.fetchToDisk` starts a job here
//! and answers the job id at once; the job itself holds the total deadline
//! (`tokio::time::timeout` around the request, no wreq-level timeout, which
//! would be two-phase; the file side joins before the job reports), the
//! size limit counted in written bytes, and the file semantics: the file exists exactly when at least one
//! body byte has been written, it is created new (`O_EXCL`) at the first
//! byte inside a parent directory that canonically lies inside the root,
//! and it is closed before the job reports, because the completion event
//! goes out only after the close.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use futures_util::StreamExt;
use url::Url;

use crate::client::{validate_url, RequestCredentials, RequestMode};
use crate::cookies::{same_site, SameSiteContext};
use crate::wire_profile::WireClass;
use crate::wreq_client::{StealthHttpClient, WireFacts};

/// Where `Fork.fetchToDisk` may write. Canonicalized once per process, at
/// startup when the server calls [`init_root`], lazily on the first sink
/// call otherwise.
#[derive(Debug)]
enum SinkRootState {
    /// `OBSCURA_SINK_DIR` is not set; every call answers `sink_disabled`.
    Disabled,
    /// Set but not usable (missing, not a directory, not writable); the
    /// process keeps serving and every call answers `sink_unavailable`.
    Unavailable,
    Ready(PathBuf),
}

static SINK_ROOT: OnceLock<SinkRootState> = OnceLock::new();

fn discover_root() -> SinkRootState {
    let Some(raw) = std::env::var_os("OBSCURA_SINK_DIR") else {
        return SinkRootState::Disabled;
    };
    match std::fs::canonicalize(&raw) {
        Ok(path) if path.is_dir() && dir_is_writable(&path) => SinkRootState::Ready(path),
        Ok(_) => {
            tracing::warn!(
                "OBSCURA_SINK_DIR {:?} is not a writable directory; sink jobs will answer sink_unavailable",
                raw
            );
            SinkRootState::Unavailable
        }
        Err(error) => {
            tracing::warn!(
                "OBSCURA_SINK_DIR {:?} cannot be used ({error}); sink jobs will answer sink_unavailable",
                raw
            );
            SinkRootState::Unavailable
        }
    }
}

/// Write-and-delete probe: canonicalize and `is_dir` do not prove the
/// process may create files there (a read-only mount passes both).
fn dir_is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".obscura-sink-probe-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Canonicalize the root at startup. Called by the server before it starts
/// listening, so a broken root is warned about once, before any call.
pub fn init_root() {
    let _ = SINK_ROOT.get_or_init(discover_root);
}

fn sink_root() -> &'static SinkRootState {
    SINK_ROOT.get_or_init(discover_root)
}

/// The configuration-only part of the sink state: is `OBSCURA_SINK_DIR` set
/// at all, and did it canonicalize into a writable directory. Callers that
/// have no path yet (the CDP method before it validates its parameters)
/// answer `sink_disabled` / `sink_unavailable` from this.
pub fn sink_available() -> Result<(), SinkPathError> {
    match sink_root() {
        SinkRootState::Disabled => Err(SinkPathError::SinkDisabled),
        SinkRootState::Unavailable => Err(SinkPathError::SinkUnavailable),
        SinkRootState::Ready(_) => Ok(()),
    }
}

/// Why [`resolve_sink_path`] refused a path. `SinkDisabled` and
/// `SinkUnavailable` are configuration errors, `InvalidPath` is the call's.
#[derive(Debug)]
pub enum SinkPathError {
    SinkDisabled,
    SinkUnavailable,
    InvalidPath(&'static str),
}

impl std::fmt::Display for SinkPathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SinkPathError::SinkDisabled => write!(f, "sink_disabled"),
            SinkPathError::SinkUnavailable => write!(f, "sink_unavailable"),
            SinkPathError::InvalidPath(why) => write!(f, "invalid_path: {why}"),
        }
    }
}

/// Validate one caller-supplied path against the sink root, before any job
/// exists. The path must be absolute, its directory must exist and
/// canonically lie inside the root, and a symlink at the path must not lead
/// out of the root. Nothing is created here; the file itself is created new
/// at the first byte, and a file already occupying the name is a job
/// outcome (`path_exists`), not a validation error.
pub fn resolve_sink_path(raw: &str) -> Result<PathBuf, SinkPathError> {
    let root = match sink_root() {
        SinkRootState::Disabled => return Err(SinkPathError::SinkDisabled),
        SinkRootState::Unavailable => return Err(SinkPathError::SinkUnavailable),
        SinkRootState::Ready(root) => root,
    };
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err(SinkPathError::InvalidPath("the path is relative"));
    }
    if path.file_name().is_none() {
        return Err(SinkPathError::InvalidPath("the path has no file name"));
    }
    // The directory of the file must exist: canonicalizing it resolves every
    // symlink and `..` in the parent chain, so a directory that only looks
    // like it is inside the root fails the containment check.
    let Some(parent) = path.parent() else {
        return Err(SinkPathError::InvalidPath("the path has no directory"));
    };
    let canonical_parent = std::fs::canonicalize(parent)
        .map_err(|_| SinkPathError::InvalidPath("the directory of the path does not exist"))?;
    if !canonical_parent.starts_with(root) {
        return Err(SinkPathError::InvalidPath("the path lies outside the root"));
    }
    // A symlink at the final path: resolve where it points and demand the
    // target stay inside the root. A dangling target still resolves through
    // its own parent, so `link -> ../outside/new` is refused like a link to
    // an existing outside file. Whatever slips past here meets the `O_EXCL`
    // create, which cannot write through a name that already exists.
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            let link = std::fs::read_link(path)
                .map_err(|_| SinkPathError::InvalidPath("the path is an unreadable symlink"))?;
            let target = canonical_parent.join(&link);
            let resolved = match std::fs::canonicalize(&target) {
                Ok(resolved) => Some(resolved),
                Err(_) => target
                    .parent()
                    .zip(target.file_name())
                    .and_then(|(dir, name)| {
                        std::fs::canonicalize(dir)
                            .ok()
                            .map(|canonical| canonical.join(name))
                    }),
            };
            match resolved {
                Some(resolved) if resolved.starts_with(root) => {}
                _ => {
                    return Err(SinkPathError::InvalidPath(
                        "the symlink leads out of the root",
                    ))
                }
            }
        }
    }
    Ok(path.to_path_buf())
}

/// The closed set of job outcomes, the `status` field of the completion
/// event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkStatus {
    Done,
    HttpError,
    NetworkError,
    Timeout,
    Cancelled,
    TooLarge,
    IoError,
    PathExists,
}

impl SinkStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SinkStatus::Done => "done",
            SinkStatus::HttpError => "http_error",
            SinkStatus::NetworkError => "network_error",
            SinkStatus::Timeout => "timeout",
            SinkStatus::Cancelled => "cancelled",
            SinkStatus::TooLarge => "too_large",
            SinkStatus::IoError => "io_error",
            SinkStatus::PathExists => "path_exists",
        }
    }
}

/// What one job ended with. `headers` and `http_status` travel whenever a
/// response was received, including a mid-body failure and a timeout or
/// cancel past the head; `final_url` likewise. `error` carries a
/// human-readable reason for every status but `done`.
#[derive(Debug)]
pub struct SinkOutcome {
    pub status: SinkStatus,
    pub bytes_written: u64,
    pub http_status: Option<u16>,
    pub headers: Option<HashMap<String, String>>,
    pub final_url: Option<Url>,
    pub error: Option<String>,
}

/// One job's inputs, resolved by the caller: the request URL, the owning
/// document for the signature and the referer, the already validated target
/// path, the total deadline, and the size limit override.
pub struct SinkJobSpec {
    pub url: Url,
    pub document: Option<Url>,
    pub path: PathBuf,
    pub timeout: Duration,
    pub max_bytes: Option<u64>,
}

/// Cancellation of one job: the sender lives in the job table, the receiver
/// in the job.
pub type CancelReceiver = tokio::sync::watch::Receiver<bool>;

pub fn cancel_channel() -> (tokio::sync::watch::Sender<bool>, CancelReceiver) {
    tokio::sync::watch::channel(false)
}

/// The fetch route's body default: `OBSCURA_FETCH_MAX_BODY_BYTES`, else
/// 100 MiB. A job's `maxBytes` replaces this when present.
fn default_max_body_bytes() -> u64 {
    crate::fetch_max_body_bytes_override().map_or(100 * 1024 * 1024, |bytes| bytes as u64)
}

/// The write progress an abort path still needs: how many bytes reached the
/// file and whether a response head (which one) made it before the future
/// was dropped.
#[derive(Default)]
struct SinkProgress {
    written: AtomicU64,
    head: Mutex<Option<(u16, HashMap<String, String>, Url)>>,
}

impl SinkProgress {
    /// The outcome an abort or completion path reports.
    fn outcome(&self, status: SinkStatus, error: Option<&str>) -> SinkOutcome {
        let error = error.map(str::to_string);
        let head = self.head.lock().expect("head lock").clone();
        match head {
            Some((http_status, headers, final_url)) => SinkOutcome {
                status,
                bytes_written: self.written.load(Ordering::Relaxed),
                http_status: Some(http_status),
                headers: Some(headers),
                final_url: Some(final_url),
                error,
            },
            None => SinkOutcome {
                status,
                bytes_written: self.written.load(Ordering::Relaxed),
                http_status: None,
                headers: None,
                final_url: None,
                error,
            },
        }
    }
}

/// How many body chunks may wait for the file: when the disk is the slower
/// end, the network side stops reading, and the server sending.
const WRITE_QUEUE: usize = 4;

/// The file side of one job, once it started.
type FileTask = tokio::task::JoinHandle<Result<(), SinkFailure>>;

/// How the file side ended when it did not end well.
#[derive(Debug)]
struct SinkFailure {
    status: SinkStatus,
    error: String,
}

/// Run one sink job: the whole deadline is held here, by the job. The
/// request is wrapped in one `tokio::time::timeout`; an explicit cancel
/// races the same request. Either way the aborted request closes the
/// response's socket and the chunk queue, and the job waits for the file
/// side to finish the write in progress and close the file: the event always
/// follows the close, and a partial file stays when at least one byte made
/// it to disk. The file side runs on the blocking pool, so a sink directory
/// whose writes stall delays this job's event and nothing else; the
/// connection that started the job keeps serving.
pub async fn run_sink_job(
    client: Arc<StealthHttpClient>,
    spec: SinkJobSpec,
    mut cancel: CancelReceiver,
) -> SinkOutcome {
    let limit = spec.max_bytes.unwrap_or_else(default_max_body_bytes);
    let timeout = spec.timeout;
    let progress = Arc::new(SinkProgress::default());
    let file_task: Mutex<Option<FileTask>> = Mutex::new(None);
    let work = stream_to_file(client, spec, limit, &progress, &file_task);
    // A sender dropped while the value is still false means the job table
    // already lost the entry without a cancel; nothing can cancel this job
    // anymore, so the cancel half goes inert instead of answering the race.
    // The watch borrow is dropped before the inert wait: it must not be
    // held across an await point of a Send future.
    let cancelled = async {
        loop {
            let fired = matches!(cancel.wait_for(|&cancelled| cancelled).await, Ok(_));
            if fired {
                break true;
            }
            std::future::pending::<()>().await;
        }
    };
    let aborted = tokio::select! {
        _ = cancelled => SinkStatus::Cancelled,
        result = tokio::time::timeout(timeout, work) => match result {
            Ok(outcome) => return outcome,
            Err(_) => SinkStatus::Timeout,
        },
    };
    // The aborted request dropped its end of the queue: the file side writes
    // what it holds and closes the file, and only then is the outcome read,
    // with the count the file side published.
    let pending = file_task.lock().expect("file task lock").take();
    if let Some(task) = pending {
        let _ = task.await;
    }
    let error = match aborted {
        SinkStatus::Cancelled => "cancelled by Fork.fetchToDiskCancel",
        _ => "timeoutMs ran out",
    };
    progress.outcome(aborted, Some(error))
}

/// The request and the streaming write. Redirects are followed like the
/// scripted fetch route follows them: up to 20 hops, each hop re-signed with
/// its own facts, the 21st ending the job with `network_error` and no file.
/// `file_task` receives the file side's task as soon as it starts, so the
/// caller can wait for the file to close after aborting the request.
async fn stream_to_file(
    client: Arc<StealthHttpClient>,
    spec: SinkJobSpec,
    limit: u64,
    progress: &Arc<SinkProgress>,
    file_task: &Mutex<Option<FileTask>>,
) -> SinkOutcome {
    let mut current = spec.url.clone();
    let mut previous: Option<Url> = None;
    let mut origin_tainted = false;
    let mut redirects_followed = 0_usize;
    let head = loop {
        if !matches!(current.scheme(), "http" | "https") {
            return progress.outcome(
                SinkStatus::NetworkError,
                Some("only http and https URLs are fetched"),
            );
        }
        if let Err(error) = validate_url(&current, client.allow_private_network()) {
            return progress.outcome(SinkStatus::NetworkError, Some(&error.to_string()));
        }
        // The request is signed as the class script fetch of the page that
        // owns the session: its document decides sec-fetch-site, the referer
        // and the origin, per redirect hop like the fetch route does. The
        // sink fetches with the page's cookie jar (credentials include),
        // which is what the driver needs for signed CDN URLs. The session's
        // page is the top-level document of the request: the profile falls
        // back to the document for the storage-access decision, which is
        // what a request of the top-level page is signed against.
        let facts = WireFacts {
            class: WireClass::ScriptFetch,
            mode: RequestMode::Cors,
            credentials: RequestCredentials::Include,
            document: spec.document.clone(),
            top_level_document: None,
            previous_url: previous.clone(),
            origin_tainted,
            browser_started: false,
        };
        let cookie_context = if spec
            .document
            .as_ref()
            .is_some_and(|document| same_site(document, &current))
        {
            SameSiteContext::SameSite
        } else {
            SameSiteContext::CrossSite
        };
        let head = match client
            .send_single_streaming_with_context(
                "GET",
                &current,
                &HashMap::new(),
                &[],
                Some(cookie_context),
                true,
                &facts,
            )
            .await
        {
            Ok(head) => head,
            Err(error) => {
                return progress.outcome(SinkStatus::NetworkError, Some(&error.to_string()));
            }
        };
        if (300..400).contains(&head.status) {
            let Some(location) = head.headers.get("location") else {
                break head;
            };
            let Ok(next) = current.join(location) else {
                break head;
            };
            redirects_followed += 1;
            if redirects_followed > 20 {
                progress.head.lock().expect("head lock").replace((
                    head.status,
                    head.headers.clone(),
                    head.url.clone(),
                ));
                return progress.outcome(
                    SinkStatus::NetworkError,
                    Some("too many redirects (the limit is 20)"),
                );
            }
            // The fetch route's origin-taint rule: a cross-origin response
            // redirecting into another origin taints every later hop.
            origin_tainted |= spec
                .document
                .as_ref()
                .is_none_or(|document| document.origin() != current.origin())
                && next.origin() != current.origin();
            previous = Some(current);
            current = next;
            continue;
        }
        break head;
    };

    progress.head.lock().expect("head lock").replace((
        head.status,
        head.headers.clone(),
        head.url.clone(),
    ));
    if !(200..300).contains(&head.status) {
        return progress.outcome(
            SinkStatus::HttpError,
            Some(&format!("http status {}", head.status)),
        );
    }

    // The file exists exactly when a byte was written: created at the first
    // chunk, new (`create_new`), so an existing name answers `path_exists`
    // and its content is untouched. The file side owns the file on the
    // blocking pool, so no write holds the task that polls this request; a
    // synchronous close before its result is what lets the caller send its
    // event after the file is really closed.
    let (chunks_tx, chunks_rx) = tokio::sync::mpsc::channel(WRITE_QUEUE);
    let file_progress = Arc::clone(progress);
    let file_task_handle =
        tokio::task::spawn_blocking(move || write_body(chunks_rx, spec.path, limit, file_progress));
    *file_task.lock().expect("file task lock") = Some(file_task_handle);
    let stream = head.response.bytes_stream();
    futures_util::pin_mut!(stream);
    let mut read_error = None;
    loop {
        match stream.next().await {
            Some(Ok(chunk)) => {
                // A closed queue means the file side ended first (the limit,
                // or an I/O error); its result is the outcome.
                if chunks_tx.send(chunk).await.is_err() {
                    break;
                }
            }
            Some(Err(error)) => {
                read_error = Some(error);
                break;
            }
            None => break,
        }
    }
    // Dropping the stream aborts a body that was not read whole; dropping
    // the sender ends the queue, and the file side closes the file before
    // its result returns.
    drop(stream);
    drop(chunks_tx);
    // The guard is dropped before the join: it is not held across the await.
    let task = file_task
        .lock()
        .expect("file task lock")
        .take()
        .expect("the file side starts before the body is read");
    let file = task.await;
    match (file, read_error) {
        (Ok(Err(failure)), _) => progress.outcome(failure.status, Some(&failure.error)),
        (_, Some(error)) => progress.outcome(
            SinkStatus::NetworkError,
            Some(&format!("body read failed: {error}")),
        ),
        (Ok(Ok(())), None) => progress.outcome(SinkStatus::Done, None),
        (Err(error), None) => progress.outcome(
            SinkStatus::IoError,
            Some(&format!("the file side stopped early: {error}")),
        ),
    }
}

/// The file side of one job, on the blocking pool: every chunk of the queue
/// is appended, the file is created at the first one and closed before the
/// result returns. The limit is counted in written bytes: the chunk that
/// crosses it has already been written when the check runs, so `bytes_written`
/// may exceed the limit by up to one chunk and always stays below the body's
/// size while the body continues. A write that fails before any byte was
/// counted leaves no file, the rule the driver relies on.
fn write_body(
    mut chunks: tokio::sync::mpsc::Receiver<impl AsRef<[u8]>>,
    path: PathBuf,
    limit: u64,
    progress: Arc<SinkProgress>,
) -> Result<(), SinkFailure> {
    let mut file: Option<std::fs::File> = None;
    let mut count: u64 = 0;
    while let Some(chunk) = chunks.blocking_recv() {
        // An empty chunk is no byte: it neither creates the file nor counts.
        if chunk.as_ref().is_empty() {
            continue;
        }
        if file.is_none() {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(opened) => file = Some(opened),
                Err(error) => {
                    return Err(match error.kind() {
                        std::io::ErrorKind::AlreadyExists => SinkFailure {
                            status: SinkStatus::PathExists,
                            error: "a file of that name exists".to_string(),
                        },
                        _ => SinkFailure {
                            status: SinkStatus::IoError,
                            error: format!("file create failed: {error}"),
                        },
                    });
                }
            }
        }
        let written = file
            .as_mut()
            .expect("file created one chunk ago")
            .write_all(chunk.as_ref());
        if let Err(error) = written {
            return Err(failed_write(file, &path, count, &error));
        }
        count += chunk.as_ref().len() as u64;
        progress.written.store(count, Ordering::Relaxed);
        if count > limit {
            drop(file);
            return Err(SinkFailure {
                status: SinkStatus::TooLarge,
                error: format!("the body exceeded the limit of {limit} bytes"),
            });
        }
    }
    drop(file);
    Ok(())
}

/// The end of a failed write: the file is closed first, and removed when no
/// byte was counted before the failure, so the file exists exactly when
/// `bytes_written` is above zero.
fn failed_write(
    file: Option<std::fs::File>,
    path: &Path,
    count: u64,
    error: &std::io::Error,
) -> SinkFailure {
    drop(file);
    if count == 0 {
        let _ = std::fs::remove_file(path);
    }
    SinkFailure {
        status: SinkStatus::IoError,
        error: format!("file write failed: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn created_file() -> (tempfile::TempDir, PathBuf, std::fs::File) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("part.bin");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        (dir, path, file)
    }

    #[test]
    fn failed_write_before_the_first_byte_leaves_no_file() {
        let (dir, path, file) = created_file();
        let failure = failed_write(Some(file), &path, 0, &std::io::Error::other("disk full"));
        assert_eq!(failure.status, SinkStatus::IoError);
        assert_eq!(failure.error, "file write failed: disk full");
        assert!(!path.exists(), "no byte counted, no file");
        drop(dir);
    }

    #[test]
    fn failed_write_after_a_byte_keeps_the_partial_file() {
        let (dir, path, mut file) = created_file();
        file.write_all(b"ab").unwrap();
        let failure = failed_write(Some(file), &path, 2, &std::io::Error::other("disk full"));
        assert_eq!(failure.status, SinkStatus::IoError);
        assert_eq!(std::fs::read(&path).unwrap(), b"ab");
        drop(dir);
    }
}
