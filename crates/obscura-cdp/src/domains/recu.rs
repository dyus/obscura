//! The `Recu` domain: the fork's own CDP surface, named for the driver it
//! serves. `Recu.fetchToDisk` starts a disk-sink job in the net layer and
//! answers the job id at once; `Recu.fetchToDiskCancel` revokes a job of
//! this connection. The job pushes its single completion event
//! (`Recu.fetchToDiskDone`) through the connection sender it was given at
//! spawn time, not through `pending_events`: events parked there are only
//! forwarded after a command or a page tick, so an event parked in the
//! context would never leave a quiet connection. The job belongs to the
//! connection it came from: its event and its cancellation exist only here,
//! and the processor cancels the table when the connection goes away.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use obscura_net::disk_sink::{
    cancel_channel, resolve_sink_path, run_sink_job, sink_available, CancelReceiver, SinkJobSpec,
    SinkOutcome, SinkPathError, SinkStatus,
};
use serde_json::{json, Value};
use url::Url;

use crate::dispatch::CdpContext;

/// The job id counter, process-wide per the contract: ids never repeat
/// across connections either.
static NEXT_JOB: AtomicU64 = AtomicU64::new(0);

/// The live sink jobs of one CDP connection. A cancelled or finished job
/// leaves the table, so a repeated or late `Recu.fetchToDiskCancel` answers
/// `cancelled: false`.
#[derive(Default)]
pub struct SinkJobs {
    jobs: Mutex<HashMap<u64, tokio::sync::watch::Sender<bool>>>,
}

impl SinkJobs {
    fn allocate(&self) -> (u64, CancelReceiver) {
        let job = NEXT_JOB.fetch_add(1, Ordering::Relaxed) + 1;
        let (cancel, receiver) = cancel_channel();
        self.jobs
            .lock()
            .expect("sink job table lock")
            .insert(job, cancel);
        (job, receiver)
    }

    /// Revoke a job. True when this connection still owned it, which also
    /// removes it: a second cancel is harmless and answers false.
    fn cancel(&self, job: u64) -> bool {
        match self.jobs.lock().expect("sink job table lock").remove(&job) {
            Some(cancel) => {
                let _ = cancel.send(true);
                true
            }
            None => false,
        }
    }

    /// Drop the entry of a job that reported on its own.
    fn finish(&self, job: u64) {
        self.jobs.lock().expect("sink job table lock").remove(&job);
    }

    /// The connection is going away: no driver waits for these events
    /// anymore, and a job that outlived the connection would keep writing
    /// into a directory the driver may already have deleted.
    pub fn cancel_all(&self) {
        for (_, cancel) in self.jobs.lock().expect("sink job table lock").drain() {
            let _ = cancel.send(true);
        }
    }
}

pub async fn handle(
    method: &str,
    params: &Value,
    ctx: &mut CdpContext,
    session_id: &Option<String>,
) -> Result<Value, String> {
    match method {
        "fetchToDisk" => fetch_to_disk(params, ctx, session_id).await,
        "fetchToDiskCancel" => fetch_to_disk_cancel(params, ctx),
        _ => Err(format!("Unknown Recu method: {}", method)),
    }
}

/// `Recu.fetchToDisk { url, path, timeoutMs, maxBytes? }` -> `{ job }`.
async fn fetch_to_disk(
    params: &Value,
    ctx: &mut CdpContext,
    session_id: &Option<String>,
) -> Result<Value, String> {
    // Configuration errors first: a driver talking to a process without a
    // usable sink gets that answer whatever the call looks like.
    if let Err(error) = sink_available() {
        return Err(sink_path_error_message(&error));
    }

    let url = match params.get("url").and_then(Value::as_str) {
        Some(raw) => {
            Url::parse(raw).map_err(|error| format!("bad_params: url does not parse ({error})"))?
        }
        None => return Err("bad_params: url is missing".into()),
    };
    let raw_path = match params.get("path").and_then(Value::as_str) {
        Some(raw) => raw,
        None => return Err("bad_params: path is missing".into()),
    };
    let timeout_ms = match params.get("timeoutMs").and_then(Value::as_u64) {
        Some(ms) => ms,
        None => return Err("bad_params: timeoutMs is missing or not a number".into()),
    };
    let max_bytes = match params.get("maxBytes") {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_u64() {
            Some(bytes) => Some(bytes),
            None => return Err("bad_params: maxBytes is not a number".into()),
        },
    };

    // The session selects the page: its stealth client and its document URL
    // give the request its signature and its referer.
    let page = ctx
        .get_session_page(session_id)
        .ok_or_else(|| "bad_params: sessionId is missing or unknown".to_string())?;
    let client = page
        .stealth_client
        .clone()
        .ok_or_else(|| "bad_params: the session has no stealth transport".to_string())?;
    let document = page.url.clone();

    // The check reads the directory chain of the path; it runs off the
    // connection's thread, where a stalled sink directory must not hold
    // the other commands.
    let checked = raw_path.to_string();
    let path = tokio::task::spawn_blocking(move || resolve_sink_path(&checked))
        .await
        .map_err(|error| format!("internal: the path check did not finish ({error})"))?
        .map_err(|error| sink_path_error_message(&error))?;

    // The job sends its event itself, straight through the connection
    // sender: it must not wait for the next command or page tick.
    let reply_tx = ctx
        .connection_reply_tx
        .clone()
        .ok_or_else(|| "internal: no connection sender for sink events".to_string())?;
    let jobs = ctx.sink_jobs.clone();
    let (job, cancel) = jobs.allocate();
    let event_session = session_id.clone().unwrap_or_default();
    let event_path = raw_path.to_string();
    let spec = SinkJobSpec {
        url,
        document,
        path,
        timeout: Duration::from_millis(timeout_ms),
        max_bytes,
    };
    tokio::spawn(async move {
        let outcome = run_sink_job(client, spec, cancel).await;
        jobs.finish(job);
        let event = done_event(job, &event_session, &event_path, &outcome);
        let _ = reply_tx.send(event.to_string());
    });
    Ok(json!({ "job": job.to_string() }))
}

/// `Recu.fetchToDiskCancel { job }` -> `{ cancelled }`.
fn fetch_to_disk_cancel(params: &Value, ctx: &mut CdpContext) -> Result<Value, String> {
    let job = match params.get("job") {
        Some(Value::String(raw)) => raw
            .parse::<u64>()
            .map_err(|_| "bad_params: job is not a job id".to_string())?,
        Some(value) if value.is_u64() => value.as_u64().expect("checked u64"),
        _ => return Err("bad_params: job is missing".into()),
    };
    Ok(json!({ "cancelled": ctx.sink_jobs.cancel(job) }))
}

fn sink_path_error_message(error: &SinkPathError) -> String {
    match error {
        SinkPathError::SinkDisabled => "sink_disabled: OBSCURA_SINK_DIR is not set".to_string(),
        SinkPathError::SinkUnavailable => {
            "sink_unavailable: OBSCURA_SINK_DIR does not exist or is not writable".to_string()
        }
        SinkPathError::InvalidPath(_) => error.to_string(),
    }
}

/// The one completion event of a job, closed set of fields: always `job`,
/// `sessionId`, `status`, `path`, `bytesWritten`; `httpStatus`, `headers`
/// and `finalUrl` when a response arrived; `bodyHead` for a refused answer
/// (`http_error`), the head of its body; `error` when the status is not
/// `done`. The file is closed before this is sent, and for `done` its size
/// equals `bytesWritten`.
fn done_event(job: u64, session: &str, path: &str, outcome: &SinkOutcome) -> Value {
    let mut event_params = json!({
        "job": job.to_string(),
        "sessionId": session,
        "status": outcome.status.as_str(),
        "path": path,
        "bytesWritten": outcome.bytes_written,
    });
    if let Some(http_status) = outcome.http_status {
        event_params["httpStatus"] = json!(http_status);
    }
    if let Some(headers) = &outcome.headers {
        event_params["headers"] = json!(headers);
    }
    if let Some(final_url) = &outcome.final_url {
        event_params["finalUrl"] = json!(final_url.as_str());
    }
    if let Some(body_head) = &outcome.body_head {
        event_params["bodyHead"] = json!(body_head);
    }
    if outcome.status != SinkStatus::Done {
        event_params["error"] = json!(outcome
            .error
            .clone()
            .unwrap_or_else(|| outcome.status.as_str().to_string()));
    }
    json!({
        "method": "Recu.fetchToDiskDone",
        "sessionId": session,
        "params": event_params,
    })
}
