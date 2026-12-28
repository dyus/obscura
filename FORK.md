# FORK.md

This repository is a fork of [Obscura](https://github.com/h4ckf0r0day/obscura)
that carries a short series of local commits on top of upstream `main`,
rebased onto every upstream release. `AGENTS.md`, `CONTRIBUTING.md` and the rest
of the tree are upstream's and stay as they are. This file is the only one that
describes what is ours: why the fork exists, what the series changes, how it is
verified, and how a release is cut.

## Why the fork exists

The chaturbate driver this fork serves runs one Obscura process per recording
attempt and sends every request of the attempt through it: the room page, the
requests its scripts make, and the media the page's player fetches. Upstream
`main` at the base below cannot carry that.
The series adds what is missing and nothing else:

1. **Request signatures equal to Chromium's.** Upstream sends script `fetch()`
   and XHR with the headers of a navigation (`sec-fetch-mode: navigate`,
   `sec-fetch-dest: document`, the HTML `accept`), in its own order, and routes
   CORS preflights through a second client. The fork gives every request class
   (top-level navigation, iframe, subresource, script fetch and XHR, preflight,
   WebSocket handshake) the header set, values and wire order Chromium 159
   sends.
2. **A response body written to a file from the net layer** (`Fork.fetchToDisk`):
   a media segment no longer crosses CDP, so the limits of that path (a 16 MiB
   message, a 30 s promise) stop applying to it.
3. **A page `WebSocket`**, ported from upstream PR #1896 with its dial replaced
   so the handshake goes through the stealth client, the proxy and the page's
   cookie jar.

Not changed: the TLS fingerprint (the emulation's Chrome profile stays as it
is), rendering, WebGL, the embedding API.

## Base, branches, tags

- Remote `upstream` is `h4ckf0r0day/obscura`. `fork/main` is the series.
- The base of the series is the merge-base of `fork/main` and `upstream/main`.
  The first series stands on `d7f03a4f6effda4907c6ea2464120dc30bff32c5`
  (v0.3.0 plus 136 commits).
- Remote `origin` is the fork: it carries the series and upstream's tags.
- Upstream's tags `v*` are pushed to `origin`: the version string is computed
  from them. Releases of the fork are tagged `fork/<version>`.

## The series

One commit per change, in this order:

| # | Commit | Where |
|---|---|---|
| 1 | `docs: FORK.md, the fork's own document` | this file |
| 2 | `net: wire profile, one table of request signatures per request class` | `crates/obscura-net/src/wire_profile.rs`, its test |
| 3 | `net: script fetch and XHR leave with the Chromium signature` | `crates/obscura-net/src/wire_writer.rs`, `wreq_client.rs`, `client.rs`, `crates/obscura-net/Cargo.toml` (a direct `wreq-proto` dependency, `Cargo.lock` gains that one edge), `crates/obscura-js/js/bootstrap.js`, `crates/obscura-js/src/ops.rs` |
| 4 | `fix(js): a layout miss taken after its load was applied loads nothing` | `crates/obscura-js/src/runtime.rs` (`take_render_resource_requests`), its test |
| 5 | `net: navigation and subresources leave in Chromium's order` | `crates/obscura-net/src/wreq_client.rs` (`fetch_request`, `WireFacts`), `crates/obscura-net/src/client.rs` (`ResourceRequest.top_level_document`), `crates/obscura-net/src/wire_profile.rs` (`sec-fetch-user`, `content-length` slots), `crates/obscura-net/src/cookies.rs` (`same_site_context_under`), `crates/obscura-js/src/ops.rs` (the frame routes of `stealth_fetch_all`), `crates/obscura-js/src/module_loader.rs`, `crates/obscura-browser/src/page.rs` (the script and frame-script senders), tests in `crates/obscura-js/src/runtime.rs` |
| 6 | `net: the preflight goes through the page's identity` | `crates/obscura-js/src/ops.rs` (preflight route and its plain path), `crates/obscura-net/src/wreq_client.rs` (`send_preflight`, `execute_single`), tests in `crates/obscura-js/src/runtime.rs` and `crates/obscura-net/src/wreq_client/wire_tests.rs` |
| 7 | `cdp: Fork.fetchToDisk writes a response body to a file` | `crates/obscura-cdp/src/domains/fork.rs`, `crates/obscura-net/src/disk_sink.rs`, `crates/obscura-net/src/client.rs` (`fetch_max_body_bytes_override`) |
| 8 | `fix(js): implement page WebSocket transport` | `crates/obscura-js/js/bootstrap.js`, `crates/obscura-js/src/ops.rs`, `crates/obscura-js/tests/websocket.rs`, `crates/obscura-js/Cargo.toml`, workspace `Cargo.toml` (carried from upstream PR #1896) |
| 9 | `net: the WebSocket handshake goes through the page's identity` | `crates/obscura-net/src/wreq_client.rs` (the dial; its wire tests in `wreq_client/wire_tests.rs` after commit 12), `crates/obscura-js/src/ops.rs` (the dial and its timeouts), `crates/obscura-js/src/runtime.rs` (the page's socket tests), `crates/obscura-net/Cargo.toml`, workspace `Cargo.toml` and `Cargo.lock` (the tungstenite TLS feature off again) |
| 10 | `chore: fork build, version and workflow` | `scripts/fork/`, `.github/workflows/fork.yml` |
| 11 | `net: one function for each rule the senders repeated` | `crates/obscura-net/src/wire_profile.rs` (`wire_class_of`), `client.rs` (`redirect_taints_origin`), `cookies.rs` (`same_site_context_for`), `wreq_client.rs`, `crates/obscura-js/src/ops.rs`, `crates/obscura-net/src/disk_sink.rs` |
| 12 | `test(net): the wire tests of the series in a file of their own` | `crates/obscura-net/src/wreq_client/wire_tests.rs` (the tests commits 3, 5, 6 and 9 added to `wreq_client.rs`, moved as they are) |
| 13 | `net: the sink's fetch is credentials-default, and a refusal carries its body head` | `crates/obscura-net/src/disk_sink.rs` (`sink_facts`, `hop_takes_cookies`, `read_body_head`), `crates/obscura-cdp/src/domains/fork.rs` (`done_event`), tests in `crates/obscura-net/tests/disk_sink.rs` and `crates/obscura-cdp/tests/fork_fetch_to_disk.rs`, this file |

The commits are additive: one new module and thin changes at the call sites, so
a conflict after a rebase is resolved by calling the new API, never by merging
text. The places upstream edits most, and where a rebase conflicts first:
`send_single_headers_with_context`, `fetch_request` and the body-reading helpers
in `crates/obscura-net/src/wreq_client.rs`; the header helpers in
`crates/obscura-net/src/client.rs`; the fetch and preflight routes in
`crates/obscura-js/src/ops.rs`; the script senders in
`crates/obscura-browser/src/page.rs`; the `WebSocket` class in
`crates/obscura-js/js/bootstrap.js`; `dispatch.rs` and `server.rs` in
`crates/obscura-cdp`; the test registry `crates/obscura-cdp/tests/integration.rs`.

## Gates

Upstream's rules (`AGENTS.md`, `CONTRIBUTING.md`) apply unchanged: tests run
with `cargo nextest` only, no bulk `cargo fmt`, commits in the
`type(scope): summary` style without em dashes, the robustness guards stay.
Files this series adds are `rustfmt --edition 2021` clean on their own; the
tree around them is not, which is why nothing formats more than the new files.

- **Every commit:** builds and passes in both configurations. Build: `cargo
  check --release --locked --workspace --all-targets`, and the same with
  `--features stealth,render`; the lines a crate compiles only with the
  feature are checked by the second alone. Tests: those of the crates it
  touches pass in each configuration, and the tests of this series pass:
  `cargo nextest run --release -p obscura-net --features stealth`, `-p
  obscura-cdp --features stealth`, `-p obscura-js --features stealth,render`,
  and the same crates without features. One upstream test of `obscura-js`,
  `ops::tests::read_body_capped_rejects_oversized_streamed_body`, is red in
  the local builder container in both profiles and green on the workflow's
  runner (its error text is `error decoding response body`, not the cap); it
  is not fixed here. `OBSCURA_ALLOW_PRIVATE_NETWORK` stays unset: upstream's
  tests of the private-network policy expect loopback to be refused. A test
  of this series that needs loopback turns the switch on inside the test, as
  upstream's loopback tests do (an `EnvOverride` guard in the test file;
  nextest runs every test in a process of its own), never in the command.
- **End of the series, before every push, after every rebase:** the whole
  workspace, `cargo nextest run --release --features render --no-fail-fast`
  and again without features, `cargo deny check`, and the stand on the binary built
  as a release is.
- **After every rebase:** the obstacle course and the performance comparison of
  upstream (`CONTRIBUTING.md`), which need the companion `obscura-benchmark`
  repository.
- **Outside this repository, after the commits that touch the wire:** the
  signature stand compares this binary's requests with a Chromium run, on
  HTTP/1.1 and HTTP/2, and must be green: `bash
  deployments/local/signature-check.sh` (`-chromium` checks the reference
  itself). Its verdict is the arbiter after a rebase: for a request class where
  upstream itself reached Chromium's signature, the change of this series for
  that class is dropped.

The binary that goes through the stand is built the way a release is (below).

## Build, version and release

- The version is `<git describe --tags --match 'v*' HEAD>` without the leading
  `v`, plus `+fork.<N>`, where `N` is the number of commits of the series
  (`git rev-list --count <base>..HEAD`, the base is the merge-base with
  `upstream/main`); the first commit of the series reads
  `0.3.0-136-g<sha>+fork.1`.
  `scripts/fork/version.sh` computes it for both the local build and the
  workflow (the upstream ref comes from `FORK_UPSTREAM_REF`, default
  `upstream/main`; the workflow fetches the public upstream `main` into
  `refs/remotes/upstream/main` before calling it). With
  `--expect-tag <tag>` the script succeeds only when `<tag>` is
  `fork/<version>`: a tag and a version that disagree are a failed build.
  The string is passed to the build as `OBSCURA_VERSION` (read by
  `crates/obscura-cli/build.rs`; a build without it falls back to upstream's
  own rules, a GitHub tag, an archive version or `<package>-dev+<sha>`, none
  of which carries the marker). The `--match 'v*'` keeps the fork's own
  release tag from shadowing the upstream tag on a release commit. The driver
  recognizes a fork build by `+fork.` in the output of `obscura --version`;
  pinning an expected version together with the archive's `SHA256SUMS` is
  deferred by decision, not implemented.
- `scripts/fork/build-local.sh [--jobs N] [--output DIR]` builds and
  packages on the owner's desktop. It computes the version on the host, builds
  the builder image `obscura-fork-builder:local` when it is missing
  (`rust:1-slim-bookworm` plus the packages of upstream's CI and of the
  third-party build scripts), and runs the release build in a container capped
  at 8 jobs and `FORK_MEMORY` (11g): the tree mounted read-only, the
  target directory and the cargo home as host directories under
  `${XDG_CACHE_HOME:-$HOME/.cache}/obscura-fork/`, so no build script of
  this tree runs on the host. It leaves `obscura-x86_64-linux-stealth.tar.gz`
  (`obscura`, `LICENSE`, this file), `SHA256SUMS` and the build log in the
  output directory, `<target>/fork-dist/` by default, and prints
  `obscura --version` and the two file names at the end. Its packaging
  commands are the workflow's, kept literally in sync. One build at a time:
  a desktop does not fit two of them next to each other. The builder is a
  bookworm image (glibc 2.36) while the workflow's runner is ubuntu-22.04
  (glibc 2.35, the floor of upstream's releases); the binary the local build
  made at this commit asks for `GLIBC_2.35` at most (`objdump -T`), but only
  the workflow's artifact is the one the driver pins. The v8 static archive
  (`librusty_v8.a`) is reused from the target cache once a build has left it
  there; a fresh cache takes a copy from an earlier build's target, or cargo
  fetches it from the rusty_v8 release as upstream's builds do.
- `.github/workflows/fork.yml` (`name: Fork`) runs on every push of
  `fork/main` and of tags `fork/*`. Job `audit` runs `cargo deny check`
  with the arguments of upstream's release workflow. Job `test` runs the
  suites of the series in release, like upstream's CI runs its own,
  `-p obscura-net -p obscura-js -p obscura-cdp -p obscura-browser`, with
  `stealth,render` and without features, the private-network switch left
  unset. Job `build` fetches the public upstream
  `main` for the merge-base, computes the version, checks `--expect-tag` on a
  tag push, builds, smokes `obscura --version` and the V8 snapshot
  (`obscura fetch "data:text/html,<title>ok</title>" --eval "1+1"`, so a
  snapshot mismatch never ships), packages and uploads the archive with
  `SHA256SUMS`. On a tag push, job `release` verifies the checksums and
  publishes a prerelease of tag `fork/<version>` carrying the archive and
  `SHA256SUMS`.

## Rebase and release

1. Fetch `upstream` and rebase `fork/main` onto the release tag. Resolve
   conflicts by calling the new API.
2. Run the gates above, including the stand and the obstacle course.
3. Push `fork/main` and upstream's tags to `origin` (upstream's publishing
   workflows stay disabled there), let the fork's workflow build the artifact,
   and run the stand on the artifact.
4. Tag `fork/<version>` and push it: the workflow's release job publishes
   the prerelease with the archive and `SHA256SUMS`. The driver does not pin
   version or checksum yet; it recognizes the build by `+fork.` in
   `obscura --version` alone (pinned version and checksum are deferred by
   decision, not implemented).

## Upstream workflows

`ci.yml` (pull requests and pushes to `main`), `release.yml` and `docker.yml`
(both on tags `v*`), and `windows-package.yml` are upstream's and are left as
they are in the tree; they are disabled in the settings of the fork before
the first tag is pushed, so upstream's releases and images are never
published from here. The fork's own workflow runs the gates
and builds the artifact on every push of `fork/main`.

## Contract with the driver

What the binary gives the driver, and how the driver calls it.

| Capability | Called by | Notes |
|---|---|---|
| Signatures of script fetch and XHR, preflight, navigation, subresources equal Chromium's | nothing: transparent to the JS gateway over `Runtime.evaluate` and to the page | the signature stand is the proof |
| Preflight in the stealth build goes through the stealth client | nothing | the same TLS and `OBSCURA_PROXY` as the rest of the page |
| A response body written to disk | CDP method `Fork.fetchToDisk`, event `Fork.fetchToDiskDone`, cancel `Fork.fetchToDiskCancel` | every CDN request of the driver is one sink job, playlist or media part; env `OBSCURA_SINK_DIR`; in a container the directory is mounted at the same path |
| `WebSocket` of the page | nothing: `WebSocket` works from the page's scripts | the handshake goes through the stealth client |
| Body cache of the page | env `OBSCURA_NETWORK_BODY_BUFFER_ENTRIES`, `OBSCURA_NETWORK_BODY_BUFFER_BYTES` (upstream's) | bodies written by the sink never enter the cache |
| Build identity | `obscura --version` prints `obscura <version>`; the archive comes with `SHA256SUMS` | the driver recognizes a fork build by `+fork.` in the output; keeping an expected version and checksum is deferred by decision, not implemented |

### `Fork.fetchToDisk`

```json
{ "method": "Fork.fetchToDisk",
  "params": { "url": "https://…", "path": "/abs/inside/sink/root/part.bin",
              "timeoutMs": 120000, "maxBytes": 16777216 },
  "sessionId": "<flat session of the page>" }
```

- **Answer:** `{ "job": "<number>" }` at once. `sessionId` selects the page:
  its stealth client, cookie jar and document URL give the request its
  signature and `referer`. `job` is a decimal number as a string from a process
  counter and is never reused. A job belongs to the connection it came from:
  its event and its cancellation reach only that connection.
- **Errors of the method** (a JSON-RPC error, no file): `sink_disabled` when
  `OBSCURA_SINK_DIR` is not set; `sink_unavailable` when the root does not
  exist or is not writable; `invalid_path` when the path is relative, its
  directory is missing, or it lies outside the root; `bad_params` when `url`,
  `path` or `timeoutMs` is missing or cannot be parsed, when `sessionId` is
  missing or unknown, and when the session's page has no stealth client (a
  process started without `--stealth`, or a build without the feature), since
  the job has no transport to send with. The prefix `internal:` answers a
  caller the method could not serve for a reason of the process itself: no
  CDP connection to deliver the event on, or a path check that did not
  finish; no connection of `obscura serve` meets the first.
- **`timeoutMs` is required:** it is the job's total deadline, enforced by the
  job itself. `maxBytes` is optional.
- **Event `Fork.fetchToDiskDone`** arrives on the same connection exactly once
  and carries the page's `sessionId`. Always present: `job`, `sessionId`,
  `status`, `path`, `bytesWritten`. Present when a response was received:
  `httpStatus`, `headers`, `finalUrl`. Present when the status is `http_error`:
  `bodyHead`, up to 4096 bytes of the (decoded) refused body as a JSON string,
  invalid UTF-8 replaced — the short text (`w3: <code>`, Cloudflare markers)
  the driver classifies. Present when the status is not `done`: `error`. The
  file is closed before the event; for `done` its size equals `bytesWritten`.
- **`Fork.fetchToDiskCancel {job}`** answers `{ "cancelled": true|false }`:
  false when the job is unknown, has finished, or belongs to another
  connection; a repeated call is harmless. Without `job` the method fails with
  `bad_params`. A cancel that lands as the job finishes can answer true and
  still be followed by the `Fork.fetchToDiskDone` event: the event is what
  counts, once.
- **The request** follows redirects like `fetch()` (`redirect: follow`, up to
  20 hops, every hop signed); running out of hops ends in `network_error` with
  no file. Credentials are fetch's `default`: the page jar's cookies travel
  only to a URL of the page document's own origin, a cross-site answer stores
  none, and `sec-fetch-storage-access` stays off (the browser sends it on
  credentials-include script fetches only). The player's signed CDN URLs need
  no cookie; the capture of the real player shows its media requests carry
  none. The size limit is `OBSCURA_FETCH_MAX_BODY_BYTES` (upstream's) and a
  job's `maxBytes` replaces it, counted in bytes written. The number of parallel
  jobs is not limited here; the driver limits it.
- **The `headers` of the event describe the bytes the event carries** (the
  file for `done`, `bodyHead` for `http_error`). The stream the sink reads is
  the decoded body, and the client takes the two content headers with it:
  wreq `6.0.0-rc.29` builds every client with tower-http's decompression
  layer (`wreq-6.0.0-rc.29/src/client.rs:599-606`), which decodes
  `content-encoding: gzip|br|zstd|deflate` (all four features enabled by
  `crates/obscura-net/Cargo.toml`) and, exactly when it decodes, removes
  `content-encoding` and `content-length` from the response headers
  (`tower-http-0.6.11/src/decompression/future.rs:40` and `:70-71`); any
  other content-encoding is stored as received, headers intact. The sink
  reports the client's headers unchanged: no stripping of its own.
- **Not part of the contract:** the page cannot reach the sink (it is a CDP
  method, not a JS API); `Fetch` interception neither sees nor pauses a job;
  there is no push channel besides CDP events. Every CDN request of the
  driver is one sink job, playlist or media part; the page's JS is used only
  for the driver's fallback `chatvideocontext` ask. No `fsync` is done, a
  finished file has the durability of any closed file; the file is written
  from a blocking
  task of its own, and the event follows the close, so a sink directory whose
  writes stall (not local disk) delays the event of that job until the write
  returns; the connection that started the job is not held.

| `status` | When | File |
|---|---|---|
| `done` | the body was read and written whole | closed and complete, size equal to `bytesWritten`; an empty body leaves no file |
| `http_error` | the response status is outside 2xx | none; the event's `bodyHead` carries up to 4096 bytes of the refused body |
| `network_error` | a connection, TLS, proxy or redirect-limit failure, before the first byte or in the middle of the body | none before the first byte; a partial file stays after it |
| `timeout` | `timeoutMs` ran out | none before the first byte; a partial file stays after it |
| `cancelled` | `Fork.fetchToDiskCancel` | none before the first byte; a partial file stays after it |
| `too_large` | more than `maxBytes` was written | a partial file stays |
| `io_error` | the file could not be created or written | a partial file stays when a byte was written before the failure; none when the first write failed |
| `path_exists` | a file of that name exists when the file is created | none |

Two rules cover the file for the driver: it exists exactly when `bytesWritten`
is above zero, and it is complete exactly when the status is `done`. The file
is created new (`O_EXCL`) at the first byte of the body inside a parent
directory that exists and lies inside the canonical `OBSCURA_SINK_DIR`.

### `WebSocket` of the page

The page's `WebSocket` is the transport of upstream PR #1896 (its page layer
and its tests, carried as they are) with the dial replaced: the handshake
goes through the page's stealth client, so it leaves with the page's TLS
identity, its `OBSCURA_PROXY` and its cookie jar, signed as the wire profile's
handshake class. Opening, text and binary frames, ping/pong and a clean close
work. `wss://` needs the stealth build; the plain build dials `ws://` only.

- **The dial is bounded:** the connect and the handshake each get the fetch
  route's timeout (`OBSCURA_FETCH_TIMEOUT_MS`, 30 s by default). A host that
  drops packets, or takes the connection and never answers, fails the socket
  instead of leaving it connecting.
- **Deviations from a browser, kept as the carried layer has them:**
  `new WebSocket(url, protocols)` sends no `Sec-WebSocket-Protocol` and
  `protocol` stays the first name given; `close()` accepts the reserved codes
  1001 to 1004 and 1007 to 1014, which a browser refuses;
  `sec-websocket-extensions` is not offered, because the tungstenite in the
  tree has no `permessage-deflate` (the stand excludes that header by name).
- **The page's scripts are trusted, as they are everywhere in this engine.**
  The ops take the calling realm's document and frame id as the script states
  them, and every realm of a page shares one resource table: a script can
  reach another realm's socket, or fetch body, by resource id. The engine
  draws no boundary between a page and the frames it embeds.
