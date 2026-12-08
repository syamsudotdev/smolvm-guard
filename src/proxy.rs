//! The redirect path: terminate the guest's TLS with the guard CA, set the
//! host's key header, and forward each HTTP/1.1 request to the real upstream
//! over verified TLS. Response bodies stream frame by frame.

use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{Either, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::config::Unmatched;
use crate::log::Record;
use crate::prelude::Flow;
use crate::Guard;

/// Bounds on the guest TLS handshake and on reaching an upstream.
const GUEST_TLS_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// What every log record of one redirected flow shares.
struct FlowContext {
    guard: Arc<Guard>,
    flow: Flow,
    host: String,
}

impl FlowContext {
    fn record(&self, event: &'static str) -> Record {
        Record {
            event,
            machine_id: Some(self.flow.machine_id.clone()),
            parent_id: Some(self.flow.parent_id.clone()),
            dest: Some(self.flow.destination.to_string()),
            host: Some(self.host.clone()),
            host_source: Some("sni"),
            ..Record::default()
        }
    }
}

pub(crate) async fn serve(guard: Arc<Guard>, stream: TcpStream, flow: Flow, host: String) {
    let context = Arc::new(FlowContext { guard, flow, host });
    let config = match context.guard.ca.server_config(&context.host) {
        Ok(config) => config,
        Err(_) => return redirect_error(&context, "certificate_issue"),
    };
    let stream = Prefixed {
        prefix: Bytes::from(context.flow.initial_bytes.clone()),
        inner: stream,
    };
    let accept = TlsAcceptor::from(config).accept(stream);
    let tls = match tokio::time::timeout(GUEST_TLS_TIMEOUT, accept).await {
        Ok(Ok(tls)) => tls,
        _ => return redirect_error(&context, "guest_tls_handshake"),
    };
    let service = {
        let context = context.clone();
        service_fn(move |request| forward(context.clone(), request))
    };
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .serve_connection(TokioIo::new(tls), service)
        .await;
}

fn redirect_error(context: &FlowContext, reason: &'static str) {
    let mut record = context.record("redirect_error");
    record.reason = Some(reason);
    context.guard.log.write(record);
}

type GuestBody = Logged;

async fn forward(
    context: Arc<FlowContext>,
    request: Request<Incoming>,
) -> Result<Response<GuestBody>, Infallible> {
    let req_bytes = Arc::new(AtomicU64::new(0));
    let mut entry = RequestEntry {
        context: context.clone(),
        method: request.method().as_str().to_string(),
        path: request.uri().path().chars().take(512).collect(),
        status: 0,
        reason: None,
        req_bytes: req_bytes.clone(),
    };
    let scope = match context.guard.keys.get(&context.host) {
        Some(key) => key_scope(key, request.method(), request.uri().path()),
        None => Scope::Key,
    };
    if let Scope::Refuse(reason) = scope {
        entry.status = StatusCode::FORBIDDEN.as_u16();
        entry.reason = Some(reason);
        entry.write("request", None);
        let body = Full::new(Bytes::from_static(
            b"smolvm-guard: this path is not allowed for the host key\n",
        ));
        let mut response = Response::new(Logged::new(Either::Right(body), entry));
        *response.status_mut() = StatusCode::FORBIDDEN;
        return Ok(response);
    }
    let with_key = scope == Scope::Key;
    if !with_key {
        entry.reason = Some("key_skipped_path");
    }
    match send_upstream(&context, request, req_bytes, with_key).await {
        Ok(response) => {
            let (mut parts, body) = response.into_parts();
            strip_hop_by_hop(&mut parts.headers);
            entry.status = parts.status.as_u16();
            entry.write("request", None);
            Ok(Response::from_parts(
                parts,
                Logged::new(Either::Left(body), entry),
            ))
        }
        Err(reason) => {
            entry.status = StatusCode::BAD_GATEWAY.as_u16();
            entry.reason = Some(reason);
            entry.write("request", None);
            let body = Full::new(Bytes::from_static(
                b"smolvm-guard: upstream request failed\n",
            ));
            let mut response = Response::new(Logged::new(Either::Right(body), entry));
            *response.status_mut() = StatusCode::BAD_GATEWAY;
            Ok(response)
        }
    }
}

async fn send_upstream(
    context: &FlowContext,
    request: Request<Incoming>,
    req_bytes: Arc<AtomicU64>,
    with_key: bool,
) -> Result<Response<Incoming>, &'static str> {
    let guard = &context.guard;
    let key = guard.keys.get(&context.host).ok_or("key_unavailable")?;
    let (mut parts, body) = request.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    // The guest never chooses the identity: drop every credential header it
    // sent, then set the bound one.
    for name in [
        header::AUTHORIZATION,
        header::PROXY_AUTHORIZATION,
        HeaderName::from_static("x-api-key"),
    ] {
        parts.headers.remove(name);
    }
    if with_key {
        parts.headers.insert(&key.header, key.value.clone());
    } else {
        // An anonymous read carries no session of the guest either.
        parts.headers.remove(header::COOKIE);
    }
    let host = HeaderValue::from_str(&context.host).map_err(|_| "bad_host")?;
    parts.headers.insert(header::HOST, host);
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    parts.uri = path.parse::<Uri>().map_err(|_| "bad_uri")?;
    parts.version = Version::HTTP_11;

    let address = guard
        .upstream_override
        .get(&context.host)
        .cloned()
        .unwrap_or_else(|| format!("{}:{}", context.host, context.flow.destination.port()));
    let name = ServerName::try_from(context.host.clone()).map_err(|_| "bad_host")?;
    let connect = async {
        let tcp = TcpStream::connect(address)
            .await
            .map_err(|_| "upstream_connect")?;
        let _ = tcp.set_nodelay(true);
        let tls = TlsConnector::from(guard.client_tls.clone())
            .connect(name, tcp)
            .await
            .map_err(|_| "upstream_tls")?;
        hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|_| "upstream_http")
    };
    let (mut sender, connection) = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| "upstream_timeout")??;
    tokio::spawn(connection);
    let body = Counted {
        inner: body,
        count: req_bytes,
    };
    sender
        .send_request(Request::from_parts(parts, body))
        .await
        .map_err(|_| "upstream_http")
}

/// How one request on a key-bound host is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    /// With the key.
    Key,
    /// Without the key and without the guest's credentials.
    Anonymous,
    /// Not at all: 403 with this log reason.
    Refuse(&'static str),
}

/// A key without `paths` applies everywhere. With `paths`, a path that hides
/// its target is refused, a listed path gets the key, and any other path is
/// refused, or with `unmatched = "anonymous"` read (GET and HEAD only)
/// without the key, so the guest cannot write with its own credential.
fn key_scope(key: &crate::BoundKey, method: &Method, path: &str) -> Scope {
    if key.paths.is_empty() {
        return Scope::Key;
    }
    if !plain_path(path) {
        return Scope::Refuse("path_not_allowed");
    }
    if path_allowed(path, &key.paths) {
        return Scope::Key;
    }
    match key.unmatched {
        Unmatched::Deny => Scope::Refuse("path_not_allowed"),
        Unmatched::Anonymous if method == Method::GET || method == Method::HEAD => Scope::Anonymous,
        Unmatched::Anonymous => Scope::Refuse("anonymous_read_only"),
    }
}

/// Whether `path` holds no dot segment, empty segment, backslash or escaped
/// dot, slash or backslash, so a prefix check on it means what it says.
pub(crate) fn plain_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let escaped = ["%2e", "%2f", "%5c"].iter().any(|e| lower.contains(e));
    let segments = path.split('/').skip(1);
    let odd = segments.clone().any(|s| s == "." || s == "..");
    let empty = path.trim_end_matches('/').contains("//");
    !escaped && !odd && !empty && !path.contains('\\')
}

/// Whether a key may be used for `path`: the path is plain and starts with a
/// prefix (each ends with `/`), or equals one without its last `/`. GitHub
/// owner and repository names are case-insensitive, so the match is too.
fn path_allowed(path: &str, prefixes: &[String]) -> bool {
    plain_path(path)
        && prefixes.iter().any(|prefix| {
            let starts = path.len() >= prefix.len()
                && path.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes());
            starts || path.eq_ignore_ascii_case(prefix.trim_end_matches('/'))
        })
}

/// RFC 9110 §7.6.1: connection-specific fields are not forwarded.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|v| HeaderName::from_bytes(v.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        // The guard answered any 100-continue to the guest already.
        "expect",
    ] {
        headers.remove(name);
    }
}

/// One request on a redirected flow: logged as `request` when the response
/// head is known, and as `request_end` with byte counts when its body is done
/// or dropped.
struct RequestEntry {
    context: Arc<FlowContext>,
    method: String,
    path: String,
    status: u16,
    reason: Option<&'static str>,
    req_bytes: Arc<AtomicU64>,
}

struct Logged {
    inner: Either<Incoming, Full<Bytes>>,
    resp_bytes: u64,
    entry: RequestEntry,
}

impl Logged {
    fn new(inner: Either<Incoming, Full<Bytes>>, entry: RequestEntry) -> Self {
        Self {
            inner,
            resp_bytes: 0,
            entry,
        }
    }
}

impl Body for Logged {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled {
            if let Some(data) = frame.data_ref() {
                self.resp_bytes += data.len() as u64;
            }
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl RequestEntry {
    fn write(&self, event: &'static str, resp_bytes: Option<u64>) {
        let mut record = self.context.record(event);
        record.method = Some(self.method.clone());
        record.path = Some(self.path.clone());
        record.status = Some(self.status);
        record.reason = self.reason;
        if let Some(resp_bytes) = resp_bytes {
            record.req_bytes = Some(self.req_bytes.load(Ordering::Relaxed));
            record.resp_bytes = Some(resp_bytes);
        }
        self.context.guard.log.write(record);
    }
}

impl Drop for Logged {
    fn drop(&mut self) {
        self.entry.write("request_end", Some(self.resp_bytes));
    }
}

/// Counts the data bytes of a request body as they pass.
struct Counted<B> {
    inner: B,
    count: Arc<AtomicU64>,
}

impl<B: Body<Data = Bytes> + Unpin> Body for Counted<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled {
            if let Some(data) = frame.data_ref() {
                self.count.fetch_add(data.len() as u64, Ordering::Relaxed);
            }
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The decider stream with the prelude's initial bytes in front: smolvm does
/// not replay them after a redirect, and they hold the guest's ClientHello.
struct Prefixed {
    prefix: Bytes,
    inner: TcpStream,
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            let head = self.prefix.split_to(n);
            buf.put_slice(&head);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
