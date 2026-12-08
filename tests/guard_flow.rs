//! Integration: a fake smolvm gateway, a guest TLS client and a local fake TLS
//! upstream around a real guard. The gateway side follows smolvm v1.40.6
//! docs/mediated-egress.md lines 39-41: it holds one whole TLS record, sends it
//! in a version 2 prelude, and on redirect keeps the decider connection as the
//! data stream without replaying the held bytes.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use smolvm_guard::config::{Config, KeyFormat, KeySpec, Unmatched};
use smolvm_guard::Guard;
use smolvm_protocol::mediated_egress::FlowPrelude;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const TOKEN: [u8; 32] = [0x42; 32];
const TOKEN_HEX: &str = "4242424242424242424242424242424242424242424242424242424242424242";
const MACHINE: [u8; 16] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];
const MACHINE_HEX: &str = "1032547698badcfe0123456789abcdef";
const REAL_KEY: &str = "sk-test-REAL-KEY-7f3a9c";
const GUEST_KEY: &str = "guest-placeholder-value";
const GUEST_BEARER: &str = "guest-bearer-value";
const BODY: &str = r#"{"prompt":"secret-prompt-body"}"#;
const EVENTS: [&str; 3] = ["data: one\n\n", "data: two\n\n", "data: three\n\n"];
const STEP: Duration = Duration::from_secs(5);
const GITHUB_TOKEN: &str = "github_pat_TEST0token0value0123";
/// `printf 'x-access-token:github_pat_TEST0token0value0123' | base64` (coreutils).
const GITHUB_BASIC: &str = "Basic eC1hY2Nlc3MtdG9rZW46Z2l0aHViX3BhdF9URVNUMHRva2VuMHZhbHVlMDEyMw==";
/// `printf 'guest:guest-secret' | base64`: a credential the guest sends itself.
const GUEST_BASIC: &str = "Basic Z3Vlc3Q6Z3Vlc3Qtc2VjcmV0";

struct Recorded {
    head: String,
    body: Vec<u8>,
}

struct Upstream {
    addr: SocketAddr,
    ca_pem: String,
    requests: mpsc::UnboundedReceiver<Recorded>,
    gates: mpsc::UnboundedSender<()>,
}

fn test_ca(name: &str) -> (CertificateParams, KeyPair, String) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let pem = params.self_signed(&key).unwrap().pem();
    (params, key, pem)
}

/// TLS upstream for api.anthropic.com that records each request and streams
/// three SSE events, waiting for a gate before the second and third.
async fn start_upstream() -> Upstream {
    let (ca_params, ca_key, ca_pem) = test_ca("fake upstream CA");
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["api.anthropic.com".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).unwrap(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (record_tx, requests) = mpsc::unbounded_channel();
    let (gates, gate_rx) = mpsc::unbounded_channel::<()>();
    let gate_rx = Arc::new(Mutex::new(gate_rx));
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let record_tx = record_tx.clone();
            let gate_rx = gate_rx.clone();
            tokio::spawn(async move {
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut buf = Vec::new();
                let end = read_until(&mut tls, &mut buf, b"\r\n\r\n").await + 4;
                let head = String::from_utf8(buf[..end].to_vec()).unwrap();
                let length = head
                    .lines()
                    .find_map(|l| {
                        let (name, value) = l.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                let mut body = buf[end..].to_vec();
                while body.len() < length {
                    let mut chunk = [0u8; 1024];
                    let n = tls.read(&mut chunk).await.unwrap();
                    body.extend_from_slice(&chunk[..n]);
                }
                record_tx.send(Recorded { head, body }).unwrap();
                tls.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                      transfer-encoding: chunked\r\nconnection: close\r\n\r\n",
                )
                .await
                .unwrap();
                for (i, event) in EVENTS.iter().enumerate() {
                    if i > 0 {
                        gate_rx.lock().await.recv().await.unwrap();
                    }
                    let chunk = format!("{:x}\r\n{event}\r\n", event.len());
                    tls.write_all(chunk.as_bytes()).await.unwrap();
                    tls.flush().await.unwrap();
                }
                tls.write_all(b"0\r\n\r\n").await.unwrap();
                tls.flush().await.unwrap();
                let _ = tls.shutdown().await;
            });
        }
    });
    Upstream {
        addr,
        ca_pem,
        requests,
        gates,
    }
}

/// Read until `needle` appears; return its start. Fails the test after STEP.
async fn read_until<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    needle: &[u8],
) -> usize {
    tokio::time::timeout(STEP, async {
        loop {
            if let Some(at) = buf.windows(needle.len()).position(|w| w == needle) {
                return at;
            }
            let mut chunk = [0u8; 4096];
            let n = reader.read(&mut chunk).await.unwrap();
            assert!(
                n > 0,
                "stream ended before {:?}",
                String::from_utf8_lossy(needle)
            );
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for {:?}",
            String::from_utf8_lossy(needle)
        )
    })
}

struct Setup {
    _dir: tempfile::TempDir,
    dir: PathBuf,
    guard: SocketAddr,
    log: PathBuf,
}

/// `origins` maps allowed or key-bound names to the local address the guard
/// must dial for them, as a host resolver would.
async fn start_guard(upstream: Option<&Upstream>, origins: &[(&str, SocketAddr)]) -> Setup {
    start_guard_with(upstream, origins, Vec::new(), None).await
}

/// `extra_keys` are added to the Anthropic key; `roots` is a PEM the guard
/// trusts for upstreams. The directory holds `github.token` (0600).
async fn start_guard_with(
    upstream: Option<&Upstream>,
    origins: &[(&str, SocketAddr)],
    extra_keys: Vec<KeySpec>,
    roots: Option<&str>,
) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    std::fs::write(path.join("token"), format!("{TOKEN_HEX}\n")).unwrap();
    std::fs::write(
        path.join("allow.txt"),
        "github.com\napi.github.com\n*.npmjs.org\n",
    )
    .unwrap();
    std::fs::write(path.join("anthropic.key"), format!("{REAL_KEY}\n")).unwrap();
    std::fs::write(path.join("github.token"), format!("{GITHUB_TOKEN}\n")).unwrap();
    for secret in ["token", "anthropic.key", "github.token"] {
        std::fs::set_permissions(path.join(secret), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let mut upstream_override = BTreeMap::new();
    let mut upstream_roots = None;
    if let Some(upstream) = upstream {
        std::fs::write(path.join("upstream-ca.pem"), &upstream.ca_pem).unwrap();
        upstream_roots = Some(path.join("upstream-ca.pem"));
        upstream_override.insert("api.anthropic.com".to_string(), upstream.addr.to_string());
    }
    for (name, addr) in origins {
        upstream_override.insert(name.to_string(), addr.to_string());
    }
    if let Some(pem) = roots {
        std::fs::write(path.join("origin-roots.pem"), pem).unwrap();
        upstream_roots = Some(path.join("origin-roots.pem"));
    }
    let mut keys = vec![KeySpec {
        host: "api.anthropic.com".to_string(),
        header: "x-api-key".to_string(),
        file: Some(path.join("anthropic.key")),
        ..KeySpec::default()
    }];
    for mut key in extra_keys {
        key.file = Some(path.join("github.token"));
        keys.push(key);
    }
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        token_file: Some(path.join("token")),
        allow_file: path.join("allow.txt"),
        log_file: path.join("guard.jsonl"),
        ca_cert: path.join("ca.pem"),
        ca_key: path.join("ca-key.pem"),
        upstream_roots,
        keys,
        upstream_override,
    };
    let guard = Guard::from_config(&config).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(guard.serve(listener));
    Setup {
        log: path.join("guard.jsonl"),
        dir: path,
        _dir: dir,
        guard: addr,
    }
}

/// The smolvm gateway: hold one whole TLS record, ask the decider, and on
/// redirect relay the rest of the guest stream over the decider connection.
/// On allow direct it dials the destination the guest asked for and sends
/// the held bytes first, as smolvm does.
async fn gateway<S>(
    guard: SocketAddr,
    token: [u8; 32],
    destination: SocketAddr,
    mut guest: S,
) -> std::io::Result<u8>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut initial = vec![0u8; 5];
    guest.read_exact(&mut initial).await?;
    let len = u16::from_be_bytes([initial[3], initial[4]]) as usize;
    initial.resize(5 + len, 0);
    guest.read_exact(&mut initial[5..]).await?;
    let prelude = FlowPrelude {
        machine_id: MACHINE,
        parent_id: [0; 16],
        destination,
        initial_bytes: initial.clone(),
    };
    let mut bytes = Vec::new();
    prelude.write_to(&mut bytes, &token)?;
    let mut decider = TcpStream::connect(guard).await?;
    decider.write_all(&bytes).await?;
    let mut verdict = [0u8; 1];
    decider.read_exact(&mut verdict).await?;
    match verdict[0] {
        2 => {
            tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut guest, &mut decider).await;
            });
        }
        0 => {
            if let Ok(mut origin) = TcpStream::connect(destination).await {
                tokio::spawn(async move {
                    if origin.write_all(&initial).await.is_ok() {
                        let _ = tokio::io::copy_bidirectional(&mut guest, &mut origin).await;
                    }
                });
            }
        }
        _ => {}
    }
    Ok(verdict[0])
}

fn guest_connector(dir: &Path) -> TlsConnector {
    guest_connector_trusting(&dir.join("ca.pem"))
}

fn guest_connector_trusting(ca: &Path) -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca).unwrap() {
        roots.add(cert.unwrap()).unwrap();
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

/// Open a guest TLS flow to `sni` through the gateway; return the verdict and
/// the guest's TLS stream when the guard redirected it.
async fn guest_flow(
    setup: &Setup,
    token: [u8; 32],
    sni: &'static str,
    destination: &str,
) -> (
    std::io::Result<u8>,
    tokio::task::JoinHandle<std::io::Result<tokio_rustls::client::TlsStream<DuplexStream>>>,
) {
    let (guest_end, gateway_end) = tokio::io::duplex(64 * 1024);
    let connector = guest_connector(&setup.dir);
    let guest = tokio::spawn(async move {
        connector
            .connect(ServerName::try_from(sni).unwrap(), guest_end)
            .await
    });
    let verdict = gateway(
        setup.guard,
        token,
        destination.parse().unwrap(),
        gateway_end,
    )
    .await;
    (verdict, guest)
}

async fn log_lines(log: &Path, wanted: usize) -> Vec<serde_json::Value> {
    for _ in 0..100 {
        let text = std::fs::read_to_string(log).unwrap_or_default();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).expect("each log line is JSON"))
            .collect();
        if lines.len() >= wanted {
            return lines;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "log has fewer than {wanted} lines: {:?}",
        std::fs::read_to_string(log)
    );
}

fn find<'a>(
    lines: &'a [serde_json::Value],
    pairs: &[(&str, serde_json::Value)],
) -> &'a serde_json::Value {
    lines
        .iter()
        .find(|line| pairs.iter().all(|(k, v)| &line[*k] == v))
        .unwrap_or_else(|| panic!("no log line with {pairs:?} in {lines:#?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redirect_sets_the_key_streams_sse_and_logs_no_secret() {
    let mut upstream = start_upstream().await;
    let setup = start_guard(Some(&upstream), &[]).await;
    let (verdict, guest) =
        guest_flow(&setup, TOKEN, "api.anthropic.com", "160.79.104.10:443").await;
    assert_eq!(verdict.unwrap(), 2, "key-bound host must be redirected");
    let mut tls = guest.await.unwrap().expect("guest trusts the guard CA");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));

    let request = format!(
        "POST /v1/messages?beta=true HTTP/1.1\r\nHost: evil.example\r\n\
         x-api-key: {GUEST_KEY}\r\nX-Api-Key: {GUEST_KEY}\r\nauthorization: Bearer {GUEST_BEARER}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{BODY}",
        BODY.len()
    );
    tls.write_all(request.as_bytes()).await.unwrap();

    let mut buf = Vec::new();
    read_until(&mut tls, &mut buf, b"data: one").await;
    let open = log_lines(&setup.log, 2).await;
    find(
        &open,
        &[
            ("event", "request".into()),
            ("machine_id", MACHINE_HEX.into()),
            ("host", "api.anthropic.com".into()),
            ("method", "POST".into()),
            ("path", "/v1/messages".into()),
            ("status", 200.into()),
        ],
    );
    upstream.gates.send(()).unwrap();
    read_until(&mut tls, &mut buf, b"data: two").await;
    upstream.gates.send(()).unwrap();
    read_until(&mut tls, &mut buf, b"data: three").await;
    read_until(&mut tls, &mut buf, b"\r\n0\r\n\r\n").await;
    let response = String::from_utf8_lossy(&buf).to_ascii_lowercase();
    assert!(response.starts_with("http/1.1 200"), "{response}");
    assert!(
        response.contains("content-type: text/event-stream"),
        "{response}"
    );

    let seen = tokio::time::timeout(STEP, upstream.requests.recv())
        .await
        .unwrap()
        .unwrap();
    let head = seen.head.to_ascii_lowercase();
    assert!(
        head.starts_with("post /v1/messages?beta=true http/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.contains(&format!(
            "\r\nx-api-key: {}\r\n",
            REAL_KEY.to_ascii_lowercase()
        )),
        "{head}"
    );
    assert_eq!(head.matches("x-api-key:").count(), 1, "{head}");
    assert!(
        !head.contains(GUEST_KEY),
        "guest key reached upstream: {head}"
    );
    assert!(
        !head.contains(GUEST_BEARER),
        "guest bearer reached upstream: {head}"
    );
    assert!(head.contains("\r\nhost: api.anthropic.com\r\n"), "{head}");
    assert_eq!(seen.body, BODY.as_bytes());

    let lines = log_lines(&setup.log, 3).await;
    find(
        &lines,
        &[
            ("event", "decision".into()),
            ("verdict", "redirect".into()),
            ("machine_id", MACHINE_HEX.into()),
            ("dest", "160.79.104.10:443".into()),
            ("host", "api.anthropic.com".into()),
            ("host_source", "sni".into()),
        ],
    );
    let resp_bytes: usize = EVENTS.iter().map(|e| e.len()).sum();
    find(
        &lines,
        &[
            ("event", "request_end".into()),
            ("machine_id", MACHINE_HEX.into()),
            ("host", "api.anthropic.com".into()),
            ("method", "POST".into()),
            ("path", "/v1/messages".into()),
            ("status", 200.into()),
            ("req_bytes", BODY.len().into()),
            ("resp_bytes", resp_bytes.into()),
        ],
    );
    let raw = std::fs::read_to_string(&setup.log).unwrap();
    for secret in [
        REAL_KEY,
        GUEST_KEY,
        GUEST_BEARER,
        "secret-prompt-body",
        "beta=true",
    ] {
        assert!(!raw.contains(secret), "log contains {secret:?}: {raw}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allow_deny_and_wrong_token_are_decided_and_logged() {
    let (github, _) = start_trap().await;
    let setup = start_guard(None, &[("github.com", github)]).await;

    let (allow, _) = guest_flow(&setup, TOKEN, "github.com", "140.82.121.4:443").await;
    assert_eq!(
        allow.unwrap(),
        2,
        "allow-listed host is spliced by the guard"
    );
    let (deny, _) = guest_flow(&setup, TOKEN, "evil.example", "203.0.113.9:443").await;
    assert_eq!(deny.unwrap(), 1, "unlisted host is denied");
    let (forged, _) = guest_flow(&setup, [0x43; 32], "github.com", "140.82.121.4:443").await;
    assert_eq!(forged.unwrap(), 1, "wrong token is denied");

    let lines = log_lines(&setup.log, 3).await;
    find(
        &lines,
        &[
            ("verdict", "redirect".into()),
            ("host", "github.com".into()),
            ("dest", "140.82.121.4:443".into()),
            ("resolved", github.to_string().into()),
            ("machine_id", MACHINE_HEX.into()),
            ("reason", "allow_list".into()),
        ],
    );
    find(
        &lines,
        &[
            ("verdict", "deny".into()),
            ("host", "evil.example".into()),
            ("dest", "203.0.113.9:443".into()),
            ("reason", "not_allowed".into()),
        ],
    );
    let forged_line = find(
        &lines,
        &[
            ("verdict", "deny".into()),
            ("reason", "prelude_rejected".into()),
        ],
    );
    assert!(forged_line.get("machine_id").is_none(), "{forged_line}");
    for line in &lines {
        assert!(
            line["ts"].as_str().is_some_and(|ts| ts.ends_with('Z')),
            "{line}"
        );
    }

    let mode = std::fs::metadata(setup.dir.join("ca-key.pem"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "guard CA key must be owner-only");
}

#[tokio::test]
async fn secrets_readable_by_others_are_refused() {
    for name in ["token", "anthropic.key", "ca-key.pem"] {
        let setup = start_guard(None, &[]).await;
        let config_dir = setup.dir.clone();
        std::fs::set_permissions(
            config_dir.join(name),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            token_file: Some(config_dir.join("token")),
            allow_file: config_dir.join("allow.txt"),
            log_file: config_dir.join("guard.jsonl"),
            ca_cert: config_dir.join("ca.pem"),
            ca_key: config_dir.join("ca-key.pem"),
            upstream_roots: None,
            keys: vec![KeySpec {
                host: "api.anthropic.com".to_string(),
                header: "x-api-key".to_string(),
                prefix: String::new(),
                env: None,
                file: Some(config_dir.join("anthropic.key")),
                ..KeySpec::default()
            }],
            upstream_override: BTreeMap::new(),
        };
        let error = Guard::from_config(&config).err().map(|e| format!("{e:#}"));
        assert!(
            error
                .as_deref()
                .is_some_and(|e| e.contains("group or others")),
            "{name} readable by others was accepted: {error:?}"
        );
    }
}

/// A listener that counts connections and closes them: the address a guest
/// dialed, which must not be reached for an allowed name.
async fn start_trap() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (addr, hits)
}

/// A TLS origin for `name` that answers every request with "real origin".
async fn start_origin(name: &str) -> (SocketAddr, String) {
    let (ca_params, ca_key, ca_pem) = test_ca("fake origin CA");
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![name.to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).unwrap(),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = Vec::new();
                read_until(&mut tls, &mut buf, b"\r\n\r\n").await;
                let _ = tls
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\nconnection: close\r\n\r\nreal origin")
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (addr, ca_pem)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allowed_name_sent_to_another_ip_reaches_only_the_resolved_address() {
    let (dialed, dialed_hits) = start_trap().await;
    let (origin, origin_ca) = start_origin("api.github.com").await;
    let setup = start_guard(None, &[("api.github.com", origin)]).await;
    std::fs::write(setup.dir.join("origin-ca.pem"), &origin_ca).unwrap();

    // The guest names an allowed host but dials an address of its choice.
    let (guest_end, gateway_end) = tokio::io::duplex(64 * 1024);
    let connector = guest_connector_trusting(&setup.dir.join("origin-ca.pem"));
    let guest = tokio::spawn(async move {
        connector
            .connect(ServerName::try_from("api.github.com").unwrap(), guest_end)
            .await
    });
    let verdict = gateway(setup.guard, TOKEN, dialed, gateway_end).await;
    let tls = tokio::time::timeout(STEP, guest).await;

    assert_eq!(
        dialed_hits.load(Ordering::SeqCst),
        0,
        "the guest reached the address it dialed instead of the resolved one"
    );
    assert_eq!(
        verdict.unwrap(),
        2,
        "allowed name must be spliced by the guard"
    );
    let mut tls = tls
        .unwrap()
        .unwrap()
        .expect("guest TLS ends at the real origin");
    tls.write_all(b"GET / HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    read_until(&mut tls, &mut buf, b"real origin").await;
    assert_eq!(dialed_hits.load(Ordering::SeqCst), 0);

    let lines = log_lines(&setup.log, 1).await;
    find(
        &lines,
        &[
            ("event", "decision".into()),
            ("verdict", "redirect".into()),
            ("reason", "allow_list".into()),
            ("host", "api.github.com".into()),
            ("dest", dialed.to_string().into()),
            ("resolved", origin.to_string().into()),
        ],
    );
}

/// The two GitHub keys of the README: git smart HTTP on github.com with
/// Basic `x-access-token:TOKEN`, the REST API on api.github.com with Bearer,
/// each limited to one example repository.
fn github_keys() -> Vec<KeySpec> {
    vec![
        KeySpec {
            host: "github.com".into(),
            header: "authorization".into(),
            format: KeyFormat::Basic,
            user: Some("x-access-token".into()),
            paths: vec!["/example-owner/example-repo.git/".into()],
            ..KeySpec::default()
        },
        KeySpec {
            host: "api.github.com".into(),
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            paths: vec!["/repos/example-owner/example-repo/".into()],
            ..KeySpec::default()
        },
    ]
}

struct Seen {
    head: String,
    body_len: usize,
}

struct Origin {
    addr: SocketAddr,
    ca_pem: String,
    seen: mpsc::UnboundedReceiver<Seen>,
    /// One message when a request body passes 1 MiB.
    progress: mpsc::UnboundedReceiver<()>,
}

/// A TLS origin for `names` that records each request head and body length,
/// reports body progress, and answers 200 "ok".
async fn start_recording_origin(names: &[&str]) -> Origin {
    let (ca_params, ca_key, ca_pem) = test_ca("recording origin CA");
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).unwrap(),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (seen_tx, seen) = mpsc::unbounded_channel();
    let (progress_tx, progress) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let seen_tx = seen_tx.clone();
            let progress_tx = progress_tx.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = Vec::new();
                let end = read_until(&mut tls, &mut buf, b"\r\n\r\n").await + 4;
                let head = String::from_utf8_lossy(&buf[..end]).to_string();
                let lower = head.to_ascii_lowercase();
                let length: usize = lower
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map(|v| v.trim().parse().unwrap())
                    .unwrap_or(0);
                assert!(
                    !lower.contains("transfer-encoding"),
                    "test origin reads content-length bodies only"
                );
                let mut received = buf.len() - end;
                let mut reported = false;
                let mut chunk = vec![0u8; 256 * 1024];
                while received < length {
                    if !reported && received >= 1 << 20 {
                        reported = true;
                        let _ = progress_tx.send(());
                    }
                    let n = tls.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "body ended at {received} of {length}");
                    received += n;
                }
                let _ = seen_tx.send(Seen {
                    head,
                    body_len: received,
                });
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    Origin {
        addr,
        ca_pem,
        seen,
        progress,
    }
}

/// Send one request on a fresh guest flow to `sni`; return the response text.
async fn guest_request(setup: &Setup, sni: &'static str, request: &str) -> String {
    let (verdict, guest) = guest_flow(setup, TOKEN, sni, "140.82.121.4:443").await;
    assert_eq!(verdict.unwrap(), 2, "{sni} must be terminated by the guard");
    let mut tls = guest.await.unwrap().expect("guest trusts the guard CA");
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    read_until(&mut tls, &mut buf, b"\r\n\r\n").await;
    String::from_utf8_lossy(&buf).to_string()
}

fn authorization_values(head: &str) -> Vec<String> {
    head.lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.trim().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn github_keys_set_exact_headers_and_paths_limit_the_repository() {
    let mut origin = start_recording_origin(&["github.com", "api.github.com"]).await;
    let setup = start_guard_with(
        None,
        &[("github.com", origin.addr), ("api.github.com", origin.addr)],
        github_keys(),
        Some(&origin.ca_pem),
    )
    .await;

    // git smart HTTP: Basic x-access-token, the guest's own credential removed.
    let response = guest_request(
        &setup,
        "github.com",
        &format!(
            "GET /example-owner/example-repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\n\
             Host: github.com\r\nAuthorization: {GUEST_BASIC}\r\n\r\n"
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let seen = origin.seen.recv().await.unwrap();
    assert_eq!(
        authorization_values(&seen.head),
        vec![GITHUB_BASIC.to_string()],
        "{}",
        seen.head
    );

    // REST API: Bearer.
    let response = guest_request(
        &setup,
        "api.github.com",
        "GET /repos/example-owner/example-repo/pulls HTTP/1.1\r\nHost: api.github.com\r\n\
         Authorization: token guest-secret\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let seen = origin.seen.recv().await.unwrap();
    let bearer = format!("Bearer {GITHUB_TOKEN}");
    assert_eq!(
        authorization_values(&seen.head),
        vec![bearer],
        "{}",
        seen.head
    );

    // Other repositories, and tricks to reach them, are refused at the guard.
    for path in [
        "/other-owner/other-repo.git/info/refs?service=git-upload-pack",
        "/example-owner/example-repo.git/../../other-owner/other-repo.git/info/refs",
        "/example-owner/example-repo.git/%2e%2e/%2e%2e/other-owner/other-repo.git/info/refs",
        "/example-owner/example-repo.gitx/info/refs",
        "/example-owner/example-repo-evil.git/info/refs",
    ] {
        let response = guest_request(
            &setup,
            "github.com",
            &format!("GET {path} HTTP/1.1\r\nHost: github.com\r\n\r\n"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 403"), "{path}: {response}");
    }
    let response = guest_request(
        &setup,
        "api.github.com",
        "GET /repos/other-owner/other-repo/pulls HTTP/1.1\r\nHost: api.github.com\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), origin.seen.recv())
            .await
            .is_err(),
        "a refused path reached the origin"
    );

    let lines = log_lines(&setup.log, 8).await;
    find(
        &lines,
        &[
            ("event", "request".into()),
            ("host", "github.com".into()),
            ("path", "/other-owner/other-repo.git/info/refs".into()),
            ("status", 403.into()),
            ("reason", "path_not_allowed".into()),
        ],
    );
    let raw = std::fs::read_to_string(&setup.log).unwrap();
    for secret in [
        GITHUB_TOKEN,
        &GITHUB_BASIC[6..],
        &GUEST_BASIC[6..],
        "guest-secret",
    ] {
        assert!(!raw.contains(secret), "log contains {secret:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_64_mib_push_body_streams_through_the_guard() {
    const SIZE: usize = 64 << 20;
    let mut origin = start_recording_origin(&["github.com"]).await;
    let setup = start_guard_with(
        None,
        &[("github.com", origin.addr)],
        github_keys(),
        Some(&origin.ca_pem),
    )
    .await;
    let (verdict, guest) = guest_flow(&setup, TOKEN, "github.com", "140.82.121.4:443").await;
    assert_eq!(verdict.unwrap(), 2);
    let mut tls = guest.await.unwrap().unwrap();
    tls.write_all(
        format!(
            "POST /example-owner/example-repo.git/git-receive-pack HTTP/1.1\r\nHost: github.com\r\n\
             content-type: application/x-git-receive-pack-request\r\ncontent-length: {SIZE}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let block = vec![b'p'; 1 << 20];
    // Send 2 MiB, then wait until the origin has more than 1 MiB: a guard that
    // buffers the body would forward nothing before the last byte.
    tls.write_all(&block).await.unwrap();
    tls.write_all(&block).await.unwrap();
    // tokio-rustls may hold the last records until a flush.
    tls.flush().await.unwrap();
    tokio::time::timeout(STEP, origin.progress.recv())
        .await
        .expect("the origin got no body bytes before the guest finished the body")
        .unwrap();
    for _ in 2..64 {
        tls.write_all(&block).await.unwrap();
    }
    tls.flush().await.unwrap();
    let mut buf = Vec::new();
    read_until(&mut tls, &mut buf, b"\r\n\r\n").await;
    assert!(
        buf.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&buf)
    );
    let seen = origin.seen.recv().await.unwrap();
    assert_eq!(seen.body_len, SIZE);
    assert_eq!(
        authorization_values(&seen.head),
        vec![GITHUB_BASIC.to_string()]
    );
}

#[tokio::test]
async fn bad_key_paths_and_formats_are_refused() {
    for (paths, format, user) in [
        (
            vec!["example-owner/example-repo.git/"],
            KeyFormat::Raw,
            None,
        ),
        (
            vec!["/example-owner/example-repo.git"],
            KeyFormat::Raw,
            None,
        ),
        (vec!["/a/../b/"], KeyFormat::Raw, None),
        (vec![], KeyFormat::Basic, None),
    ] {
        let setup = start_guard(None, &[]).await;
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            token_file: Some(setup.dir.join("token")),
            allow_file: setup.dir.join("allow.txt"),
            log_file: setup.dir.join("guard.jsonl"),
            ca_cert: setup.dir.join("ca.pem"),
            ca_key: setup.dir.join("ca-key.pem"),
            upstream_roots: None,
            keys: vec![KeySpec {
                host: "github.com".into(),
                header: "authorization".into(),
                file: Some(setup.dir.join("github.token")),
                format,
                user: user.clone(),
                paths: paths.iter().map(|p| p.to_string()).collect(),
                ..KeySpec::default()
            }],
            upstream_override: BTreeMap::new(),
        };
        assert!(
            Guard::from_config(&config).is_err(),
            "accepted paths {paths:?} format {format:?} user {user:?}"
        );
    }
}

/// `git http-backend` as a CGI program behind a TLS origin for github.com. It
/// answers 401 unless the request carries `GITHUB_BASIC`, so git can only
/// succeed with the key the guard adds.
async fn start_git_origin(
    root: PathBuf,
) -> (
    SocketAddr,
    String,
    Arc<std::sync::Mutex<Vec<(String, String)>>>,
) {
    use http_body_util::{BodyExt, Full};
    let (ca_params, ca_key, ca_pem) = test_ca("git origin CA");
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["github.com".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).unwrap(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_out = seen.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let root = root.clone();
            let seen = seen.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = hyper::service::service_fn(
                    move |request: http::Request<hyper::body::Incoming>| {
                        let root = root.clone();
                        let seen = seen.clone();
                        async move {
                            let (parts, body) = request.into_parts();
                            let auth = parts
                                .headers
                                .get_all("authorization")
                                .iter()
                                .map(|v| v.to_str().unwrap_or("?").to_string())
                                .collect::<Vec<_>>()
                                .join(" | ");
                            seen.lock()
                                .unwrap()
                                .push((parts.uri.path().to_string(), auth.clone()));
                            if auth != GITHUB_BASIC {
                                let mut response = http::Response::new(Full::new(
                                    bytes::Bytes::from_static(b"no"),
                                ));
                                *response.status_mut() = http::StatusCode::UNAUTHORIZED;
                                response.headers_mut().insert(
                                    "www-authenticate",
                                    "Basic realm=\"test\"".parse().unwrap(),
                                );
                                return Ok::<_, std::convert::Infallible>(response);
                            }
                            let body = body.collect().await.unwrap().to_bytes();
                            let header = |name: &str| {
                                parts
                                    .headers
                                    .get(name)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string()
                            };
                            let mut child = tokio::process::Command::new("git")
                                .arg("http-backend")
                                .env("GIT_PROJECT_ROOT", &root)
                                .env("GIT_HTTP_EXPORT_ALL", "1")
                                .env("REMOTE_USER", "tester")
                                .env("REMOTE_ADDR", "127.0.0.1")
                                .env("REQUEST_METHOD", parts.method.as_str())
                                .env("PATH_INFO", parts.uri.path())
                                .env("QUERY_STRING", parts.uri.query().unwrap_or(""))
                                .env("CONTENT_TYPE", header("content-type"))
                                .env("CONTENT_LENGTH", body.len().to_string())
                                .env("HTTP_CONTENT_ENCODING", header("content-encoding"))
                                .env("GIT_PROTOCOL", header("git-protocol"))
                                .stdin(std::process::Stdio::piped())
                                .stdout(std::process::Stdio::piped())
                                .spawn()
                                .unwrap();
                            let mut stdin = child.stdin.take().unwrap();
                            stdin.write_all(&body).await.unwrap();
                            drop(stdin);
                            let output = child.wait_with_output().await.unwrap();
                            let raw = output.stdout;
                            let split = raw
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                                .map(|i| (i, 4))
                                .or_else(|| {
                                    raw.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2))
                                })
                                .expect("CGI header end");
                            let mut response = http::Response::new(Full::new(
                                bytes::Bytes::copy_from_slice(&raw[split.0 + split.1..]),
                            ));
                            for line in String::from_utf8_lossy(&raw[..split.0]).lines() {
                                let Some((name, value)) = line.split_once(':') else {
                                    continue;
                                };
                                if name.eq_ignore_ascii_case("status") {
                                    let code: u16 = value.trim()[..3].parse().unwrap();
                                    *response.status_mut() =
                                        http::StatusCode::from_u16(code).unwrap();
                                } else {
                                    response.headers_mut().append(
                                        http::header::HeaderName::from_bytes(
                                            name.trim().as_bytes(),
                                        )
                                        .unwrap(),
                                        value.trim().parse().unwrap(),
                                    );
                                }
                            }
                            Ok(response)
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (addr, ca_pem, seen_out)
}

/// Run git with no credential of its own; return (success, stderr).
async fn git(dir: &Path, home: &Path, args: &[&str]) -> (bool, String) {
    let output = tokio::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "/bin/false")
        .env_remove("GIT_DIR")
        .output()
        .await
        .unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_git_clones_and_pushes_through_the_guard_without_a_client_token() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("srv");
    let home = work.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(root.join("example-owner")).unwrap();
    let bare = root.join("example-owner/example-repo.git");
    let w = work.path();
    for args in [
        vec!["init", "-q", "--bare", "-b", "main", bare.to_str().unwrap()],
        vec![
            "--git-dir",
            bare.to_str().unwrap(),
            "config",
            "http.receivepack",
            "true",
        ],
        vec!["init", "-q", "-b", "main", "seed"],
        vec![
            "-C",
            "seed",
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "seed",
        ],
        vec!["-C", "seed", "push", "-q", bare.to_str().unwrap(), "main"],
    ] {
        let (ok, err) = git(w, &home, &args).await;
        assert!(ok, "git {args:?}: {err}");
    }

    let (origin, origin_ca, seen) = start_git_origin(root).await;
    let setup = start_guard_with(
        None,
        &[("github.com", origin)],
        anonymous_keys(),
        Some(&origin_ca),
    )
    .await;
    // The smolvm gateway: git connects here as if to github.com:443.
    let gateway_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw = gateway_listener.local_addr().unwrap();
    let guard = setup.guard;
    tokio::spawn(async move {
        while let Ok((tcp, _)) = gateway_listener.accept().await {
            tokio::spawn(gateway(
                guard,
                TOKEN,
                "140.82.121.3:443".parse().unwrap(),
                tcp,
            ));
        }
    });
    let ca = setup.dir.join("ca.pem");
    let ca_opt = format!("http.sslCAInfo={}", ca.display());
    let resolve = format!("http.curloptResolve=github.com:{}:127.0.0.1", gw.port());
    let url = format!(
        "https://github.com:{}/example-owner/example-repo.git",
        gw.port()
    );
    let with = |args: &[&str]| -> Vec<String> {
        let mut all = vec![
            "-c".to_string(),
            ca_opt.clone(),
            "-c".into(),
            resolve.clone(),
            "-c".into(),
            "credential.helper=".into(),
        ];
        all.extend(args.iter().map(|a| a.to_string()));
        all
    };
    let run = |args: Vec<String>| {
        let home = home.clone();
        async move {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            git(w, &home, &args).await
        }
    };

    let (ok, err) = run(with(&["clone", "-q", &url, "clone"])).await;
    assert!(ok, "clone through the guard failed: {err}");
    let (ok, err) = run(with(&[
        "-C",
        "clone",
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.com",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "from the guest",
    ]))
    .await;
    assert!(ok, "{err}");
    let (ok, err) = run(with(&["-C", "clone", "push", "-q", "origin", "main"])).await;
    assert!(ok, "push through the guard failed: {err}");
    let log = std::process::Command::new("git")
        .args([
            "--git-dir",
            bare.to_str().unwrap(),
            "log",
            "-1",
            "--format=%s",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&log.stdout).trim(),
        "from the guest"
    );

    let other = format!(
        "https://github.com:{}/other-owner/other-repo.git",
        gw.port()
    );
    let (ok, _) = run(with(&["ls-remote", &other])).await;
    assert!(!ok, "another repository was reachable with the key");

    let auths = seen.lock().unwrap().clone();
    let (listed, other): (Vec<_>, Vec<_>) = auths
        .iter()
        .partition(|(path, _)| path.starts_with("/example-owner/example-repo.git/"));
    assert!(listed.len() >= 3, "{auths:?}");
    assert!(listed.iter().all(|(_, a)| a == GITHUB_BASIC), "{auths:?}");
    // Anonymous mode: the other repository is read without any credential;
    // the origin answers 401 and git fails.
    assert!(
        !other.is_empty(),
        "the unlisted read never reached the origin: {auths:?}"
    );
    assert!(other.iter().all(|(_, a)| a.is_empty()), "{auths:?}");
    let lines = log_lines(&setup.log, 1).await;
    find(
        &lines,
        &[
            ("event", "request".into()),
            ("path", "/other-owner/other-repo.git/info/refs".into()),
            ("reason", "key_skipped_path".into()),
        ],
    );
    let raw = std::fs::read_to_string(&setup.log).unwrap();
    assert!(!raw.contains(GITHUB_TOKEN) && !raw.contains(&GITHUB_BASIC[6..]));
}

/// `github_keys` with unlisted reads forwarded anonymously, as the README
/// recommends.
fn anonymous_keys() -> Vec<KeySpec> {
    github_keys()
        .into_iter()
        .map(|key| KeySpec {
            unmatched: Unmatched::Anonymous,
            ..key
        })
        .collect()
}

fn header_values(head: &str, name: &str) -> Vec<String> {
    head.lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anonymous_mode_reads_unlisted_paths_without_any_credential() {
    let mut origin = start_recording_origin(&["github.com", "api.github.com"]).await;
    let setup = start_guard_with(
        None,
        &[("github.com", origin.addr), ("api.github.com", origin.addr)],
        anonymous_keys(),
        Some(&origin.ca_pem),
    )
    .await;
    let guest_headers = format!(
        "Authorization: {GUEST_BASIC}\r\nCookie: user_session=guest-cookie\r\n\
         Proxy-Authorization: Basic Z3Vlc3Q6cHJveHk=\r\n"
    );

    // A listed path still gets the key.
    let response = guest_request(
        &setup,
        "github.com",
        &format!("GET /example-owner/example-repo.git/info/refs HTTP/1.1\r\nHost: github.com\r\n{guest_headers}\r\n"),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let seen = origin.seen.recv().await.unwrap();
    assert_eq!(
        header_values(&seen.head, "authorization"),
        vec![GITHUB_BASIC.to_string()]
    );

    // Unlisted reads reach the origin with no credential at all.
    for (sni, request) in [
        (
            "github.com",
            "GET /tool-owner/tool/releases/download/v1.0.0/tool.tar.gz",
        ),
        (
            "github.com",
            "HEAD /tool-owner/tool/archive/refs/tags/v1.0.0.tar.gz",
        ),
        (
            "api.github.com",
            "GET /repos/tool-owner/tool/releases/latest",
        ),
    ] {
        let response = guest_request(
            &setup,
            sni,
            &format!("{request} HTTP/1.1\r\nHost: {sni}\r\n{guest_headers}\r\n"),
        )
        .await;
        assert!(
            response.starts_with("HTTP/1.1 200"),
            "{request}: {response}"
        );
        let seen = origin.seen.recv().await.unwrap();
        for name in ["authorization", "cookie", "proxy-authorization"] {
            assert!(
                header_values(&seen.head, name).is_empty(),
                "{request}: {name} reached the origin: {}",
                seen.head
            );
        }
    }

    // Writes outside the paths, and paths that hide their target, are refused.
    for request in [
        "POST /attacker/repo.git/git-receive-pack",
        "PUT /attacker/repo.git/info/refs",
        "GET /example-owner/example-repo.git/../../attacker/repo.git/info/refs",
        "GET /tool-owner/tool/%2e%2e/x",
    ] {
        let response = guest_request(
            &setup,
            "github.com",
            &format!("{request} HTTP/1.1\r\nHost: github.com\r\ncontent-length: 0\r\n\r\n"),
        )
        .await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "{request}: {response}"
        );
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(300), origin.seen.recv())
            .await
            .is_err(),
        "a refused request reached the origin"
    );

    let lines = log_lines(&setup.log, 10).await;
    find(
        &lines,
        &[
            ("event", "request".into()),
            ("method", "GET".into()),
            (
                "path",
                "/tool-owner/tool/releases/download/v1.0.0/tool.tar.gz".into(),
            ),
            ("status", 200.into()),
            ("reason", "key_skipped_path".into()),
        ],
    );
    find(
        &lines,
        &[
            ("method", "POST".into()),
            ("status", 403.into()),
            ("reason", "anonymous_read_only".into()),
        ],
    );
    find(
        &lines,
        &[
            (
                "path",
                "/example-owner/example-repo.git/../../attacker/repo.git/info/refs".into(),
            ),
            ("status", 403.into()),
            ("reason", "path_not_allowed".into()),
        ],
    );
    let raw = std::fs::read_to_string(&setup.log).unwrap();
    for secret in [
        GITHUB_TOKEN,
        &GITHUB_BASIC[6..],
        &GUEST_BASIC[6..],
        "guest-cookie",
        "Z3Vlc3Q6cHJveHk=",
    ] {
        assert!(!raw.contains(secret), "log contains {secret:?}");
    }
}

#[test]
fn unmatched_is_read_from_the_config_file() {
    let dir = tempfile::tempdir().unwrap();
    let write = |unmatched: &str| {
        let path = dir.path().join("guard.toml");
        std::fs::write(
            &path,
            format!(
                "allow_file = \"a\"\nlog_file = \"l\"\nca_cert = \"c\"\nca_key = \"k\"\n\
                 [[key]]\nhost = \"github.com\"\nheader = \"authorization\"\nenv = \"T\"\n{unmatched}"
            ),
        )
        .unwrap();
        smolvm_guard::config::Config::load(&path)
    };
    assert_eq!(
        write("").unwrap().keys[0].unmatched,
        Unmatched::Deny,
        "default"
    );
    assert_eq!(
        write("unmatched = \"deny\"\n").unwrap().keys[0].unmatched,
        Unmatched::Deny
    );
    assert_eq!(
        write("unmatched = \"anonymous\"\n").unwrap().keys[0].unmatched,
        Unmatched::Anonymous
    );
    assert!(write("unmatched = \"open\"\n").is_err());
}
