//! Host egress guard for smolvm mediated egress (decider protocol version 2).
//!
//! One loopback decider decides each guest TCP flow from its first bytes,
//! logs the decision, and on redirect terminates TLS for key-bound hosts to
//! set the API key on the host side.

pub mod ca;
pub mod config;
pub mod log;
pub mod policy;
pub mod prelude;
mod proxy;
pub mod splice;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use http::header::{HeaderName, HeaderValue};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use smolvm_protocol::mediated_egress::{Decision, TOKEN_LEN};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::{Config, KeyFormat, KeySpec, TOKEN_ENV};
use crate::log::{Logger, Record};
use crate::policy::{decision_name, Policy, Route};

/// smolvm holds a flow at most 100 ms before it asks; this bounds a stalled
/// or hostile local peer.
const PRELUDE_TIMEOUT: Duration = Duration::from_secs(5);
/// Flows read and decided at one time. Each holds a blocking thread while it
/// reads its prelude; past the cap a flow is dropped, which smolvm denies.
const MAX_DECISIONS: usize = 64;

struct BoundKey {
    header: HeaderName,
    value: HeaderValue,
    /// Path prefixes the key may be used for; empty allows every path.
    paths: Vec<String>,
    unmatched: config::Unmatched,
}

pub struct Guard {
    token: [u8; TOKEN_LEN],
    policy: Policy,
    keys: HashMap<String, BoundKey>,
    log: Logger,
    ca: ca::GuardCa,
    client_tls: Arc<rustls::ClientConfig>,
    upstream_override: BTreeMap<String, String>,
    decisions: Arc<Semaphore>,
}

impl Guard {
    pub fn from_config(config: &Config) -> anyhow::Result<Arc<Self>> {
        let token_text = match &config.token_file {
            Some(path) => {
                ensure_private(path)?;
                std::fs::read_to_string(path)
                    .with_context(|| format!("read token {}", path.display()))?
            }
            None => std::env::var(TOKEN_ENV)
                .with_context(|| format!("set token_file or {TOKEN_ENV}"))?,
        };
        let token = prelude::parse_token_hex(&token_text).map_err(anyhow::Error::msg)?;

        let mut keys = HashMap::new();
        let mut key_hosts = Vec::new();
        for spec in &config.keys {
            let host = spec.host.trim_end_matches('.').to_ascii_lowercase();
            let key = load_key(spec)?;
            key_hosts.push((host.clone(), key.is_some()));
            if let Some(key) = key {
                keys.insert(host, key);
            }
        }
        let (policy, sources) =
            Policy::load(&config.allow_file, &key_hosts).map_err(anyhow::Error::msg)?;

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let ca = ca::GuardCa::load_or_create(&config.ca_cert, &config.ca_key, provider.clone())?;
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = &config.upstream_roots {
            for cert in CertificateDer::pem_file_iter(path)
                .with_context(|| format!("read upstream roots {}", path.display()))?
            {
                roots.add(cert?)?;
            }
        }
        let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"http/1.1".to_vec()];

        let log = Logger::open(&config.log_file)
            .with_context(|| format!("open log {}", config.log_file.display()))?;
        for source in &sources {
            log.write(Record {
                event: "allow_file",
                source: Some(source.name.clone()),
                entries: Some(source.entries as u64),
                ..Record::default()
            });
        }
        let allow_name = config.allow_file.file_name().map_or_else(
            || config.allow_file.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        log.write(Record {
            event: "allow_merged",
            source: Some(allow_name),
            entries: Some(policy.entries().len() as u64),
            ..Record::default()
        });
        Ok(Arc::new(Self {
            token,
            policy,
            keys,
            log,
            ca,
            client_tls: Arc::new(client_tls),
            upstream_override: config.upstream_override.clone(),
            decisions: Arc::new(Semaphore::new(MAX_DECISIONS)),
        }))
    }

    /// Answer decider connections on `listener` until the task is dropped.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let Ok(permit) = self.decisions.clone().try_acquire_owned() else {
                        continue;
                    };
                    tokio::spawn(self.clone().handle(stream, permit));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }

    async fn handle(self: Arc<Self>, stream: TcpStream, permit: OwnedSemaphorePermit) {
        let Ok((mut stream, flow)) = prelude::read(stream, self.token, PRELUDE_TIMEOUT).await
        else {
            return;
        };
        let flow = match flow {
            Ok(flow) => flow,
            Err(reason) => {
                self.log.write(Record {
                    event: "decision",
                    verdict: Some("deny"),
                    reason: Some(reason),
                    ..Record::default()
                });
                let _ = stream.write_all(&[Decision::Deny as u8]).await;
                return;
            }
        };
        let verdict = self.policy.decide(&flow.initial_bytes, flow.destination);
        if let (Route::Splice, Some(host)) = (verdict.route, verdict.host.as_deref()) {
            let connected = splice::connect(&self, host, flow.destination.port()).await;
            let (decision, reason, resolved) = match &connected {
                Ok((_, address)) => (
                    Decision::Redirect,
                    verdict.reason,
                    Some(address.to_string()),
                ),
                Err(reason) => (Decision::Deny, *reason, None),
            };
            self.log.write(Record {
                event: "decision",
                machine_id: Some(flow.machine_id.clone()),
                parent_id: Some(flow.parent_id.clone()),
                dest: Some(flow.destination.to_string()),
                host: Some(host.to_string()),
                resolved,
                host_source: verdict.source.map(|s| s.as_str()),
                verdict: Some(decision_name(decision)),
                reason: Some(reason),
                ..Record::default()
            });
            if stream.write_all(&[decision as u8]).await.is_err() {
                return;
            }
            drop(permit);
            if let Ok((upstream, _)) = connected {
                splice::relay(stream, upstream, &flow.initial_bytes).await;
            }
            return;
        }
        self.log.write(Record {
            event: "decision",
            machine_id: Some(flow.machine_id.clone()),
            parent_id: Some(flow.parent_id.clone()),
            dest: Some(flow.destination.to_string()),
            host: verdict.host.clone(),
            host_source: verdict.source.map(|s| s.as_str()),
            verdict: Some(decision_name(verdict.route.decision())),
            reason: Some(verdict.reason),
            ..Record::default()
        });
        if stream
            .write_all(&[verdict.route.decision() as u8])
            .await
            .is_err()
        {
            return;
        }
        drop(permit);
        if let (Route::Terminate, Some(host)) = (verdict.route, verdict.host) {
            proxy::serve(self, stream, flow, host).await;
        }
    }
}

/// The header value for a key-bound host, or `None` when its key is not set.
fn load_key(spec: &KeySpec) -> anyhow::Result<Option<BoundKey>> {
    let header = HeaderName::from_bytes(spec.header.as_bytes())
        .with_context(|| format!("bad header name for {}", spec.host))?;
    for prefix in &spec.paths {
        if !prefix.starts_with('/') || !prefix.ends_with('/') || !proxy::plain_path(prefix) {
            bail!(
                "path {prefix:?} for {} must start and end with / and hold no dot segment or escape",
                spec.host
            );
        }
    }
    let user = match (spec.format, spec.user.as_deref()) {
        (KeyFormat::Basic, Some(user)) if !user.is_empty() && !user.contains(':') => user,
        (KeyFormat::Basic, _) => bail!("format basic for {} needs a user without ':'", spec.host),
        (KeyFormat::Raw, _) => "",
    };
    let raw = match (&spec.file, &spec.env) {
        (Some(path), _) => {
            if path.exists() {
                ensure_private(path)?;
            }
            std::fs::read_to_string(path).ok()
        }
        (None, Some(name)) => std::env::var(name).ok(),
        (None, None) => bail!("key for {} needs env or file", spec.host),
    };
    let Some(raw) = raw.map(|k| k.trim().to_string()).filter(|k| !k.is_empty()) else {
        return Ok(None);
    };
    let text = match spec.format {
        KeyFormat::Raw => format!("{}{raw}", spec.prefix),
        // RFC 7617 §2: "Basic " and base64 of user-id ":" password.
        KeyFormat::Basic => format!("Basic {}", STANDARD.encode(format!("{user}:{raw}"))),
    };
    let mut value = HeaderValue::from_str(&text)
        .with_context(|| format!("the key for {} is not a valid header value", spec.host))?;
    value.set_sensitive(true);
    Ok(Some(BoundKey {
        header,
        value,
        paths: spec.paths.clone(),
        unmatched: spec.unmatched,
    }))
}

/// Refuse a secret file that the group or others can read or write.
pub(crate) fn ensure_private(path: &std::path::Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .with_context(|| format!("stat {}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        bail!(
            "{} is open to the group or others (mode {:o}); chmod 600 it",
            path.display(),
            mode & 0o777
        );
    }
    Ok(())
}

/// Bind the decider on loopback and serve forever.
pub async fn run(config: Config) -> anyhow::Result<()> {
    if !config.listen.ip().is_loopback() {
        bail!("listen must be a loopback address; smolvm requires it");
    }
    let guard = Guard::from_config(&config)?;
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind {}", config.listen))?;
    eprintln!(
        "smolvm-guard: deciding on {}; guest CA {}; log {}",
        listener.local_addr()?,
        config.ca_cert.display(),
        config.log_file.display()
    );
    guard.serve(listener).await;
    Ok(())
}
