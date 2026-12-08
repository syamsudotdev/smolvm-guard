//! Guard configuration, read from a TOML file. Relative paths are relative to
//! that file.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::Deserialize;

/// The environment variable smolvm's CLI reads the token from; the guard
/// reads the same one when no `token_file` is set.
pub const TOKEN_ENV: &str = "SMOLVM_INTERCEPTOR_TOKEN";

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Decider listener; must be loopback.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// File with the 64-hex-digit decider token; else `SMOLVM_INTERCEPTOR_TOKEN`.
    pub token_file: Option<PathBuf>,
    /// One exact host, `*.suffix` or CIDR per line: a file, or a directory
    /// whose `*.txt` files the guard merges at start (`Policy::load`).
    pub allow_file: PathBuf,
    /// JSONL decision and request log.
    pub log_file: PathBuf,
    /// The guard CA; created with its key when both files are missing.
    pub ca_cert: PathBuf,
    pub ca_key: PathBuf,
    /// PEM roots trusted for upstreams beside the webpki roots.
    #[serde(default)]
    pub upstream_roots: Option<PathBuf>,
    /// Hosts bound to a key. The default binds the Anthropic and OpenAI APIs.
    #[serde(default = "default_keys", rename = "key")]
    pub keys: Vec<KeySpec>,
    /// Host to `address:port` to dial instead of the host itself (tests).
    #[serde(default)]
    pub upstream_override: BTreeMap<String, String>,
}

/// A host whose requests get a header the guard sets from a host-side key.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySpec {
    pub host: String,
    pub header: String,
    /// Text before the key in the header value, such as `Bearer `.
    #[serde(default)]
    pub prefix: String,
    /// Environment variable with the key; used when `file` is not set.
    pub env: Option<String>,
    pub file: Option<PathBuf>,
    /// How the key becomes the header value.
    #[serde(default)]
    pub format: KeyFormat,
    /// User name for `format = "basic"`.
    pub user: Option<String>,
    /// Path prefixes the key may be used for; empty allows every path.
    #[serde(default)]
    pub paths: Vec<String>,
    /// What happens to a request outside `paths`.
    #[serde(default)]
    pub unmatched: Unmatched,
}

/// What the guard does with a request outside a key's `paths`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Unmatched {
    /// Answer 403.
    #[default]
    Deny,
    /// Forward GET and HEAD without the key and without the guest's
    /// credentials; answer 403 to any other method.
    Anonymous,
}

/// How a key becomes a header value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyFormat {
    /// `prefix` followed by the key.
    #[default]
    Raw,
    /// `Basic ` and base64 of `user:key` (RFC 7617).
    Basic,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 43123))
}

pub fn default_keys() -> Vec<KeySpec> {
    vec![
        KeySpec {
            host: "api.anthropic.com".into(),
            header: "x-api-key".into(),
            prefix: String::new(),
            env: Some("ANTHROPIC_API_KEY".into()),
            ..KeySpec::default()
        },
        KeySpec {
            host: "api.openai.com".into(),
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            env: Some("OPENAI_API_KEY".into()),
            ..KeySpec::default()
        },
    ]
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read config {}", path.display()))?;
        let mut config: Config =
            toml::from_str(&text).with_context(|| format!("parse config {}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        let resolve = |p: &mut PathBuf| {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        };
        config.token_file.iter_mut().for_each(resolve);
        resolve(&mut config.allow_file);
        resolve(&mut config.log_file);
        resolve(&mut config.ca_cert);
        resolve(&mut config.ca_key);
        config.upstream_roots.iter_mut().for_each(resolve);
        for key in &mut config.keys {
            key.file.iter_mut().for_each(resolve);
        }
        Ok(config)
    }
}
