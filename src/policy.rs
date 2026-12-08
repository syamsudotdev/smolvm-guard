//! The verdict for one flow, from its first bytes alone.
//!
//! Hosts bound to a key are redirected over TLS only. Hosts on the allow list
//! go direct. Everything else, and anything the guard cannot read, is denied.

use std::collections::BTreeMap;

use smolvm_protocol::host_pattern;
use smolvm_protocol::mediated_egress::Decision;
use smolvm_protocol::sni::{peek_client_hello, Peek};

/// Where the host name of a flow came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostSource {
    Sni,
    Http,
}

impl HostSource {
    pub fn as_str(self) -> &'static str {
        match self {
            HostSource::Sni => "sni",
            HostSource::Http => "http",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Verdict {
    pub verdict: Decision,
    pub host: Option<String>,
    pub source: Option<HostSource>,
    pub reason: &'static str,
}

impl Verdict {
    fn deny(reason: &'static str) -> Self {
        Self {
            verdict: Decision::Deny,
            host: None,
            source: None,
            reason,
        }
    }
}

pub fn decision_name(decision: Decision) -> &'static str {
    match decision {
        Decision::AllowDirect => "allow",
        Decision::Deny => "deny",
        Decision::Redirect => "redirect",
    }
}

#[derive(Debug)]
pub struct Policy {
    /// Entries in smolvm's strict host pattern form: `=host` or `*.suffix`.
    allow: Vec<String>,
    /// Key-bound hosts, and whether the key value is loaded.
    keys: BTreeMap<String, bool>,
}

impl Policy {
    /// `allow_text` has one exact host or `*.suffix` per line; `#` starts a
    /// comment. `keys` names each key-bound host and whether its key loaded.
    pub fn parse(allow_text: &str, keys: &[(String, bool)]) -> Result<Self, String> {
        let mut allow = Vec::new();
        for (number, line) in allow_text.lines().enumerate() {
            let entry = line.split('#').next().unwrap_or_default().trim();
            if entry.is_empty() {
                continue;
            }
            let encoded = host_pattern::encode_strict(entry)
                .map_err(|error| format!("allow list line {}: {error}", number + 1))?;
            allow.push(encoded);
        }
        let mut bound = BTreeMap::new();
        for (host, loaded) in keys {
            match host_pattern::encode_strict(host)?.strip_prefix('=') {
                Some(exact) => bound.insert(exact.to_string(), *loaded),
                None => return Err(format!("key host {host:?} must be an exact host")),
            };
        }
        Ok(Self { allow, keys: bound })
    }

    pub fn decide(&self, initial: &[u8]) -> Verdict {
        match peek_client_hello(initial) {
            Peek::ServerName(host) => self.judge(host, HostSource::Sni),
            Peek::Unreadable => Verdict::deny("unreadable_tls"),
            Peek::Incomplete if initial.is_empty() => Verdict::deny("no_payload"),
            Peek::Incomplete => Verdict::deny("incomplete_tls"),
            Peek::NoServerName if initial.first() == Some(&0x16) => Verdict::deny("no_server_name"),
            Peek::NoServerName => match http_host(initial) {
                Ok(host) => self.judge(host, HostSource::Http),
                Err(reason) => Verdict::deny(reason),
            },
        }
    }

    fn judge(&self, host: String, source: HostSource) -> Verdict {
        let (verdict, reason) = match (self.keys.get(&host), source) {
            (Some(_), HostSource::Http) => (Decision::Deny, "plaintext_key_host"),
            (Some(true), HostSource::Sni) => (Decision::Redirect, "key_bound"),
            (Some(false), HostSource::Sni) => (Decision::Deny, "key_unavailable"),
            (None, _) if self.allow.iter().any(|e| host_pattern::matches(&host, e)) => {
                (Decision::AllowDirect, "allow_list")
            }
            (None, _) => (Decision::Deny, "not_allowed"),
        };
        Verdict {
            verdict,
            host: Some(host),
            source: Some(source),
            reason,
        }
    }
}

/// The normalized Host of a complete HTTP/1.x request head.
fn http_host(initial: &[u8]) -> Result<String, &'static str> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(initial) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => return Err("incomplete_http"),
        Err(_) => return Err("unknown_protocol"),
    }
    let mut hosts = request
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("host"));
    let value = match (hosts.next(), hosts.next()) {
        (Some(host), None) => host.value,
        (None, _) => return Err("no_host"),
        (Some(_), Some(_)) => return Err("bad_host"),
    };
    let value = std::str::from_utf8(value).map_err(|_| "bad_host")?.trim();
    let name = match value.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => value,
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let valid = !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'));
    if valid {
        Ok(name)
    } else {
        Err("bad_host")
    }
}
