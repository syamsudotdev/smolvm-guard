//! The route for one flow, from its first bytes and its destination.
//!
//! Hosts bound to a key are terminated over TLS only. Hosts on the allow list
//! are spliced by the guard to an address it resolves itself; the address the
//! guest dialed proves nothing about the name it sent. Only an explicit CIDR
//! rule admits a flow direct by its address. Everything else, and anything
//! the guard cannot read, is denied.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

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

/// What the guard does with a flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Deny,
    Direct,
    Splice,
    Terminate,
}

impl Route {
    pub fn decision(self) -> Decision {
        match self {
            Route::Deny => Decision::Deny,
            Route::Direct => Decision::AllowDirect,
            Route::Splice | Route::Terminate => Decision::Redirect,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Verdict {
    pub route: Route,
    pub host: Option<String>,
    pub source: Option<HostSource>,
    pub reason: &'static str,
}

impl Verdict {
    fn deny(reason: &'static str) -> Self {
        Self {
            route: Route::Deny,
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

/// One allow list file and how many entries it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    pub entries: usize,
}

#[derive(Debug)]
pub struct Policy {
    /// Entries in smolvm's strict host pattern form: `=host` or `*.suffix`.
    allow: Vec<String>,
    /// Explicit address rules: network and prefix length.
    cidrs: Vec<(IpAddr, u8)>,
    /// Every entry once, as written, in the order first seen.
    entries: Vec<String>,
    /// Key-bound hosts, and whether the key value is loaded.
    keys: BTreeMap<String, bool>,
}

impl Policy {
    /// `allow_text` has one exact host, `*.suffix` or CIDR (`a.b.c.d/n`,
    /// `x::/n`) per line; `#` starts a comment. `keys` names each key-bound
    /// host and whether its key loaded.
    pub fn parse(allow_text: &str, keys: &[(String, bool)]) -> Result<Self, String> {
        let mut policy = Self::with_keys(keys)?;
        policy.add("allow list", allow_text)?;
        Ok(policy)
    }

    /// Load the allow list at `path`: one file, or a directory whose `*.txt`
    /// files (not hidden, not in subdirectories) merge in byte order of their
    /// names. A directory without such a file or without any entry is an
    /// error, not a list that denies every name. Errors name the file and line.
    pub fn load(path: &Path, keys: &[(String, bool)]) -> Result<(Self, Vec<Source>), String> {
        let shown = |p: &Path| {
            p.file_name().map_or_else(
                || p.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            )
        };
        let read = |p: &Path| {
            std::fs::read_to_string(p).map_err(|error| format!("{}: {error}", p.display()))
        };
        let mut policy = Self::with_keys(keys)?;
        let meta =
            std::fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
        if !meta.is_dir() {
            let name = shown(path);
            let entries = policy.add(&name, &read(path)?)?;
            return Ok((policy, vec![Source { name, entries }]));
        }
        let dir = shown(path);
        let listing =
            std::fs::read_dir(path).map_err(|error| format!("{}: {error}", path.display()))?;
        let mut files: Vec<(std::ffi::OsString, PathBuf)> = listing
            .filter_map(Result::ok)
            .map(|entry| (entry.file_name(), entry.path()))
            .filter(|(name, file)| {
                let visible = !name.as_encoded_bytes().starts_with(b".");
                let txt = file.extension().is_some_and(|e| e == "txt");
                visible && txt && std::fs::metadata(file).is_ok_and(|m| m.is_file())
            })
            .collect();
        files.sort();
        if files.is_empty() {
            return Err(format!(
                "{}: the allow list directory has no .txt file",
                path.display()
            ));
        }
        let mut sources = Vec::new();
        for (name, file) in files {
            let name = format!("{dir}/{}", name.to_string_lossy());
            let entries = policy.add(&name, &read(&file)?)?;
            sources.push(Source { name, entries });
        }
        if policy.entries.is_empty() {
            return Err(format!(
                "{}: the allow list directory has no entry; the guard would deny every name",
                path.display()
            ));
        }
        Ok((policy, sources))
    }

    /// The merged entries in the order first seen, as written in the files
    /// (exact hosts without a marker).
    pub fn entries(&self) -> Vec<String> {
        self.entries.clone()
    }

    fn with_keys(keys: &[(String, bool)]) -> Result<Self, String> {
        let mut bound = BTreeMap::new();
        for (host, loaded) in keys {
            match host_pattern::encode_strict(host)?.strip_prefix('=') {
                Some(exact) => bound.insert(exact.to_string(), *loaded),
                None => return Err(format!("key host {host:?} must be an exact host")),
            };
        }
        Ok(Self {
            allow: Vec::new(),
            cidrs: Vec::new(),
            entries: Vec::new(),
            keys: bound,
        })
    }

    /// Add the entries of one file named `name`; return how many it holds.
    /// An entry already present is counted but not added again.
    fn add(&mut self, name: &str, text: &str) -> Result<usize, String> {
        let mut count = 0;
        for (number, line) in text.lines().enumerate() {
            let entry = line.split('#').next().unwrap_or_default().trim();
            if entry.is_empty() {
                continue;
            }
            let at = |error: String| format!("{name} line {}: {error}", number + 1);
            if entry.contains('/') {
                let (net, prefix) = parse_cidr(entry).map_err(at)?;
                let shown = format!("{net}/{prefix}");
                if !self.entries.contains(&shown) {
                    self.cidrs.push((net, prefix));
                    self.entries.push(shown);
                }
            } else {
                let encoded = host_pattern::encode_strict(entry).map_err(at)?;
                let shown = encoded.strip_prefix('=').unwrap_or(&encoded).to_string();
                if !self.entries.contains(&shown) {
                    self.allow.push(encoded);
                    self.entries.push(shown);
                }
            }
            count += 1;
        }
        Ok(count)
    }

    pub fn decide(&self, initial: &[u8], dest: SocketAddr) -> Verdict {
        let verdict = self.by_name(initial);
        let key_host = matches!(verdict.reason, "key_unavailable" | "plaintext_key_host");
        if verdict.route == Route::Deny && !key_host && self.in_cidr(dest.ip()) {
            return Verdict {
                route: Route::Direct,
                reason: "cidr_rule",
                ..verdict
            };
        }
        verdict
    }

    fn in_cidr(&self, ip: IpAddr) -> bool {
        self.cidrs.iter().any(|(net, prefix)| match (net, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(*prefix)).unwrap_or(0);
                u32::from(ip) & mask == u32::from(*net) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(*prefix)).unwrap_or(0);
                u128::from(ip) & mask == u128::from(*net) & mask
            }
            _ => false,
        })
    }

    fn by_name(&self, initial: &[u8]) -> Verdict {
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
            (Some(_), HostSource::Http) => (Route::Deny, "plaintext_key_host"),
            (Some(true), HostSource::Sni) => (Route::Terminate, "key_bound"),
            (Some(false), HostSource::Sni) => (Route::Deny, "key_unavailable"),
            (None, _) if self.allow.iter().any(|e| host_pattern::matches(&host, e)) => {
                (Route::Splice, "allow_list")
            }
            (None, _) => (Route::Deny, "not_allowed"),
        };
        Verdict {
            route: verdict,
            host: Some(host),
            source: Some(source),
            reason,
        }
    }
}

fn parse_cidr(entry: &str) -> Result<(IpAddr, u8), String> {
    let invalid = || format!("invalid CIDR {entry:?}");
    let (net, prefix) = entry.split_once('/').ok_or_else(invalid)?;
    let net: IpAddr = net.parse().map_err(|_| invalid())?;
    let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
    let max = if net.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(invalid());
    }
    Ok((net, prefix))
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
