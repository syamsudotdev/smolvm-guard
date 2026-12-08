//! Oracle: the guard requirements. Hosts on the allow list (exact names and
//! `*.suffix`, which excludes the apex as in smolvm's host patterns) are
//! spliced by the guard to an address it resolves itself, never sent direct to
//! the address the guest dialed. Hosts bound to a key are terminated over TLS
//! only. Only an explicit CIDR rule admits a flow direct by its address.
//! Anything else, and anything unreadable, is denied.

use smolvm_guard::policy::{HostSource, Policy, Route};
use smolvm_protocol::mediated_egress::Decision;

const ALLOW: &str = "# allow list\n\
github.com\n\
*.githubusercontent.com\n\
\n\
registry.npmjs.org  # trailing comment\n\
198.51.100.0/24  # explicit CIDR rule\n";

/// TLS 1.2-style ClientHello record, built by hand from RFC 8446 §4.1.2 and
/// RFC 6066 §3, carrying `sni` when given.
fn client_hello(sni: Option<&str>) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    let mut exts = Vec::new();
    if let Some(name) = sni {
        let mut entry = vec![0x00];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name.as_bytes());
        let mut list = (entry.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&entry);
        exts.extend_from_slice(&[0x00, 0x00]);
        exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&list);
    }
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn tls(sni: &str) -> Vec<u8> {
    client_hello(Some(sni))
}

fn http(host_line: &str) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\n{host_line}User-Agent: t\r\n\r\n").into_bytes()
}

use HostSource::{Http as H, Sni as S};
use Route::{Deny as D, Direct as A, Splice as P, Terminate as T};

/// Name, first bytes, destination, route, host, host source, reason.
type Row = (
    &'static str,
    Vec<u8>,
    &'static str,
    Route,
    Option<&'static str>,
    Option<HostSource>,
    &'static str,
);

/// A destination outside every CIDR rule, and one inside 198.51.100.0/24.
const OUT: &str = "203.0.113.9:443";
const CIDR: &str = "198.51.100.7:443";

#[test]
fn verdict_table() {
    let policy = Policy::parse(
        ALLOW,
        &[
            ("api.anthropic.com".to_string(), true),
            ("api.openai.com".to_string(), false),
        ],
    )
    .expect("allow list parses");

    let hello = tls("github.com");
    let ssh = b"SSH-2.0-OpenSSH_9.9\r\n".to_vec();
    #[rustfmt::skip]
    let rows: Vec<Row> = vec![
        // Allowed names never go direct: the guard resolves and splices them.
        ("exact host",            tls("github.com"),                OUT, P, Some("github.com"), Some(S), "allow_list"),
        ("case and root dot",     tls("GitHub.COM."),               OUT, P, Some("github.com"), Some(S), "allow_list"),
        ("exact excludes sub",    tls("api.github.com"),            OUT, D, Some("api.github.com"), Some(S), "not_allowed"),
        ("wildcard sub",          tls("raw.githubusercontent.com"), OUT, P, Some("raw.githubusercontent.com"), Some(S), "allow_list"),
        ("wildcard deep sub",     tls("a.b.githubusercontent.com"), OUT, P, Some("a.b.githubusercontent.com"), Some(S), "allow_list"),
        ("wildcard not apex",     tls("githubusercontent.com"),     OUT, D, Some("githubusercontent.com"), Some(S), "not_allowed"),
        ("lookalike prefix",      tls("evil-github.com"),           OUT, D, Some("evil-github.com"), Some(S), "not_allowed"),
        ("lookalike suffix",      tls("github.com.evil.net"),       OUT, D, Some("github.com.evil.net"), Some(S), "not_allowed"),
        ("key host",              tls("api.anthropic.com"),         OUT, T, Some("api.anthropic.com"), Some(S), "key_bound"),
        ("key host, no key",      tls("api.openai.com"),            OUT, D, Some("api.openai.com"), Some(S), "key_unavailable"),
        ("tls without sni",       client_hello(None),               OUT, D, None, None, "no_server_name"),
        ("tls cut short",         hello[..20].to_vec(),             OUT, D, None, None, "incomplete_tls"),
        ("tls bad record",        { let mut b = hello.clone(); b[1] = 0xfe; b }, OUT, D, None, None, "unreadable_tls"),
        ("http host",             http("Host: registry.npmjs.org\r\n"),    OUT, P, Some("registry.npmjs.org"), Some(H), "allow_list"),
        ("http host with port",   http("Host: registry.npmjs.org:80\r\n"), OUT, P, Some("registry.npmjs.org"), Some(H), "allow_list"),
        ("http key host",         http("Host: api.anthropic.com\r\n"),     OUT, D, Some("api.anthropic.com"), Some(H), "plaintext_key_host"),
        ("http unknown",          http("Host: example.com\r\n"),           OUT, D, Some("example.com"), Some(H), "not_allowed"),
        ("http no host",          http(""),                                OUT, D, None, None, "no_host"),
        ("http cut short",        b"GET / HTTP/1.1\r\nHost: github.com".to_vec(), OUT, D, None, None, "incomplete_http"),
        ("ssh banner",            ssh.clone(),                      OUT, D, None, None, "unknown_protocol"),
        ("server speaks first",   Vec::new(),                       OUT, D, None, None, "no_payload"),
        ("no sni, ipv6",          client_hello(None), "[2001:db8::1]:443", D, None, None, "no_server_name"),
        // Only an explicit CIDR rule admits a flow by its address.
        ("no sni, cidr rule",     client_hello(None),               CIDR, A, None, None, "cidr_rule"),
        ("ssh, cidr rule",        ssh.clone(),                      CIDR, A, None, None, "cidr_rule"),
        ("http no host, cidr",    http(""),                         CIDR, A, None, None, "cidr_rule"),
        ("unlisted sni, cidr",    tls("evil.example"),              CIDR, A, Some("evil.example"), Some(S), "cidr_rule"),
        ("cidr edge",             client_hello(None),     "198.51.100.255:22", A, None, None, "cidr_rule"),
        ("next to cidr",          client_hello(None),     "198.51.101.0:443", D, None, None, "no_server_name"),
        ("allowed sni, cidr",     tls("github.com"),                CIDR, P, Some("github.com"), Some(S), "allow_list"),
        ("key host, cidr",        tls("api.anthropic.com"),         CIDR, T, Some("api.anthropic.com"), Some(S), "key_bound"),
        ("key missing, cidr",     tls("api.openai.com"),            CIDR, D, Some("api.openai.com"), Some(S), "key_unavailable"),
        ("plain key host, cidr",  http("Host: api.anthropic.com\r\n"), CIDR, D, Some("api.anthropic.com"), Some(H), "plaintext_key_host"),
    ];

    let mut failures = Vec::new();
    for (name, input, dest, route, host, source, reason) in rows {
        let got = policy.decide(&input, dest.parse().unwrap());
        let want = (route, host.map(str::to_string), source, reason);
        let actual = (got.route, got.host.clone(), got.source, got.reason);
        if actual != want {
            failures.push(format!("{name}: want {want:?}, got {actual:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn routes_map_to_protocol_bytes() {
    // docs/mediated-egress.md:39: 0 allow direct, 1 deny, 2 redirect.
    assert_eq!(A.decision(), Decision::AllowDirect);
    assert_eq!(D.decision(), Decision::Deny);
    assert_eq!(P.decision(), Decision::Redirect);
    assert_eq!(T.decision(), Decision::Redirect);
}

#[test]
fn bad_allow_list_entries_are_refused() {
    for line in [
        "*",
        "*.",
        "1.2.3.4",
        "exa mple.com",
        "*.*.example.com",
        "-bad.com",
        "10.0.0.0/33",
        "2001:db8::/129",
        "10.0.0.0/",
        "/8",
    ] {
        assert!(
            Policy::parse(line, &[]).is_err(),
            "allow list entry {line:?} was accepted"
        );
    }
}
