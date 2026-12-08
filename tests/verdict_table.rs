//! Oracle: the guard requirements. Hosts on the allow list (exact names and
//! `*.suffix`, which excludes the apex as in smolvm's host patterns) are
//! allowed direct; hosts bound to a key are redirected over TLS only; anything
//! else, and anything unreadable, is denied.

use smolvm_guard::policy::{HostSource, Policy};
use smolvm_protocol::mediated_egress::Decision;

const ALLOW: &str = "# allow list\n\
github.com\n\
*.githubusercontent.com\n\
\n\
registry.npmjs.org  # trailing comment\n";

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

use Decision::{AllowDirect as A, Deny as D, Redirect as R};
use HostSource::{Http as H, Sni as S};

/// Name, first bytes, verdict, host, host source, reason.
type Row = (
    &'static str,
    Vec<u8>,
    Decision,
    Option<&'static str>,
    Option<HostSource>,
    &'static str,
);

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
    #[rustfmt::skip]
    let rows: Vec<Row> = vec![
        ("exact host",            tls("github.com"),                A, Some("github.com"), Some(S), "allow_list"),
        ("case and root dot",     tls("GitHub.COM."),               A, Some("github.com"), Some(S), "allow_list"),
        ("exact excludes sub",    tls("api.github.com"),            D, Some("api.github.com"), Some(S), "not_allowed"),
        ("wildcard sub",          tls("raw.githubusercontent.com"), A, Some("raw.githubusercontent.com"), Some(S), "allow_list"),
        ("wildcard deep sub",     tls("a.b.githubusercontent.com"), A, Some("a.b.githubusercontent.com"), Some(S), "allow_list"),
        ("wildcard not apex",     tls("githubusercontent.com"),     D, Some("githubusercontent.com"), Some(S), "not_allowed"),
        ("lookalike prefix",      tls("evil-github.com"),           D, Some("evil-github.com"), Some(S), "not_allowed"),
        ("lookalike suffix",      tls("github.com.evil.net"),       D, Some("github.com.evil.net"), Some(S), "not_allowed"),
        ("key host",              tls("api.anthropic.com"),         R, Some("api.anthropic.com"), Some(S), "key_bound"),
        ("key host, no key",      tls("api.openai.com"),            D, Some("api.openai.com"), Some(S), "key_unavailable"),
        ("tls without sni",       client_hello(None),               D, None, None, "no_server_name"),
        ("tls cut short",         hello[..20].to_vec(),             D, None, None, "incomplete_tls"),
        ("tls bad record",        { let mut b = hello.clone(); b[1] = 0xfe; b }, D, None, None, "unreadable_tls"),
        ("http host",             http("Host: registry.npmjs.org\r\n"),    A, Some("registry.npmjs.org"), Some(H), "allow_list"),
        ("http host with port",   http("Host: registry.npmjs.org:80\r\n"), A, Some("registry.npmjs.org"), Some(H), "allow_list"),
        ("http key host",         http("Host: api.anthropic.com\r\n"),     D, Some("api.anthropic.com"), Some(H), "plaintext_key_host"),
        ("http unknown",          http("Host: example.com\r\n"),           D, Some("example.com"), Some(H), "not_allowed"),
        ("http no host",          http(""),                                D, None, None, "no_host"),
        ("http cut short",        b"GET / HTTP/1.1\r\nHost: github.com".to_vec(), D, None, None, "incomplete_http"),
        ("ssh banner",            b"SSH-2.0-OpenSSH_9.9\r\n".to_vec(), D, None, None, "unknown_protocol"),
        ("server speaks first",   Vec::new(),                       D, None, None, "no_payload"),
    ];

    let mut failures = Vec::new();
    for (name, input, verdict, host, source, reason) in rows {
        let got = policy.decide(&input);
        let want = (verdict, host.map(str::to_string), source, reason);
        let actual = (got.verdict, got.host.clone(), got.source, got.reason);
        if actual != want {
            failures.push(format!("{name}: want {want:?}, got {actual:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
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
    ] {
        assert!(
            Policy::parse(line, &[]).is_err(),
            "allow list entry {line:?} was accepted"
        );
    }
}
