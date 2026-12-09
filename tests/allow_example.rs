//! The allow list template directory: each file parses with the guard's own
//! loader, and the files together hold the entries of the single-file
//! template they replace, plus the Claude login hosts. Oracle: the entries of
//! smolvm-guard/allow.example.txt at commit f14686a, and claude.ai and
//! platform.claude.com from https://code.claude.com/docs/en/network-config
//! (fetched 2026-12-09), written here as literals.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;

use smolvm_guard::config::Config;
use smolvm_guard::policy::{Policy, Route};

/// The 28 entries of f14686a:smolvm-guard/allow.example.txt in file order, then
/// the 2 hosts of the Claude subscription login: claude.ai ("claude.ai account
/// authentication") and platform.claude.com ("OAuth token exchange, refresh,
/// and revocation also go to this host for claude.ai accounts").
const ENTRIES: [&str; 30] = [
    "github.com",
    "api.github.com",
    "*.githubusercontent.com",
    "codeload.github.com",
    "services.gradle.org",
    "downloads.gradle.org",
    "repo.maven.apache.org",
    "dl.google.com",
    "maven.google.com",
    "plugins.gradle.org",
    "plugins-artifacts.gradle.org",
    "jitpack.io",
    "artifact.bytedance.com",
    "api.foojay.io",
    "registry.npmjs.org",
    "cdn.playwright.dev",
    "index.crates.io",
    "static.crates.io",
    "static.rust-lang.org",
    "formulae.brew.sh",
    "ghcr.io",
    "brew.sh",
    "download.swift.org",
    "api.anthropic.com",
    "api.openai.com",
    "api.figma.com",
    "mcp.context7.com",
    "mcp.grep.app",
    "claude.ai",
    "platform.claude.com",
];

fn template() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/allow.example.d"))
}

#[test]
fn the_template_files_hold_exactly_the_entries_once() {
    let (policy, sources) = Policy::load(&template(), &[]).expect("template loads");
    let names: Vec<&str> = sources.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "allow.example.d/00-github.txt",
            "allow.example.d/10-android-gradle.txt",
            "allow.example.d/20-javascript.txt",
            "allow.example.d/30-rust.txt",
            "allow.example.d/40-apple-tools.txt",
            "allow.example.d/50-ai-and-mcp.txt",
            "allow.example.d/90-optional.txt",
        ]
    );
    let merged: BTreeSet<String> = policy.entries().into_iter().collect();
    let expected: BTreeSet<String> = ENTRIES.iter().map(|e| e.to_string()).collect();
    assert_eq!(merged, expected);
    // Each entry is in exactly one file: the per-file counts add up to 30.
    let total: usize = sources.iter().map(|s| s.entries).sum();
    assert_eq!(total, ENTRIES.len(), "{sources:?}");
    assert_eq!(
        sources.last().unwrap().entries,
        0,
        "90-optional.txt is all comments"
    );
}

#[test]
fn every_line_of_every_template_file_parses() {
    let mut bad = Vec::new();
    for entry in std::fs::read_dir(template()).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        for (number, line) in text.lines().enumerate() {
            if let Err(error) = Policy::parse(line, &[]) {
                bad.push(format!("{} line {}: {error}", path.display(), number + 1));
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn the_template_allows_the_expected_hosts() {
    let (policy, _) = Policy::load(&template(), &[]).expect("template loads");
    let dest: SocketAddr = "203.0.113.9:443".parse().unwrap();
    let route = |host: &str| {
        let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        policy.decide(request.as_bytes(), dest).route
    };
    #[rustfmt::skip]
    let rows = [
        ("github.com", Route::Splice),                  // exact
        ("gist.github.com", Route::Deny),               // exact does not cover subdomains
        ("objects.githubusercontent.com", Route::Splice), // *.githubusercontent.com
        ("githubusercontent.com", Route::Deny),         // the suffix form excludes the apex
        ("dl.google.com", Route::Splice),
        // Redirect targets of github.com downloads, seen with curl -sI on
        // 2026-12-08: releases/download -> release-assets.githubusercontent.com,
        // raw -> raw.githubusercontent.com, archive -> codeload.github.com.
        ("release-assets.githubusercontent.com", Route::Splice),
        ("raw.githubusercontent.com", Route::Splice),
        ("codeload.github.com", Route::Splice),
        ("claude.ai", Route::Splice),                   // Claude subscription login
        ("platform.claude.com", Route::Splice),
        ("api.claude.ai", Route::Deny),                 // exact does not cover subdomains
        ("pypi.org", Route::Deny),                      // commented out in 90-optional.txt
        ("example.com", Route::Deny),
    ];
    let wrong: Vec<String> = rows
        .iter()
        .filter(|(host, want)| route(host) != *want)
        .map(|(host, want)| format!("{host}: want {want:?}, got {:?}", route(host)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Subscription mode (freehand-sandbox README, "Claude subscription"): the
/// guard must not hold or set the Claude login, so `key = []` in guard.toml
/// binds no host and the template splices api.anthropic.com like any allowed
/// name. Without `key`, the default binds api.anthropic.com to
/// ANTHROPIC_API_KEY (README "Run"), and the guard handles it as a key host:
/// a plaintext request is denied with reason `plaintext_key_host`.
#[test]
fn key_list_switches_api_anthropic_com_between_key_and_splice() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("guard.toml");
    let decide = |keys: &str, host: &str| {
        std::fs::write(
            &path,
            format!(
                "allow_file = \"a\"\nlog_file = \"l\"\nca_cert = \"c\"\nca_key = \"k\"\n{keys}"
            ),
        )
        .unwrap();
        let config = Config::load(&path).unwrap();
        let bound: Vec<(String, bool)> =
            config.keys.iter().map(|k| (k.host.clone(), true)).collect();
        let (policy, _) = Policy::load(&template(), &bound).expect("template loads");
        let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let verdict = policy.decide(request.as_bytes(), "203.0.113.9:443".parse().unwrap());
        (verdict.route, verdict.reason)
    };
    assert_eq!(
        decide("", "api.anthropic.com"),
        (Route::Deny, "plaintext_key_host")
    );
    assert_eq!(
        decide("key = []\n", "api.anthropic.com"),
        (Route::Splice, "allow_list")
    );
    assert_eq!(
        decide("key = []\n", "claude.ai"),
        (Route::Splice, "allow_list")
    );
    assert_eq!(
        decide("key = []\n", "platform.claude.com"),
        (Route::Splice, "allow_list")
    );
}
