//! The allow list template directory: each file parses with the guard's own
//! loader, and the files together hold the entries of the single-file
//! template they replace. Oracle: the entries of
//! smolvm-guard/allow.example.txt at commit f14686a, written here as literals.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;

use smolvm_guard::policy::{Policy, Route};

/// The 28 entries of f14686a:smolvm-guard/allow.example.txt, in file order.
const OLD_ENTRIES: [&str; 28] = [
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
];

fn template() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/allow.example.d"))
}

#[test]
fn the_template_files_hold_exactly_the_old_entries_once() {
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
    let old: BTreeSet<String> = OLD_ENTRIES.iter().map(|e| e.to_string()).collect();
    assert_eq!(merged, old);
    // Each entry is in exactly one file: the per-file counts add up to 28.
    let total: usize = sources.iter().map(|s| s.entries).sum();
    assert_eq!(total, OLD_ENTRIES.len(), "{sources:?}");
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
