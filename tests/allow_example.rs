//! The allow list template parses line by line with the guard's own parser,
//! and holds the entries the user's projects need. Oracle: the template's
//! purpose (allow-list requirements), not the parser's output.

use std::net::SocketAddr;

use smolvm_guard::policy::{Policy, Route};

fn template() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/allow.example.txt");
    std::fs::read_to_string(path).unwrap_or_else(|error| panic!("read {path}: {error}"))
}

#[test]
fn every_line_of_the_template_parses() {
    let text = template();
    let bad: Vec<String> = text
        .lines()
        .enumerate()
        .filter_map(|(number, line)| {
            Policy::parse(line, &[])
                .err()
                .map(|error| format!("line {}: {line:?}: {error}", number + 1))
        })
        .collect();
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn the_template_allows_the_expected_hosts() {
    let policy = Policy::parse(&template(), &[]).expect("template parses");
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
        ("example.com", Route::Deny),
    ];
    let wrong: Vec<String> = rows
        .iter()
        .filter(|(host, want)| route(host) != *want)
        .map(|(host, want)| format!("{host}: want {want:?}, got {:?}", route(host)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
