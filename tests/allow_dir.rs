//! The allow list path may be one file or a directory of *.txt parts that the
//! guard merges when it starts. Oracle: the merge rules of the guard
//! requirements (byte-sorted names, *.txt only, no hidden files, not
//! recursive, duplicates allowed, errors name file and line, no empty list).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use smolvm_guard::config::Config;
use smolvm_guard::policy::{Policy, Route};
use smolvm_guard::Guard;

fn write(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(name), text).unwrap();
}

fn route(policy: &Policy, host: &str) -> Route {
    let dest: SocketAddr = "203.0.113.9:443".parse().unwrap();
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
    policy.decide(request.as_bytes(), dest).route
}

#[test]
fn parts_merge_in_byte_sorted_name_order() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("allow.d");
    std::fs::create_dir(&dir).unwrap();
    write(&dir, "20-b.txt", "b.example\n");
    write(&dir, "10-a.txt", "# part a\na.example\n*.a.example\n");
    write(&dir, "100-c.txt", "c.example\n");
    write(&dir, "Z-upper.txt", "z.example\n");
    let (policy, sources) = Policy::load(&dir, &[]).unwrap();
    let got: Vec<(&str, usize)> = sources
        .iter()
        .map(|s| (s.name.as_str(), s.entries))
        .collect();
    // Byte order: '1' < '2' < 'Z', and "100" < "20".
    assert_eq!(
        got,
        [
            ("allow.d/10-a.txt", 2),
            ("allow.d/100-c.txt", 1),
            ("allow.d/20-b.txt", 1),
            ("allow.d/Z-upper.txt", 1),
        ]
    );
    assert_eq!(
        policy.entries(),
        [
            "a.example",
            "*.a.example",
            "c.example",
            "b.example",
            "z.example"
        ]
    );
}

#[test]
fn only_visible_txt_files_directly_in_the_directory_count() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("allow.d");
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    write(&dir, "10-kept.txt", "kept.example\n");
    write(&dir, ".hidden.txt", "hidden.example\n");
    write(&dir, "notes.md", "markdown.example\n");
    write(&dir, "upper.TXT", "upper.example\n");
    write(&dir, "backup.txt~", "backup.example\n");
    write(&dir, "noext", "noext.example\n");
    write(&dir.join("sub"), "nested.txt", "nested.example\n");
    std::fs::create_dir(dir.join("dir.txt")).unwrap();
    let (policy, sources) = Policy::load(&dir, &[]).unwrap();
    assert_eq!(sources.len(), 1, "{sources:?}");
    assert_eq!(route(&policy, "kept.example"), Route::Splice);
    for skipped in [
        "hidden.example",
        "markdown.example",
        "upper.example",
        "backup.example",
        "noext.example",
        "nested.example",
    ] {
        assert_eq!(route(&policy, skipped), Route::Deny, "{skipped} was loaded");
    }
}

#[test]
fn an_entry_in_two_parts_is_fine() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("allow.d");
    std::fs::create_dir(&dir).unwrap();
    write(&dir, "10-a.txt", "github.com\n10.0.0.0/8\n");
    write(&dir, "20-b.txt", "GitHub.com\n10.0.0.0/8\nother.example\n");
    let (policy, sources) = Policy::load(&dir, &[]).unwrap();
    assert_eq!(sources[0].entries, 2);
    assert_eq!(sources[1].entries, 3);
    assert_eq!(
        policy.entries(),
        ["github.com", "10.0.0.0/8", "other.example"]
    );
}

#[test]
fn an_error_names_the_file_and_the_line() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("allow.d");
    std::fs::create_dir(&dir).unwrap();
    write(&dir, "00-good.txt", "github.com\n");
    write(
        &dir,
        "10-android.txt",
        "# android\n\ndl.google.com\nhttp://x\n",
    );
    let error = Policy::load(&dir, &[]).unwrap_err();
    assert!(
        error.starts_with("allow.d/10-android.txt line 4: "),
        "{error}"
    );
}

#[test]
fn an_empty_missing_or_entryless_directory_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let empty = tmp.path().join("empty.d");
    std::fs::create_dir(&empty).unwrap();
    let skipped_only = tmp.path().join("skipped.d");
    std::fs::create_dir(&skipped_only).unwrap();
    write(&skipped_only, ".hidden.txt", "a.example\n");
    write(&skipped_only, "notes.md", "a.example\n");
    let comments_only = tmp.path().join("comments.d");
    std::fs::create_dir(&comments_only).unwrap();
    write(&comments_only, "90-optional.txt", "# pypi.org\n");
    for dir in [
        empty,
        skipped_only,
        comments_only,
        tmp.path().join("missing.d"),
    ] {
        assert!(
            Policy::load(&dir, &[]).is_err(),
            "{} was accepted",
            dir.display()
        );
    }
}

#[test]
fn a_single_file_path_still_works() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("allow.txt");
    write(tmp.path(), "allow.txt", "github.com\n*.npmjs.org\n");
    let (policy, sources) = Policy::load(&file, &[]).unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].name, "allow.txt");
    assert_eq!(sources[0].entries, 2);
    assert_eq!(route(&policy, "registry.npmjs.org"), Route::Splice);
    // A bad line in a single file names the file too.
    write(tmp.path(), "allow.txt", "github.com\n*\n");
    let error = Policy::load(&file, &[]).unwrap_err();
    assert!(error.starts_with("allow.txt line 2: "), "{error}");
}

#[test]
fn the_guard_logs_each_part_and_the_merged_total_at_start() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path();
    let dir = path.join("allow.d");
    std::fs::create_dir(&dir).unwrap();
    write(&dir, "10-a.txt", "a.example\nshared.example\n");
    write(&dir, "20-b.txt", "shared.example\nb.example\n");
    write(path, "token", &"42".repeat(32));
    std::fs::set_permissions(path.join("token"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        token_file: Some(path.join("token")),
        allow_file: dir,
        log_file: path.join("guard.jsonl"),
        ca_cert: path.join("ca.pem"),
        ca_key: path.join("ca-key.pem"),
        upstream_roots: None,
        keys: Vec::new(),
        upstream_override: BTreeMap::new(),
    };
    Guard::from_config(&config).unwrap();
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(path.join("guard.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let got: Vec<(String, String, u64)> = lines
        .iter()
        .map(|l| {
            (
                l["event"].as_str().unwrap_or_default().to_string(),
                l["source"].as_str().unwrap_or_default().to_string(),
                l["entries"].as_u64().unwrap_or(u64::MAX),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("allow_file".to_string(), "allow.d/10-a.txt".to_string(), 2),
            ("allow_file".to_string(), "allow.d/20-b.txt".to_string(), 2),
            ("allow_merged".to_string(), "allow.d".to_string(), 3),
        ]
    );
}
