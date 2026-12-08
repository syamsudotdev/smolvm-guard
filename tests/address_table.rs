//! Oracle: IANA IPv4 and IPv6 Special-Purpose Address Registries (RFC 6890
//! and its updates), plus RFC 1112 §4 (240.0.0.0/4) and RFC 4291 §2.5.5.2
//! (IPv4-mapped IPv6). The guard splices an allowed name only to an address
//! that is globally reachable, so a name that resolves to the host's own
//! loopback or private network cannot carry guest bytes there.

use smolvm_guard::splice::is_public;

#[test]
fn only_globally_reachable_addresses_are_spliced_to() {
    #[rustfmt::skip]
    let rows: &[(&str, bool)] = &[
        ("140.82.121.4", true),
        ("1.1.1.1", true),
        ("2606:4700:4700::1111", true),
        ("0.0.0.0", false),            // 0.0.0.0/8 this network
        ("10.1.2.3", false),           // 10.0.0.0/8 private
        ("100.64.0.1", false),         // 100.64.0.0/10 shared (CGNAT)
        ("100.128.0.1", true),         // just past 100.64.0.0/10
        ("127.0.0.1", false),          // loopback
        ("169.254.169.254", false),    // link-local, cloud metadata
        ("172.16.0.1", false),         // 172.16.0.0/12 private
        ("172.32.0.1", true),          // just past 172.16.0.0/12
        ("192.0.0.8", false),          // 192.0.0.0/24 protocol assignments
        ("192.0.2.1", false),          // TEST-NET-1
        ("192.168.1.1", false),        // private
        ("198.18.0.1", false),         // 198.18.0.0/15 benchmarking
        ("198.51.100.1", false),       // TEST-NET-2
        ("203.0.113.1", false),        // TEST-NET-3
        ("224.0.0.1", false),          // multicast
        ("240.0.0.1", false),          // reserved
        ("255.255.255.255", false),    // limited broadcast
        ("::", false),                 // unspecified
        ("::1", false),                // loopback
        ("::ffff:127.0.0.1", false),   // IPv4-mapped loopback
        ("::ffff:140.82.121.4", true), // IPv4-mapped public
        ("64:ff9b::7f00:1", false),    // NAT64 of 127.0.0.1
        ("100::1", false),             // discard-only
        ("2001:db8::1", false),        // documentation
        ("fc00::1", false),            // unique local
        ("fe80::1", false),            // link-local
        ("ff02::1", false),            // multicast
    ];
    let wrong: Vec<String> = rows
        .iter()
        .filter(|(ip, public)| is_public(ip.parse().unwrap()) != *public)
        .map(|(ip, public)| format!("{ip}: want public={public}"))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
