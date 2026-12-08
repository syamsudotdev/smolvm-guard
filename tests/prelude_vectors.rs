//! Oracle: smolvm v1.40.6 docs/mediated-egress.md, "Decider protocol, version 2"
//! (line 39) and the 8 KiB cap (line 41). Each vector is written by hand from
//! that layout: `SMOLMEG2` (8), token (32), machine ID (16), parent ID (16),
//! IP family (1), destination port (2, big-endian), destination IP (4 or 16),
//! payload length (2, big-endian), payload.

use smolvm_guard::prelude::{parse, parse_token_hex};

const TOKEN_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn hex(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn token() -> [u8; 32] {
    [0x11; 32]
}

/// IPv4 flow to 1.1.1.1:443 with the five payload bytes "hello", root machine.
const V4: &str = "534d4f4c4d454732
    1111111111111111111111111111111111111111111111111111111111111111
    0102030405060708090a0b0c0d0e0f10
    00000000000000000000000000000000
    04 01bb 01010101 0005 68656c6c6f";

/// IPv6 flow to [2606:4700:4700::1111]:8443, empty payload, branch of aa..aa.
const V6: &str = "534d4f4c4d454732
    1111111111111111111111111111111111111111111111111111111111111111
    ffeeddccbbaa99887766554433221100
    aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    06 20fb 26064700470000000000000000001111 0000";

#[test]
fn ipv4_vector_names_machine_destination_and_payload() {
    let flow = parse(&hex(V4), &token()).expect("valid v4 prelude");
    assert_eq!(flow.machine_id, "0102030405060708090a0b0c0d0e0f10");
    assert_eq!(flow.parent_id, "00000000000000000000000000000000");
    assert_eq!(flow.destination.to_string(), "1.1.1.1:443");
    assert_eq!(flow.initial_bytes, b"hello");
}

#[test]
fn ipv6_vector_names_parent_and_destination() {
    let flow = parse(&hex(V6), &token()).expect("valid v6 prelude");
    assert_eq!(flow.machine_id, "ffeeddccbbaa99887766554433221100");
    assert_eq!(flow.parent_id, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(flow.destination.to_string(), "[2606:4700:4700::1111]:8443");
    assert!(flow.initial_bytes.is_empty());
}

#[test]
fn preludes_that_break_the_doc_layout_are_rejected() {
    let good = hex(V4);
    let mut wrong_token = good.clone();
    wrong_token[8 + 31] ^= 0x01;
    let mut wrong_magic = good.clone();
    wrong_magic[7] = b'1';
    let mut wrong_family = good.clone();
    wrong_family[72] = 5;
    let truncated = good[..good.len() - 1].to_vec();
    for (name, bytes) in [
        ("wrong token", wrong_token),
        ("wrong magic", wrong_magic),
        ("wrong family", wrong_family),
        ("truncated payload", truncated),
        ("empty", Vec::new()),
    ] {
        assert!(parse(&bytes, &token()).is_err(), "{name} was accepted");
    }
}

#[test]
fn payload_cap_is_8_kib() {
    let head = "534d4f4c4d454732
        1111111111111111111111111111111111111111111111111111111111111111
        0102030405060708090a0b0c0d0e0f10
        00000000000000000000000000000000
        04 01bb 01010101";
    let mut at_cap = hex(head);
    at_cap.extend_from_slice(&[0x20, 0x00]);
    at_cap.extend(std::iter::repeat_n(b'a', 8192));
    assert_eq!(parse(&at_cap, &token()).unwrap().initial_bytes.len(), 8192);

    let mut over_cap = hex(head);
    over_cap.extend_from_slice(&[0x20, 0x01]);
    over_cap.extend(std::iter::repeat_n(b'a', 8193));
    assert!(parse(&over_cap, &token()).is_err());
}

#[test]
fn token_is_64_hex_digits() {
    assert_eq!(parse_token_hex(TOKEN_HEX).unwrap(), token());
    assert_eq!(
        parse_token_hex(&format!("{}\n", TOKEN_HEX.to_uppercase())).unwrap(),
        token()
    );
    assert!(parse_token_hex(&TOKEN_HEX[..62]).is_err());
    assert!(parse_token_hex(&format!("{TOKEN_HEX}00")).is_err());
    assert!(parse_token_hex(&format!("zz{}", &TOKEN_HEX[2..])).is_err());
    assert!(parse_token_hex(&"0".repeat(64)).is_err(), "all-zero token");
}
