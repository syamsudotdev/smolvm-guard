//! The splice path for allowed names: the guard resolves the name itself,
//! dials only a globally reachable answer, and relays the guest's raw bytes
//! without terminating TLS. The address the guest dialed is never used, so a
//! guest cannot send an allowed name to an address of its choice.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::Guard;

/// smolvm waits 15 s for the decision (`INTERCEPT_VERDICT_TIMEOUT` in
/// smolvm-network 1.40.6 `tcp_relay.rs:196`); resolve and connect within 10 s.
const SPLICE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Resolve `host` on the host and connect to the first globally reachable
/// answer. An `upstream_override` entry is host configuration and is trusted.
pub(crate) async fn connect(
    guard: &Guard,
    host: &str,
    port: u16,
) -> Result<(TcpStream, SocketAddr), &'static str> {
    let attempt = async {
        if let Some(address) = guard.upstream_override.get(host) {
            let stream = TcpStream::connect(address.as_str())
                .await
                .map_err(|_| "connect_failed")?;
            let peer = stream.peer_addr().map_err(|_| "connect_failed")?;
            return Ok((stream, peer));
        }
        let answers: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| "resolve_failed")?
            .filter(|address| is_public(address.ip()))
            .collect();
        if answers.is_empty() {
            return Err("no_public_address");
        }
        for address in answers {
            if let Ok(stream) = TcpStream::connect(address).await {
                return Ok((stream, address));
            }
        }
        Err("connect_failed")
    };
    tokio::time::timeout(SPLICE_CONNECT_TIMEOUT, attempt)
        .await
        .map_err(|_| "connect_timeout")?
}

/// Send the prelude's initial bytes, which smolvm does not replay, then relay
/// both directions until either side closes.
pub(crate) async fn relay(mut guest: TcpStream, mut upstream: TcpStream, initial: &[u8]) {
    let _ = upstream.set_nodelay(true);
    if upstream.write_all(initial).await.is_ok() {
        let _ = tokio::io::copy_bidirectional(&mut guest, &mut upstream).await;
    }
}

/// Whether `ip` is globally reachable: not in an IANA special-purpose block
/// that is local, private, shared, reserved or for documentation.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn in_v4(ip: Ipv4Addr, net: [u8; 4], prefix: u32) -> bool {
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    u32::from(ip) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    const BLOCKED: [([u8; 4], u32); 14] = [
        ([0, 0, 0, 0], 8),
        ([10, 0, 0, 0], 8),
        ([100, 64, 0, 0], 10),
        ([127, 0, 0, 0], 8),
        ([169, 254, 0, 0], 16),
        ([172, 16, 0, 0], 12),
        ([192, 0, 0, 0], 24),
        ([192, 0, 2, 0], 24),
        ([192, 88, 99, 0], 24),
        ([192, 168, 0, 0], 16),
        ([198, 18, 0, 0], 15),
        ([198, 51, 100, 0], 24),
        ([203, 0, 113, 0], 24),
        ([224, 0, 0, 0], 3),
    ];
    !BLOCKED.iter().any(|(net, prefix)| in_v4(ip, *net, *prefix))
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let segments = ip.segments();
    // 64:ff9b::/96 NAT64 carries an IPv4 address in its last 32 bits.
    if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        let [.., hi, lo] = segments;
        return is_public_v4(Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo)));
    }
    let first = segments[0];
    let blocked = ip.is_unspecified()
        || ip.is_loopback()
        || segments[..4] == [0x100, 0, 0, 0] // 100::/64 discard-only
        || (first == 0x2001 && segments[1] == 0x0db8) // 2001:db8::/32 documentation
        || first & 0xfe00 == 0xfc00 // fc00::/7 unique local
        || first & 0xffc0 == 0xfe80 // fe80::/10 link-local
        || first & 0xff00 == 0xff00; // ff00::/8 multicast
    !blocked
}
