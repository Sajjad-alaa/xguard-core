//! Which addresses a log stream may connect to.
//!
//! Collectors usually sit on private networks, so private and loopback addresses are allowed.
//! What is refused is the class of addresses an attacker who can edit a stream would aim at:
//! link-local (cloud metadata at 169.254.169.254, fe80::/10), the metadata services outside it
//! (AWS `fd00:ec2::254`, Alibaba `100.100.100.200`, Azure `168.63.129.16`, Oracle
//! `192.0.0.192`), unspecified, and the same
//! addresses embedded in IPv6 forms (IPv4-mapped, IPv4-compatible, 6to4, NAT64).
//!
//! The check runs twice: on the URL when a stream is saved (also for numeric host forms such
//! as `2852039166` or `0251.0376.0251.0376`, which resolvers accept), and on every address a
//! host name resolves to when a connection is opened, so a DNS name can't point somewhere a
//! literal could not.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use url::Url;

/// Cloud metadata and platform services outside the link-local range: Alibaba Cloud
/// (100.100.100.200), Azure's WireServer (168.63.129.16) and Oracle Cloud (192.0.0.192).
const METADATA_V4: [Ipv4Addr; 3] = [
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(168, 63, 129, 16),
    Ipv4Addr::new(192, 0, 0, 192),
];

/// AWS's IPv6 instance metadata endpoint.
const METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

fn blocked_v4(ip: Ipv4Addr) -> bool {
    ip.is_link_local() || ip.is_unspecified() || METADATA_V4.contains(&ip)
}

/// The IPv4 address an IPv6 address carries, for the forms that route to it.
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    let tail = Ipv4Addr::new(
        (s[6] >> 8) as u8,
        (s[6] & 0xff) as u8,
        (s[7] >> 8) as u8,
        (s[7] & 0xff) as u8,
    );
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(v4);
    }
    // IPv4-compatible (::a.b.c.d), deprecated but still parsed.
    if s[..6] == [0; 6] && !(s[6] == 0 && s[7] <= 1) {
        return Some(tail);
    }
    // NAT64 well-known prefix 64:ff9b::/96.
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return Some(tail);
    }
    // 6to4: 2002:AABB:CCDD::/48.
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            (s[1] & 0xff) as u8,
            (s[2] >> 8) as u8,
            (s[2] & 0xff) as u8,
        ));
    }
    None
}

/// Whether a log stream must not connect to `ip`.
#[must_use]
pub fn is_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => blocked_v4(v4),
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6 == METADATA_V6
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || embedded_v4(v6).is_some_and(blocked_v4)
        }
    }
}

/// Host names that are cloud metadata services whatever they resolve to.
#[must_use]
pub fn is_metadata_name(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host.eq_ignore_ascii_case("metadata.google.internal")
        || host.eq_ignore_ascii_case("metadata.goog")
        || host.eq_ignore_ascii_case("metadata")
}

/// The address a host string stands for when it is numeric in any form a resolver accepts:
/// dotted, decimal (`2852039166`), octal (`0251.0376.0251.0376`), hex (`0xa9fea9fe`), short
/// (`169.254.43518`) or a bracketed IPv6 literal. `None` for a real host name.
#[must_use]
pub fn numeric_host(host: &str) -> Option<IpAddr> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Some(ip);
    }
    // The WHATWG URL host parser (used for http URLs) implements exactly these IPv4 forms.
    let parsed = Url::parse(&format!("http://{bare}/")).ok()?;
    match parsed.host()? {
        url::Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
        url::Host::Ipv6(ip) => Some(IpAddr::V6(ip)),
        url::Host::Domain(_) => None,
    }
}

/// Whether a host from a URL is refused before anything is resolved.
#[must_use]
pub fn is_blocked_host(host: &str) -> bool {
    is_metadata_name(host) || numeric_host(host).is_some_and(is_blocked)
}

/// Error for a destination that resolved only to refused addresses.
#[derive(Debug, thiserror::Error)]
#[error("the destination resolves only to addresses log streams may not use")]
pub struct BlockedDestination;

/// Keeps the addresses a connection may use. Fails when none is left.
pub fn allowed(
    addrs: impl IntoIterator<Item = SocketAddr>,
) -> Result<Vec<SocketAddr>, BlockedDestination> {
    let allowed: Vec<_> = addrs.into_iter().filter(|a| !is_blocked(a.ip())).collect();
    if allowed.is_empty() {
        Err(BlockedDestination)
    } else {
        Ok(allowed)
    }
}

/// DNS resolver for the HTTP client: resolves with the system resolver, then drops refused
/// addresses, so the check applies to the address actually connected to.
#[derive(Debug, Default)]
pub struct CheckedResolver;

impl reqwest::dns::Resolve for CheckedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            if is_metadata_name(&host) {
                return Err(
                    Box::new(BlockedDestination) as Box<dyn std::error::Error + Send + Sync>
                );
            }
            let resolved = tokio::net::lookup_host((host.as_str(), 0)).await?;
            let addrs = allowed(resolved)?;
            let addrs: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// The resolver, shareable between clients.
#[must_use]
pub fn resolver() -> Arc<CheckedResolver> {
    Arc::new(CheckedResolver)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_hosts_in_every_form() {
        let metadata = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
        for form in [
            "169.254.169.254",
            "2852039166",
            "0251.0376.0251.0376",
            "0xa9fea9fe",
            "0xA9.0xFE.0xA9.0xFE",
            "169.254.43518",
            "169.16689662",
        ] {
            assert_eq!(numeric_host(form), Some(metadata), "{form}");
            assert!(is_blocked_host(form), "{form}");
        }
        assert_eq!(numeric_host("[::1]"), Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(numeric_host("siem.example.com"), None);
        assert_eq!(
            numeric_host("10.1.2.3"),
            Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)))
        );
        assert!(!is_blocked_host("10.1.2.3"));
        assert!(!is_blocked_host("siem.example.com"));
        assert!(is_blocked_host("metadata.google.internal."));
        assert!(is_blocked_host("0"));
    }

    #[test]
    fn embedded_link_local_addresses_are_blocked() {
        for ip in [
            "::ffff:169.254.169.254",
            "::169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
            "fe80::1",
            "febf::1",
            "::",
            "0.0.0.0",
            // Metadata services outside link-local, and their IPv6 embeddings.
            "fd00:ec2::254",
            "100.100.100.200",
            "168.63.129.16",
            "192.0.0.192",
            "::ffff:168.63.129.16",
            "64:ff9b::6464:64c8",
        ] {
            assert!(is_blocked(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "::1",
            "10.0.0.1",
            "192.168.1.10",
            "fd00::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_blocked(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn resolved_addresses_are_filtered() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert!(allowed([addr("169.254.169.254:80")]).is_err());
        assert_eq!(
            allowed([addr("169.254.169.254:80"), addr("10.0.0.5:80")]).unwrap(),
            [addr("10.0.0.5:80")]
        );
    }
}
