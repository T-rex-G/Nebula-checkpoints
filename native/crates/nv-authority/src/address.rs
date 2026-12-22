//! Which addresses a site's name may be read at (mission section 5, C2):
//! public ones only, and deny by default.
//!
//! A name's owner chooses what it resolves to, so an address is untrusted
//! input: `127.0.0.1`, a private network's or a cloud's metadata service are
//! all one DNS record away. [`choose`] takes every address a name answered
//! with and gives the one to connect to, or none when any of them is not
//! public: a name that points both inside and out is not read at all, so a
//! second look at it can never matter.
//!
//! The ranges are IANA's special-purpose registries for IPv4 and IPv6 (read
//! 2026-12-22), with multicast and one cloud host service that has an address
//! that looks public. IPv6 is turned around: only `2000::/3`, the space given
//! out so far, is public, less the parts of it that are not. So an address
//! that carries another inside it (mapped, compatible, NAT64, 6to4, Teredo) is
//! refused as it stands and never unwrapped.
//!
//! `deploy/vps/site-probe-egress.nft` holds the same ranges in the kernel, and
//! `test/vps-deployment.test.js` holds the two lists to each other.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The most addresses one name may answer with, both families together.
pub const MAX_ADDRESSES: usize = 16;

const fn v4(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

const fn v6(a: u16, b: u16, c: u16) -> Ipv6Addr {
    Ipv6Addr::new(a, b, c, 0, 0, 0, 0, 0)
}

/// The last address of the IPv6 block that starts as `a:b:c`.
const fn end(a: u16, b: u16, c: u16) -> Ipv6Addr {
    Ipv6Addr::new(a, b, c, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff)
}

/// IPv4 that is no public site's, the first and last address of each range:
/// this network; private use; shared address space; loopback; Azure's host
/// service; link local, where clouds serve their metadata; private use; IETF
/// protocol assignments; documentation; the deprecated 6to4 relays; private
/// use; benchmarking; documentation, twice; and multicast, reserved and
/// broadcast together.
pub const REFUSED_V4: [(Ipv4Addr, Ipv4Addr); 15] = [
    (v4(0, 0, 0, 0), v4(0, 255, 255, 255)),
    (v4(10, 0, 0, 0), v4(10, 255, 255, 255)),
    (v4(100, 64, 0, 0), v4(100, 127, 255, 255)),
    (v4(127, 0, 0, 0), v4(127, 255, 255, 255)),
    (v4(168, 63, 129, 16), v4(168, 63, 129, 16)),
    (v4(169, 254, 0, 0), v4(169, 254, 255, 255)),
    (v4(172, 16, 0, 0), v4(172, 31, 255, 255)),
    (v4(192, 0, 0, 0), v4(192, 0, 0, 255)),
    (v4(192, 0, 2, 0), v4(192, 0, 2, 255)),
    (v4(192, 88, 99, 0), v4(192, 88, 99, 255)),
    (v4(192, 168, 0, 0), v4(192, 168, 255, 255)),
    (v4(198, 18, 0, 0), v4(198, 19, 255, 255)),
    (v4(198, 51, 100, 0), v4(198, 51, 100, 255)),
    (v4(203, 0, 113, 0), v4(203, 0, 113, 255)),
    (v4(224, 0, 0, 0), v4(255, 255, 255, 255)),
];

/// The only IPv6 that may be public: global unicast as given out so far.
pub const GLOBAL_V6: (Ipv6Addr, Ipv6Addr) = (v6(0x2000, 0, 0), end(0x3fff, 0xffff, 0xffff));

/// The parts of [`GLOBAL_V6`] that are no public site's: IETF protocol
/// assignments (Teredo, ORCHID, benchmarking), documentation, 6to4, and
/// documentation again.
pub const REFUSED_V6: [(Ipv6Addr, Ipv6Addr); 4] = [
    (v6(0x2001, 0, 0), end(0x2001, 0x01ff, 0xffff)),
    (v6(0x2001, 0x0db8, 0), end(0x2001, 0x0db8, 0xffff)),
    (v6(0x2002, 0, 0), end(0x2002, 0xffff, 0xffff)),
    (v6(0x3fff, 0, 0), end(0x3fff, 0x0fff, 0xffff)),
];

/// Whether `address` may be a public site's.
#[must_use]
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(at) => !REFUSED_V4
            .iter()
            .any(|(first, last)| (first..=last).contains(&&at)),
        IpAddr::V6(at) => {
            let (first, last) = GLOBAL_V6;
            (first..=last).contains(&at)
                && !REFUSED_V6
                    .iter()
                    .any(|(first, last)| (first..=last).contains(&&at))
        }
    }
}

/// The one address to connect to, of all a name answered with: the first IPv4,
/// else the first IPv6. `None` when there is none, when there are more than
/// [`MAX_ADDRESSES`], or when any one of them is not public.
#[must_use]
pub fn choose(answers: &[IpAddr]) -> Option<IpAddr> {
    if answers.len() > MAX_ADDRESSES || !answers.iter().all(|address| is_public(*address)) {
        return None;
    }
    answers
        .iter()
        .find(|address| address.is_ipv4())
        .or_else(|| answers.first())
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn at(text: &str) -> IpAddr {
        text.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    /// The address after, or before, `address`.
    fn beside(address: IpAddr, after: bool) -> Option<IpAddr> {
        Some(match address {
            IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from(if after {
                u32::from(ip).checked_add(1)?
            } else {
                u32::from(ip).checked_sub(1)?
            })),
            IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(if after {
                u128::from(ip).checked_add(1)?
            } else {
                u128::from(ip).checked_sub(1)?
            })),
        })
    }

    /// Each range is refused from its first address to its last, and the one
    /// beside it is public unless there is none.
    #[test]
    fn each_range_is_refused_to_its_edges() {
        for (first, last, public_before, public_after) in [
            ("0.0.0.0", "0.255.255.255", false, true),
            ("10.0.0.0", "10.255.255.255", true, true),
            ("100.64.0.0", "100.127.255.255", true, true),
            ("127.0.0.0", "127.255.255.255", true, true),
            ("168.63.129.16", "168.63.129.16", true, true),
            ("169.254.0.0", "169.254.255.255", true, true),
            ("172.16.0.0", "172.31.255.255", true, true),
            ("192.0.0.0", "192.0.0.255", true, true),
            ("192.0.2.0", "192.0.2.255", true, true),
            ("192.88.99.0", "192.88.99.255", true, true),
            ("192.168.0.0", "192.168.255.255", true, true),
            ("198.18.0.0", "198.19.255.255", true, true),
            ("198.51.100.0", "198.51.100.255", true, true),
            ("203.0.113.0", "203.0.113.255", true, true),
            ("224.0.0.0", "255.255.255.255", true, false),
            ("::", "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false, true),
            (
                "2001::",
                "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
                true,
                true,
            ),
            (
                "2001:db8::",
                "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
                true,
                true,
            ),
            (
                "2002::",
                "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                true,
                true,
            ),
            (
                "3fff::",
                "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
                true,
                true,
            ),
            (
                "4000::",
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                true,
                false,
            ),
        ] {
            let (first, last) = (at(first), at(last));
            assert!(!is_public(first), "{first}");
            assert!(!is_public(last), "{last}");
            assert_eq!(
                beside(first, false).is_some_and(is_public),
                public_before,
                "before {first}"
            );
            assert_eq!(
                beside(last, true).is_some_and(is_public),
                public_after,
                "after {last}"
            );
        }
    }

    #[test]
    fn an_address_that_carries_another_is_never_unwrapped() {
        for refused in [
            "::ffff:127.0.0.1",
            "::ffff:8.8.8.8",
            "::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::808:808",
            "64:ff9b:1::1",
            "2002:7f00:1::",
            "2001:0:808:808::",
            "fe80::1",
            "fec0::1",
            "fc00::1",
            "fd00:ec2::254",
            "ff02::1",
            "100::1",
            "5f00::1",
            "::1",
            "169.254.169.254",
            "168.63.129.16",
            "100.100.100.200",
            "192.0.0.192",
        ] {
            assert!(!is_public(at(refused)), "{refused}");
        }
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "2a00:1450:4001::1",
        ] {
            assert!(is_public(at(public)), "{public}");
        }
    }

    #[test]
    fn one_address_that_is_not_public_refuses_the_name() {
        let (public, other, six) = (at("1.1.1.1"), at("8.8.8.8"), at("2606:4700::1"));
        assert_eq!(choose(&[]), None);
        assert_eq!(choose(&[six, public, other]), Some(public));
        assert_eq!(choose(&[six]), Some(six));
        for inside in ["10.0.0.1", "::1", "169.254.169.254", "::ffff:1.1.1.1"] {
            assert_eq!(choose(&[public, at(inside)]), None, "{inside}");
            assert_eq!(choose(&[at(inside), public]), None, "{inside}");
        }
        assert_eq!(choose(&vec![public; MAX_ADDRESSES]), Some(public));
        assert_eq!(choose(&vec![public; MAX_ADDRESSES.saturating_add(1)]), None);
    }

    proptest! {
        /// Whatever a name answers, what is chosen is one of the answers and
        /// public, and nothing is chosen where one answer is not.
        #[test]
        fn what_is_chosen_is_public(raw in proptest::collection::vec(any::<(bool, u32, u128)>(), 0..20)) {
            let answers: Vec<IpAddr> = raw
                .into_iter()
                .map(|(four, short, long)| if four {
                    IpAddr::V4(Ipv4Addr::from(short))
                } else {
                    IpAddr::V6(Ipv6Addr::from(long))
                })
                .collect();
            match choose(&answers) {
                Some(address) => prop_assert!(
                    answers.contains(&address) && answers.iter().all(|one| is_public(*one))
                ),
                None => prop_assert!(
                    answers.is_empty()
                        || answers.len() > MAX_ADDRESSES
                        || answers.iter().any(|one| !is_public(*one))
                ),
            }
        }
    }
}
