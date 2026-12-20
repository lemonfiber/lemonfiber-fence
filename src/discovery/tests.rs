use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use super::{discovery, held, Discovery, DISCOVERY};

fn plex() -> Discovery {
    Discovery {
        udp: BTreeSet::from([
            (Ipv4Addr::new(239, 255, 255, 250), 1900),
            (Ipv4Addr::BROADCAST, 65001),
        ]),
        igmp: BTreeSet::from([Ipv4Addr::new(224, 0, 0, 22)]),
    }
}

/// Nothing said drops nothing.
#[test]
fn nothing_said_drops_nothing() {
    assert_eq!(discovery(None), Ok(Discovery::default()));
    assert_eq!(discovery(Some(" ,\n")), Ok(Discovery::default()));
    assert!(Discovery::default().is_empty());
    assert!(!plex().is_empty());
}

/// Each entry is read past commas and whitespace, and one named twice is held once.
#[test]
fn each_udp_address_and_port_and_each_igmp_address_is_read() {
    assert_eq!(
        discovery(Some(
            "udp:239.255.255.250:1900, udp:255.255.255.255:65001\nigmp:224.0.0.22 \
             udp:239.255.255.250:1900"
        )),
        Ok(plex())
    );
    let local = discovery(Some("udp:224.0.0.251:5353,igmp:239.255.255.250"));
    assert_eq!(
        local.map(|held| (held.udp.len(), held.igmp.len())),
        Ok((1, 1))
    );
}

/// An entry that does not read as a kind, an IPv4 address and a port where UDP takes one
/// is refused, naming the entry.
#[test]
fn an_entry_that_does_not_read_so_is_refused_by_name() {
    for entry in [
        "tcp:239.255.255.250:1900",
        "udp:239.255.255.250",
        "udp:239.255.255.250:0",
        "udp:239.255.255.250:01900",
        "udp:239.255.255.250:65536",
        "udp:ff02::c:1900",
        "udp:239.255.255.250:1900:1",
        "igmp:224.0.0.22:0",
        "igmp:all-routers",
        "UDP:239.255.255.250:1900",
    ] {
        assert!(
            discovery(Some(entry)).is_err_and(|why| why.contains(entry) && why.contains("igmp")),
            "{entry}"
        );
    }
}

/// An address reaching further than the link is refused, naming it: any routable or
/// unicast address, a multicast group a router forwards, and the broadcast address for
/// IGMP.
#[test]
fn an_address_reaching_beyond_the_link_is_refused() {
    for entry in [
        "udp:1.1.1.1:53",
        "udp:192.168.1.255:1900",
        "udp:224.0.1.1:123",
        "udp:239.255.255.251:1900",
        "udp:239.0.0.250:32414",
        "igmp:255.255.255.255",
        "igmp:239.1.1.1",
    ] {
        assert!(
            discovery(Some(entry)).is_err_and(|why| why.contains(entry)
                && why.contains("224.0.0.0/24")
                && why.contains("239.255.255.250")),
            "{entry}"
        );
    }
}

/// Discovery is dropped only by a fence reporting its refusals; handed to any other, the
/// fence refuses to start.
#[test]
fn discovery_is_held_only_where_refusals_are_reported() {
    assert_eq!(held(true, plex()), Ok(plex()));
    assert_eq!(held(true, Discovery::default()), Ok(Discovery::default()));
    assert_eq!(held(false, Discovery::default()), Ok(Discovery::default()));
    assert!(held(false, plex()).is_err_and(|why| why.contains(DISCOVERY)));
}
