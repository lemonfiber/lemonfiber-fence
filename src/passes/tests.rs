use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use super::{held, passes, reachable, LetThrough, Pass, REACHED_V4, REACHED_V6};

/// A hosts file as the engine writes one, with the recorder's stand-ins at the host's
/// gateway.
const HOSTS: &str = "# written by the engine

127.0.0.1\tlocalhost
::1\tlocalhost ip6-localhost ip6-loopback
fe00::\tip6-localnet
ff02::1\tip6-allnodes
0.250.250.254\tdownload-client
172.17.0.1\tcurator # the host's bridge
fd00::7\tsite
192.168.1.20\tsolver
192.168.1.21\tsolver
0.250.250.254\t*.hash.plex.direct
";

fn reading(file: &'static str) -> impl Fn() -> Result<String, String> {
    move || Ok(file.to_owned())
}

fn address(said: &str) -> IpAddr {
    said.parse().unwrap_or(IpAddr::from([255, 255, 255, 255]))
}

fn pass(said: &str, asked: u16, answered: u16) -> Pass {
    Pass {
        address: address(said),
        asked,
        answered,
    }
}

fn through(said: &str) -> Result<LetThrough, String> {
    passes(Some(said), &reading(HOSTS))
}

/// Nothing said is no let-through, and the hosts file is not read for it.
#[test]
fn nothing_said_holds_no_let_through_and_reads_no_file() {
    let unread = || Err("read".to_owned());
    assert_eq!(passes(None, &unread), Ok(LetThrough::default()));
    assert_eq!(passes(Some(" , \n"), &unread), Ok(LetThrough::default()));
}

/// Each name is looked up in the hosts file, without regard to case, past comments, and
/// each address it is given passes on its port alone, or carried to a third.
#[test]
fn each_name_passes_on_its_port_at_each_address_the_hosts_file_gives_it() {
    let held = through("Download-Client:41234, curator:8080 site:443:41235\nsolver:8191");
    assert_eq!(
        held.as_ref().map(|held| held.passes.clone()),
        Ok(vec![
            pass("0.250.250.254", 41234, 41234),
            pass("172.17.0.1", 8080, 8080),
            pass("192.168.1.20", 8191, 8191),
            pass("192.168.1.21", 8191, 8191),
            pass("fd00::7", 443, 41235),
        ])
    );
    assert_eq!(
        held.map(|held| held.names),
        Ok(BTreeSet::from(
            ["download-client", "curator", "site", "solver"].map(str::to_owned)
        ))
    );
    assert!(pass("fd00::7", 443, 41235).carried());
    assert!(!pass("fd00::7", 443, 443).carried());
}

/// An entry is a name and a port from 1 to 65535, with a third field only to carry it to
/// another such port; no wildcard, range, port 0, sign, leading zero or empty field.
#[test]
fn an_entry_that_is_not_a_name_and_a_port_refuses_the_whole_let_through() {
    for entry in [
        "curator",
        "curator:",
        ":8080",
        "curator:0",
        "curator:65536",
        "curator:080",
        "curator:+80",
        "curator:80-90",
        "curator:*",
        "*:8080",
        "curator:8080:",
        "curator:8080:0",
        "curator:8080:1:2",
        "cur ator:80",
        "cur_ator:80",
        "curator..lan:80",
        "10.0.0.0/8:80",
        "[fd00::7]:80",
    ] {
        assert!(through(entry).is_err(), "{entry} was held");
    }
    assert_eq!(
        through("site:443, curator:0"),
        Err(
            "\"curator:0\" is not a name and a port from 1 to 65535, with a port to carry to \
             after a third `:`"
                .to_owned()
        )
    );
    let long = format!("{}:80", "a".repeat(64));
    assert!(through(&long).is_err());
    let longest = format!("{}:80", ["a"; 127].join("."));
    assert!(through(&longest).is_err());
}

/// A name the hosts file does not give, or gives on a line that is not an address, refuses
/// to start rather than pass anything; so does a file that cannot be read.
#[test]
fn a_name_the_hosts_file_does_not_give_refuses_the_let_through() {
    assert_eq!(
        through("nowhere:80"),
        Err("/etc/hosts gives nowhere no address".to_owned())
    );
    assert_eq!(
        passes(Some("odd:80"), &reading("not-an-address odd\n")),
        Err("/etc/hosts gives odd \"not-an-address\", which is not an address".to_owned())
    );
    assert_eq!(
        passes(Some("odd:80"), &|| Err("no file".to_owned())),
        Err("no file".to_owned())
    );
}

/// No value the hosts file holds opens the namespace beyond a network's own addresses:
/// public, loopback, unspecified, link-local and metadata, multicast, broadcast, reserved
/// and every IPv6 address carrying an IPv4 one are refused.
#[test]
fn a_name_given_an_address_a_let_through_cannot_reach_is_refused() {
    for refused in [
        "1.1.1.1",
        "203.0.113.9",
        "127.0.0.1",
        "127.0.0.11",
        "0.0.0.0",
        "169.254.169.254",
        "224.0.0.1",
        "255.255.255.255",
        "240.0.0.1",
        "192.0.0.8",
        "::",
        "::1",
        "::ffff:10.0.0.1",
        "::10.0.0.1",
        "64:ff9b::a00:1",
        "64:ff9b:1::1",
        "2002:a00:1::",
        "2001::1",
        "2606:4700::1111",
        "fe80::1",
        "ff02::1",
        "fec0::1",
    ] {
        let file: &'static str = Box::leak(format!("{refused} far\n").into_boxed_str());
        assert_eq!(
            passes(Some("far:443"), &reading(file)),
            Err(format!(
                "/etc/hosts gives far the address {}, which a let-through cannot reach: only \
                 a private, shared or unique-local address can be named",
                address(refused)
            )),
            "{refused}"
        );
    }
    for reached in [
        "0.250.250.254",
        "10.0.0.1",
        "100.64.0.1",
        "172.17.0.1",
        "192.168.65.254",
        "fd00::1",
        "fc00::1",
    ] {
        assert!(reachable(address(reached)), "{reached}");
    }
}

/// Every range a let-through may reach is one the core's check on a name classes as
/// internal, so none of them is out on the internet.
#[test]
fn every_range_a_let_through_reaches_is_internal() {
    for (network, prefix) in REACHED_V4 {
        assert!(
            lemonfiber_outward::internal(IpAddr::V4(network)),
            "{network}/{prefix}"
        );
        let last = u32::from(network) | (u32::MAX >> prefix);
        assert!(lemonfiber_outward::internal(IpAddr::from(
            last.to_be_bytes()
        )));
    }
    for (network, prefix) in REACHED_V6 {
        assert!(
            lemonfiber_outward::internal(IpAddr::V6(network)),
            "{network}/{prefix}"
        );
        let last = u128::from(network) | (u128::MAX >> prefix);
        assert!(lemonfiber_outward::internal(IpAddr::from(
            last.to_be_bytes()
        )));
    }
}

/// The same name and port carried to two ports cannot be held exactly, so it refuses.
#[test]
fn one_name_and_port_carried_two_ways_is_refused() {
    assert_eq!(
        through("site:443:41235, site:443"),
        Err("site on port 443 is named twice, carried to different ports".to_owned())
    );
    assert!(through("site:443:41235, SITE:443:41235").is_ok());
}

/// A let-through is held only by a fence reporting its refusals; one reporting with none
/// holds an empty let-through, and one doing neither holds none.
#[test]
fn a_let_through_is_held_only_while_refusals_are_reported() {
    let some = through("curator:8080").unwrap_or_default();
    assert_eq!(held(true, some.clone()), Ok(Some(some.clone())));
    assert_eq!(
        held(true, LetThrough::default()),
        Ok(Some(LetThrough::default()))
    );
    assert_eq!(held(false, LetThrough::default()), Ok(None));
    assert_eq!(
        held(false, some),
        Err(
            "LEMONFIBER_FENCE_PASSES is held only by a fence reporting its refusals, which \
             LEMONFIBER_FENCE_REPORTED asks for"
                .to_owned()
        )
    );
}

/// A name `*.<suffix>` is looked up in the hosts file as it is written, passes as any
/// other, and is held as the suffix the fence answers names beneath, not as a name.
#[test]
fn a_name_standing_beneath_a_suffix_passes_and_is_held_as_its_suffix() {
    let held = through("*.HASH.plex.direct:32400:41240, curator:8080");
    assert_eq!(
        held.as_ref().map(|held| held.passes.clone()),
        Ok(vec![
            pass("0.250.250.254", 32400, 41240),
            pass("172.17.0.1", 8080, 8080),
        ])
    );
    assert_eq!(
        held.as_ref().map(|held| held.names.clone()),
        Ok(BTreeSet::from(["curator".to_owned()]))
    );
    assert_eq!(
        held.map(|held| held.beneath),
        Ok(BTreeMap::from([(
            "hash.plex.direct".to_owned(),
            BTreeSet::from([address("0.250.250.254")])
        )]))
    );
}

/// `*` stands only as a whole first label before a suffix of at least two labels.
#[test]
fn a_wildcard_anywhere_else_or_over_one_label_is_refused() {
    for entry in [
        "*.direct:443",
        "*:443",
        "a.*.plex.direct:443",
        "**.plex.direct:443",
        "*.*.plex.direct:443",
        "*plex.direct:443",
        "*.:443",
    ] {
        assert!(
            through(entry).is_err_and(|why| why.contains("is not a name")),
            "{entry}"
        );
    }
}
