use std::net::{Ipv4Addr, SocketAddrV4};

use super::{answered, opening, unreached, Opening};

fn hosts(lines: &str) -> impl Fn() -> Result<String, String> + '_ {
    move || Ok(format!("127.0.0.1\tlocalhost\n{lines}"))
}

fn asked(said: &str, lines: &str) -> Result<Opening, String> {
    opening(Some(said), &hosts(lines))
}

fn shut(why: &str) -> Opening {
    Opening::Closed(why.to_owned())
}

/// Nothing said opens nothing, reads no file and says nothing.
#[test]
fn nothing_said_opens_nothing_and_reads_no_file() {
    let unread = || Err("read".to_owned());
    assert_eq!(opening(None, &unread), Ok(Opening::Unasked));
    assert_eq!(Opening::Unasked.held(), None);
    assert_eq!(Opening::Unasked.said(), None);
    assert_eq!(
        opening(Some("172.17.0.1:41234"), &unread),
        Ok(shut("read")),
        "a hosts file that cannot be read opens nothing"
    );
}

/// The address and port handed are open where the hosts file gives the host that address.
#[test]
fn the_address_the_hosts_file_gives_the_host_is_opened_on_the_port_handed() {
    for address in [[172, 17, 0, 1], [0, 250, 250, 254], [192, 168, 65, 254]] {
        let address = Ipv4Addr::from(address);
        let at = SocketAddrV4::new(address, 41234);
        let lines = format!("{address}\thost.docker.internal\nfd00::1\thost.docker.internal\n");
        assert_eq!(asked(&at.to_string(), &lines), Ok(Opening::Open(at)));
        assert_eq!(Opening::Open(at).held(), Some(at));
        assert_eq!(
            Opening::Open(at).said(),
            Some(format!("the core is let through at {address}:41234"))
        );
    }
}

/// A hosts file giving the host another address than the one handed opens neither.
#[test]
fn an_address_the_hosts_file_does_not_give_the_host_is_not_opened() {
    assert_eq!(
        asked("192.168.1.1:80", "172.17.0.1\thost.docker.internal\n"),
        Ok(shut(
            "/etc/hosts gives host.docker.internal the address 172.17.0.1, and the fence was \
             handed 192.168.1.1"
        ))
    );
}

/// The host given no IPv4 address, or two, leaves the fence closed, and it says so.
#[test]
fn a_host_given_no_one_address_leaves_the_fence_closed() {
    let at = "172.17.0.1:41234";
    assert_eq!(
        asked(at, ""),
        Ok(shut("/etc/hosts gives host.docker.internal no address"))
    );
    assert_eq!(
        asked(at, "fd00::1\thost.docker.internal\n"),
        Ok(shut(
            "/etc/hosts gives host.docker.internal no IPv4 address"
        ))
    );
    assert_eq!(
        asked(
            at,
            "172.17.0.1\thost.docker.internal\n172.18.0.1\thost.docker.internal\n"
        ),
        Ok(shut(
            "/etc/hosts gives host.docker.internal more than one IPv4 address"
        ))
    );
    assert_eq!(Opening::Closed("gone".to_owned()).held(), None);
    assert_eq!(
        Opening::Closed("gone".to_owned()).said(),
        Some("the core is not let through: gone".to_owned())
    );
}

/// A public, loopback, link-local, metadata, multicast or broadcast address is not opened,
/// even where the hosts file gives it.
#[test]
fn an_address_no_network_gives_itself_is_not_opened() {
    for address in [
        "1.1.1.1",
        "203.0.113.9",
        "127.0.0.1",
        "127.0.0.11",
        "169.254.169.254",
        "224.0.0.1",
        "255.255.255.255",
        "0.0.0.0",
    ] {
        let said = format!("{address}:80");
        let lines = format!("{address}\thost.docker.internal\n");
        assert_eq!(
            asked(&said, &lines),
            Ok(shut(&format!(
                "/etc/hosts gives host.docker.internal the address {address}, which is not one \
                 a network gives itself"
            )))
        );
    }
}

/// The ranges ARCH-R990 lists are the only ones opened to: the first and last address of
/// each is, and the address either side of it is not.
#[test]
fn exactly_the_listed_ranges_are_opened_to() {
    for (first, last) in [
        ([0, 0, 0, 1], [0, 255, 255, 255]),
        ([10, 0, 0, 0], [10, 255, 255, 255]),
        ([100, 64, 0, 0], [100, 127, 255, 255]),
        ([172, 16, 0, 0], [172, 31, 255, 255]),
        ([192, 168, 0, 0], [192, 168, 255, 255]),
    ] {
        let (first, last) = (Ipv4Addr::from(first), Ipv4Addr::from(last));
        assert_eq!(unreached(first), None, "{first}");
        assert_eq!(unreached(last), None, "{last}");
        let before = Ipv4Addr::from(u32::from(first).saturating_sub(1));
        assert!(unreached(before).is_some(), "{before}");
        if last != Ipv4Addr::new(0, 255, 255, 255) {
            let after = Ipv4Addr::from(u32::from(last).saturating_add(1));
            assert!(unreached(after).is_some(), "{after}");
        }
    }
    assert!(unreached(Ipv4Addr::new(1, 0, 0, 0)).is_some());
}

/// What is not one IPv4 address and one port makes the fence refuse to start.
#[test]
fn what_is_not_one_address_and_port_is_refused() {
    let lines = "172.17.0.1\thost.docker.internal\n";
    for said in [
        "",
        "172.17.0.1",
        "172.17.0.1:",
        "172.17.0.1:0",
        "172.17.0.1:080",
        "172.17.0.1:65536",
        "172.17.0.1:80:81",
        "172.17.0.1:80,172.17.0.1:81",
        "172.17.0.0/16:80",
        "host.docker.internal:80",
        "[fd00::1]:80",
        " 172.17.0.1:80",
    ] {
        assert_eq!(
            asked(said, lines),
            Err(format!(
                "LEMONFIBER_FENCE_CORE is {said:?}, which is not an IPv4 address and a port"
            ))
        );
    }
}

/// `fence gateway` prints the address, and why it would stay closed on a line of its own.
#[test]
fn the_hosts_address_is_answered_with_why_it_would_not_be_opened() {
    assert_eq!(
        answered("172.17.0.1\thost.docker.internal\n"),
        Ok("172.17.0.1\n".to_owned())
    );
    assert_eq!(
        answered("203.0.113.9\thost.docker.internal\n"),
        Ok(
            "203.0.113.9\n/etc/hosts gives host.docker.internal the address 203.0.113.9, which \
             is not one a network gives itself\n"
                .to_owned()
        )
    );
    assert!(answered("").is_err());
}
