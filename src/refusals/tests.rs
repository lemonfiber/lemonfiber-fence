use std::io::Read;
use std::net::IpAddr;

use super::{
    acknowledged, binding, destination, listened, listening, question, refused, reported,
    reporting, Refusal, GROUP,
};

fn address(said: &str) -> IpAddr {
    said.parse().unwrap_or(IpAddr::from([255, 255, 255, 255]))
}

/// A netlink message of `kind` holding `body`, padded as the kernel pads it.
fn message(kind: u16, body: &[u8]) -> Vec<u8> {
    let length = 16 + body.len();
    let mut message = u32::try_from(length)
        .unwrap_or_default()
        .to_ne_bytes()
        .to_vec();
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(&[0; 10]);
    message.extend_from_slice(body);
    message.resize(length.next_multiple_of(4), 0);
    message
}

/// An attribute of `kind` holding `value`, padded.
fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let length = 4 + value.len();
    let mut attribute = u16::try_from(length)
        .unwrap_or_default()
        .to_ne_bytes()
        .to_vec();
    attribute.extend_from_slice(&kind.to_ne_bytes());
    attribute.extend_from_slice(value);
    attribute.resize(length.next_multiple_of(4), 0);
    attribute
}

/// The message the kernel sends for a packet logged to the group, its bytes `packet`.
fn logged(packet: &[u8]) -> Vec<u8> {
    let mut body = vec![2, 0];
    body.extend_from_slice(&GROUP.to_be_bytes());
    body.extend_from_slice(&attribute(1, &[0x08, 0x00, 3, 0]));
    body.extend_from_slice(&attribute(5, &[0, 0, 0, 2]));
    body.extend_from_slice(&attribute(9 | 0x4000, packet));
    message(0x400, &body)
}

/// An IPv4 packet of `protocol` to `to`, on `port` where it has one, its fragment field
/// `fragment`.
fn v4(protocol: u8, to: [u8; 4], port: u16, fragment: [u8; 2]) -> Vec<u8> {
    let mut packet = vec![
        0x45,
        0,
        0,
        40,
        0,
        0,
        fragment[0],
        fragment[1],
        64,
        protocol,
        0,
        0,
    ];
    packet.extend_from_slice(&[172, 30, 7, 2]);
    packet.extend_from_slice(&to);
    packet.extend_from_slice(&[0xc3, 0x50]);
    packet.extend_from_slice(&port.to_be_bytes());
    packet.extend_from_slice(&[0; 16]);
    packet
}

/// An IPv6 packet to `to`, its next header `next` and what follows it `after`.
fn v6(next: u8, to: &str, after: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x60, 0, 0, 0, 0, 40, next, 64];
    packet.extend_from_slice(&[0; 16]);
    let to = match address(to) {
        IpAddr::V6(to) => to.octets(),
        IpAddr::V4(_) => [0; 16],
    };
    packet.extend_from_slice(&to);
    packet.extend_from_slice(after);
    packet
}

/// A header of a ported protocol to `port`.
fn ported(port: u16) -> Vec<u8> {
    let mut header = vec![0xc3, 0x50];
    header.extend_from_slice(&port.to_be_bytes());
    header.extend_from_slice(&[0; 16]);
    header
}

#[test]
fn reporting_is_asked_for_by_one_value_alone() {
    assert_eq!(reported(None), Ok(false));
    assert_eq!(reported(Some("refusals")), Ok(true));
    assert_eq!(
        reported(Some("yes")),
        Err(
            "LEMONFIBER_FENCE_REPORTED is \"yes\"; it is left unset or set to \"refusals\""
                .to_owned()
        )
    );
    assert!(reported(Some("")).is_err());
    assert!(reported(Some("Refusals")).is_err());
}

/// A refused question names what it asked for in one fixed shape, every byte outside the
/// letters, digits, dot, hyphen and underscore written as `?`, so no line can be made to
/// look like another.
#[test]
fn a_refused_question_is_one_line_naming_what_it_asked_for() {
    assert_eq!(
        question(Some("api.radarr.video")),
        "fence: refused question api.radarr.video"
    );
    assert_eq!(
        question(Some("_srv._tcp.x-y.lan")),
        "fence: refused question _srv._tcp.x-y.lan"
    );
    assert_eq!(question(Some("")), "fence: refused question .");
    assert_eq!(question(None), "fence: refused question ?");
    assert_eq!(
        question(Some("a b\ncé:/Q")),
        "fence: refused question a?b?c?????"
    );
}

#[test]
fn a_refused_connection_is_one_line_naming_its_address_and_port() {
    let tcp = Refusal {
        address: address("1.1.1.1"),
        port: Some(443),
    };
    assert_eq!(tcp.line(), "fence: refused connection 1.1.1.1 443");
    let portless = Refusal {
        address: address("2606:4700::1111"),
        port: None,
    };
    assert_eq!(
        portless.line(),
        "fence: refused connection 2606:4700::1111 -"
    );
}

/// The request binds the listener to the group, copies no more than the headers' first
/// bytes, sends each packet at once, and asks to be acknowledged.
#[test]
fn the_listener_is_bound_to_the_group_copying_headers_alone_and_sending_at_once() {
    let request = binding(GROUP);
    assert_eq!(request.len(), 48);
    assert_eq!(request.get(..4), Some(48_u32.to_ne_bytes().as_slice()));
    assert_eq!(request.get(4..6), Some(0x401_u16.to_ne_bytes().as_slice()));
    assert_eq!(request.get(6..8), Some(5_u16.to_ne_bytes().as_slice()));
    assert_eq!(request.get(16..20), Some([0, 0, 0x4c, 0x46].as_slice()));
    let mut attributes = attribute(1, &[1]);
    attributes.extend_from_slice(&attribute(2, &[0, 0, 0, 128, 2, 0]));
    attributes.extend_from_slice(&attribute(5, &[0, 0, 0, 1]));
    assert_eq!(request.get(20..), Some(attributes.as_slice()));
}

#[test]
fn only_an_acknowledgement_without_an_error_binds_the_listener() {
    assert_eq!(acknowledged(&message(2, &[0; 20])), Ok(()));
    let refused = acknowledged(&message(2, &(-1_i32).to_ne_bytes()));
    assert!(
        refused.as_ref().is_err_and(
            |why| why.starts_with("the refusal log cannot listen: the kernel answered ")
        ),
        "{refused:?}"
    );
    assert_eq!(
        acknowledged(&message(2, &[0, 0])),
        Err("the refusal log cannot listen: an answer cannot be read".to_owned())
    );
    assert_eq!(
        acknowledged(&message(3, &[0; 4])),
        Err("the refusal log cannot listen: the kernel did not answer".to_owned())
    );
    assert_eq!(
        acknowledged(&[]),
        Err("the refusal log cannot listen: the kernel did not answer".to_owned())
    );
    assert_eq!(
        acknowledged(&[1, 2, 3]),
        Err("a message from the kernel is cut short".to_owned())
    );
}

/// Without `NET_ADMIN`, or on a system without netlink, the listener is refused, and
/// says so in the log's own words.
#[test]
fn a_listener_the_kernel_refuses_says_why() {
    assert_eq!(
        listened::<()>(Err(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        ))),
        Err("the refusal log cannot listen: permission denied".to_owned())
    );
    assert_eq!(listened(Ok(7)), Ok(7));
    let listened = listening();
    assert!(
        listened.as_ref().map_or_else(
            |why| why.starts_with("the refusal log cannot listen: "),
            |_| true
        ),
        "{:?}",
        listened.err()
    );
}

#[test]
fn every_refused_packet_read_names_where_it_was_sent() {
    let mut read = logged(&v4(6, [1, 1, 1, 1], 443, [0x40, 0]));
    read.extend_from_slice(&message(3, &[0; 4]));
    read.extend_from_slice(&message(2, &[0; 4]));
    read.extend_from_slice(&logged(&v6(17, "2606:4700::1111", &ported(53))));
    assert_eq!(
        refused(&read),
        Ok(vec![
            Refusal {
                address: address("1.1.1.1"),
                port: Some(443),
            },
            Refusal {
                address: address("2606:4700::1111"),
                port: Some(53),
            },
        ])
    );
}

/// A report that cannot be read whole, an error, or a packet holding no destination,
/// stops the log rather than pass a refusal over.
#[test]
fn a_report_that_cannot_be_read_stops_the_log() {
    let whole = logged(&v4(6, [1, 1, 1, 1], 443, [0, 0]));
    assert_eq!(
        refused(whole.get(..whole.len() - 8).unwrap_or_default()),
        Err("a message from the kernel is cut short".to_owned())
    );
    let mut zero = whole.clone();
    zero.splice(..4, [0, 0, 0, 0]);
    assert_eq!(
        refused(&zero),
        Err("a message from the kernel is cut short".to_owned())
    );
    assert_eq!(
        refused(&message(2, &(-105_i32).to_ne_bytes())),
        Err("the kernel reported an error to the refusal log".to_owned())
    );
    let bare = message(0x400, &[2, 0, 0x4c, 0x46]);
    assert_eq!(
        refused(&bare),
        Err("a refused packet the kernel reported cannot be read".to_owned())
    );
    let mut stunted = vec![2, 0, 0x4c, 0x46];
    stunted.extend_from_slice(&[2, 0, 9, 0]);
    assert_eq!(
        refused(&message(0x400, &stunted)),
        Err("a refused packet the kernel reported cannot be read".to_owned())
    );
    assert_eq!(
        refused(&logged(&[0x50; 40])),
        Err("a refused packet holds no destination".to_owned())
    );
}

#[test]
fn a_destination_without_ports_or_past_a_first_fragment_is_given_none() {
    let at = |packet: &[u8]| destination(packet).map(|one| (one.address, one.port));
    assert_eq!(
        at(&v4(17, [8, 8, 8, 8], 53, [0, 0])),
        Some((address("8.8.8.8"), Some(53)))
    );
    assert_eq!(
        at(&v4(1, [8, 8, 8, 8], 53, [0, 0])),
        Some((address("8.8.8.8"), None))
    );
    assert_eq!(
        at(&v4(6, [8, 8, 8, 8], 443, [0x20, 0])),
        Some((address("8.8.8.8"), Some(443))),
        "the first fragment holds the ports"
    );
    assert_eq!(
        at(&v4(6, [8, 8, 8, 8], 443, [0, 1])),
        Some((address("8.8.8.8"), None))
    );
    assert_eq!(
        at(&v4(6, [8, 8, 8, 8], 443, [0x01, 0])),
        Some((address("8.8.8.8"), None))
    );
    assert_eq!(
        at(v4(6, [8, 8, 8, 8], 443, [0, 0])
            .get(..22)
            .unwrap_or_default()),
        Some((address("8.8.8.8"), None))
    );
    let mut hop = vec![6, 0, 0, 0, 0, 0, 0, 0];
    hop.extend_from_slice(&ported(8443));
    assert_eq!(
        at(&v6(0, "fd00::7", &hop)),
        Some((address("fd00::7"), Some(8443)))
    );
    let mut first = vec![17, 0, 0, 1, 0, 0, 0, 9];
    first.extend_from_slice(&ported(53));
    assert_eq!(
        at(&v6(44, "fd00::7", &first)),
        Some((address("fd00::7"), Some(53)))
    );
    let mut later = vec![17, 0, 0, 8, 0, 0, 0, 9];
    later.extend_from_slice(&ported(53));
    assert_eq!(
        at(&v6(44, "fd00::7", &later)),
        Some((address("fd00::7"), None))
    );
    assert_eq!(
        at(&v6(58, "fd00::7", &[128, 0, 0, 0])),
        Some((address("fd00::7"), None))
    );
    assert_eq!(
        at(&v6(0, "fd00::7", &[6])),
        Some((address("fd00::7"), None))
    );
    assert_eq!(
        at(v6(6, "fd00::7", &[]).get(..30).unwrap_or_default()),
        None
    );
    assert_eq!(at(&[]), None);
    assert_eq!(at(&[0x45, 0, 0]), None);
}

/// A source that stops being read when it fails.
struct Failing;

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from(std::io::ErrorKind::OutOfMemory))
    }
}

/// Each refusal read is written as its line, and the log says why it stopped once it
/// cannot be read: closed, failed, or holding what cannot be read.
#[test]
fn the_log_writes_each_refusal_and_says_why_it_stops() {
    let mut read = logged(&v4(6, [1, 1, 1, 1], 443, [0, 0]));
    read.extend_from_slice(&logged(&v4(1, [9, 9, 9, 9], 0, [0, 0])));
    let mut lines = Vec::new();
    let why = reporting(&mut read.as_slice(), &mut |line| {
        lines.push(line.to_owned());
    });
    assert_eq!(
        lines,
        [
            "fence: refused connection 1.1.1.1 443",
            "fence: refused connection 9.9.9.9 -"
        ]
    );
    assert_eq!(why, "the refusal log stopped: the kernel closed it");
    let failed = reporting(&mut Failing, &mut |_| {});
    assert!(failed.starts_with("the refusal log stopped: "), "{failed}");
    let unread = reporting(&mut [1_u8, 2, 3].as_slice(), &mut |_| {});
    assert_eq!(
        unread,
        "the refusal log stopped: a message from the kernel is cut short"
    );
}
