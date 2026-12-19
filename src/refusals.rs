//! The refusal log a fence holding its service inside the stack writes where it is asked
//! to: one line on standard error for each question it answers refused for a name it was
//! not handed, and one for each new connection its rules refuse, read from the kernel over
//! `NFLOG`. Each line names what was asked for, an address and a port, and nothing the
//! service sent: the kernel hands over no more of a packet than its headers' first bytes,
//! and only the destination is read from them.
//!
//! The log fails closed: the fence listens before its rules go in, and a listener that
//! cannot be bound, a message the kernel says it dropped, or one that cannot be read, ends
//! the fence, so no refusal goes unwritten while it holds the namespace.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use socket2::{Domain, Protocol, Socket, Type};

/// The setting asking a fence holding its service inside the stack to report its refusals.
pub const REPORTED: &str = "LEMONFIBER_FENCE_REPORTED";

/// The one value [`REPORTED`] may hold.
const REFUSALS: &str = "refusals";

/// What every line of the refusal log begins with, and no other line the fence writes.
pub const REFUSED: &str = "fence: refused";

/// What a question that cannot be read is named as.
const UNREADABLE: &str = "?";

/// What the root of every name is written as.
const ROOT: &str = ".";

/// What a destination without ports is given as its port.
const PORTLESS: &str = "-";

/// The `NFLOG` group the rules log each refused connection to.
pub const GROUP: u16 = 0x4c46;

/// The most of a refused packet the kernel hands over: room for its network headers and
/// its ports, and not for what it carries.
pub const SNAPLEN: u16 = 128;

/// The address family of netlink sockets.
const NETLINK: i32 = 16;

/// The netlink protocol netfilter answers on.
const NETFILTER: i32 = 12;

/// How many bytes the kernel may hold for the listener before it reads them.
const BUFFERED: usize = 1 << 20;

/// The largest message read at once.
const LARGEST: usize = 1 << 16;

/// How many bytes a netlink message's header holds.
const MESSAGE_HEADER: usize = 16;

/// How many bytes netfilter's own header after it holds.
const NETFILTER_HEADER: usize = 4;

/// How many bytes an attribute's header holds.
const ATTRIBUTE_HEADER: usize = 4;

/// What netlink messages and attributes are aligned to.
const ALIGNED: usize = 4;

/// The message type of an error or an acknowledgement.
const ERROR: u16 = 2;

/// The netfilter subsystem logging packets, as the high byte of its message types.
const LOGGING: u16 = 4 << 8;

/// The message type of a logged packet.
const PACKET: u16 = LOGGING;

/// The message type configuring the logging.
const CONFIG: u16 = LOGGING | 1;

/// A request, which asks for an acknowledgement.
const REQUEST_ACKNOWLEDGED: u16 = 0x1 | 0x4;

/// The attribute of a logged packet holding its bytes.
const PAYLOAD: u16 = 9;

/// The bits of an attribute's type that are not flags.
const ATTRIBUTE_TYPE: u16 = 0x3fff;

/// The configuration attributes: the command, the copy mode, the queue threshold.
const COMMAND: u16 = 1;
/// The configuration attribute naming how much of a packet is copied.
const MODE: u16 = 2;
/// The configuration attribute naming how many packets are queued before they are sent.
const THRESHOLD: u16 = 5;

/// The command binding the listener to a group.
const BIND: u8 = 1;

/// The copy mode handing over the packet's first bytes.
const COPY_PACKET: u8 = 2;

/// The protocols whose header begins with a source and a destination port.
const PORTED: [u8; 5] = [6, 17, 33, 132, 136];

/// The IPv6 extension headers read past to reach the protocol: hop-by-hop, routing,
/// destination options.
const EXTENDED: [u8; 3] = [0, 43, 60];

/// The IPv6 fragment header.
const FRAGMENT: u8 = 44;

/// The bits of an IPv4 header's seventh byte holding the high bits of its fragment offset.
const FRAGMENT_OFFSET_HIGH: u8 = 0x1f;

/// The bits of an IPv6 fragment header's fourth byte holding the low bits of its offset.
const FRAGMENT_OFFSET_LOW: u8 = 0xf8;

/// Whether a fence reports its refusals, read from `said`.
///
/// # Errors
///
/// Where it is set to anything but `refusals`.
pub fn reported(said: Option<&str>) -> Result<bool, String> {
    match said {
        None => Ok(false),
        Some(REFUSALS) => Ok(true),
        Some(other) => Err(format!(
            "{REPORTED} is {other:?}; it is left unset or set to {REFUSALS:?}"
        )),
    }
}

/// The line reporting a question refused for `name`, or for a question that could not be
/// read where there is none.
#[must_use]
pub fn question(name: Option<&str>) -> String {
    let named = match name {
        None => UNREADABLE.to_owned(),
        Some("") => ROOT.to_owned(),
        Some(name) => name
            .bytes()
            .map(|one| match one {
                b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' => char::from(one),
                _ => '?',
            })
            .collect(),
    };
    format!("{REFUSED} question {named}")
}

/// A connection the rules refused: where it was opened to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// The address.
    pub address: IpAddr,
    /// The port, where its protocol has ports.
    pub port: Option<u16>,
}

impl Refusal {
    /// The line reporting it.
    #[must_use]
    pub fn line(&self) -> String {
        let port = self
            .port
            .map_or_else(|| PORTLESS.to_owned(), |port| port.to_string());
        format!("{REFUSED} connection {} {port}", self.address)
    }
}

/// A listener bound to [`GROUP`], acknowledged by the kernel.
///
/// # Errors
///
/// Why it is not: the socket cannot be opened, or the kernel refused to bind it.
pub fn listening() -> Result<Socket, String> {
    let opened = Socket::new(
        Domain::from(NETLINK),
        Type::RAW,
        Some(Protocol::from(NETFILTER)),
    );
    let socket = listened(opened)?;
    listened(socket.set_recv_buffer_size(BUFFERED))?;
    listened(socket.send(&binding(GROUP)))?;
    let mut answer = vec![0; LARGEST];
    let read = listened((&socket).read(&mut answer))?;
    acknowledged(answer.get(..read).unwrap_or_default()).map(|()| socket)
}

/// What `done`, a step of binding the listener, came to: why the refusal log cannot
/// listen where it failed.
///
/// # Errors
///
/// Where it failed, naming why.
fn listened<T>(done: std::io::Result<T>) -> Result<T, String> {
    match done {
        Ok(done) => Ok(done),
        Err(why) => Err(format!("the refusal log cannot listen: {why}")),
    }
}

/// The request binding a listener to `group`, copying the first [`SNAPLEN`] bytes of each
/// packet and sending each as soon as it is logged.
#[must_use]
pub fn binding(group: u16) -> Vec<u8> {
    let mut attributes = Vec::new();
    attribute(&mut attributes, COMMAND, &[BIND]);
    let mut mode = u32::from(SNAPLEN).to_be_bytes().to_vec();
    mode.extend_from_slice(&[COPY_PACKET, 0]);
    attribute(&mut attributes, MODE, &mode);
    attribute(&mut attributes, THRESHOLD, &1_u32.to_be_bytes());
    let length = MESSAGE_HEADER + NETFILTER_HEADER + attributes.len();
    let mut message = Vec::with_capacity(length);
    message.extend_from_slice(&u32::try_from(length).unwrap_or_default().to_ne_bytes());
    message.extend_from_slice(&CONFIG.to_ne_bytes());
    message.extend_from_slice(&REQUEST_ACKNOWLEDGED.to_ne_bytes());
    message.extend_from_slice(&[0; 8]);
    message.extend_from_slice(&[0, 0]);
    message.extend_from_slice(&group.to_be_bytes());
    message.extend_from_slice(&attributes);
    message
}

/// Append the attribute `kind` holding `value` to `attributes`, padded to its alignment.
fn attribute(attributes: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let length = ATTRIBUTE_HEADER + value.len();
    attributes.extend_from_slice(&u16::try_from(length).unwrap_or_default().to_ne_bytes());
    attributes.extend_from_slice(&kind.to_ne_bytes());
    attributes.extend_from_slice(value);
    attributes.resize(attributes.len() + padding(length), 0);
}

/// How many bytes pad `length` to the alignment.
const fn padding(length: usize) -> usize {
    (ALIGNED - length % ALIGNED) % ALIGNED
}

/// Whether `answer` acknowledges the request.
///
/// # Errors
///
/// Where it is an error, naming its code, or is not an acknowledgement at all.
fn acknowledged(answer: &[u8]) -> Result<(), String> {
    let mut messages = messages(answer)?;
    match messages.next() {
        Some((ERROR, body)) => match code(body) {
            Some(0) => Ok(()),
            Some(code) => Err(format!(
                "the refusal log cannot listen: the kernel answered {}",
                std::io::Error::from_raw_os_error(code.saturating_neg())
            )),
            None => Err("the refusal log cannot listen: an answer cannot be read".to_owned()),
        },
        _ => Err("the refusal log cannot listen: the kernel did not answer".to_owned()),
    }
}

/// The error code an error message's body begins with.
fn code(body: &[u8]) -> Option<i32> {
    Some(i32::from_ne_bytes(body.get(..4)?.try_into().ok()?))
}

/// The four bytes of `read` from `at`, in the machine's own order.
fn word(read: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(read.get(at..at + 4)?.try_into().ok()?))
}

/// The two bytes of `read` from `at`, in the machine's own order.
fn half(read: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(read.get(at..at + 2)?.try_into().ok()?))
}

/// Each message `read` holds, its type and its body.
///
/// # Errors
///
/// Where a message's length does not fit what was read.
fn messages(read: &[u8]) -> Result<impl Iterator<Item = (u16, &[u8])>, String> {
    let mut held = Vec::new();
    let mut at = 0;
    while at < read.len() {
        let cut = || "a message from the kernel is cut short".to_owned();
        let length = word(read, at)
            .and_then(|length| usize::try_from(length).ok())
            .filter(|length| *length >= MESSAGE_HEADER)
            .ok_or_else(cut)?;
        let kind = half(read, at + 4).ok_or_else(cut)?;
        let body = read.get(at + MESSAGE_HEADER..at + length).ok_or_else(cut)?;
        held.push((kind, body));
        at += length + padding(length);
    }
    Ok(held.into_iter())
}

/// Each refused connection `read` reports.
///
/// # Errors
///
/// Where it cannot be read, or reports an error.
pub fn refused(read: &[u8]) -> Result<Vec<Refusal>, String> {
    let mut refusals = Vec::new();
    for (kind, body) in messages(read)? {
        match kind {
            PACKET => {
                let packet = body
                    .get(NETFILTER_HEADER..)
                    .and_then(payload)
                    .ok_or("a refused packet the kernel reported cannot be read")?;
                refusals.push(destination(packet).ok_or("a refused packet holds no destination")?);
            }
            ERROR if code(body) != Some(0) => {
                return Err("the kernel reported an error to the refusal log".to_owned());
            }
            _ => {}
        }
    }
    Ok(refusals)
}

/// The bytes of the packet among `attributes`.
fn payload(attributes: &[u8]) -> Option<&[u8]> {
    let mut at = 0;
    while at < attributes.len() {
        let length = usize::from(half(attributes, at)?);
        let kind = half(attributes, at + 2)?;
        if length < ATTRIBUTE_HEADER {
            return None;
        }
        if kind & ATTRIBUTE_TYPE == PAYLOAD {
            return attributes.get(at + ATTRIBUTE_HEADER..at + length);
        }
        at += length + padding(length);
    }
    None
}

/// Where `packet`, an IPv4 or IPv6 packet from its network header on, is sent.
#[must_use]
pub fn destination(packet: &[u8]) -> Option<Refusal> {
    match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet.first()? & 0x0f) * 4;
            let to: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
            let first = packet.get(6)? & FRAGMENT_OFFSET_HIGH == 0 && *packet.get(7)? == 0;
            let port = (first && PORTED.contains(packet.get(9)?))
                .then(|| ported(packet.get(header..)?))
                .flatten();
            Some(Refusal {
                address: IpAddr::V4(Ipv4Addr::from(to)),
                port,
            })
        }
        6 => {
            let to: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
            Some(Refusal {
                address: IpAddr::V6(Ipv6Addr::from(to)),
                port: carried_v6(*packet.get(6)?, packet.get(40..)?),
            })
        }
        _ => None,
    }
}

/// The destination port of the protocol `next` begins in `after`, read past IPv6's
/// extension headers; nothing where it has none or a fragment does not begin it.
fn carried_v6(next: u8, after: &[u8]) -> Option<u16> {
    let (mut next, mut at) = (next, after);
    loop {
        if PORTED.contains(&next) {
            return ported(at);
        }
        let length = if EXTENDED.contains(&next) {
            (usize::from(*at.get(1)?) + 1) * 8
        } else if next == FRAGMENT && *at.get(2)? == 0 && at.get(3)? & FRAGMENT_OFFSET_LOW == 0 {
            8
        } else {
            return None;
        };
        next = *at.first()?;
        at = at.get(length..)?;
    }
}

/// The destination port a ported protocol's header `header` holds.
fn ported(header: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(header.get(2..4)?.try_into().ok()?))
}

/// Write a line for each refused connection `source` reports, through `write`, for as long
/// as it can be read, and say why it no longer can.
pub fn reporting(source: &mut dyn Read, write: &mut dyn FnMut(&str)) -> String {
    let mut buffer = vec![0; LARGEST];
    loop {
        let read = match source.read(&mut buffer) {
            Ok(0) => return "the refusal log stopped: the kernel closed it".to_owned(),
            Ok(read) => read,
            Err(why) => return format!("the refusal log stopped: {why}"),
        };
        match refused(buffer.get(..read).unwrap_or_default()) {
            Ok(refusals) => refusals.iter().for_each(|one| write(&one.line())),
            Err(why) => return format!("the refusal log stopped: {why}"),
        }
    }
}

#[cfg(test)]
mod tests;
