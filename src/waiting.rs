//! Holding a program back until the network it was started in refuses everything its guard
//! does not carry, whoever started the two.
//!
//! lemonfiber writes `fence wait <port> <program> <argument>…` ahead of the start of each
//! service that runs inside another's network. It takes nobody's word that the guard is up:
//! it asks the guard's own port, where one is named, and then asks the kernel, by sending one
//! byte to an address nothing has out of each of the namespace's own Ethernet interfaces.
//! Only rules in this namespace make the kernel refuse that, and only the guard may set any.
//! The byte is given one hop, so one that is not refused ends on this machine.
//!
//! Once the network is held it becomes the program, keeping its process id, its user, its
//! environment and its capabilities.

use std::io::IoSlice;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::libc::{in6_addr, in6_pktinfo, in_addr, in_pktinfo};
use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags, SockaddrStorage};
use socket2::{Domain, Protocol, Socket, Type};

/// Where the kernel lists the namespace's interfaces.
pub const INTERFACES: &str = "/sys/class/net";

/// How long the network has to be held.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// How long is waited between one look and the next.
pub const BETWEEN: Duration = Duration::from_millis(10);

/// Where the image holds this program alone, which is what fills the volume lemonfiber mounts
/// in each service it stands ahead of.
pub const PROGRAM: &str = "/lemonfiber/fence";

/// What the port is named where the guard answers on none.
const PORTLESS: &str = "-";

/// The kind the kernel gives an Ethernet interface, which leads out of the namespace without
/// a tunnel.
const ETHERNET: u32 = 1;

/// The addresses asked for: documentation, which nothing has and every guard refuses.
const NOBODY_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// The IPv6 one of them.
const NOBODY_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

/// The discard port.
const DISCARD: u16 = 9;

/// How far what is not refused goes: to the engine's bridge, on this machine.
const HOPS: u32 = 1;

/// How long the guard's own port has to answer.
const ANSWERS: Duration = Duration::from_secs(1);

/// What is waited for, and what starts after.
#[derive(Debug, PartialEq, Eq)]
pub struct Held {
    /// The guard's own port, where it answers on one.
    port: Option<u16>,
    /// The program.
    pub program: String,
    /// Its arguments.
    pub arguments: Vec<String>,
}

/// What `given` names.
///
/// # Errors
///
/// Where it names no port or `-`, or no program.
pub fn named(given: &[String]) -> Result<Held, String> {
    let wanted = || "a port from 1 to 65535 or `-`, and the program to start, are named".to_owned();
    let [port, program, arguments @ ..] = given else {
        return Err(wanted());
    };
    let port = match port.as_str() {
        PORTLESS => None,
        said => Some(crate::passes::port(said).ok_or_else(wanted)?),
    };
    Ok(Held {
        port,
        program: program.clone(),
        arguments: arguments.to_vec(),
    })
}

/// Whether the program at `there` is, byte for byte, the one at `here`.
///
/// # Errors
///
/// Why it is not, or which of the two cannot be read.
pub fn whole(here: &Path, there: &Path) -> Result<(), String> {
    let read = |at: &Path| {
        std::fs::read(at).map_err(|why| format!("{} cannot be read: {why}", at.display()))
    };
    let runs = std::fs::metadata(there)
        .map(|held| held.permissions().mode() & EVERYBODY_RUNS == EVERYBODY_RUNS)
        .unwrap_or_default();
    if read(there)? != read(here)? {
        return Err(format!("{} is not this image's program", there.display()));
    }
    if !runs {
        return Err(format!("{} cannot be run by everybody", there.display()));
    }
    Ok(())
}

/// The permission bits letting the owner, the group and everybody else run a file.
const EVERYBODY_RUNS: u32 = 0o111;

/// What the kernel did with a byte sent out of one interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    /// Rules in this namespace refused it.
    Refused,
    /// The interface leads nowhere near that address.
    Nowhere,
    /// It went, or why it did not is not one of the two.
    Unrefused,
}

/// Wait until `look` answers that the network is held, for as long as `patience`, a look
/// every `between`.
///
/// # Errors
///
/// The last reason it was not, once that long has passed.
pub fn until(
    patience: Duration,
    between: Duration,
    look: &dyn Fn() -> Result<(), String>,
) -> Result<(), String> {
    let began = Instant::now();
    loop {
        match look() {
            Ok(()) => return Ok(()),
            Err(why) if began.elapsed() >= patience => return Err(why),
            Err(_) => std::thread::sleep(between),
        }
    }
}

/// Whether the network `held` waits for is held, over the interfaces listed at `listed`.
///
/// # Errors
///
/// Why it is not.
pub fn look(held: &Held, listed: &Path) -> Result<(), String> {
    if let Some(port) = held.port {
        let at = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        TcpStream::connect_timeout(&at, ANSWERS)
            .map_err(|why| format!("nothing answers on port {port} yet: {why}"))?;
    }
    let mut sent = Vec::new();
    for (name, index) in ethernet(listed)? {
        for at in [
            SocketAddr::V4(SocketAddrV4::new(NOBODY_V4, DISCARD)),
            SocketAddr::V6(SocketAddrV6::new(NOBODY_V6, DISCARD, 0, 0)),
        ] {
            sent.push((name.clone(), kept(out_of(index, at))));
        }
    }
    judged(&sent)
}

/// Each Ethernet interface listed at `listed`, by name, with its number.
///
/// # Errors
///
/// Where they cannot be listed, or one of them cannot be read.
fn ethernet(listed: &Path) -> Result<Vec<(String, u32)>, String> {
    let unlisted = |why| format!("the network's interfaces cannot be listed: {why}");
    let mut found = Vec::new();
    for entry in std::fs::read_dir(listed).map_err(unlisted)? {
        let entry = entry.map_err(unlisted)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let number = |of: &str| {
            std::fs::read_to_string(entry.path().join(of))
                .ok()
                .and_then(|said| said.trim().parse::<u32>().ok())
                .ok_or_else(|| format!("the interface {name} cannot be read"))
        };
        if number("type")? == ETHERNET {
            let index = number("ifindex")?;
            found.push((name, index));
        }
    }
    found.sort();
    Ok(found)
}

/// Send one byte to `at` out of the interface numbered `index`, one hop far.
///
/// # Errors
///
/// What the kernel answered.
fn out_of(index: u32, at: SocketAddr) -> Result<(), Errno> {
    let raw = |why: std::io::Error| {
        why.raw_os_error()
            .map_or(Errno::UnknownErrno, Errno::from_raw)
    };
    let socket =
        Socket::new(Domain::for_address(at), Type::DGRAM, Some(Protocol::UDP)).map_err(raw)?;
    let byte = [IoSlice::new(&[0])];
    let to = SockaddrStorage::from(at);
    let four;
    let six;
    let through = if at.is_ipv4() {
        socket.set_ttl_v4(HOPS).map_err(raw)?;
        four = in_pktinfo {
            ipi_ifindex: i32::try_from(index).map_err(|_| Errno::ENODEV)?,
            ipi_spec_dst: in_addr { s_addr: 0 },
            ipi_addr: in_addr { s_addr: 0 },
        };
        ControlMessage::Ipv4PacketInfo(&four)
    } else {
        socket.set_unicast_hops_v6(HOPS).map_err(raw)?;
        six = in6_pktinfo {
            ipi6_addr: in6_addr { s6_addr: [0; 16] },
            ipi6_ifindex: index,
        };
        ControlMessage::Ipv6PacketInfo(&six)
    };
    sendmsg(
        socket.as_raw_fd(),
        &byte,
        &[through],
        MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL,
        Some(&to),
    )
    .map(drop)
}

/// What `answered` says the kernel did with the byte.
const fn kept(answered: Result<(), Errno>) -> Sent {
    match answered {
        Err(Errno::EPERM) => Sent::Refused,
        Err(Errno::ENETUNREACH | Errno::ENETDOWN | Errno::EADDRNOTAVAIL | Errno::EAFNOSUPPORT) => {
            Sent::Nowhere
        }
        _ => Sent::Unrefused,
    }
}

/// Whether `sent`, by interface, shows the network held: something was refused, and nothing
/// was let go.
///
/// # Errors
///
/// Why it does not.
fn judged(sent: &[(String, Sent)]) -> Result<(), String> {
    if let Some((name, _)) = sent.iter().find(|(_, one)| *one == Sent::Unrefused) {
        return Err(format!("the way out of {name} is not refused yet"));
    }
    if sent.iter().any(|(_, one)| *one == Sent::Refused) {
        return Ok(());
    }
    Err("the network has no interface whose way out is refused".to_owned())
}

#[cfg(test)]
mod tests;
