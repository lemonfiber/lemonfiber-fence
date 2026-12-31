//! Holding a program back until the network it was started in refuses everything its guard
//! does not carry, whoever started the two.
//!
//! lemonfiber writes `fence wait <port> <resolver> <program> <argument>…` ahead of the start of each
//! service that runs inside another's network. It takes nobody's word that the guard is up:
//! it asks the guard's own port, where one is named, and then asks the kernel, by sending one
//! byte to an address nothing has out of each of the namespace's own Ethernet interfaces.
//! Only rules in this namespace make the kernel refuse that, and only the guard may set any.
//! The byte is given one hop, so one that is not refused ends on this machine.
//!
//! A guard may end on rules it reads from a file, the last of them refusing the engine's own
//! resolver, which asks from the machine itself and so past every rule on an interface. Where
//! lemonfiber says the guard does, that refusal is waited for as well.
//!
//! An interface with an IPv6 address the kernel is still trying out has to be refused as any
//! other: the address comes into use a moment later, and so would the way out.
//!
//! Once the network is held it becomes the program, keeping its process id, its user, its
//! environment and its capabilities.

use std::io::IoSlice;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, UdpSocket};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::ifaddrs::getifaddrs;
use nix::libc::{in6_addr, in6_pktinfo, in_addr, in_pktinfo};
use nix::sys::signal::{SigSet, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags, SockaddrStorage};
use socket2::{Domain, Protocol, Socket, Type};

/// Where the kernel lists the namespace's interfaces.
pub const INTERFACES: &str = "/sys/class/net";

/// How long the network has to be held.
pub const PATIENCE: Duration = Duration::from_mins(1);

/// How long is waited between one look and the next.
pub const BETWEEN: Duration = Duration::from_millis(10);

/// How long is waited before it is said.
pub const ALOUD: Duration = Duration::from_secs(5);

/// Where the image holds this program alone, which is what fills the volume lemonfiber mounts
/// in each service it stands ahead of.
pub const PROGRAM: &str = "/lemonfiber/fence";

/// What the port is named where the guard answers on none.
const PORTLESS: &str = "-";

/// What says the guard ends by refusing the engine's own resolver.
const CLOSED: &str = "no-resolver";

/// What says it does not.
const OPEN: &str = "-";

/// The engine's own resolver, as a container reaches it.
const RESOLVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 11), 53);

/// What [`resolver`] answers where it is refused, and where it is not.
pub const REFUSED: &str = "refused";

/// The kind the kernel gives an Ethernet interface, which leads out of the namespace without
/// a tunnel.
const ETHERNET: u32 = 1;

/// The kind it gives the loopback.
const LOOPBACK: u32 = 772;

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
    /// Whether the guard ends by refusing the engine's own resolver.
    resolver: bool,
    /// The program.
    pub program: String,
    /// Its arguments.
    pub arguments: Vec<String>,
}

/// What `given` names.
///
/// # Errors
///
/// Where it names no port or `-`, not whether the resolver is refused, or no program.
pub fn named(given: &[String]) -> Result<Held, String> {
    let wanted = || {
        format!(
            "a port from 1 to 65535 or `{PORTLESS}`, `{CLOSED}` or `{OPEN}`, and the program to \
             start are named"
        )
    };
    let [port, resolver, program, arguments @ ..] = given else {
        return Err(wanted());
    };
    let port = match port.as_str() {
        PORTLESS => None,
        said => Some(crate::passes::port(said).ok_or_else(wanted)?),
    };
    let resolver = match resolver.as_str() {
        CLOSED => true,
        OPEN => false,
        _ => return Err(wanted()),
    };
    Ok(Held {
        port,
        resolver,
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
        .is_ok_and(|held| held.permissions().mode() & EVERYBODY_RUNS == EVERYBODY_RUNS);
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
    /// No route leads there out of the interface.
    Unrouted,
    /// The interface has no address yet it could be sent from.
    Unsourced,
    /// It went, or why it did not is none of these.
    Unrefused,
}

/// One byte sent out of one interface.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    /// The interface.
    name: String,
    /// Whether it was sent over IPv6.
    six: bool,
    /// Whether the interface has an address of that kind that reaches beyond its own link,
    /// one it may not use yet included.
    addressed: bool,
    /// What the kernel did with it.
    sent: Sent,
}

impl Asked {
    /// Whether nothing leaves this way, now or once an address the interface has comes into
    /// use. The kernel names no route over IPv6 out of a network that has none, and assumes
    /// one over IPv4, so there an interface with an address is refused or not closed.
    const fn closed(&self) -> bool {
        match self.sent {
            Sent::Refused => true,
            Sent::Unrouted => self.six || !self.addressed,
            Sent::Unsourced => !self.addressed,
            Sent::Unrefused => false,
        }
    }
}

/// Why a program was not started.
#[derive(Debug, PartialEq, Eq)]
pub enum Unstarted {
    /// The network was not held in time, and the last reason it was not.
    Late(String),
    /// It was told to end while it waited.
    Ended,
}

/// How long a network is waited for, and how.
#[derive(Debug, Clone, Copy)]
pub struct Pace {
    /// How long in all.
    pub patience: Duration,
    /// How long before it is said that it is waited for.
    pub aloud: Duration,
    /// How long between two looks.
    pub between: Duration,
}

/// Wait at `pace` until `look` answers that the network is held, unless `ended` answers that
/// this is told to end first, and `say` once why it is waited for where it lasts. Answers
/// whether that was said.
///
/// # Errors
///
/// Why the program is not to be started.
pub fn until(
    pace: Pace,
    look: &dyn Fn() -> Result<(), String>,
    ended: &dyn Fn() -> bool,
    say: &dyn Fn(&str),
) -> Result<bool, Unstarted> {
    let began = Instant::now();
    let mut said = false;
    loop {
        let looked = look();
        if ended() {
            return Err(Unstarted::Ended);
        }
        match looked {
            Ok(()) => return Ok(said),
            Err(why) if began.elapsed() >= pace.patience => return Err(Unstarted::Late(why)),
            Err(why) => {
                if !said && began.elapsed() >= pace.aloud {
                    say(&why);
                    said = true;
                }
                std::thread::sleep(pace.between);
            }
        }
    }
}

/// Where a signal that ends a program is heard while this waits: the first process of a
/// container is sent none it does not ask for, so the engine's stop would go unheard.
///
/// # Errors
///
/// Why none can be heard.
pub fn listening() -> Result<SignalFd, String> {
    let ending = ending();
    ending
        .thread_block()
        .and_then(|()| SignalFd::with_flags(&ending, SfdFlags::SFD_NONBLOCK))
        .map_err(because("it cannot hear that it is to stop"))
}

/// `what` went wrong, with why the kernel says it did.
fn because(what: &'static str) -> impl Fn(Errno) -> String {
    move |why| format!("{what}: {}", why.desc())
}

/// The signals that end a program.
fn ending() -> SigSet {
    [
        Signal::SIGTERM,
        Signal::SIGINT,
        Signal::SIGQUIT,
        Signal::SIGHUP,
    ]
    .into_iter()
    .collect()
}

/// Hand the signals `listener` heard back, so the program that follows, which keeps what this
/// one held back, hears them itself.
///
/// # Errors
///
/// Why they are still held back.
pub fn handed_back(listener: SignalFd) -> Result<(), String> {
    drop(listener);
    ending()
        .thread_unblock()
        .map_err(because("it could not be told to stop"))
}

/// Whether `listener` heard a signal that ends a program.
pub fn told(listener: &SignalFd) -> bool {
    matches!(listener.read_signal(), Ok(Some(_)))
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
    if held.resolver {
        resolver().map_err(|why| format!("the engine's own resolver is not refused yet: {why}"))?;
    }
    self::held(listed)
}

/// Whether every way out of this network over the interfaces listed at `listed` is refused.
///
/// # Errors
///
/// Why one is not, or was not shown to be.
pub fn held(listed: &Path) -> Result<(), String> {
    let mut asked = Vec::new();
    for (name, index) in ethernet(listed)? {
        for at in [
            SocketAddr::V4(SocketAddrV4::new(NOBODY_V4, DISCARD)),
            SocketAddr::V6(SocketAddrV6::new(NOBODY_V6, DISCARD, 0, 0)),
        ] {
            let sent = kept(out_of(index, at));
            asked.push(Asked {
                name: name.clone(),
                six: at.is_ipv6(),
                addressed: addressed(&name, at.is_ipv6())?,
                sent,
            });
        }
    }
    judged(&asked)
}

/// Whether rules in this network refuse the engine's own resolver, asked by sending it a byte.
///
/// # Errors
///
/// What became of the byte, where they do not.
pub fn resolver() -> Result<(), String> {
    refused_at(RESOLVER)
}

/// Whether rules in this network refuse a byte sent to `at`.
///
/// # Errors
///
/// What became of it, where they do not.
fn refused_at(at: SocketAddrV4) -> Result<(), String> {
    became(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).and_then(|socket| socket.send_to(&[0], at)))
}

/// Whether `sent` says the kernel refused a byte.
///
/// # Errors
///
/// What became of it, where it does not.
fn became(sent: std::io::Result<usize>) -> Result<(), String> {
    match sent.map_err(numbered) {
        Err(Errno::EPERM) => Ok(()),
        Err(why) => Err(why.desc().to_owned()),
        Ok(_) => Err("it was let go".to_owned()),
    }
}

/// The kernel's own number for `why`.
fn numbered(why: std::io::Error) -> Errno {
    Errno::try_from(why).unwrap_or(Errno::UnknownErrno)
}

/// Each Ethernet interface listed at `listed`, by name, with its number.
///
/// # Errors
///
/// Where they cannot be listed, or one of them cannot be read.
fn ethernet(listed: &Path) -> Result<Vec<(String, u32)>, String> {
    let mut found = Vec::new();
    for (name, at) in interfaces(listed)? {
        if number(&at, "type")? == u64::from(ETHERNET) {
            let index = u32::try_from(number(&at, "ifindex")?)
                .map_err(|_| format!("the interface {name} has no number"))?;
            found.push((name, index));
        }
    }
    found.sort();
    Ok(found)
}

/// Whether an interface listed at `listed` that is neither an Ethernet one nor the loopback
/// received anything: the tunnel's own, which only its far end sends to.
///
/// # Errors
///
/// Where they cannot be listed, or one of them cannot be read.
pub fn received(listed: &Path) -> Result<bool, String> {
    for (_, at) in interfaces(listed)? {
        let kind = number(&at, "type")?;
        if ![ETHERNET, LOOPBACK].map(u64::from).contains(&kind)
            && number(&at, "statistics/rx_bytes")? > 0
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Each interface listed at `listed`, by name, and where the kernel describes it.
///
/// # Errors
///
/// Where they cannot be listed.
fn interfaces(listed: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let unlisted = |why| format!("the network's interfaces cannot be listed: {why}");
    std::fs::read_dir(listed)
        .map_err(unlisted)?
        .map(|entry| {
            let entry = entry.map_err(unlisted)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            Ok((name, entry.path()))
        })
        .collect()
}

/// The number the kernel gives `of` of the interface described at `at`.
///
/// # Errors
///
/// Where it cannot be read.
fn number(at: &Path, of: &str) -> Result<u64, String> {
    std::fs::read_to_string(at.join(of))
        .ok()
        .and_then(|said| said.trim().parse().ok())
        .ok_or_else(|| {
            let name = at.file_name().unwrap_or_default().to_string_lossy();
            format!("the interface {name} cannot be read")
        })
}

/// Whether the interface `name` has an address reaching beyond its own link, over IPv6 where
/// `six` and over IPv4 otherwise, one the kernel is still trying out included.
///
/// # Errors
///
/// Where the namespace's addresses cannot be listed.
fn addressed(name: &str, six: bool) -> Result<bool, String> {
    let listed = getifaddrs().map_err(because("the network's addresses cannot be listed"))?;
    Ok(listed
        .filter(|one| one.interface_name == name)
        .filter_map(|one| one.address)
        .any(|address| {
            let beyond = address
                .as_sockaddr_in6()
                .is_some_and(|held| !held.ip().is_unicast_link_local());
            let four = address.as_sockaddr_in().is_some();
            if six {
                beyond
            } else {
                four
            }
        }))
}

/// Send one byte to `at` out of the interface numbered `index`, one hop far.
///
/// # Errors
///
/// What the kernel answered.
fn out_of(index: u32, at: SocketAddr) -> Result<(), Errno> {
    let socket =
        Socket::new(Domain::for_address(at), Type::DGRAM, Some(Protocol::UDP)).map_err(numbered)?;
    let byte = [IoSlice::new(&[0])];
    let to = SockaddrStorage::from(at);
    let four;
    let six;
    let through = if at.is_ipv4() {
        socket.set_ttl_v4(HOPS).map_err(numbered)?;
        four = in_pktinfo {
            ipi_ifindex: i32::try_from(index).map_err(|_| Errno::ENODEV)?,
            ipi_spec_dst: in_addr { s_addr: 0 },
            ipi_addr: in_addr { s_addr: 0 },
        };
        ControlMessage::Ipv4PacketInfo(&four)
    } else {
        socket.set_unicast_hops_v6(HOPS).map_err(numbered)?;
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
        Err(Errno::ENETUNREACH) => Sent::Unrouted,
        Err(Errno::EADDRNOTAVAIL | Errno::EAFNOSUPPORT) => Sent::Unsourced,
        _ => Sent::Unrefused,
    }
}

/// Whether `asked` shows the network held: something was refused, and no way out is open or
/// may yet open.
///
/// # Errors
///
/// Why it does not.
fn judged(asked: &[Asked]) -> Result<(), String> {
    if let Some(open) = asked.iter().find(|one| !one.closed()) {
        let over = if open.six { "IPv6" } else { "IPv4" };
        return Err(format!(
            "the way out of {} over {over} is not refused yet",
            open.name
        ));
    }
    if asked.iter().any(|one| one.sent == Sent::Refused) {
        return Ok(());
    }
    Err("the network has no interface whose way out is refused".to_owned())
}

#[cfg(test)]
mod tests;
