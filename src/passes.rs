//! The let-through a fence holding its service inside the stack may be handed while it
//! reports its refusals: each a name the namespace's own hosts file gives an address, and
//! one port on it, which a new TCP connection to that address passes on, and nothing else
//! to that address does. A third field carries a connection on the named port to the same
//! address on another port, so whatever answers there need not hold the port asked for.
//!
//! A name may be `*.` followed by a suffix of at least two labels, looked up in the hosts
//! file as it is written. It stands for every name one label beneath that suffix, which the
//! fence answers a question for itself with the address the hosts file gives it, so a
//! service reaching a name it makes from its own address reaches the stand-in for it.
//!
//! A let-through reaches only an address a network gives itself: a private, shared or
//! unique-local address, or one of the "this network" range but its first. A public
//! address, loopback, link-local, multicast, broadcast and every IPv6 address carrying an
//! IPv4 one are refused, so no value it is handed opens the namespace to the internet, to
//! the engine's resolver at a port of its own, or to a cloud's metadata address.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::rules::masked;

/// The setting naming the let-through.
pub const PASSES: &str = "LEMONFIBER_FENCE_PASSES";

/// The namespace's own hosts file, which gives each let-through name its address.
pub const HOSTS: &str = "/etc/hosts";

/// What separates a let-through's name, its port and the port it is carried to.
const FIELD_AFTER: char = ':';

/// What begins a comment in the hosts file.
const COMMENT: char = '#';

/// The longest name the hosts file can give, in characters.
const LONGEST_NAME: usize = 253;

/// The longest label of a name, in characters.
const LONGEST_LABEL: usize = 63;

/// What a name standing for every name one label beneath a suffix begins with.
const WILDCARD: &str = "*.";

/// The fewest labels a suffix a name stands beneath holds, so none stands for every name
/// under a top-level domain.
const FEWEST_SUFFIX_LABELS: usize = 2;

/// The IPv4 ranges a let-through may reach: "this network", private and shared.
const REACHED_V4: [(Ipv4Addr, u8); 5] = [
    (Ipv4Addr::UNSPECIFIED, 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
];

/// The IPv6 ranges a let-through may reach: unique-local.
const REACHED_V6: [(Ipv6Addr, u8); 1] = [(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7)];

/// One address and port a new TCP connection passes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pass {
    /// The address the name was given.
    pub address: IpAddr,
    /// The port a connection is opened to.
    pub asked: u16,
    /// The port it passes on, which is `asked` where it is not carried.
    pub answered: u16,
}

impl Pass {
    /// Whether a connection on [`Pass::asked`] is carried to another port.
    #[must_use]
    pub fn carried(&self) -> bool {
        self.asked != self.answered
    }
}

/// A let-through: each address and port it passes, and the names it was handed them by.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LetThrough {
    /// Each address and port a new TCP connection passes to.
    pub passes: Vec<Pass>,
    /// Each name it was handed, lowercase, but those standing beneath a suffix.
    pub names: BTreeSet<String>,
    /// Each suffix it was handed a name standing beneath, lowercase, and the addresses the
    /// hosts file gives that name.
    pub beneath: BTreeMap<String, BTreeSet<IpAddr>>,
}

/// The let-through read from `said`, each name looked up in the hosts file `hosts` reads;
/// none where nothing or nothing but separators is said.
///
/// # Errors
///
/// Naming the first entry that is not a name and a port, with a port to carry to where
/// it has three fields; a name the hosts file does not give; an address of it a let-through
/// may not reach; a name and port named twice to different ports; or why the hosts file
/// cannot be read. A fence handed a let-through it cannot hold exactly refuses to start.
pub fn passes(
    said: Option<&str>,
    hosts: &dyn Fn() -> Result<String, String>,
) -> Result<LetThrough, String> {
    let entries: Vec<&str> = said
        .unwrap_or_default()
        .split(|one: char| one == ',' || one.is_whitespace())
        .filter(|one| !one.is_empty())
        .collect();
    if entries.is_empty() {
        return Ok(LetThrough::default());
    }
    let file = hosts()?;
    let mut held: BTreeMap<(IpAddr, u16), u16> = BTreeMap::new();
    let mut names = BTreeSet::new();
    let mut beneath = BTreeMap::new();
    for entry in entries {
        let (name, asked, answered) = entry_of(entry).ok_or_else(|| {
            format!(
                "{entry:?} is not a name and a port from 1 to 65535, with a port to carry to \
                 after a third `:`"
            )
        })?;
        let addresses = given(&file, name)?;
        let lowercase = name.to_ascii_lowercase();
        match lowercase.strip_prefix(WILDCARD) {
            Some(suffix) => {
                beneath.insert(suffix.to_owned(), addresses.clone());
            }
            None => {
                names.insert(lowercase);
            }
        }
        for address in addresses {
            if !reachable(address) {
                return Err(format!(
                    "{HOSTS} gives {name} the address {address}, which a let-through cannot \
                     reach: only a private, shared or unique-local address can be named"
                ));
            }
            if held
                .insert((address, asked), answered)
                .is_some_and(|was| was != answered)
            {
                return Err(format!(
                    "{name} on port {asked} is named twice, carried to different ports"
                ));
            }
        }
    }
    let passes = held
        .into_iter()
        .map(|((address, asked), answered)| Pass {
            address,
            asked,
            answered,
        })
        .collect();
    Ok(LetThrough {
        passes,
        names,
        beneath,
    })
}

/// `entry` as a name, its port and the port it is carried to, which is its port where
/// there is no third field.
fn entry_of(entry: &str) -> Option<(&str, u16, u16)> {
    let fields: Vec<&str> = entry.split(FIELD_AFTER).collect();
    let (name, asked, answered) = match fields.as_slice() {
        [name, asked] => (*name, port(asked)?, port(asked)?),
        [name, asked, answered] => (*name, port(asked)?, port(answered)?),
        _ => return None,
    };
    named(name).then_some((name, asked, answered))
}

/// `written` as a port: decimal digits with no leading zero, from 1 to 65535.
pub(crate) fn port(written: &str) -> Option<u16> {
    let digits = !written.is_empty() && written.bytes().all(|one| one.is_ascii_digit());
    let plain = digits && !written.starts_with('0');
    plain.then(|| written.parse().ok()).flatten()
}

/// Whether `name` is a host name, or `*.` followed by a host name of at least two labels.
fn named(name: &str) -> bool {
    match name.strip_prefix(WILDCARD) {
        Some(suffix) => hosted(suffix) && suffix.split('.').count() >= FEWEST_SUFFIX_LABELS,
        None => hosted(name),
    }
}

/// Whether `name` is a host name: labels of letters, digits and hyphens, joined by dots.
fn hosted(name: &str) -> bool {
    name.len() <= LONGEST_NAME
        && name.split('.').all(|label| {
            (1..=LONGEST_LABEL).contains(&label.len())
                && label
                    .bytes()
                    .all(|one| one.is_ascii_alphanumeric() || one == b'-')
        })
}

/// Each address the hosts file `file` gives `name`, without regard to case.
///
/// # Errors
///
/// Where it gives none, or gives one on a line whose address cannot be read.
pub(crate) fn given(file: &str, name: &str) -> Result<BTreeSet<IpAddr>, String> {
    let mut addresses = BTreeSet::new();
    for line in file.lines() {
        let line = line.split(COMMENT).next().unwrap_or_default();
        let mut fields = line.split_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        if fields.any(|one| one.eq_ignore_ascii_case(name)) {
            let address = address.parse().map_err(|_| {
                format!("{HOSTS} gives {name} {address:?}, which is not an address")
            })?;
            addresses.insert(address);
        }
    }
    if addresses.is_empty() {
        return Err(format!("{HOSTS} gives {name} no address"));
    }
    Ok(addresses)
}

/// Whether a let-through may reach `address`: inside one of the ranges a network gives
/// itself, and not the first address of "this network".
#[must_use]
pub fn reachable(address: IpAddr) -> bool {
    let within = |(network, prefix): (IpAddr, u8)| masked(address, prefix) == Some(network);
    match address {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && REACHED_V4
                    .iter()
                    .any(|(network, prefix)| within((IpAddr::V4(*network), *prefix)))
        }
        IpAddr::V6(_) => REACHED_V6
            .iter()
            .any(|(network, prefix)| within((IpAddr::V6(*network), *prefix))),
    }
}

/// The let-through a fence holds, where it reports its refusals: `through`, which it may
/// hold only then.
///
/// # Errors
///
/// Where it is handed a let-through and does not report its refusals: a let-through is
/// for a recording, which reads every refusal.
pub fn held(reported: bool, through: LetThrough) -> Result<Option<LetThrough>, String> {
    match (reported, through.passes.is_empty()) {
        (true, _) => Ok(Some(through)),
        (false, true) => Ok(None),
        (false, false) => Err(format!(
            "{PASSES} is held only by a fence reporting its refusals, which {} asks for",
            crate::refusals::REPORTED
        )),
    }
}

#[cfg(test)]
mod tests;
