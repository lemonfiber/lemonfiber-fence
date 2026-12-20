//! The link-local discovery a fence holding its service inside the stack may be handed while
//! it reports its refusals: each address and port the service sends UDP datagrams to, and
//! each address it sends IGMP to, which its manifest declares it sends whatever its settings
//! say. The fence drops each such packet ahead of every refusal, never letting it through
//! and never reporting it, and drops nothing else for it.
//!
//! Only an address that reaches no further than the namespace's own link can be named: one
//! of the local network control block, the group SSDP searches on, or, for UDP alone, the
//! limited broadcast address. A routable address, and every IPv6 one, is refused, so no
//! value the fence is handed hides a connection leaving the link.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use crate::passes::port;
use crate::rules::masked;

/// The setting naming the discovery the fence drops.
pub const DISCOVERY: &str = "LEMONFIBER_FENCE_DISCOVERY";

/// What separates an entry's kind, its address and its port.
const FIELD_AFTER: char = ':';

/// The kind of an entry naming UDP datagrams, sent to an address and a port.
const UDP: &str = "udp";

/// The kind of an entry naming IGMP packets, sent to an address.
const IGMP: &str = "igmp";

/// The local network control block, which no router forwards.
const LOCAL: (Ipv4Addr, u8) = (Ipv4Addr::new(224, 0, 0, 0), 24);

/// The group SSDP searches on, which a searcher sends to with a hop limit of its own.
const SSDP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

/// The discovery a fence drops.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovery {
    /// Each address and port a UDP datagram is dropped to.
    pub udp: BTreeSet<(Ipv4Addr, u16)>,
    /// Each address an IGMP packet is dropped to.
    pub igmp: BTreeSet<Ipv4Addr>,
}

impl Discovery {
    /// Whether it drops nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.udp.is_empty() && self.igmp.is_empty()
    }
}

/// The discovery read from `said`, entries `udp:<address>:<port>` or `igmp:<address>`
/// separated by commas or whitespace; none where nothing or nothing but separators is said.
///
/// # Errors
///
/// Naming the first entry that does not read so, or that names an address reaching
/// further than the link: a fence handed discovery it cannot drop exactly refuses to start.
pub fn discovery(said: Option<&str>) -> Result<Discovery, String> {
    let mut held = Discovery::default();
    for entry in said
        .unwrap_or_default()
        .split(|one: char| one == ',' || one.is_whitespace())
        .filter(|one| !one.is_empty())
    {
        let fields: Vec<&str> = entry.split(FIELD_AFTER).collect();
        match fields.as_slice() {
            [UDP, address, written] => {
                let address = read(entry, address)?;
                let port = port(written).ok_or_else(|| unread(entry))?;
                if !linked(address) && address != Ipv4Addr::BROADCAST {
                    return Err(beyond(entry));
                }
                held.udp.insert((address, port));
            }
            [IGMP, address] => {
                let address = read(entry, address)?;
                if !linked(address) {
                    return Err(beyond(entry));
                }
                held.igmp.insert(address);
            }
            _ => return Err(unread(entry)),
        }
    }
    Ok(held)
}

/// `written` as an IPv4 address, in the entry `entry`.
///
/// # Errors
///
/// Naming `entry`, where it is not one.
fn read(entry: &str, written: &str) -> Result<Ipv4Addr, String> {
    written.parse().map_err(|_| unread(entry))
}

/// Whether `address` is a group no router forwards beyond the link: one of the local
/// network control block, or the group SSDP searches on.
fn linked(address: Ipv4Addr) -> bool {
    address == SSDP || masked(address.into(), LOCAL.1) == Some(std::net::IpAddr::V4(LOCAL.0))
}

/// Why `entry` is refused where it does not read as an entry.
fn unread(entry: &str) -> String {
    format!(
        "{entry:?} is not `{UDP}:<address>:<port>` or `{IGMP}:<address>`, with an IPv4 address \
         and a port from 1 to 65535"
    )
}

/// Why `entry` is refused where its address reaches further than the link.
fn beyond(entry: &str) -> String {
    format!(
        "{entry:?} names an address discovery cannot be dropped to: only {}/{} and {SSDP}, \
         and {} for {UDP} alone, reach no further than the link",
        LOCAL.0,
        LOCAL.1,
        Ipv4Addr::BROADCAST
    )
}

/// The discovery a fence drops, where it reports its refusals: `dropped`, which it may hold
/// only then.
///
/// # Errors
///
/// Where it is handed discovery and does not report its refusals: dropping discovery is
/// for a recording, which reads every refusal.
pub fn held(reported: bool, dropped: Discovery) -> Result<Discovery, String> {
    if reported || dropped.is_empty() {
        Ok(dropped)
    } else {
        Err(format!(
            "{DISCOVERY} is held only by a fence reporting its refusals, which {} asks for",
            crate::refusals::REPORTED
        ))
    }
}

#[cfg(test)]
mod tests;
