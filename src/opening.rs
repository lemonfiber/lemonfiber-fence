//! The one address and port of the core a fence lets a new TCP connection through to, while
//! the operator allows the service behind it to reach the core.
//!
//! The fence is handed the address and the port, and holds the address to the one its own
//! namespace's hosts file gives the name a container reaches the engine's host by. Where the
//! two differ, where the file gives that name none or more than one IPv4 address, or where
//! the address is not one a network gives itself, the fence opens nothing and says why: it
//! holds its rules as it does for a service that is not allowed.

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

use crate::passes::{given, port, reachable, HOSTS};

/// The setting naming the core's address and port, joined by `:`.
pub const CORE: &str = "LEMONFIBER_FENCE_CORE";

/// The name the namespace's hosts file gives the engine's host.
pub const HOST: &str = "host.docker.internal";

/// What a fence was asked to open, and what it holds of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opening {
    /// Nothing was asked for.
    Unasked,
    /// A new TCP connection to this address and port passes.
    Open(SocketAddrV4),
    /// One was asked for and is not held, for this reason.
    Closed(String),
}

impl Opening {
    /// The address and port it lets through, where it does.
    #[must_use]
    pub const fn held(&self) -> Option<SocketAddrV4> {
        match self {
            Self::Open(at) => Some(*at),
            Self::Unasked | Self::Closed(_) => None,
        }
    }

    /// What the fence says of it beside its rules, where one was asked for.
    #[must_use]
    pub fn said(&self) -> Option<String> {
        match self {
            Self::Unasked => None,
            Self::Open(at) => Some(format!("the core is let through at {at}")),
            Self::Closed(why) => Some(format!("the core is not let through: {why}")),
        }
    }
}

/// The opening read from `said`, held to the hosts file `hosts` reads; nothing asked for
/// where nothing is said.
///
/// # Errors
///
/// Where what is said is not an IPv4 address and a port from 1 to 65535: a fence handed what
/// it cannot read refuses to start.
pub fn opening(
    said: Option<&str>,
    hosts: &dyn Fn() -> Result<String, String>,
) -> Result<Opening, String> {
    let Some(said) = said else {
        return Ok(Opening::Unasked);
    };
    let at = read(said)
        .ok_or_else(|| format!("{CORE} is {said:?}, which is not an IPv4 address and a port"))?;
    Ok(match hosts().and_then(|file| gateway(&file)) {
        Err(why) => Opening::Closed(why),
        Ok(address) if address != *at.ip() => Opening::Closed(format!(
            "{HOSTS} gives {HOST} the address {address}, and the fence was handed {}",
            at.ip()
        )),
        Ok(address) => unreached(address).map_or(Opening::Open(at), Opening::Closed),
    })
}

/// `said` as an IPv4 address and a port from 1 to 65535, joined by `:`.
fn read(said: &str) -> Option<SocketAddrV4> {
    let (address, written) = said.split_once(':')?;
    Some(SocketAddrV4::new(address.parse().ok()?, port(written)?))
}

/// The one IPv4 address the hosts file `file` gives the engine's host.
///
/// # Errors
///
/// Where it gives none, or more than one.
pub fn gateway(file: &str) -> Result<Ipv4Addr, String> {
    let v4: Vec<Ipv4Addr> = given(file, HOST)?
        .into_iter()
        .filter_map(|address| match address {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .collect();
    match v4.as_slice() {
        [one] => Ok(*one),
        [] => Err(format!("{HOSTS} gives {HOST} no IPv4 address")),
        _ => Err(format!("{HOSTS} gives {HOST} more than one IPv4 address")),
    }
}

/// Why a fence opens nothing to `address`, where it does not.
#[must_use]
pub fn unreached(address: Ipv4Addr) -> Option<String> {
    (!reachable(IpAddr::V4(address))).then(|| {
        format!(
            "{HOSTS} gives {HOST} the address {address}, which is not one a network gives itself"
        )
    })
}

/// What `fence gateway` prints for the hosts file `file`: the address it gives the engine's
/// host, and on a line of its own why a fence opens nothing to it, where it does not.
///
/// # Errors
///
/// As [`gateway`].
pub fn answered(file: &str) -> Result<String, String> {
    let address = gateway(file)?;
    Ok(unreached(address).map_or_else(
        || format!("{address}\n"),
        |why| format!("{address}\n{why}\n"),
    ))
}

#[cfg(test)]
mod tests;
