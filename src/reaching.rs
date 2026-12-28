//! Whether the core is reached from inside a namespace: one TCP connection to the address its
//! hosts file gives the engine's host, on one port, opened and closed with nothing sent.
//!
//! lemonfiber runs `fence reach <port>` once, in a throwaway container joined to the
//! namespace of a service that is given that name, so what it answers holds for the service:
//! its fence, its networks and whatever the engine's host refuses are all in the way of it.
//! What answers there is not asked for. lemonfiber proves its own listener by its certificate
//! from the host.

use std::net::{SocketAddr, SocketAddrV4, TcpStream};
use std::time::Duration;

use crate::opening::gateway;
use crate::passes::port;

/// How long the connection may take to open.
pub const PATIENCE: Duration = Duration::from_secs(5);

/// What `fence reach` prints first where the connection opened.
pub const REACHED: &str = "reached";

/// What `fence reach` prints first where it did not, ahead of why.
pub const UNREACHED: &str = "unreached";

/// The port `said` names.
///
/// # Errors
///
/// Where it names none from 1 to 65535.
pub fn named(said: Option<&str>) -> Result<u16, String> {
    said.and_then(port)
        .ok_or_else(|| "a port from 1 to 65535 is named, and nothing else".to_owned())
}

/// Whether a connection opens within `patience` to `port` at the address the hosts file
/// `file` gives the engine's host.
///
/// # Errors
///
/// Why it does not.
pub fn reached(file: &str, port: u16, patience: Duration) -> Result<(), String> {
    let at = SocketAddrV4::new(gateway(file)?, port);
    TcpStream::connect_timeout(&SocketAddr::V4(at), patience)
        .map(drop)
        .map_err(|why| format!("{at} does not answer: {why}"))
}

/// The one line saying what [`reached`] came to.
#[must_use]
pub fn said(reached: &Result<(), String>) -> String {
    match reached {
        Ok(()) => REACHED.to_owned(),
        Err(why) => format!("{UNREACHED} {why}"),
    }
}

#[cfg(test)]
mod tests;
