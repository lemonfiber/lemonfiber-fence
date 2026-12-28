//! Putting the ruleset in place, asking whether it still holds, and asking whether a
//! namespace can hold it at all.
//!
//! The rules go in through `nft`, the one program the image carries beside the fence,
//! and are read back before the fence calls itself ready: a ruleset `nft` accepted and
//! the kernel does not hold is a fence that refuses nothing.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use crate::discovery::Discovery;
use crate::passes::Pass;
use crate::rules::{ruleset, within, Network, Reported, PROBE};

/// What running `nft` came to: whether it succeeded, and what it printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ran {
    /// Whether it exited zero.
    pub succeeded: bool,
    /// What it wrote to standard output.
    pub stdout: String,
    /// What it wrote to standard error.
    pub stderr: String,
}

/// Something that runs `nft` with these arguments and this input.
pub trait Nft {
    /// Run `nft` with `args`, handing it `input` on standard input.
    ///
    /// # Errors
    ///
    /// Why `nft` could not be run at all.
    fn run(&self, args: &[&str], input: &str) -> Result<Ran, String>;
}

/// A program run as `nft`: the one the image carries, by default.
pub struct Installed {
    /// The program, found on the path.
    pub program: &'static str,
}

/// The program the image carries.
pub const NFT: Installed = Installed { program: "nft" };

impl Nft for Installed {
    fn run(&self, args: &[&str], input: &str) -> Result<Ran, String> {
        let mut child = Command::new(self.program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(failed(self.program))?;
        let written = child
            .stdin
            .take()
            .map(|mut stdin| stdin.write_all(input.as_bytes()));
        written.transpose().map_err(failed(self.program))?;
        let output = child.wait_with_output().map_err(failed(self.program))?;
        Ok(Ran {
            succeeded: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// What running `program` came to where it could not be run, written, or waited on.
fn failed(program: &str) -> impl Fn(std::io::Error) -> String + '_ {
    move |why| format!("{program} could not be run: {why}")
}

/// What `fence nftables` prints where the namespace it ran in held the rules.
pub const HELD: &str = "held";

/// Which of the two rulesets a fence holds its namespace to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// Every private address and the host's own refused.
    Refusing,
    /// Nothing passed but what is inside the stack's networks.
    Inside,
    /// Nothing passed but what is inside the stack's networks and the let-through, the
    /// discovery dropped, each refusal reported.
    Reported,
}

impl Held {
    /// What the kernel's listing of the fence's table holds while these rules are in force.
    const fn in_force(self) -> &'static [&'static str] {
        match self {
            Self::Refusing => &[
                "set refused_v4",
                "set refused_v6",
                "chain output",
                "ip daddr @refused_v4 reject",
                "ip6 daddr @refused_v6 reject",
            ],
            Self::Inside => &[
                "set inside_v4",
                "set inside_v6",
                "set barred_v4",
                "set barred_v6",
                "chain output",
                "ip daddr @barred_v4 reject",
                "ip6 daddr @barred_v6 reject",
                "ip daddr @inside_v4 accept",
                "ip6 daddr @inside_v6 accept",
                "chain resolving",
                "udp dport 53 redirect to :53530",
                "tcp dport 53 redirect to :53530",
            ],
            Self::Reported => &[
                "set inside_v4",
                "set inside_v6",
                "set barred_v4",
                "set barred_v6",
                "set passes_v4",
                "set passes_v6",
                "set discovery_udp",
                "set discovery_igmp",
                "chain output",
                "fib daddr type unicast ip daddr . tcp dport @passes_v4 accept",
                "fib daddr type unicast ip6 daddr . tcp dport @passes_v6 accept",
                "ip daddr . udp dport @discovery_udp drop",
                "ip protocol igmp ip daddr @discovery_igmp drop",
                "ip daddr @barred_v4 goto refused",
                "ip6 daddr @barred_v6 goto refused",
                "ip daddr @inside_v4 accept",
                "ip6 daddr @inside_v6 accept",
                "chain resolving",
                "udp dport 53 redirect to :53530",
                "tcp dport 53 redirect to :53530",
                "chain refused",
                "ct state new log group 19526",
                "chain carrying",
            ],
        }
    }
}

/// Put `rules` in place and read `table` back, as `held` holds it.
///
/// # Errors
///
/// Why the rules are not in force: `nft` could not run, refused the ruleset, or the
/// table is not there once it accepted it.
pub fn applied(nft: &dyn Nft, table: &str, rules: &str, held: Held) -> Result<(), String> {
    let ran = nft.run(&["-f", "-"], rules)?;
    if !ran.succeeded {
        return Err(format!("nft refused the ruleset: {}", ran.stderr.trim()));
    }
    holding(nft, table, held)
}

/// The address and port of the core the probe's ruleset lets through.
const PROBED_CORE: std::net::SocketAddrV4 =
    std::net::SocketAddrV4::new(Ipv4Addr::new(10, 0, 1, 1), 1);

/// Whether the namespace this runs in can hold the fence's rules: the fence's ruleset,
/// letting one address and port of the core through, put in place under [`PROBE`], read back, and taken away again.
///
/// # Errors
///
/// Why it cannot: `nft` could not run, refused the ruleset, the kernel does not list
/// what it accepted, or the table could not be taken away again.
pub fn probed(nft: &dyn Nft) -> Result<(), String> {
    applied(
        nft,
        PROBE,
        &ruleset(PROBE, &[], Some(PROBED_CORE)),
        Held::Refusing,
    )?;
    taken_away(nft)
}

/// A network the reported probe's ruleset holds its namespace inside.
const PROBED_NETWORK: Network = Network {
    address: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 0)),
    prefix: 24,
    gateway: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
};

/// The let-through the reported probe's ruleset holds: one address passed on one port,
/// and on another carried to a third.
const PROBED_PASSES: [Pass; 2] = [
    Pass {
        address: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 1, 1)),
        asked: 1,
        answered: 1,
    },
    Pass {
        address: std::net::IpAddr::V6(std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        asked: 2,
        answered: 3,
    },
];

/// The discovery the reported probe's ruleset drops: one UDP group and port, and one IGMP
/// group.
fn probed_discovery() -> Discovery {
    Discovery {
        udp: BTreeSet::from([(Ipv4Addr::new(239, 255, 255, 250), 1900)]),
        igmp: BTreeSet::from([Ipv4Addr::new(224, 0, 0, 22)]),
    }
}

/// Whether the namespace this runs in can hold the rules of a fence holding its service
/// inside the stack and reporting its refusals: `listen` binds a listener to the refusal
/// log, then that ruleset, with a let-through passing one port and carrying another and
/// discovery of each kind dropped, is put in place under [`PROBE`], read back, and taken
/// away again.
///
/// # Errors
///
/// Why it cannot: the listener cannot be bound, `nft` could not run, refused the ruleset,
/// the kernel does not list what it accepted, or the table could not be taken away again.
pub fn probed_reported(
    nft: &dyn Nft,
    listen: &dyn Fn() -> Result<(), String>,
) -> Result<(), String> {
    listen()?;
    let discovery = probed_discovery();
    let rules = within(
        PROBE,
        &[PROBED_NETWORK],
        &[],
        Some(Reported {
            passes: &PROBED_PASSES,
            discovery: &discovery,
        }),
        None,
    );
    applied(nft, PROBE, &rules, Held::Reported)?;
    taken_away(nft)
}

/// Take the probe's table away again.
///
/// # Errors
///
/// Why it could not be.
fn taken_away(nft: &dyn Nft) -> Result<(), String> {
    let ran = nft.run(&["delete", "table", "inet", PROBE], "")?;
    if !ran.succeeded {
        return Err(format!(
            "the table {PROBE} could not be taken away again: {}",
            ran.stderr.trim()
        ));
    }
    Ok(())
}

/// Whether `table` is in force as `held` holds it, read from the kernel.
///
/// # Errors
///
/// Why it is not: `nft` could not run, the table is missing, or it lacks one of its
/// sets, its chain, or a rule over one of its sets.
pub fn holding(nft: &dyn Nft, table: &str, held: Held) -> Result<(), String> {
    let listing = listed(nft, table)?;
    match lacking(&listing, held) {
        Some(missing) => Err(format!("the table {table} lacks {missing}")),
        None => Ok(()),
    }
}

/// Whether `table` is in force as any of the rulesets holds it, read from the kernel once.
///
/// # Errors
///
/// Why it is not: `nft` could not run, the table is missing, or it holds no ruleset whole,
/// naming what each lacks.
pub fn holding_any(nft: &dyn Nft, table: &str) -> Result<(), String> {
    let listing = listed(nft, table)?;
    match (
        lacking(&listing, Held::Refusing),
        lacking(&listing, Held::Inside),
        lacking(&listing, Held::Reported),
    ) {
        (Some(refusing), Some(inside), Some(reported)) => Err(format!(
            "the table {table} holds no ruleset whole: it lacks {refusing} to refuse every \
             private address, {inside} to hold its service inside the stack, and {reported} \
             to report what it refuses there"
        )),
        _ => Ok(()),
    }
}

/// The kernel's listing of `table`.
///
/// # Errors
///
/// Why there is none: `nft` could not run or the table is missing.
fn listed(nft: &dyn Nft, table: &str) -> Result<String, String> {
    let ran = nft.run(&["list", "table", "inet", table], "")?;
    if !ran.succeeded {
        return Err(format!(
            "the table {table} is not in force: {}",
            ran.stderr.trim()
        ));
    }
    Ok(ran.stdout)
}

/// The first of what `held` holds in force that `listing` lacks, where it lacks any.
fn lacking(listing: &str, held: Held) -> Option<&'static str> {
    held.in_force()
        .iter()
        .find(|one| !listing.contains(*one))
        .copied()
}

#[cfg(test)]
mod tests;
