use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use super::{host_addresses, networks, ruleset, within, Network, Reported, PROBE, TABLE};
use crate::discovery::Discovery;
use crate::passes::Pass;

/// The ruleset `fence stack` held a service inside the stack's networks to before it could
/// report its refusals, for two networks and two host addresses, byte for byte.
const INSIDE: &str = concat!(
    "table inet lemonfiber_fence\n",
    "delete table inet lemonfiber_fence\n",
    "table inet lemonfiber_fence {\n",
    "\tset inside_v4 {\n",
    "\t\ttype ipv4_addr\n",
    "\t\tflags interval\n",
    "\t\tauto-merge\n",
    "\t\telements = { 172.20.0.0/16 }\n",
    "\t}\n",
    "\tset inside_v6 {\n",
    "\t\ttype ipv6_addr\n",
    "\t\tflags interval\n",
    "\t\tauto-merge\n",
    "\t\telements = { fd00:1::/64 }\n",
    "\t}\n",
    "\tset barred_v4 {\n",
    "\t\ttype ipv4_addr\n",
    "\t\tflags interval\n",
    "\t\tauto-merge\n",
    "\t\telements = { 172.20.0.0, 172.20.0.1, 172.20.255.255, 192.168.1.20 }\n",
    "\t}\n",
    "\tset barred_v6 {\n",
    "\t\ttype ipv6_addr\n",
    "\t\tflags interval\n",
    "\t\tauto-merge\n",
    "\t\telements = { 2001:db8::7, fd00:1::, fd00:1::1 }\n",
    "\t}\n",
    "\tchain output {\n",
    "\t\ttype filter hook output priority filter; policy accept;\n",
    "\t\tmeta mark 0x4c46 ct mark set meta mark\n",
    "\t\tip daddr 127.0.0.11 ct direction original meta mark != 0x4c46 reject\n",
    "\t\tip daddr 127.0.0.11 ct direction original ct mark != 0x4c46 reject\n",
    "\t\tct state established,related accept\n",
    "\t\toif \"lo\" ip daddr != 127.0.0.11 accept\n",
    "\t\toif \"lo\" meta nfproto ipv6 accept\n",
    "\t\tmeta mark 0x4c46 ct mark 0x4c46 ip daddr 127.0.0.11 meta l4proto { tcp, udp } ct original proto-dst 53 accept\n",
    "\t\tip daddr @barred_v4 reject\n",
    "\t\tip6 daddr @barred_v6 reject\n",
    "\t\tip6 daddr { fe80::/10, ff02::1:ff00:0/104 } icmpv6 type { 135, 136 } ip6 hoplimit 255 accept\n",
    "\t\tfib daddr type { broadcast, multicast, anycast } reject\n",
    "\t\tip daddr @inside_v4 accept\n",
    "\t\tip6 daddr @inside_v6 accept\n",
    "\t\treject\n",
    "\t}\n",
    "\tchain resolving {\n",
    "\t\ttype nat hook output priority -160; policy accept;\n",
    "\t\tmeta mark != 0x4c46 ip daddr 127.0.0.11 udp dport 53 redirect to :53530\n",
    "\t\tmeta mark != 0x4c46 ip daddr 127.0.0.11 tcp dport 53 redirect to :53530\n",
    "\t}\n",
    "}\n",
);

fn addresses(said: &[&str]) -> Vec<IpAddr> {
    said.iter().filter_map(|one| one.parse().ok()).collect()
}

#[test]
fn host_addresses_are_read_past_commas_and_whitespace() {
    assert_eq!(
        host_addresses(Some(" 203.0.113.7, 2001:db8::7\n198.51.100.1,,")),
        Ok(addresses(&["203.0.113.7", "2001:db8::7", "198.51.100.1"]))
    );
}

/// A fence handed no host address would let the service reach the host at an address
/// no range covers, so it refuses to start rather than fence without one.
#[test]
fn no_host_address_refuses_to_start() {
    assert_eq!(
        host_addresses(None),
        Err(
            "LEMONFIBER_FENCE_HOST_ADDRESSES is not set, so the host's own addresses are not known"
                .to_owned()
        )
    );
    assert_eq!(
        host_addresses(Some(" , ")),
        Err("LEMONFIBER_FENCE_HOST_ADDRESSES holds no address".to_owned())
    );
}

#[test]
fn an_entry_that_is_not_an_address_refuses_the_whole_list() {
    let refused = host_addresses(Some("203.0.113.7, router.lan"));
    assert_eq!(
        refused,
        Err("\"router.lan\" is not an IP address the fence can refuse".to_owned())
    );
    assert!(host_addresses(Some("10.0.0.0/8")).is_err());
}

/// Every range the core's check on a name refuses is refused here too, read from the
/// same list, and so is every range whose addresses carry an IPv4 one.
#[test]
fn every_range_nothing_reaches_is_refused_from_the_one_list() {
    let rules = ruleset(TABLE, &[], None);
    for (network, prefix) in lemonfiber_outward::INTERNAL_V4 {
        assert!(
            rules.contains(&format!("{network}/{prefix}")),
            "{network}/{prefix}:\n{rules}"
        );
    }
    for (network, prefix) in lemonfiber_outward::INTERNAL_V6
        .iter()
        .chain(&lemonfiber_outward::CARRYING_V6)
    {
        assert!(
            rules.contains(&format!("{network}/{prefix}")),
            "{network}/{prefix}:\n{rules}"
        );
    }
    for range in [
        "2002::/16",
        "2001::/32",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "::/96",
        "100::/64",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "::1/128",
    ] {
        assert!(rules.contains(range), "{range} is not refused:\n{rules}");
    }
}

/// The resolver is let through on its port alone, before the engine moves it, and
/// nothing else to it; answers pass before anything is refused.
#[test]
fn only_the_resolvers_port_passes_and_answers_pass_first() {
    let rules = ruleset(TABLE, &[], None);
    assert!(
        rules.contains("type filter hook output priority mangle;"),
        "{rules}"
    );
    assert!(!rules.contains("ip daddr 127.0.0.11 accept"), "{rules}");
    let answered = rules.find("ct state established,related accept");
    let udp = rules.find("ip daddr 127.0.0.11 udp dport 53 accept");
    let tcp = rules.find("ip daddr 127.0.0.11 tcp dport 53 accept");
    let refused = rules.find("ip daddr @refused_v4 reject");
    assert!(answered.is_some() && answered < udp, "{rules}");
    assert!(udp.is_some() && tcp.is_some() && tcp < refused, "{rules}");
    assert!(rules.contains("ip6 daddr @refused_v6 reject"), "{rules}");
}

/// Every address the namespace's own routes class as broadcast, multicast or anycast is
/// refused, wherever it lies.
#[test]
fn every_broadcast_multicast_and_anycast_address_is_refused() {
    let rules = ruleset(TABLE, &[], None);
    let shared = rules.find("\t\tfib daddr type { broadcast, multicast, anycast } reject\n");
    let tcp = rules.find("ip daddr 127.0.0.11 tcp dport 53 accept");
    assert!(shared.is_some() && tcp < shared, "{rules}");
}

#[test]
fn each_host_address_joins_the_set_of_its_family() {
    let rules = ruleset(TABLE, &addresses(&["203.0.113.7", "2001:db8::7"]), None);
    let v4 = rules
        .split("set refused_v6")
        .next()
        .unwrap_or_default()
        .to_owned();
    assert!(v4.ends_with(", 203.0.113.7 }\n\t}\n\t"), "{rules}");
    assert!(rules.contains(", 2001:db8::7 }"), "{rules}");
}

#[test]
fn applying_it_again_replaces_the_table_rather_than_adding_beside_it() {
    let rules = ruleset(TABLE, &[], None);
    assert!(rules.starts_with(&format!(
        "table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{"
    )));
}

/// A connection the namespace opens on its own loopback interface passes, but to the
/// resolver's address, which keeps its one port; one leaving the namespace is still
/// refused.
#[test]
fn the_namespaces_own_loopback_passes_but_to_the_resolver() {
    let rules = ruleset(TABLE, &[], None);
    let v4 = rules.find("\toif \"lo\" ip daddr != 127.0.0.11 accept");
    let v6 = rules.find("\toif \"lo\" meta nfproto ipv6 accept");
    let refused = rules.find("ip daddr @refused_v4 reject");
    assert!(v4.is_some() && v4 < refused, "{rules}");
    assert!(v6.is_some() && v6 < refused, "{rules}");
    assert!(!rules.contains("\toif \"lo\" accept"), "{rules}");
    assert!(rules.contains("127.0.0.0/8"), "{rules}");
}

/// The ruleset `fence nftables` installs is the fence's own under a table of its own.
#[test]
fn the_probe_installs_the_fences_ruleset_under_a_table_of_its_own() {
    let probe = ruleset(PROBE, &[], None);
    assert_ne!(PROBE, TABLE);
    assert!(probe.starts_with(&format!(
        "table inet {PROBE}\ndelete table inet {PROBE}\ntable inet {PROBE} {{"
    )));
    assert_eq!(
        probe.replace(PROBE, TABLE),
        ruleset(TABLE, &[], None),
        "the probe holds another ruleset than the fence's"
    );
}

fn network(address: &str, prefix: u8, gateway: &str) -> Network {
    Network {
        address: address.parse().unwrap_or(IpAddr::from([0, 0, 0, 0])),
        prefix,
        gateway: gateway.parse().unwrap_or(IpAddr::from([0, 0, 0, 0])),
    }
}

#[test]
fn networks_are_read_as_subnets_and_gateways_past_commas_and_whitespace() {
    assert_eq!(
        networks(Some(" 172.20.0.0/16=172.20.0.1,\nfd00:1::/64=fd00:1::1 ,,")),
        Ok(vec![
            network("172.20.0.0", 16, "172.20.0.1"),
            network("fd00:1::", 64, "fd00:1::1"),
        ])
    );
}

/// A fence that does not know which addresses are inside the stack cannot pass only
/// those, so it refuses to start rather than guess.
#[test]
fn no_network_refuses_to_start() {
    assert_eq!(
        networks(None),
        Err(
            "LEMONFIBER_FENCE_NETWORKS is not set, so the networks inside the stack are not known"
                .to_owned()
        )
    );
    assert_eq!(
        networks(Some(" , ")),
        Err("LEMONFIBER_FENCE_NETWORKS holds no network".to_owned())
    );
}

/// A gateway outside its subnet, of another family, a subnet naming an address past its
/// first or a prefix wider than its family each refuse the whole list.
#[test]
fn an_entry_that_is_not_a_subnet_holding_its_gateway_refuses_the_whole_list() {
    for entry in [
        "172.20.0.0/16",
        "172.20.0.0=172.20.0.1",
        "172.20.0.0/16=172.21.0.1",
        "172.20.0.0/16=fd00::1",
        "172.20.0.5/16=172.20.0.1",
        "172.20.0.0/33=172.20.0.1",
        "fd00::/129=fd00::1",
        "stack/16=172.20.0.1",
    ] {
        assert_eq!(
            networks(Some(&format!("10.1.0.0/24=10.1.0.1, {entry}"))),
            Err(format!("{entry:?} is not a subnet holding its gateway")),
            "{entry}"
        );
    }
}

/// Inside the stack, a new connection passes only to the subnets, never to a gateway or
/// the host, and everything else is refused at the end.
#[test]
fn inside_the_stack_only_the_subnets_pass_and_gateways_and_the_host_are_refused_first() {
    let rules = within(
        TABLE,
        &[
            network("172.20.0.0", 16, "172.20.0.1"),
            network("fd00:1::", 64, "fd00:1::1"),
        ],
        &addresses(&["192.168.1.20", "2001:db8::7"]),
        None,
        None,
    );
    assert!(rules.contains("elements = { 172.20.0.0/16 }"), "{rules}");
    assert!(rules.contains("elements = { fd00:1::/64 }"), "{rules}");
    assert!(
        rules.contains("elements = { 172.20.0.0, 172.20.0.1, 172.20.255.255, 192.168.1.20 }"),
        "{rules}"
    );
    assert!(
        rules.contains("elements = { 2001:db8::7, fd00:1::, fd00:1::1 }"),
        "{rules}"
    );
    let answered = rules.find("ct state established,related accept");
    let resolver = rules.find("ct original proto-dst 53 accept");
    let barred = rules.find("ip daddr @barred_v4 reject");
    let barred_v6 = rules.find("ip6 daddr @barred_v6 reject");
    let inside = rules.find("ip daddr @inside_v4 accept");
    let inside_v6 = rules.find("ip6 daddr @inside_v6 accept");
    let last = rules.find("\t\treject\n\t}");
    assert!(answered.is_some() && answered < resolver, "{rules}");
    assert!(resolver < barred && barred < inside, "{rules}");
    assert!(barred_v6 < inside_v6 && inside_v6 < last, "{rules}");
    assert!(
        inside.is_some() && inside_v6.is_some() && last.is_some(),
        "{rules}"
    );
    assert!(!rules.contains("@refused_v4"), "{rules}");
}

/// The namespace's own loopback passes but to the resolver, as for a fenced service, and
/// a neighbour on its own link is still found over IPv6.
#[test]
fn inside_the_stack_the_loopback_and_neighbour_discovery_pass() {
    let rules = within(
        TABLE,
        &[network("172.20.0.0", 16, "172.20.0.1")],
        &[],
        None,
        None,
    );
    let last = rules.find("\t\treject\n\t}");
    let loopback = rules.find("\toif \"lo\" ip daddr != 127.0.0.11 accept");
    let neighbours = rules.find("icmpv6 type { 135, 136 }");
    assert!(loopback.is_some() && loopback < last, "{rules}");
    assert!(neighbours.is_some() && neighbours < last, "{rules}");
}

/// Neighbour discovery passes only to a link-local or solicited-node address with the hop
/// limit no router has lowered, so it is never a way off the namespace's own link.
#[test]
fn inside_the_stack_neighbour_discovery_never_leaves_the_link() {
    let rules = within(
        TABLE,
        &[network("fd00:1::", 64, "fd00:1::1")],
        &[],
        None,
        None,
    );
    let passing: Vec<&str> = rules
        .lines()
        .filter(|line| line.contains("icmpv6"))
        .map(str::trim)
        .collect();
    assert_eq!(
        passing,
        [
            "ip6 daddr { fe80::/10, ff02::1:ff00:0/104 } icmpv6 type { 135, 136 } ip6 hoplimit \
             255 accept"
        ],
        "{rules}"
    );
}

/// A network's own address and its IPv4 broadcast address reach its gateway as surely as
/// the gateway's own, so each is refused beside it; a prefix too long to hold them leaves
/// only the gateway.
#[test]
fn inside_the_stack_each_networks_own_and_broadcast_addresses_are_refused() {
    let rules = within(
        TABLE,
        &[
            network("10.4.0.0", 24, "10.4.0.1"),
            network("10.5.0.0", 31, "10.5.0.1"),
            network("fd00:2::", 64, "fd00:2::1"),
            network("fd00:3::", 127, "fd00:3::1"),
        ],
        &[],
        None,
        None,
    );
    assert!(
        rules.contains("elements = { 10.4.0.0, 10.4.0.1, 10.4.0.255, 10.5.0.1 }"),
        "{rules}"
    );
    assert!(
        rules.contains("elements = { fd00:2::, fd00:2::1, fd00:3::1 }"),
        "{rules}"
    );
}

/// Inside the stack, every broadcast, multicast and anycast address is refused before any
/// subnet passes, after neighbour discovery on the link, which multicast carries.
#[test]
fn inside_the_stack_broadcast_multicast_and_anycast_are_refused_before_the_subnets() {
    let rules = within(
        TABLE,
        &[network("172.20.0.0", 16, "172.20.0.1")],
        &[],
        None,
        None,
    );
    let neighbours = rules.find("icmpv6 type { 135, 136 }");
    let shared = rules.find("\t\tfib daddr type { broadcast, multicast, anycast } reject\n");
    let barred = rules.find("ip6 daddr @barred_v6 reject");
    let inside = rules.find("ip daddr @inside_v4 accept");
    assert!(barred.is_some() && barred < neighbours, "{rules}");
    assert!(neighbours.is_some() && neighbours < shared, "{rules}");
    assert!(shared.is_some() && shared < inside, "{rules}");
}

/// A family the stack holds no network of leaves its sets empty, which nftables reads,
/// rather than an empty list of elements, which it does not.
#[test]
fn a_family_with_no_network_declares_its_sets_without_elements() {
    let rules = within(
        TABLE,
        &[network("172.20.0.0", 16, "172.20.0.1")],
        &[],
        None,
        None,
    );
    assert!(!rules.contains("elements = {  }"), "{rules}");
    assert!(
        rules.contains(
            "\tset inside_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\tauto-merge\n\t}\n"
        ),
        "{rules}"
    );
    assert!(rules.starts_with(&format!(
        "table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{"
    )));
}

/// Inside the stack, every question asked of the resolver on its port is sent to the fence's
/// own answer before the engine moves the port, but one from a socket carrying the fence's
/// mark, which only the fence can set. The filter runs after every nat chain, so it reads
/// the port each question was asked on rather than the one the engine moved it to.
#[test]
fn inside_the_stack_every_question_but_the_fences_own_goes_to_the_fences_answer() {
    let rules = within(
        TABLE,
        &[network("172.20.0.0", 16, "172.20.0.1")],
        &[],
        None,
        None,
    );
    assert!(
        rules.contains(
            "\tchain resolving {\n\t\ttype nat hook output priority -160; policy accept;\n\
             \t\tmeta mark != 0x4c46 ip daddr 127.0.0.11 udp dport 53 redirect to :53530\n\
             \t\tmeta mark != 0x4c46 ip daddr 127.0.0.11 tcp dport 53 redirect to :53530\n\t}\n"
        ),
        "{rules}"
    );
    assert!(!ruleset(TABLE, &[], None).contains("chain resolving"));
    let resolver: Vec<&str> = rules
        .lines()
        .filter(|line| line.contains("ip daddr 127.0.0.11") && line.trim_end().ends_with("accept"))
        .map(str::trim)
        .collect();
    assert_eq!(
        resolver,
        ["meta mark 0x4c46 ct mark 0x4c46 ip daddr 127.0.0.11 \
             meta l4proto { tcp, udp } ct original proto-dst 53 accept"],
        "the resolver passes only to a socket carrying the fence's mark, on port 53 alone, so \
         a question the fence did not send on is refused even where it was not redirected"
    );
    let redirect = rules
        .split("type nat hook output priority ")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .and_then(|priority| priority.parse::<i32>().ok());
    assert!(
        redirect.is_some_and(|priority| priority < -100),
        "the redirect runs before the engine's own at dstnat: {rules}"
    );
    assert!(
        rules.contains("\tchain output {\n\t\ttype filter hook output priority filter;"),
        "the filter runs after every nat chain: {rules}"
    );
    assert!(
        rules.contains("\t\treject\n\t}\n\tchain resolving"),
        "{rules}"
    );
}

/// A packet to the resolver that the fence did not mark is refused before the answers to
/// open connections pass, so a socket reusing a flow the fence opened, whose redirect was
/// decided on that flow's first packet, never reaches the resolver; the fence's own flows
/// carry its mark on their connection too.
#[test]
fn inside_the_stack_an_unmarked_packet_to_the_resolver_is_refused_before_open_flows_pass() {
    let rules = within(
        TABLE,
        &[network("172.20.0.0", 16, "172.20.0.1")],
        &[],
        None,
        None,
    );
    let copied = rules.find("\t\tmeta mark 0x4c46 ct mark set meta mark\n");
    let unmarked =
        rules.find("\t\tip daddr 127.0.0.11 ct direction original meta mark != 0x4c46 reject\n");
    let unmarked_flow =
        rules.find("\t\tip daddr 127.0.0.11 ct direction original ct mark != 0x4c46 reject\n");
    let answered = rules.find("ct state established,related accept");
    assert!(copied.is_some() && copied < unmarked, "{rules}");
    assert!(unmarked.is_some() && unmarked < unmarked_flow, "{rules}");
    assert!(
        unmarked_flow.is_some() && unmarked_flow < answered,
        "{rules}"
    );
}

fn two_networks() -> [Network; 2] {
    [
        network("172.20.0.0", 16, "172.20.0.1"),
        network("fd00:1::", 64, "fd00:1::1"),
    ]
}

/// No discovery dropped.
const NONE_DROPPED: Discovery = Discovery {
    udp: BTreeSet::new(),
    igmp: BTreeSet::new(),
};

/// What a fence reporting its refusals holds: `passes`, and `discovery` dropped.
fn reported<'a>(passes: &'a [Pass], discovery: &'a Discovery) -> Reported<'a> {
    Reported { passes, discovery }
}

/// Plex's discovery: SSDP and the `HDHomeRun` broadcast, and IGMP for the SSDP group.
fn plex() -> Discovery {
    Discovery {
        udp: BTreeSet::from([
            (Ipv4Addr::new(239, 255, 255, 250), 1900),
            (Ipv4Addr::BROADCAST, 65001),
        ]),
        igmp: BTreeSet::from([Ipv4Addr::new(224, 0, 0, 22)]),
    }
}

fn pass(address: &str, asked: u16, answered: u16) -> Pass {
    Pass {
        address: address.parse().unwrap_or(IpAddr::from([0, 0, 0, 0])),
        asked,
        answered,
    }
}

/// A fence that does not report its refusals holds the namespace to the very ruleset it
/// held before it could, byte for byte.
#[test]
fn inside_the_stack_without_reporting_the_ruleset_is_unchanged_byte_for_byte() {
    let hosts = addresses(&["192.168.1.20", "2001:db8::7"]);
    assert_eq!(within(TABLE, &two_networks(), &hosts, None, None), INSIDE);
}

/// Reporting changes nothing but this: every refusal goes through the chain logging it,
/// the let-through's and the discovery's sets and their rules are added, and a carried port
/// is sent on first.
#[test]
fn reporting_adds_the_let_through_and_the_log_and_changes_nothing_else() {
    let hosts = addresses(&["192.168.1.20", "2001:db8::7"]);
    let passes = [
        pass("172.17.0.1", 8080, 8080),
        pass("0.250.250.254", 443, 41235),
        pass("fd00::7", 443, 41236),
    ];
    let rules = within(
        TABLE,
        &two_networks(),
        &hosts,
        Some(reported(&passes, &plex())),
        None,
    );
    let sets = "\tset passes_v4 {\n\
                \t\ttype ipv4_addr . inet_service\n\
                \t\telements = { 172.17.0.1 . 8080, 0.250.250.254 . 41235 }\n\
                \t}\n\
                \tset passes_v6 {\n\
                \t\ttype ipv6_addr . inet_service\n\
                \t\telements = { fd00::7 . 41236 }\n\
                \t}\n\
                \tset discovery_udp {\n\
                \t\ttype ipv4_addr . inet_service\n\
                \t\telements = { 239.255.255.250 . 1900, 255.255.255.255 . 65001 }\n\
                \t}\n\
                \tset discovery_igmp {\n\
                \t\ttype ipv4_addr\n\
                \t\tflags interval\n\
                \t\tauto-merge\n\
                \t\telements = { 224.0.0.22 }\n\
                \t}\n";
    let passing = "\t\tfib daddr type unicast ip daddr . tcp dport @passes_v4 accept\n\
                   \t\tfib daddr type unicast ip6 daddr . tcp dport @passes_v6 accept\n\
                   \t\tip daddr . udp dport @discovery_udp drop\n\
                   \t\tip protocol igmp ip daddr @discovery_igmp drop\n";
    let chains = "\tchain refused {\n\
                  \t\tct state new log group 19526 snaplen 128 queue-threshold 1\n\
                  \t\treject\n\
                  \t}\n\
                  \tchain carrying {\n\
                  \t\ttype nat hook output priority -160; policy accept;\n\
                  \t\tip daddr 0.250.250.254 tcp dport 443 dnat ip to 0.250.250.254:41235\n\
                  \t\tip6 daddr fd00::7 tcp dport 443 dnat ip6 to [fd00::7]:41236\n\
                  \t}\n";
    for added in [sets, passing, chains] {
        assert!(rules.contains(added), "{added}\n{rules}");
    }
    let unreported = rules
        .replace(sets, "")
        .replace(passing, "")
        .replace(chains, "")
        .replace("goto refused", "reject");
    assert_eq!(unreported, INSIDE);
    assert!(!rules.contains("8080 dnat"), "{rules}");
}

/// The let-through passes ahead of every address refused, so it reaches the host's gateway,
/// but only where the namespace's routes class its address as one host, and only after the
/// resolver's own rules; nothing but the log chain refuses.
#[test]
fn the_let_through_passes_one_host_ahead_of_every_refusal_and_after_the_resolver() {
    let rules = within(
        TABLE,
        &two_networks(),
        &[],
        Some(reported(&[pass("172.17.0.1", 8080, 8080)], &NONE_DROPPED)),
        None,
    );
    let resolver = rules.find("ct original proto-dst 53 accept");
    let passes = rules.find("fib daddr type unicast ip daddr . tcp dport @passes_v4 accept");
    let barred = rules.find("ip daddr @barred_v4 goto refused");
    assert!(
        resolver.is_some() && resolver < passes && passes < barred,
        "{rules}"
    );
    let output = rules.split("\tchain refused").next().unwrap_or_default();
    assert!(!output.contains(" reject"), "{rules}");
    assert!(!output.contains("\treject"), "{rules}");
}

/// Reporting with no let-through and no discovery holds its sets and the carrying chain
/// empty, so the health check reads one shape.
#[test]
fn reporting_without_a_let_through_holds_its_sets_empty() {
    let rules = within(
        TABLE,
        &two_networks(),
        &[],
        Some(reported(&[], &NONE_DROPPED)),
        None,
    );
    assert!(
        rules.contains("\tset passes_v4 {\n\t\ttype ipv4_addr . inet_service\n\t}\n"),
        "{rules}"
    );
    assert!(
        rules.contains("\tset discovery_udp {\n\t\ttype ipv4_addr . inet_service\n\t}\n"),
        "{rules}"
    );
    assert!(
        rules.contains(
            "\tset discovery_igmp {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n\t}\n"
        ),
        "{rules}"
    );
    assert!(
        rules.contains(
            "\tchain carrying {\n\t\ttype nat hook output priority -160; policy accept;\n\t}\n"
        ),
        "{rules}"
    );
}

/// The discovery a service declares is dropped ahead of every refusal, and so never reaches
/// the chain logging refusals, while every other multicast or broadcast address is still
/// refused there: a declared SSDP search is dropped, an undeclared mDNS question is
/// refused and reported.
#[test]
fn declared_discovery_is_dropped_ahead_of_every_refusal_and_nothing_else_is() {
    let rules = within(
        TABLE,
        &two_networks(),
        &[],
        Some(reported(&[], &plex())),
        None,
    );
    let dropped_udp = rules.find("\t\tip daddr . udp dport @discovery_udp drop\n");
    let dropped_igmp = rules.find("\t\tip protocol igmp ip daddr @discovery_igmp drop\n");
    let barred = rules.find("ip daddr @barred_v4 goto refused");
    let shared = rules.find("fib daddr type { broadcast, multicast, anycast } goto refused");
    assert!(
        dropped_udp.is_some() && dropped_udp < dropped_igmp && dropped_igmp < barred,
        "{rules}"
    );
    assert!(barred < shared, "{rules}");
    assert!(
        rules.contains("elements = { 239.255.255.250 . 1900, 255.255.255.255 . 65001 }"),
        "{rules}"
    );
    assert!(!rules.contains("224.0.0.251"), "{rules}");
    assert_eq!(rules.matches(" drop\n").count(), 2, "{rules}");
    let output = rules.split("\tchain refused").next().unwrap_or_default();
    assert!(!output.contains("log group"), "{rules}");
}

/// The core's address and port.
const CORE: std::net::SocketAddrV4 =
    std::net::SocketAddrV4::new(Ipv4Addr::new(172, 17, 0, 1), 41234);

/// The one rule a ruleset gains where the core is let through.
const OPENED: &str =
    "\t\tfib daddr type unicast ip daddr 172.17.0.1 tcp dport 41234 ct state new accept\n";

/// Letting the core through adds one rule to the rules refusing every private address, after
/// the answers and the resolver and ahead of every refusal, and changes nothing else.
#[test]
fn the_core_is_let_through_on_one_address_and_port_ahead_of_every_refusal() {
    let hosts = addresses(&["172.17.0.1", "203.0.113.9"]);
    let open = ruleset(TABLE, &hosts, Some(CORE));
    assert_eq!(open.matches(OPENED).count(), 1, "{open}");
    assert_eq!(open.replace(OPENED, ""), ruleset(TABLE, &hosts, None));
    let (before, after) = open.split_once(OPENED).unwrap_or_default();
    assert!(before.contains("tcp dport 53 accept"), "{open}");
    assert!(!before.contains(" reject\n"), "{open}");
    assert_eq!(after.matches(" reject\n").count(), 3, "{open}");
}

/// Inside the stack too, the one rule comes after those keeping the resolver to the fence's
/// own questions and ahead of every other refusal.
#[test]
fn inside_the_stack_the_core_is_let_through_on_one_address_and_port() {
    let hosts = addresses(&["192.168.1.20", "2001:db8::7"]);
    let open = within(TABLE, &two_networks(), &hosts, None, Some(CORE));
    assert_eq!(open.matches(OPENED).count(), 1, "{open}");
    assert_eq!(open.replace(OPENED, ""), INSIDE);
    let (before, after) = open.split_once(OPENED).unwrap_or_default();
    assert!(before.contains("ct original proto-dst 53 accept"), "{open}");
    assert!(!before.contains("@barred_v4 reject"), "{open}");
    assert!(after.contains("ip daddr @barred_v4 reject"), "{open}");
}

/// The rules of the chain `ruleset` holds every connection the namespace opens to.
fn chained(ruleset: &str) -> Vec<&str> {
    ruleset
        .split("\tchain output {\n")
        .nth(1)
        .and_then(|chain| chain.split("\t}\n").next())
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .collect()
}

/// An address of the engine's host outside every network a fence holding its service inside
/// the stack is handed is refused though the fence is never handed it: nothing passes a new
/// connection by its address but the subnets, neighbour discovery on the namespace's own
/// link aside, and the last rule refuses the rest.
#[test]
fn inside_the_stack_a_host_address_outside_the_networks_is_refused_without_being_handed() {
    let networks = two_networks();
    let handed = addresses(&["172.20.0.1", "fd00:1::1"]);
    let left_out = addresses(&["192.168.1.20", "8.8.8.8", "fe80::1", "2606:4700:4700::1111"]);
    let every = [handed.clone(), left_out.clone()].concat();

    let ruleset = within(TABLE, &networks, &handed, None, None);
    let rules = chained(&ruleset);

    for address in left_out {
        assert!(
            networks
                .iter()
                .all(|one| super::masked(address, one.prefix) != Some(one.address)),
            "{address}"
        );
    }
    let passing: Vec<&str> = rules
        .iter()
        .copied()
        .filter(|rule| rule.ends_with(" accept") && rule.contains(" daddr "))
        .filter(|rule| !rule.contains("127.0.0.11") && !rule.contains("icmpv6"))
        .collect();
    assert_eq!(
        passing,
        ["ip daddr @inside_v4 accept", "ip6 daddr @inside_v6 accept"]
    );
    assert_eq!(rules.last(), Some(&"reject"));
    assert_eq!(
        rules,
        chained(&within(TABLE, &networks, &every, None, None))
    );
}

/// An address of the engine's host inside a range the fence of a fenced service refuses is
/// refused though the fence is never handed it: the range names it, and the rules are the
/// ones a fence handed it holds.
#[test]
fn a_host_address_inside_a_refused_range_is_refused_without_being_handed() {
    let handed = addresses(&["127.0.0.1", "8.8.8.8", "2606:4700:4700::1111"]);
    let left_out = addresses(&[
        "10.80.0.1",
        "100.64.0.9",
        "192.168.1.20",
        "fd00::7",
        "fe80::1",
    ]);
    let every = [handed.clone(), left_out.clone()].concat();
    let ranges: Vec<(IpAddr, u8)> = lemonfiber_outward::INTERNAL_V4
        .iter()
        .map(|(network, prefix)| (IpAddr::from(*network), *prefix))
        .chain(
            lemonfiber_outward::INTERNAL_V6
                .iter()
                .map(|(network, prefix)| (IpAddr::from(*network), *prefix)),
        )
        .collect();

    let held = ruleset(TABLE, &handed, None);

    for address in left_out {
        assert!(
            ranges.iter().any(|(network, prefix)| {
                super::masked(address, *prefix) == Some(*network)
                    && held.contains(&format!("{network}/{prefix}"))
            }),
            "{address}"
        );
    }
    assert_eq!(chained(&held), chained(&ruleset(TABLE, &every, None)));
}
