# lemonfiber-fence

The fence is a small container inside a [lemonfiber](https://github.com/lemonfiber/lemonfiber)
media stack. It stands beside a service that fetches whatever address it is
handed, such as a challenge solver driving a browser to the page an indexer sits
behind, and keeps that service off every private address: the machine itself,
the home network, the other services of the stack and a cloud's metadata
address.

This repository builds the container image `ghcr.io/lemonfiber/fence`. You do not
run it yourself: lemonfiber writes a fence beside each service that declares
`network = { fenced = true }`, and beside each service held inside the stack by
`network = { internal = true }`, and the bundle pins the image.

## Why it exists

A service told to fetch one address can be led to another. A browser follows
redirects and loads whatever a page names, so checking the first address is not
enough. The fence refuses the connection itself, in the network namespace the
service runs in, whatever led the service there.

## What it does

At start it installs nftables rules in the namespace it holds. Every new
connection is refused to each range the core's own check on a name refuses
(loopback, the private and carrier-grade NAT ranges, link-local and metadata,
documentation, benchmarking, multicast and reserved, IPv6 unique-local,
link-local and site-local), to every IPv6 range whose addresses carry an IPv4 one
(mapped, compatible, NAT64, 6to4 and Teredo), to each of the host's own
addresses, and to every address the namespace's own routes class as broadcast,
multicast or anycast. The ranges are read from the core's `lemonfiber-outward`, so the two
cannot disagree. A connection on the namespace's own loopback interface to any
address but the resolver's is let through, since it reaches nothing outside the
namespace, so a service whose parts talk to each other over it still runs. The
engine's resolver at `127.0.0.11` is let through on port 53 alone, so names still
resolve, and so are the answers to connections other services opened. It reads
the rules back, reports healthy, and then holds the namespace. Where any of that
fails, or it is handed no host address, it exits, so the service behind it never
starts unfenced.

Run as `fence stack`, beside a service held inside the stack, it holds the opposite
rules. A new connection passes only to an address inside the subnet of one of the
namespace's own networks that is neither that network's gateway, its own address, its
IPv4 broadcast address, one of the host's addresses nor an address the namespace's own
routes class as broadcast, multicast or anycast, out of the namespace's own loopback interface to any address but the
resolver's, and to the resolver on port 53, and every other is refused, so the service
reaches the stack's services and resolves their names, and reaches neither the host, the
network the host is on nor anywhere beyond. IPv6 neighbour discovery passes only to a
link-local or solicited-node address with a hop limit of 255, which finds an address on
the namespace's own link, opens no connection and never leaves that link. Where it is
handed no network, or an entry that is not a subnet holding its gateway, it exits.

Either way, the fence may be handed the one address and port the core listens on for the
stack's own services, while the operator allows the service behind it to reach the core. A
new TCP connection to exactly that address and port then passes ahead of every refusal, and
nothing else to that address does. The fence opens it only where its namespace's `/etc/hosts`
gives `host.docker.internal` that one IPv4 address, and only where the address is in
`10.0.0.0/8`, `100.64.0.0/10`, `172.16.0.0/12`, `192.168.0.0/16`, or `0.0.0.0/8` but its first.
Otherwise it stays closed, holds every other rule, and says why on standard error.

Run as `fence wait <port> <resolver> <program> <argument>…`, it guards nothing and starts a program late.
lemonfiber writes it ahead of the start of a service that runs inside another's network, such as
a torrent client behind a VPN, because after a restart of its own the engine starts the two at
once. It waits until the guard answers on that port, or on none where `-` is given, and until the
kernel itself refuses one byte sent out of each Ethernet interface of the network, over IPv4 and
IPv6, to a documentation address. Only rules in that network make the kernel refuse it, and only
the guard may set any, so a service cannot pretend to it. The byte is given one hop and ends on
this machine where nothing refuses it. Then it becomes the program, with the same process id,
user, environment and capabilities. Where the network is not held within 60 seconds it starts
nothing, says why on standard error and exits with 1. An interface with an IPv6 address the
kernel is still trying out counts as one that has it, so it has to be refused as well. Told to
stop while it waits, it ends at once. After five seconds it says on standard error
that the program is not started yet and why, and that it started once it did.

A guard may end on rules it reads from a file, the last of them refusing the engine's own
resolver at `127.0.0.11`, which asks from the machine itself. Where `<resolver>` is
`no-resolver`, that refusal is waited for as well; `-` says the guard has no such rule. Run as
`fence resolver`, it says the same of the network it is in: `refused`, or `open` and why.

lemonfiber hands it to those services in a volume the engine fills from `/lemonfiber` in this
image. Run as `fence program` with that volume mounted there, it prints `held` where the volume
holds this very program, whole and runnable by everybody, and why not where it does not.

Run as `fence try <seconds> <refusal> <address>… -- <program> <argument>…`, it tries a VPN login
in the guard's own image. lemonfiber runs it once, in a throwaway container of that image, with
the volume above mounted, before it keeps the login. The login is read from standard input, each
setting `NAME=value` and ended by a zero byte, so it is in no argument and in nothing the engine
says of the container. The fence starts itself beside the guard and becomes the program, which
stays the container's first process. What runs beside it asks the kernel, as `fence wait` does,
whether every way out but the tunnel is refused, and only then fetches each `<address>` in turn
with the image's own `wget`, until one answers with the address it was asked from. An answer
counts only where every other way out is refused after it as well. It prints one line: `taken`
with the address the tunnel comes out at, or alone where what answered was no address; `refused`
where a line the guard wrote holds `<refusal>`, which is `-` for a guard that writes none; and
`silent` with the last reason once `<seconds>` have passed. A wrong WireGuard key and a server
that is not there are both silent, since WireGuard answers neither. Nothing the guard writes is
passed on. With `-` in place of the addresses it asks nobody: it prints `taken` once the
tunnel's own interface received something while every other way out is refused, which only the
tunnel's far end can have sent. It then tells the guard to end, whether or not lemonfiber is
still there.

Asked to report its refusals, a fence held inside the stack also holds a let-through: each
name it is handed with a port, looked up once at start in the namespace's own `/etc/hosts`.
A new TCP connection to each address that file gives the name passes on that port alone,
ahead of every refusal, so a service reaches a stand-in at the host's gateway on the one
port it answers on and nothing else there. A third field carries a connection on the named
port to another port at the same address, so the stand-in need not hold the port the
service asks for. Only an address a network gives itself can be named: private, shared,
unique-local, or one of the "this network" range but its first, the one the engine gives
the host's gateway on some machines. Loopback, link-local and a cloud's metadata address,
multicast, broadcast, every IPv6 address carrying an IPv4 one and every public address are
refused, and so is a port that is not one number from 1 to 65535, so no value it is handed
opens the namespace in general. A name may be `*.<suffix>`, its suffix at least two labels,
looked up in `/etc/hosts` as it is written: it passes as any other name, and the fence
answers a question for the address of any name one label beneath that suffix itself, with
the addresses the file gives it and a time to live of 60 seconds, so a service reaching a
name it makes from its own address, as Plex makes `<address>.<hash>.plex.direct`, reaches
the stand-in. A question of any other type for such a name is refused and not reported.

Asked to report its refusals, a fence may also be handed the link-local discovery its
service sends whatever its settings say: UDP to an address and port, and IGMP to an
address. It drops each such packet ahead of every refusal, never letting it through and
never reporting it, and nothing else, so a service searching its link for devices, as Plex
searches for media devices and tuners, still has everything else it sends to a multicast or
broadcast address refused and reported. Only `224.0.0.0/24`, `239.255.255.250` and, for
UDP alone, `255.255.255.255` can be named, none of which a router forwards; any other
address, and every IPv6 one, makes the fence refuse to start.

Every refusal then goes through one chain that logs each new
connection it refuses over `NFLOG`, which the fence reads with the `NET_ADMIN` it already
holds, and it writes one line to standard error for each: `fence: refused connection
<address> <port>`, the port `-` for a protocol without ports, and `fence: refused question
<name>` for each question for a name neither the stack's nor the let-through's, the name
lowercase with every byte but a letter, digit, dot, hyphen or underscore written as `?`,
the root as `.` and a question it cannot read as `?`. No other line it writes begins
`fence: refused `, and none holds what a packet carried. It listens before its rules go in
and exits where it cannot listen or the kernel drops a refusal before it is read, so no
refusal goes unwritten. Without the setting asking for this, its rules and what it writes
are what they are for every other service held inside the stack.

The engine's resolver forwards a name it does not hold beyond the host, so a fence holding
its service inside the stack answers the namespace's DNS questions itself. Every question
asked of the resolver on port 53 is sent to the fence instead, which passes on only a
question for the IPv4 or IPv6 address of one of the stack's names it is handed and answers
every other refused without passing it on. It passes on a query of its own rather than the
one asked: the name written lowercase from the entry it matched, under an id it draws from
the system's secure random source, carrying no flag but whether recursion was asked for,
and gives the answer back under the id and question asked, so no bit the service chose
reaches the resolver, which may forward even a stack name beyond the host while that
service is stopped. The question is sent on before the filter sees it, and the filter refuses
every packet to the resolver that does not carry the fence's mark, on the packet and on its
connection, before it passes anything on an open connection, so only the fence's own
sockets reach the resolver. A process can set that mark only while it holds `NET_ADMIN` or
`NET_RAW`, so the fence relies on no container sharing the namespace but itself holding
either: lemonfiber gives `NET_ADMIN` to the fence alone and `NET_RAW` to none of them, and
refuses a stack-only service whose shape would grant either or that another service could
run inside.

Run as `fence present <standing>`, it asks one host outside whether it takes a secret, in a
throwaway container on the network of the service the secret is for. The request is read from
standard input as `NAME=value` parts, each ended by a zero byte: `URL`, https at a public name
with no query; `HEADER`, as `Name: value`, for each header; `JSON`, which makes it a `POST`; and
`THROUGH`, the egress that carries its service, where it has one. The standing says what the
network is held to: `open` where something else already holds it or nothing has to, `guarded`
where every way out but a guard's tunnel has to be refused first, and `refusing` where it puts
the rules refusing every private address in place itself. It connects only to a host at public
addresses alone, holds the host to the authorities in
`/etc/ssl/certs/ca-certificates.crt`, follows no redirect, ends within 20 seconds, and prints
`answered` and the status, or `silent` and why. Nothing else of the answer, and nothing of the
request, is printed.

## How the stack runs it

| | |
| --- | --- |
| Settings | `LEMONFIBER_FENCE_HOST_ADDRESSES`: the host's own addresses, separated by commas or spaces, refused beside every private range. Required: the fence refuses to start without at least one |
| Settings, inside the stack | `LEMONFIBER_FENCE_NETWORKS`, read by `fence stack`: each of the namespace's own networks as the engine gave it, its subnet and gateway joined by `=`, such as `172.20.0.0/16=172.20.0.1`, separated by commas or spaces. Required: the fence refuses to start without at least one, or with a gateway outside its subnet |
| Reporting, inside the stack | `LEMONFIBER_FENCE_REPORTED`, read by `fence stack`: set to `refusals`, the fence holds the let-through and writes a line for each refusal. Optional: unset, it reports nothing; any other value refuses to start |
| Let-through, inside the stack | `LEMONFIBER_FENCE_PASSES`, read by `fence stack` while it reports its refusals: entries `<name>:<port>` or `<name>:<port>:<carried-to>`, separated by commas or spaces, each name, or `*.<suffix>` with a suffix of at least two labels, looked up in `/etc/hosts`. Optional: unset or empty lets nothing through. It refuses to start where it is set without reporting, an entry does not read so, a name is not in the file or is given an address it cannot reach, or one name and port is carried two ways |
| The core | `LEMONFIBER_FENCE_CORE`: the IPv4 address and port of the core's listener, joined by `:`, such as `172.17.0.1:41234`. Optional: unset opens nothing. Where the namespace's `/etc/hosts` does not give `host.docker.internal` that one address, or no network gives itself such an address, the fence starts closed to it; where it is not one address and one port, the fence refuses to start |
| Names, inside the stack | `LEMONFIBER_FENCE_NAMES`, read by `fence stack`: the names of the stack's services a question may ask for, separated by commas or spaces. Required: the fence refuses to start without it |
| Privilege | `NET_ADMIN` alone, which lemonfiber grants the fence and never the service behind it |
| Discovery dropped, inside the stack | `LEMONFIBER_FENCE_DISCOVERY`, read by `fence stack` while it reports its refusals: entries `udp:<address>:<port>` or `igmp:<address>`, separated by commas or spaces. Optional: unset or empty drops nothing. It refuses to start where it is set without reporting, an entry does not read so, or an address is outside `224.0.0.0/24` and `239.255.255.250`, or for `udp` also `255.255.255.255` |
| Whether the engine's containers can hold the rules | `fence nftables`, run once by lemonfiber before it starts a fenced service, in a container of its own with no network, every capability dropped but `NET_ADMIN` and a read-only root filesystem, puts the fence's ruleset in place under a table of its own, `lemonfiber_fence_probe`, reads it back and takes it away again. It prints `held` and exits zero where all of that succeeded, and prints why not and exits non-zero where it did not, so lemonfiber refuses to start the service naming why. `fence nftables reported` does the same with the ruleset holding a service inside the stack and reporting its refusals, a let-through passing one port and carrying another and discovery of each kind dropped among it, after binding a listener for its refusals, and answers the same way: `held` and zero, or why not and exit 1 where the engine's containers cannot hold those rules; an argument it does not know exits 2 |
| The host's addresses | `fence addresses`, run once by lemonfiber on the engine's host network with every capability dropped and a read-only root filesystem, prints each address the host holds as its own, one to a line. It reads them twice: every IPv4 address any routing table in `/proc/net/fib_trie` marks local and every IPv6 address `/proc/net/if_inet6` lists, and every address `ip -o addr` lists. It answers only where the two agree. It exits non-zero where they differ, where either holds a line it does not read, where a table marks local a whole range the fence would not refuse anyway, or where it finds no address. The one range it passes over is a local route covering every address in a numbered table: that is policy routing handing marked traffic to a transparent proxy, not an address the host holds |
| Where a container reaches the host | `fence gateway`, run once by lemonfiber in a container of its own with no network, every capability dropped, a read-only root filesystem and `host.docker.internal` as the engine's host gateway, prints the one IPv4 address its `/etc/hosts` gives that name, and on a second line why a fence would stay closed to it, where it would. Where the file gives none or more than one, it prints why and exits non-zero |
| Whether a service reaches the core | `fence reach <port>`, run once by lemonfiber in a throwaway container joined to the service's network namespace, with every capability dropped and a read-only root filesystem, opens one connection to the address `/etc/hosts` gives `host.docker.internal` on that port, sends nothing and closes it. It prints `reached` and exits zero, or `unreached` and why and exits 1; anything but one port exits 2 |
| The host's render group | `fence render-group`, run once by lemonfiber with the engine's host's `/dev/dri` mounted read-only, every capability dropped and a read-only root filesystem, prints the id of the group owning the render devices under `/dev/dri`, or nothing where there is no `/dev/dri` or no render device in it. It exits non-zero where `/dev/dri` cannot be read or its render devices are owned by more than one group |
| A service that publishes no port | `fence ask <method> <port> <path>`, run once by lemonfiber in a throwaway container joined to the network namespace of a service that publishes no port on the host, with every capability dropped and a read-only root filesystem, asks `127.0.0.1` at that port on that path, follows no redirect, reads at most 64 KiB of the answer and prints its status, its `content-type` and its body, one after the other. It exits non-zero, naming why, where the request is not one it can send or nothing answers |
| Health check | `fence health`, which asks the kernel whether the table, its chains and every set and rule of one of its rulesets are still in force whole |
| The service behind it | Written into the fence's network namespace, started once the fence is healthy, and restarted with it |

## Building and testing

You need Rust (the version in [`rust-toolchain.toml`](rust-toolchain.toml)) and
Docker.

```sh
cargo test
docker build -t fence .
```

Images are published on the release train, and the bundle pins the digest each
tag published.
