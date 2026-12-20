# AGENTS.md — lemonfiber-fence

> **Start at the roadmap and board on [lemonfiber.app](https://lemonfiber.app),
> rendered from the report of where every unreleased version stands. Then the
> rules** every repository shares:
> [working in the repositories](https://github.com/lemonfiber/spec/blob/main/50-governance/working-in-the-repositories.md)
> and [the rules for agents](https://github.com/lemonfiber/spec/blob/main/50-governance/ai-contributors.md).
> This file holds only what is true of this repository.

## What this repo is

The fence: the container lemonfiber writes beside a service that fetches whatever address it is handed, holding that service's network namespace to rules refusing every private address. One Rust binary crate and one image carrying it, nftables and tini. See the spec:
[`30-repos/lemonfiber-fence.md`](https://github.com/lemonfiber/spec/blob/main/30-repos/lemonfiber-fence.md).

## The one rule you cannot break here

**The fence fails closed.** It reports healthy only once the kernel lists its table, and exits where the rules cannot be installed, it is handed no host address, or one it is handed cannot be read, so the service behind it never starts in a namespace the rules do not hold. A ruleset that lets a new connection through to loopback, a private, carrier-grade NAT, link-local, metadata, multicast or unique-local address, or to a host address it was handed, is a defect however it is reached. A connection out of the namespace's own loopback interface to any address but the resolver's, the engine's resolver on port 53, and the answers to connections others opened are the only things let through to such an address. The one exception is a fence holding its service inside the stack and reporting its refusals: it also lets a new TCP connection through to exactly each address and port of the let-through it is handed, each address one a network gives itself (private, shared, unique-local, or "this network" but its first), never loopback, link-local, multicast, broadcast or public. Such a fence may also drop, unreported, the link-local discovery it is handed, UDP and IGMP to an address in `224.0.0.0/24` or `239.255.255.250`, or UDP to `255.255.255.255`, which is dropping and never letting through. A fence reporting its refusals fails closed on its log too: it exits where it cannot listen for them or loses one.

## Code standards (enforced)

- `unsafe` is **forbidden**. No `unwrap`/`expect`/`panic`/`todo` in non-test code.
- **No lint suppressions in `src/`**: change the code or the rule, never `#[allow]`.
- The ranges the fence refuses are read from the core's `lemonfiber-outward`, the list its check on a name reads, plus the IPv6 ranges carrying an IPv4 address. Nothing a manifest says widens or narrows them.
- Every line outside `main.rs` is covered by a test.
