# The fence's image: the program that installs the rules, and nftables to install them.
#
# The build stage compiles a static binary for the platform being built. The image
# holds that binary, nftables and tini, and runs tini as its first process, so the
# fence holding the namespace ends on the engine's stop signal rather than waiting out
# the stop timeout. It runs as root because installing rules needs `NET_ADMIN`, which
# lemonfiber grants this container alone; the service behind it shares the namespace
# and holds no capability. Its health check asks the kernel whether the rules are in
# force. The program stands alone in `/lemonfiber` as well, which fills the volume lemonfiber
# mounts in each service whose program waits for its guard.

FROM rust:1.100.1-alpine3.22@sha256:f7a4adc938a20534620b9dc4f109444e28f0f2e23e2ceb913411eeeb94f3e732 AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked && cp target/release/fence /fence

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache nftables tini
COPY --from=build /fence /usr/local/bin/fence
COPY --from=build /fence /lemonfiber/fence
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 CMD ["/usr/local/bin/fence", "health"]
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/fence"]
