# The door: a WireGuard tunnel that ends in this container, and the program
# behind it. Build from the repo's root:
#
#   docker build -f crates/door/Dockerfile -t strut-run-door .
#
# The tunnel needs the kernel's WireGuard (Linux 5.6 or later) and NET_ADMIN,
# which counts in this container's own network only. The program itself runs as
# nobody, with no capability at all.

FROM rust:1.97.1-alpine@sha256:3c38f3f82c2f3d73da3b38e18d279393a04cb43ddded0e35088a8c3324d40900 AS build
# aws-lc, the cryptography under rustls, is C.
RUN apk add --no-cache musl-dev cmake make gcc g++ linux-headers
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY vendor vendor
ARG TARGETARCH
# As in crates/strut-run/Dockerfile.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=strut-run-$TARGETARCH \
    find crates vendor -name '*.rs' -exec touch {} + \
    && cargo build --release --locked -p strut-run-door \
    && install -D target/release/strut-run-door /out/strut-run-door

# alpine:3.22.7
FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache wireguard-tools-wg setpriv \
    && mkdir -p /data /config /runner /tunnel \
    && chown 65532:65532 /data /config /runner && chmod 700 /data /tunnel
COPY --from=build /out/strut-run-door /usr/local/bin/strut-run-door
COPY crates/door/start crates/door/mac /usr/local/bin/
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/start"]
