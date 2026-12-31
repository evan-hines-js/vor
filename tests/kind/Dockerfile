# syntax=docker/dockerfile:1
# The base image carries the toolchain rust-toolchain.toml pins, which the
# build then uses.
FROM rust:1.101.0-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19 AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang libclang-dev pkg-config libssl-dev libdbus-1-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY tools ./tools
COPY vendor ./vendor
ENV CARGO_BUILD_JOBS=4
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/usr/local/cargo/git --mount=type=cache,target=/src/target cargo build --locked --release -p vor-app --bin vor-headless && install -m 0755 target/release/vor-headless /vor-headless

FROM build AS tor-store-contract-tests
# Test-only dependencies are not necessarily cached by the production build.
# Compile with registry access, then run the contracts without a network.
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/usr/local/cargo/git --mount=type=cache,target=/src/target cargo test --locked --release -p vor-onion --features tor --lib --no-run
RUN --network=none --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/usr/local/cargo/git --mount=type=cache,target=/src/target cargo test --locked --offline --release -p vor-onion --features tor --lib real::

# The obfs4 pluggable transport, for bridged clients and the in-cluster bridges.
# The tag must resolve to the pinned commit; go.sum verifies every module.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS lyrebird
ARG LYREBIRD_VERSION=0.10.2
ARG LYREBIRD_COMMIT=0b5d00a0abb2ba558b242713be19a96b377a64fd
RUN git clone --depth 1 --branch "$LYREBIRD_VERSION" https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird.git /src/lyrebird && test "$(git -C /src/lyrebird rev-parse HEAD)" = "$LYREBIRD_COMMIT"
WORKDIR /src/lyrebird
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
RUN go mod download && go mod verify && go build -trimpath -ldflags="-s -w -X main.lyrebirdVersion=$LYREBIRD_VERSION" -o /lyrebird ./cmd/lyrebird

# Upstream Tor for the in-cluster bridges, from the signed release tarball whose
# SHA-256 is pinned here.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS tor-build
# releases: https://gitlab.torproject.org/tpo/core/tor
ARG TOR_VERSION=0.4.9.18
ARG TOR_SHA256=d40321e3b9fadd8783e2c9d1606586592f2c65184b1c6e81d1fbe3fd586cdc59
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl build-essential pkg-config libevent-dev libssl-dev zlib1g-dev && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/tor.tar.gz "https://archive.torproject.org/tor-package-archive/tor-${TOR_VERSION}.tar.gz" && echo "${TOR_SHA256}  /tmp/tor.tar.gz" | sha256sum -c - && mkdir -p /src && tar -xzf /tmp/tor.tar.gz -C /src
WORKDIR /src/tor-${TOR_VERSION}
RUN ./configure --prefix=/opt/tor --disable-asciidoc --disable-manpage --disable-html-manual --disable-unittests --disable-module-dirauth --disable-zstd --disable-lzma --disable-seccomp --disable-libscrypt && make -j4 && make install

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS bridge
RUN apt-get update && apt-get install -y --no-install-recommends libevent-2.1-7 libssl3 zlib1g && rm -rf /var/lib/apt/lists/* && useradd --uid 10002 --no-create-home --home-dir /var/lib/tor vor-bridge
COPY --from=tor-build /opt/tor /opt/tor
COPY --from=lyrebird /lyrebird /usr/local/bin/lyrebird
COPY tests/kind/bridge.torrc /etc/vor-bridge/torrc
USER 10002:10002
ENTRYPOINT ["/opt/tor/bin/tor", "-f", "/etc/vor-bridge/torrc"]

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS egress-tools
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 libdbus-1-3 iproute2 nftables python3 && rm -rf /var/lib/apt/lists/* && useradd --uid 10001 --create-home --home-dir /data vor
COPY tests/kind/egress.py /opt/vor-test/egress.py

FROM egress-tools AS runtime
COPY --from=build /vor-headless /usr/local/bin/vor-headless
COPY --from=lyrebird /lyrebird /usr/local/bin/lyrebird
USER 10001:10001
ENV HOME=/data
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/vor-headless"]
CMD ["--api-stdio"]
