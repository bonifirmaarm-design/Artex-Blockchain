# syntax=docker/dockerfile:1
#
# Artex node and wallet image.
#
#   docker build -f docker/Dockerfile -t artex-node:local .
#   docker run --rm artex-node:local info
#
# Build stage: the pinned toolchain (rust-toolchain.toml) on Debian trixie.
# Runtime stage: Debian trixie slim, the two binaries, a non-root user.

FROM rust:1.97.0-slim-trixie AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p artex-node -p artex-wallet \
    && mkdir -p /out \
    && cp target/release/artex-node target/release/artex-wallet /out/

FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --user-group --home-dir /data --shell /usr/sbin/nologin artex \
    && mkdir -p /data /testnet \
    && chown artex:artex /data /testnet
COPY --from=build /out/artex-node /out/artex-wallet /usr/local/bin/
USER artex
WORKDIR /data
ENV RUST_LOG=info
# 30333: peer-to-peer (TCP), 8545: JSON-RPC (HTTP and WebSocket).
EXPOSE 30333 8545
ENTRYPOINT ["artex-node"]
CMD ["info"]
