# syntax=docker/dockerfile:1
#
# Wrath hub image: the Blood hub (wrathd, wrath, wrath-mcp) and Rune/WASM web app.
#
# Build:
#   docker build -f blood/Dockerfile -t wrath-blood .
# Run:
#   docker run -d --name wrath -p 127.0.0.1:8787:8787 -v wrath-data:/var/lib/wrath wrath
#   docker exec wrath wrathd token

# Keep equal to rust-toolchain.toml (used for the web UI) and blood/blood-toolchain.txt (hub).
ARG RUST_VERSION=1.100.0
ARG BLOOD_VERSION=0.0.30

# ---------------------------------------------------------------------------
# Hub, CLI, and MCP server (Blood)
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS hub

ARG BLOOD_VERSION

RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
        arm64) clang_ver=19 ;; \
        *) clang_ver=16 ;; \
    esac; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        binutils \
        ca-certificates \
        "clang-${clang_ver}" \
        curl \
        dpkg-dev \
        git \
        libsqlite3-dev \
        libssl-dev \
        "lld-${clang_ver}"; \
    rm -rf /var/lib/apt/lists/*; \
    ln -sf "/usr/bin/clang-${clang_ver}" /usr/local/bin/clang

WORKDIR /build
COPY blood/blood-toolchain.txt ./
COPY blood/scripts/install-blood.sh blood/scripts/sync-pkg.sh ./scripts/
COPY blood/scripts/patches ./scripts/patches
RUN test "$(tr -d ' \t\r\n' < blood-toolchain.txt)" = "${BLOOD_VERSION}" \
    && bash scripts/install-blood.sh /opt/blood \
    && bash scripts/sync-pkg.sh

COPY blood/workspace.blood ./
COPY blood/libs ./libs
COPY blood/apps/wrath ./apps/wrath
COPY blood/apps/wrath_mcp ./apps/wrath_mcp
COPY blood/apps/wrathd ./apps/wrathd
COPY blood/scripts/build-linux-static.sh ./scripts/build-linux-static.sh

RUN IN_CONTAINER=1 BLOOD_DIR=/opt/blood OUT_DIR=/build/out \
    BLOOD_JOBS="$(nproc)" bash scripts/build-linux-static.sh \
    && strip /build/out/wrathd /build/out/wrath /build/out/wrath-mcp

# ---------------------------------------------------------------------------
# Web app (Rune / WASM)
# ---------------------------------------------------------------------------
FROM rust:${RUST_VERSION}-slim-bookworm AS web

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY rust-toolchain.toml Cargo.toml ./
COPY apps/wrath-ui ./apps/wrath-ui
COPY crates/wrath-routines ./crates/wrath-routines
COPY crates/wrath-traits ./crates/wrath-traits
COPY crates/wrath-core ./crates/wrath-core
COPY crates/wrath-alloc-counter ./crates/wrath-alloc-counter

RUN rustup target add wasm32-unknown-unknown \
    && version=$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/"/, "", $3); print $3; exit }' apps/wrath-ui/Cargo.lock) \
    && cargo install wasm-bindgen-cli --version "$version" --locked \
    && apps/wrath-ui/web/build.sh /build/ui

# ---------------------------------------------------------------------------
# Runtime
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

ARG VERSION=dev
ARG REVISION=unknown

LABEL org.opencontainers.image.title="Wrath" \
      org.opencontainers.image.description="Self-hosted home automation hub (wrathd, wrath, wrath-mcp and web app)." \
      org.opencontainers.image.url="https://github.com/anomalyco/wrath" \
      org.opencontainers.image.source="https://github.com/anomalyco/wrath" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

# CA roots for outbound TLS (cloud integrations). Nothing else is needed at runtime.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 wrath \
    && useradd --system --uid 10001 --gid wrath \
        --home-dir /var/lib/wrath --shell /usr/sbin/nologin wrath \
    && install -d -o wrath -g wrath -m 0700 /var/lib/wrath \
    && install -d -o root -g root -m 0755 /etc/wrath /usr/share/wrath

COPY --from=hub /build/out/wrathd /usr/local/bin/wrathd
COPY --from=hub /build/out/wrath /usr/local/bin/wrath
COPY --from=hub /build/out/wrath-mcp /usr/local/bin/wrath-mcp
COPY --from=web /build/ui /usr/share/wrath/ui
COPY --chmod=0644 deploy/docker/wrath.toml /etc/wrath/wrath.toml

USER wrath:wrath
WORKDIR /var/lib/wrath

EXPOSE 8787

VOLUME ["/var/lib/wrath"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8787 && printf 'GET /v1/health HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && grep -qE '\"status\":\"(ok|degraded)\"' <&3"]

ENTRYPOINT ["/usr/local/bin/wrathd"]
CMD ["run"]