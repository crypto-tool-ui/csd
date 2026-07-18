# ─────────────────────────────────────────────────────────────────────
# Multi-stage build: compile in Rust image, run in minimal image
# ─────────────────────────────────────────────────────────────────────

# Stage 1: Build
FROM rust:1.75-slim AS builder

RUN apt-get update && apt-get install -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
# Cache dependencies: create dummy src, build deps, then replace with real src
RUN mkdir src && echo "fn main() {}" > src/main.rs && echo "" > src/lib.rs && \
    cargo build --release 2>/dev/null; \
    rm -rf src

COPY src/ src/
RUN touch src/main.rs src/lib.rs && cargo build --release

# Stage 2: Runtime
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash miner
WORKDIR /home/miner

COPY --from=builder /app/target/release/csd-miner /usr/local/bin/csd-miner

USER miner

ENTRYPOINT ["csd-miner"]
