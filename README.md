# csd-miner-standalone

Standalone CSD pool miner with **WebSocket transport** and **E2E encryption**.
All configuration via environment variables — no CLI flags, no config files.

## Architecture

```
┌──────────────┐     ┌──────────────┐     ┌──────────────────┐
│   Stratum    │────▶│   E2E Enc    │────▶│   WebSocket      │────▶ Pool
│   Protocol   │     │ X25519+AES   │     │   Transport      │     (wss://)
└──────────────┘     └──────────────┘     └──────────────────┘
       │
       ▼
┌──────────────┐
│   Mining     │
│   Backends   │──── CPU / CUDA / OpenCL
└──────────────┘
```

- **Transport**: `tokio-tungstenite` WebSocket (replaces raw TCP)
- **Encryption**: X25519 ECDH key exchange + AES-256-GCM per-message
- **Config**: 100% environment variables (`STATE_*`)
- **Protocol**: Stratum v1 JSON-RPC over encrypted WebSocket frames

## Prerequisites

- **Rust** ≥ 1.75 ([rustup](https://rustup.rs/))
- **OpenSSL / native TLS** (for `tokio-tungstenite` with `native-tls`)

```bash
# Install Rust (skip if already installed)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env
```

## Build

### CPU-only (no GPU toolchain needed)

```bash
cd csd-miner-standalone
cargo build --release
# Binary: target/release/csd-miner
```

### With GPU backends (future)

```bash
cargo build --release --features cuda        # NVIDIA
cargo build --release --features opencl      # AMD / other
cargo build --release --features "cuda,opencl"  # both
```

## Run

### 1. Create your `.env` file

```bash
cp .env.example .env
# Edit .env with your values
```

At minimum, set:

```bash
STATE_ADDRESS=your_40_hex_char_addr20_here
```

### 2. Run the miner

```bash
# Option A: source the .env file
source .env
cargo run --release

# Option B: pass env inline

# Option C: use a .env loader
cargo install cargo-dotenv
cargo dotenv -- cargo run --release
```

### 3. Run the built binary directly

```bash
source .env
./target/release/csd-miner
```

## Environment Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `STATE_ADDRESS` | ✅ | — | 40-hex payout address |
| `STATE_SERVER` | | `wss://pool.computesubstrate.org:443` | Pool WebSocket URL |
| `STATE_WORKER` | | hostname | Rig name for dashboard |
| `STATE_BACKEND` | | `auto` | `cpu` / `cuda` / `opencl` / `auto` |
| `STATE_DEVICE` | | `0` | GPU device index |
| `STATE_THREADS` | | cores-4 | CPU mining threads |
| `STATE_RESERVE` | | `4` | CPU threads reserved for OS |
| `STATE_BLOCKS` | | `560` | GPU blocks per launch |
| `STATE_THREADS_PER_BLOCK` | | `256` | GPU threads per block |
| `STATE_NONCES_PER_THREAD` | | `4096` | GPU nonces per thread |
| `STATE_CPU_THREADS` | | `16` | Dual-mining CPU threads |
| `STATE_CPU_SHARE` | | `0.4` | CPU nonce range fraction |
| `STATE_STATS_PORT` | | (disabled) | HTTP stats endpoint port |
| `STATE_STATS_BIND` | | `127.0.0.1` | Stats bind address |
| `STATE_STATS_PASSWORD` | | (none) | Stats auth token |
| `STATE_DISCORD_WEBHOOK` | | (none) | Discord webhook URL |
| `STATE_LOG_DIR` | | `logs` | Log directory |
| `RUST_LOG` | | `info` | Log level filter |

See [`.env.example`](.env.example) for the full annotated list.

## Docker

### Build image

```bash
docker build -t csd-miner .
```

### Run

```bash
docker run --rm \
  -e STATE_ADDRESS=your_addr20 \
  -e STATE_WORKER=docker-rig1 \
  csd-miner
```

### Docker Compose

```bash
# Edit .env, then:
docker compose up -d
```

## Project Structure

```
csd-miner-standalone/
├── Cargo.toml              ← dependencies & build profile
├── README.md               ← this file
├── .env.example            ← all env vars documented
├── Dockerfile              ← multi-stage container build
├── docker-compose.yml      ← one-command production deploy
├── build.sh                ← quick build script
└── src/
    ├── main.rs             ← entry point, mining loop
    ├── lib.rs              ← crate root, re-exports
    ├── config.rs           ← ALL config from env vars
    ├── crypto.rs           ← E2E: X25519 + AES-256-GCM
    ├── transport.rs        ← WebSocket transport layer
    ├── stratum/
    │   ├── mod.rs
    │   ├── protocol.rs     ← JSON-RPC wire types
    │   ├── client.rs       ← encrypted Stratum client
    │   └── mapping.rs      ← mining.notify → 84-byte header
    ├── backends/
    │   ├── mod.rs          ← MiningBackend trait
    │   └── cpu.rs          ← CPU SHA-256d backend
    └── core/
        ├── mod.rs
        ├── sha256d.rs      ← SHA-256d + SHA-NI fast path
        └── coinbase.rs     ← coinbase, merkle, header assembly
```

## E2E Encryption Protocol

Every Stratum message is encrypted before sending over WebSocket:

1. **Handshake** (unencrypted):
   ```
   Client → Pool:  {"type":"e2e_hello","client_pubkey":"<hex>"}
   Pool → Client:  {"type":"e2e_hello","ephemeral_pubkey":"<hex>"}
   ```
2. **Derive**: Both sides compute `shared_secret = X25519(ephemeral_secret, peer_pubkey)`, then `AES_key = HKDF-SHA256(shared_secret, "csd-pool-e2e-v1")`.
3. **Encrypted frames**:
   ```
   Client → Pool:  {"type":"e2e_data","payload":"<hex(nonce + AES-GCM(plaintext))>"}
   Pool → Client:  {"type":"e2e_data","payload":"<hex(nonce + AES-GCM(plaintext))>"}
   ```
4. **Plaintext** is the original JSON-RPC line (without trailing `\n`).

## License

PolyForm Perimeter License 1.0.0 — see [LICENSE](../LICENSE).

## Proxy (WebSocket ↔ TCP Bridge)

A Node.js proxy sits between the miner and the TCP backend:

```
Miner ──(WebSocket + E2E)──▶ Proxy ──(TCP plain)──▶ csd-us-east.lproute.com:8760
```

```bash
# Start proxy
cd proxy && npm install && npm start

# Point miner at proxy
```

See [proxy/README.md](proxy/README.md) for full configuration.
