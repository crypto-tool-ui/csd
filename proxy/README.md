# csd-proxy

WebSocket ↔ TCP bridge proxy. Sits between the encrypted miner and the
plain-text TCP Stratum backend.

```
Miner ──(WebSocket + E2E encryption)──▶ Proxy ──(TCP plain)──▶ Pool
```

## Quick start

```bash
cd proxy
npm install

# 1. Generate static keypair
node src/generate-keypair.js
# → copy PROXY_PRIVATE_KEY into .env

# 2. Start proxy
node src/server.js
```

## Configuration (env vars)

| Variable | Default | Description |
|---|---|---|
| `PROXY_PRIVATE_KEY` | (required) | Static X25519 private key (hex) |
| `WS_PORT` | `8443` | WebSocket listen port |
| `WS_HOST` | `0.0.0.0` | WebSocket bind address |
| `TCP_TARGET_HOST` | `csd-us-east.lproute.com` | Backend TCP host |
| `TCP_TARGET_PORT` | `8760` | Backend TCP port |

## Setup

1. Generate keypair: `node src/generate-keypair.js`
2. Set `PROXY_PRIVATE_KEY` in proxy env
3. Start proxy: `node src/server.js`
4. Point miner at proxy: `CSD_POOL_URL=ws://localhost:8443 ./csd-miner`

The miner automatically discovers the proxy's public key during the
E2E handshake — no manual key configuration needed on the miner side.
