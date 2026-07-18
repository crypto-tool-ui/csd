/**
 * WebSocket ↔ TCP Bridge Proxy
 *
 * Uses a STATIC X25519 keypair for E2E encryption.
 * Miners discover the public key during the E2E handshake.
 * The private key stays in the proxy via PROXY_PRIVATE_KEY.
 *
 * Flow:
 *   1. Miner connects, sends e2e_hello with its ephemeral pubkey
 *   2. Proxy replies with e2e_hello containing its STATIC pubkey
 *   3. Both derive shared_secret via ECDH
 *   4. All messages encrypted with AES-256-GCM
 *
 * Env:
 *   PROXY_PRIVATE_KEY  — hex-encoded static X25519 private key (REQUIRED)
 *   WS_PORT            — WebSocket listen port (default: 8443)
 *   WS_HOST            — WebSocket bind address (default: 0.0.0.0)
 *   TCP_TARGET_HOST    — TCP backend host (default: csd-us-east.lproute.com)
 *   TCP_TARGET_PORT    — TCP backend port (default: 8760)
 */

const { WebSocketServer } = require('ws');
const { ecdh, createSession } = require('./crypto');
const TcpClient = require('./tcp-client');

// ── Config ───────────────────────────────────────────────────────────
const PROXY_PRIVATE_KEY_HEX = process.env.PROXY_PRIVATE_KEY;
if (!PROXY_PRIVATE_KEY_HEX) {
  console.error('PROXY_PRIVATE_KEY is required. Run: node src/generate-keypair.js');
  process.exit(1);
}
const PROXY_PRIVATE_KEY = Buffer.from(PROXY_PRIVATE_KEY_HEX, 'hex');
if (PROXY_PRIVATE_KEY.length !== 32) {
  console.error('PROXY_PRIVATE_KEY must be 32 bytes (64 hex chars)');
  process.exit(1);
}

const WS_PORT = parseInt(process.env.WS_PORT || '8443', 10);
const WS_HOST = process.env.WS_HOST || '0.0.0.0';
const TCP_HOST = process.env.TCP_TARGET_HOST || 'csd-us-east.lproute.com';
const TCP_PORT = parseInt(process.env.TCP_TARGET_PORT || '8760', 10);

// ── Stats ────────────────────────────────────────────────────────────
let totalConns = 0;
let activeConns = 0;
let totalMsgs = 0;

// ── Start ────────────────────────────────────────────────────────────
const wss = new WebSocketServer({ host: WS_HOST, port: WS_PORT });

console.log('═══════════════════════════════════════════');
console.log('  WebSocket ↔ TCP Bridge');
console.log(`  ws://  ${WS_HOST}:${WS_PORT}`);
console.log(`  tcp:// ${TCP_HOST}:${TCP_PORT}`);
console.log('═══════════════════════════════════════════');

wss.on('connection', (ws, req) => {
  totalConns++;
  activeConns++;
  const id = totalConns;
  const from = req.socket.remoteAddress;
  console.log(`[#${id}] connection from ${from} (active: ${activeConns})`);

  let session = null;
  let tcp = null;
  let ready = false;

  ws.on('message', (data) => {
    let msg;
    try {
      msg = JSON.parse(data.toString('utf8'));
    } catch {
      console.error(`[#${id}] bad JSON — dropping`);
      return;
    }

    // ── E2E Hello ────────────────────────────────────────────
    if (msg.type === 'e2e_hello' && !ready) {
      console.log(`[#${id}] E2E handshake`);

      // Reply with proxy's STATIC pubkey (same for every connection)
      const proxyPubKey = require('./crypto').derivePublicKey(PROXY_PRIVATE_KEY);
      ws.send(JSON.stringify({
        type: 'e2e_hello',
        ephemeral_pubkey: proxyPubKey.toString('hex'),
      }));

      // Derive shared secret from our static secret + client's ephemeral pubkey
      const clientPub = Buffer.from(msg.client_pubkey, 'hex');
      const sharedSecret = ecdh(PROXY_PRIVATE_KEY, clientPub);
      session = createSession(sharedSecret);

      // Connect TCP backend
      tcp = new TcpClient(TCP_HOST, TCP_PORT);
      tcp.connect().then(() => {
        console.log(`[#${id}] TCP connected`);
        ready = true;
        console.log(`[#${id}] bridge active`);
      }).catch((err) => {
        console.error(`[#${id}] TCP failed: ${err.message}`);
        ws.close(1011, 'backend unreachable');
      });

      // TCP → WS (encrypt before sending)
      tcp.on('message', (line) => {
        if (!session || ws.readyState !== 1) return;
        try {
          const encrypted = session.encrypt(Buffer.from(line, 'utf8'));
          ws.send(JSON.stringify({
            type: 'e2e_data',
            payload: encrypted.toString('hex'),
          }));
          totalMsgs++;
        } catch (err) {
          console.error(`[#${id}] TCP→WS error: ${err.message}`);
        }
      });

      tcp.on('close', () => {
        console.log(`[#${id}] TCP closed`);
        if (ws.readyState === 1) ws.close(1011, 'backend closed');
      });

      tcp.on('error', (err) => {
        console.error(`[#${id}] TCP error: ${err.message}`);
      });

      return;
    }

    // ── E2E Encrypted Data ───────────────────────────────────
    if (msg.type === 'e2e_data' && session && ready) {
      try {
        const wire = Buffer.from(msg.payload, 'hex');
        const plaintext = session.decrypt(wire).toString('utf8').trim();
        if (plaintext.length > 0 && tcp && tcp.connected) {
          tcp.send(plaintext);
          totalMsgs++;
        }
      } catch (err) {
        console.error(`[#${id}] decrypt error: ${err.message}`);
      }
      return;
    }

    console.warn(`[#${id}] unexpected: ${msg.type}`);
  });

  ws.on('close', (code) => {
    activeConns--;
    console.log(`[#${id}] WS closed (code=${code}) active: ${activeConns}`);
    if (tcp) tcp.close();
  });

  ws.on('error', (err) => {
    console.error(`[#${id}] WS error: ${err.message}`);
  });
});

// ── Stats heartbeat ──────────────────────────────────────────────────
setInterval(() => {
  if (activeConns > 0 || totalMsgs > 0) {
    console.log(`[stats] active=${activeConns} total=${totalConns} msgs=${totalMsgs}`);
  }
}, 60_000);

// ── Graceful shutdown ────────────────────────────────────────────────
const shutdown = () => {
  console.log('\n[proxy] shutting down...');
  wss.close(() => process.exit(0));
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
