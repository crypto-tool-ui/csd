/**
 * Generate a static X25519 keypair for the proxy.
 *
 * Usage:
 *   node src/generate-keypair.js
 *
 * Output:
 *   Prints the private key (for the proxy) and public key.
 *   Copy PROXY_PRIVATE_KEY into the proxy's environment.
 *   The miner discovers the public key automatically during E2E handshake.
 */

const { generateKeypair } = require('./crypto');

const kp = generateKeypair();

console.log('═══════════════════════════════════════════');
console.log('  E2E Keypair generated');
console.log('═══════════════════════════════════════════');
console.log();
console.log('  PROXY_PRIVATE_KEY=' + kp.privateKey.toString('hex'));
console.log();
console.log('  ↑ Copy this into proxy env (.env or export)');
console.log('  ↑ Miners auto-discover the public key via handshake');
console.log('═══════════════════════════════════════════');
