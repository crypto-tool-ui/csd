/**
 * E2E Encryption — mirrors the Rust crypto.rs module.
 *
 * Protocol:
 *   1. Client generates ephemeral X25519 keypair
 *   2. Client sends its public key in "e2e_hello" frame
 *   3. Proxy replies with its (static) public key
 *   4. Both derive: shared_secret = X25519(my_secret, peer_pubkey)
 *   5. AES-256 key = HKDF-SHA256(shared_secret, salt="csd-pool-e2e-v1", info="aes-256-gcm-key")
 *   6. All subsequent messages: AES-256-GCM(plaintext, nonce)
 *
 * Wire format:
 *   [1 byte: nonce_len] [nonce_len bytes: nonce] [ciphertext + 16-byte GCM tag]
 *   Nonce = "CSD!" (4 bytes) + counter (8 bytes big-endian)
 */

const crypto = require('crypto');

const HKDF_SALT = Buffer.from('csd-pool-e2e-v1');
const HKDF_INFO = Buffer.from('aes-256-gcm-key');

function generateKeypair() {
  const kp = crypto.generateKeyPairSync('x25519', {
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  return {
    privateKey: kp.privateKey.subarray(kp.privateKey.length - 32),
    publicKey: kp.publicKey.subarray(kp.publicKey.length - 32),
  };
}

function ecdh(privateKey, peerPublicKey) {
  const privObj = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657e042204', 'hex'), privateKey]),
    format: 'der',
    type: 'pkcs8',
  });
  const pubObj = crypto.createPublicKey({
    key: Buffer.concat([Buffer.from('302a300506032b657e032100', 'hex'), peerPublicKey]),
    format: 'der',
    type: 'spki',
  });
  return crypto.diffieHellman({ privateKey: privObj, publicKey: pubObj });
}

function derivePublicKey(privateKey) {
  const privObj = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657e042204', 'hex'), privateKey]),
    format: 'der',
    type: 'pkcs8',
  });
  const pubObj = crypto.createPublicKey(privObj);
  const der = pubObj.export({ type: 'spki', format: 'der' });
  return der.subarray(der.length - 32);
}

function deriveKey(sharedSecret) {
  return crypto.hkdfSync('sha256', sharedSecret, HKDF_SALT, HKDF_INFO, 32);
}

function buildNonce(counter) {
  const nonce = Buffer.alloc(12);
  nonce.write('CSD!', 0, 'ascii');
  nonce.writeBigUInt64BE(BigInt(counter), 4);
  return nonce;
}

function createSession(sharedSecret) {
  const aesKey = deriveKey(sharedSecret);
  let counter = 0;

  return {
    encrypt(plaintext) {
      counter++;
      const nonce = buildNonce(counter);
      const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, nonce, { authTagLength: 16 });
      const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const tag = cipher.getAuthTag();
      const wire = Buffer.alloc(1 + nonce.length + encrypted.length + tag.length);
      wire[0] = nonce.length;
      nonce.copy(wire, 1);
      encrypted.copy(wire, 1 + nonce.length);
      tag.copy(wire, 1 + nonce.length + encrypted.length);
      return wire;
    },

    decrypt(wire) {
      if (wire.length < 1 + 16 + 1) throw new Error('E2E decrypt: frame too short');
      const nonceLen = wire[0];
      if (wire.length < 1 + nonceLen + 16) throw new Error('E2E decrypt: frame too short');
      const nonce = wire.subarray(1, 1 + nonceLen);
      const ct = wire.subarray(1 + nonceLen);
      const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, nonce, { authTagLength: 16 });
      decipher.setAuthTag(ct.subarray(ct.length - 16));
      return Buffer.concat([decipher.update(ct.subarray(0, ct.length - 16)), decipher.final()]);
    },
  };
}

module.exports = { generateKeypair, ecdh, derivePublicKey, deriveKey, buildNonce, createSession };
