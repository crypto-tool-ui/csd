//! E2E encryption layer for all Stratum messages.
//!
//! Protocol:
//!   1. Client generates ephemeral X25519 keypair
//!   2. Client sends its public key in "e2e_hello" frame
//!   3. Pool replies with its (static) public key
//!   4. Both derive: shared_secret = X25519(my_secret, peer_pubkey)
//!   5. AES-256 key = HKDF-SHA256(shared_secret, "csd-pool-e2e-v1", "aes-256-gcm-key")
//!   6. All subsequent messages: AES-256-GCM(plaintext, nonce)
//!
//! Wire format:
//!   [1 byte: nonce_len] [nonce_len bytes: nonce] [ciphertext + 16-byte GCM tag]

use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroize;

/// An E2E encrypted session. Holds the AES-256-GCM cipher derived from X25519 ECDH.
pub struct E2eSession {
    cipher: Aes256Gcm,
    counter: u64,
}

/// Generate an ephemeral X25519 keypair.
/// Returns (secret_bytes, public_bytes) — both 32 bytes.
pub fn generate_ephemeral_keypair() -> ([u8; 32], [u8; 32]) {
    let secret = EphemeralSecret::random_from_rng(OsRng);
    let pubkey = PublicKey::from(&secret);
    (secret.to_bytes(), pubkey.to_bytes())
}

/// Derive an E2E session from a raw ECDH shared secret.
pub fn from_shared_secret(shared_secret: &[u8]) -> E2eSession {
    let cipher = derive_cipher(shared_secret);
    E2eSession { cipher, counter: 0 }
}

/// Create a session from (my_secret, peer_pubkey) via X25519 ECDH.
pub fn derive_session(secret_bytes: [u8; 32], peer_pubkey_bytes: [u8; 32]) -> E2eSession {
    let secret = EphemeralSecret::from(secret_bytes);
    let peer_pk = PublicKey::from(peer_pubkey_bytes);
    let shared = secret.diffie_hellman(&peer_pk);
    from_shared_secret(shared.as_bytes())
}

impl E2eSession {
    /// Encrypt plaintext. Returns wire: [nonce_len(1) | nonce | ciphertext+tag].
    pub fn encrypt(&mut self, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.counter = self.counter.wrapping_add(1);
        let nonce_bytes = build_nonce(self.counter);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self
            .cipher
            .encrypt(nonce, plaintext)
            .map_err(|e| anyhow::anyhow!("E2E encrypt failed: {e}"))?;

        let mut out = Vec::with_capacity(1 + nonce_bytes.len() + ciphertext.len());
        out.push(nonce_bytes.len() as u8);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypt wire format back to plaintext.
    pub fn decrypt(&self, wire: &[u8]) -> anyhow::Result<Vec<u8>> {
        if wire.is_empty() {
            anyhow::bail!("E2E decrypt: empty frame");
        }
        let nonce_len = wire[0] as usize;
        if wire.len() < 1 + nonce_len + 16 {
            anyhow::bail!("E2E decrypt: frame too short");
        }
        let nonce_bytes = &wire[1..1 + nonce_len];
        let ciphertext = &wire[1 + nonce_len..];

        let nonce = Nonce::from_slice(nonce_bytes);
        self.cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| anyhow::anyhow!("E2E decrypt failed: {e}"))
    }
}

/// Derive AES-256-GCM cipher from raw ECDH shared secret via HKDF-SHA256.
fn derive_cipher(shared_secret: &[u8]) -> Aes256Gcm {
    let hk = Hkdf::<Sha256>::new(Some(b"csd-pool-e2e-v1"), shared_secret);
    let mut key = [0u8; 32];
    hk.expand(b"aes-256-gcm-key", &mut key)
        .expect("HKDF expand failed");
    let cipher = Aes256Gcm::new_from_slice(&key)
        .expect("AES-256-GCM key length is always 32");
    key.zeroize();
    cipher
}

/// Build a 12-byte nonce: "CSD!" + 8-byte BE counter.
fn build_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(b"CSD!");
    nonce[4..12].copy_from_slice(&counter.to_be_bytes());
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let (secret_a, pub_a) = generate_ephemeral_keypair();
        let (secret_b, pub_b) = generate_ephemeral_keypair();

        let mut session_a = derive_session(secret_a, pub_b);
        let mut session_b = derive_session(secret_b, pub_a);

        let msg = b"mining.subscribe";
        let encrypted = session_a.encrypt(msg).unwrap();
        let decrypted = session_b.decrypt(&encrypted).unwrap();
        assert_eq!(&decrypted, msg);
    }

    #[test]
    fn decrypt_with_wrong_key_fails() {
        let (secret_a, pub_a) = generate_ephemeral_keypair();
        let (_, pub_b) = generate_ephemeral_keypair();
        let (secret_c, _) = generate_ephemeral_keypair();

        let mut session_a = derive_session(secret_a, pub_b);
        let session_wrong = derive_session(secret_c, pub_a);

        let msg = b"test";
        let encrypted = session_a.encrypt(msg).unwrap();
        assert!(session_wrong.decrypt(&encrypted).is_err());
    }
}
