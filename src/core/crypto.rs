use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::Connection;
use zeroize::Zeroizing;

use super::{Result, Vault, VaultError};

impl Vault {
    pub(crate) fn encrypt_bytes(&self, key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| VaultError::Encryption("RNG failure".into()))?;

        let unbound_key = UnboundKey::new(&AES_256_GCM, key)
            .map_err(|_| VaultError::Encryption("invalid key".into()))?;
        let sealing_key = LessSafeKey::new(unbound_key);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut in_out = plaintext.to_vec();
        sealing_key
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
            .map_err(|_| VaultError::Encryption("seal failed".into()))?;

        let mut result = Vec::with_capacity(12 + in_out.len());
        result.extend_from_slice(&nonce_bytes);
        result.extend_from_slice(&in_out);
        Ok(result)
    }

    pub(crate) fn decrypt_bytes(&self, key: &[u8; 32], ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < 12 {
            return Err(VaultError::Encryption("ciphertext too short".into()));
        }

        let (nonce_bytes, encrypted) = ciphertext.split_at(12);
        let nonce_arr: [u8; 12] = nonce_bytes
            .try_into()
            .map_err(|_| VaultError::Encryption("invalid nonce".into()))?;

        let unbound_key = UnboundKey::new(&AES_256_GCM, key)
            .map_err(|_| VaultError::Encryption("invalid key".into()))?;
        let opening_key = LessSafeKey::new(unbound_key);
        let nonce = Nonce::assume_unique_for_key(nonce_arr);

        let mut in_out = Zeroizing::new(encrypted.to_vec());
        let plaintext = opening_key
            .open_in_place(nonce, Aad::empty(), &mut in_out)
            .map_err(|_| VaultError::Encryption("decryption failed -- wrong password?".into()))?;
        Ok(plaintext.to_vec())
    }

    /// Borrow the underlying SQLite connection (read-only use recommended when locked).
    #[must_use]
    pub fn db(&self) -> &Connection {
        &self.db
    }
}

/// Domain-separated AEAD keys for local records with authenticated metadata.
pub(crate) struct SealKey(LessSafeKey);
pub(crate) type CloudRelaySealKey = SealKey;

impl SealKey {
    pub(crate) fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| VaultError::Encryption("RNG failure".into()))?;
        let mut in_out = plaintext.to_vec();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut in_out,
            )
            .map_err(|_| VaultError::Encryption("seal failed".into()))?;
        let mut sealed = nonce.to_vec();
        sealed.extend_from_slice(&in_out);
        Ok(sealed)
    }

    pub(crate) fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if sealed.len() < 12 {
            return Err(VaultError::Encryption("ciphertext too short".into()));
        }
        let (nonce, encrypted) = sealed.split_at(12);
        let nonce = Nonce::try_assume_unique_for_key(nonce)
            .map_err(|_| VaultError::Encryption("invalid nonce".into()))?;
        let mut in_out = Zeroizing::new(encrypted.to_vec());
        let length = self
            .0
            .open_in_place(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| VaultError::Encryption("decryption failed".into()))?
            .len();
        in_out.truncate(length);
        Ok(in_out)
    }
}

#[cfg(test)]
impl SealKey {
    pub(crate) fn from_test_bytes(bytes: &[u8; 32]) -> Self {
        Self(LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, bytes).expect("valid key length"),
        ))
    }
}

impl Vault {
    /// Derive the refresh-token key. A locked vault fails closed with no fallback.
    pub(crate) fn cloud_relay_seal_key(&self) -> Result<CloudRelaySealKey> {
        CloudRelaySealKey::derive(self.ensure_unlocked()?)
    }
}

impl SealKey {
    /// HKDF-SHA256 from a master key. Password rotation uses it for both keys.
    pub(super) fn derive(master_key: &[u8; 32]) -> Result<Self> {
        Self::for_domain(master_key, b"wispkey-cloud-relay-refresh-v1")
    }

    pub(super) fn for_domain(master_key: &[u8; 32], domain: &[u8]) -> Result<Self> {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(master_key);
        let info = [domain];
        let okm = prk
            .expand(&info, &AES_256_GCM)
            .map_err(|_| VaultError::Encryption("key derivation failed".into()))?;
        Ok(Self(LessSafeKey::new(UnboundKey::from(okm))))
    }
}
