//! Kryptering i två lager med oberoende nycklar (beslut B15).
//!
//! AES-256-GCM innerst och XChaCha20-Poly1305 ytterst. Används av kuvertet
//! ([`crate::kuvert`]) och av enhetens lagring ([`crate::storage`]).
//!
//! Nycklar och nonce härleds tillsammans med HKDF-SHA-512. Hemligheten måste
//! vara ny för varje meddelande, så att en nonce aldrig upprepas.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::error::Error;

/// Nycklar och nonce för de två lagren.
pub(crate) struct LayerKeys(pub(crate) Zeroizing<[u8; 32 + 12 + 32 + 24]>);

impl LayerKeys {
    /// Härleder nycklarna ur en hemlighet som bara används en gång.
    pub(crate) fn derive(secret: &[u8], salt: &[u8], info: &[u8]) -> Self {
        let hk = Hkdf::<Sha512>::new(Some(salt), secret);
        let mut okm = Zeroizing::new([0u8; 100]);
        hk.expand(info, okm.as_mut())
            .expect("100 bytes ryms i HKDF-SHA-512");
        LayerKeys(okm)
    }
    fn aes(&self) -> (&[u8], &[u8]) {
        (&self.0[..32], &self.0[32..44])
    }
    fn xchacha(&self) -> (&[u8], &[u8]) {
        (&self.0[44..76], &self.0[76..100])
    }

    /// Krypterar. `aad` skyddas mot ändring men krypteras inte.
    pub(crate) fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let (k1, n1) = self.aes();
        let inner = Aes256Gcm::new_from_slice(k1)
            .expect("32 bytes")
            .encrypt(
                n1.try_into().expect("12 bytes"),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("AES-256-GCM");
        let (k2, n2) = self.xchacha();
        XChaCha20Poly1305::new_from_slice(k2)
            .expect("32 bytes")
            .encrypt(
                n2.try_into().expect("24 bytes"),
                Payload { msg: &inner, aad },
            )
            .expect("XChaCha20-Poly1305")
    }

    /// Dekrypterar. Fel nyckel eller en enda ändrad bit ger fel.
    pub(crate) fn decrypt(&self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        let (k2, n2) = self.xchacha();
        let inner = Zeroizing::new(
            XChaCha20Poly1305::new_from_slice(k2)
                .map_err(|_| Error::Decrypt)?
                .decrypt(
                    n2.try_into().map_err(|_| Error::Decrypt)?,
                    Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|_| Error::Decrypt)?,
        );
        let (k1, n1) = self.aes();
        Aes256Gcm::new_from_slice(k1)
            .map_err(|_| Error::Decrypt)?
            .decrypt(
                n1.try_into().map_err(|_| Error::Decrypt)?,
                Payload { msg: &inner, aad },
            )
            .map_err(|_| Error::Decrypt)
    }
}
