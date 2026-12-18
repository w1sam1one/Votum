//! Nycklar och signaturer (ECDSA P-256, SHA-256).
//!
//! I prototypen ligger den privata nyckeln i minnet. På riktig hårdvara ska
//! den skapas i TPM och aldrig lämna den (beslut B7). P-256 är valt för att
//! TPM 2.0 stöder det.

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey as P256Signing, VerifyingKey as P256Verifying};
use rand::rngs::OsRng;

use crate::error::Error;

/// Privat nyckel. Går inte att skriva ut eller kopiera ut ur typen.
pub struct SigningKey(P256Signing);

/// Publik nyckel.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey(P256Verifying);

impl SigningKey {
    /// Skapar en ny nyckel från operativsystemets slumpkälla.
    pub fn generate() -> Self {
        SigningKey(P256Signing::random(&mut OsRng))
    }

    /// Den publika halvan.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(P256Verifying::from(&self.0))
    }

    /// Signerar ett meddelande. Ger 64 bytes.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let sig: Signature = self.0.sign(msg);
        sig.to_bytes().to_vec()
    }
}

impl VerifyingKey {
    /// Kontrollerar en signatur.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let sig = Signature::from_slice(sig).map_err(|_| Error::BadSignature)?;
        self.0.verify(msg, &sig).map_err(|_| Error::BadSignature)
    }

    /// Nyckeln som bytes (komprimerad SEC1, 33 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_encoded_point(true).as_bytes().to_vec()
    }

    /// Läser en nyckel från bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        P256Verifying::from_sec1_bytes(b)
            .map(VerifyingKey)
            .map_err(|_| Error::BadKey)
    }
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigningKey(<dold>)")
    }
}

impl std::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VerifyingKey({})", hex::encode(self.to_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signera_och_verifiera() {
        let k = SigningKey::generate();
        let sig = k.sign(b"hej");
        assert!(k.verifying_key().verify(b"hej", &sig).is_ok());
        assert_eq!(
            k.verifying_key().verify(b"hej!", &sig),
            Err(Error::BadSignature)
        );
        let other = SigningKey::generate();
        assert_eq!(
            other.verifying_key().verify(b"hej", &sig),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn nyckel_tur_och_retur() {
        let k = SigningKey::generate().verifying_key();
        assert_eq!(VerifyingKey::from_bytes(&k.to_bytes()).unwrap(), k);
        assert_eq!(VerifyingKey::from_bytes(b"skrap"), Err(Error::BadKey));
    }
}
