//! Dubbelhash: SHA-512 och SHA3-512 bredvid varandra (beslut B16).
//!
//! Allt som kärnan hashar (rivkanten, loggkedjan, sammanfattningar i
//! resultatet) går genom [`hash`]. Utdata är de två hasharna efter varandra,
//! 128 bytes. För att hitta en kollision måste en angripare hitta en
//! kollision i båda samtidigt, och de bygger på helt olika konstruktioner
//! (Merkle–Damgård respektive svamp). Även med Grovers algoritm på en
//! kvantdator har varje halva minst 256 bitars förbildsmotstånd.

use sha2::{Digest as _, Sha512};
use sha3::Sha3_512;

use crate::enc::Enc;

/// Längden på en dubbelhash i bytes.
pub const LEN: usize = 128;

/// En dubbelhash.
pub type Digest = [u8; LEN];

/// Hashar `data` under en domänsträng. Samma data under olika domäner ger
/// helt olika hashar.
pub fn hash(domain: &str, data: &[u8]) -> Digest {
    let msg = Enc::new(domain).bytes(data).finish();
    let mut out = [0u8; LEN];
    out[..64].copy_from_slice(&Sha512::digest(&msg));
    out[64..].copy_from_slice(&Sha3_512::digest(&msg));
    out
}

/// Kort, läsbart fingeravtryck av en hash, för protokoll och anslag:
/// de första 16 bytes i grupper om fyra hex-tecken.
pub fn fingerprint(d: &Digest) -> String {
    hex::encode(&d[..16])
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or("????"))
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn halvorna_ar_sha512_och_sha3_512() {
        let d = hash("x", b"m");
        let msg = Enc::new("x").bytes(b"m").finish();
        assert_eq!(&d[..64], Sha512::digest(&msg).as_slice());
        assert_eq!(&d[64..], Sha3_512::digest(&msg).as_slice());
    }

    #[test]
    fn domanen_spelar_roll() {
        assert_ne!(hash("a", b"m"), hash("b", b"m"));
    }

    #[test]
    fn fingeravtryck_har_fast_form() {
        let f = fingerprint(&hash("x", b"m"));
        assert_eq!(f.len(), 8 * 4 + 7);
    }
}
