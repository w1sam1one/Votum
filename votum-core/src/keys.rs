//! Nycklar och signaturer: tre algoritmer på en gång (beslut B14).
//!
//! Varje signatur i VOTUM består av tre signaturer över samma meddelande:
//!
//! | Algoritm               | Standard  | Vilar på                    | Kvantsäker |
//! |------------------------|-----------|-----------------------------|------------|
//! | ML-DSA-87              | FIPS 204  | gitterproblem (Module-LWE)  | ja         |
//! | SLH-DSA-SHAKE-256f     | FIPS 205  | bara hashfunktionen SHAKE256| ja         |
//! | ECDSA P-521 / SHA-512  | FIPS 186-5| elliptiska kurvor           | nej        |
//!
//! Alla tre måste stämma. En angripare måste alltså knäcka gitterproblemet,
//! hashfunktionen *och* (i dag) elliptiska kurvor för att förfalska något.
//! ML-DSA-87 och SLH-DSA-256 är de högsta nivåerna i standarderna (NIST
//! kategori 5, motsvarar AES-256). SLH-DSA är med för att den bara bygger på
//! att hashfunktionen håller, det mest konservativa antagande som finns.
//! P-521 är med för att elliptiska kurvor är beprövade i decennier. Den är
//! den starkaste NIST-kurvan, ungefär 256 bitars klassisk säkerhet, och
//! valdes framför Ed448 (ungefär 224 bitar).
//!
//! SLH-DSA körs i varianten 256f ("fast"): samma säkerhetsnivå som 256s men
//! mycket snabbare signering, mot större signaturer.
//!
//! Varje delsignatur täcker också hela den sammansatta publika nyckeln, så
//! att ingen kan klippa ut en delsignatur och sätta ihop den med en annan
//! nyckel ("stripping").
//!
//! I prototypen ligger de privata nycklarna i minnet. På riktig hårdvara ska
//! de skapas i TPM eller HSM och aldrig lämna den (B7).

use ml_dsa::{EncodedVerifyingKey, Generate, Keypair, MlDsa87};
use p521::ecdsa::signature::{Signer, Verifier};
use slh_dsa::Shake256f;

use crate::enc::{Dec, Enc};
use crate::error::Error;
use crate::rng;

/// Kontextsträng för ML-DSA och SLH-DSA (FIPS 204/205), så att signaturerna
/// inte kan återanvändas av något annat system med samma nyckel.
const CTX: &[u8] = b"VOTUM/v2";

/// Privat nyckel. Går inte att skriva ut eller kopiera ut ur typen.
/// Delnycklarna nollställs i minnet när de släpps.
pub struct SigningKey {
    mldsa: ml_dsa::SigningKey<MlDsa87>,
    slh: slh_dsa::SigningKey<Shake256f>,
    ec: p521::ecdsa::SigningKey,
    public: VerifyingKey,
}

/// Publik nyckel: de tre publika delnycklarna.
#[derive(Clone)]
pub struct VerifyingKey {
    mldsa: ml_dsa::VerifyingKey<MlDsa87>,
    slh: slh_dsa::VerifyingKey<Shake256f>,
    ec: p521::ecdsa::VerifyingKey,
    bytes: Vec<u8>,
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl Eq for VerifyingKey {}

fn bound_message(key: &[u8], msg: &[u8]) -> Vec<u8> {
    Enc::new("VOTUM/v2/signatur").bytes(key).bytes(msg).finish()
}

impl SigningKey {
    /// Skapar en ny nyckel från operativsystemets slumpkälla.
    pub fn generate() -> Self {
        let mut r = rng::os();
        let mldsa = ml_dsa::SigningKey::<MlDsa87>::generate_from_rng(&mut r);
        let slh = slh_dsa::SigningKey::<Shake256f>::new(&mut r);
        let ec = p521::ecdsa::SigningKey::generate_from_rng(&mut r);
        let public = VerifyingKey::from_parts(
            mldsa.verifying_key(),
            slh.verifying_key(),
            *ec.verifying_key(),
        );
        SigningKey {
            mldsa,
            slh,
            ec,
            public,
        }
    }

    /// Den publika halvan.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.public.clone()
    }

    /// Signerar ett meddelande med alla tre algoritmerna.
    ///
    /// ML-DSA och SLH-DSA körs i sina slumpade ("hedged") varianter, så att
    /// ett fel i slumpkällan eller en felinjektion inte läcker nyckeln.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let m = bound_message(&self.public.bytes, msg);
        let mut r = rng::os();
        let s1 = self
            .mldsa
            .expanded_key()
            .sign_randomized(&m, CTX, &mut r)
            .expect("ML-DSA-signering")
            .encode();
        let opt_rand: [u8; 32] = rng::bytes();
        let s2 = self
            .slh
            .try_sign_with_context(&m, CTX, Some(&opt_rand))
            .expect("SLH-DSA-signering")
            .to_vec();
        let s3: p521::ecdsa::Signature = self.ec.sign(&m);
        Enc::new("VOTUM/v2/hybridsignatur")
            .bytes(&s1)
            .bytes(&s2)
            .bytes(&s3.to_bytes())
            .finish()
    }
}

impl VerifyingKey {
    fn from_parts(
        mldsa: ml_dsa::VerifyingKey<MlDsa87>,
        slh: slh_dsa::VerifyingKey<Shake256f>,
        ec: p521::ecdsa::VerifyingKey,
    ) -> Self {
        let bytes = Enc::new("VOTUM/v2/hybridnyckel")
            .bytes(&mldsa.encode())
            .bytes(&slh.to_bytes())
            .bytes(&ec.to_sec1_bytes())
            .finish();
        VerifyingKey {
            mldsa,
            slh,
            ec,
            bytes,
        }
    }

    /// Kontrollerar en signatur. Alla tre delsignaturerna måste stämma.
    /// Alla tre kontrolleras alltid, även när en redan har fallerat.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let (s1, s2, s3) = parse_sig(sig)?;
        let m = bound_message(&self.bytes, msg);
        let ok1 = self.mldsa.verify_with_context(&m, CTX, &s1);
        let ok2 = self.slh.try_verify_with_context(&m, CTX, &s2).is_ok();
        let ok3 = self.ec.verify(&m, &s3).is_ok();
        if ok1 & ok2 & ok3 {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }

    /// Nyckeln som bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Läser en nyckel från bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let mut d = Dec::new("VOTUM/v2/hybridnyckel", b).map_err(|_| Error::BadKey)?;
        let k1 = d.bytes().map_err(|_| Error::BadKey)?;
        let k2 = d.bytes().map_err(|_| Error::BadKey)?;
        let k3 = d.bytes().map_err(|_| Error::BadKey)?;
        d.finish().map_err(|_| Error::BadKey)?;
        let k1 = EncodedVerifyingKey::<MlDsa87>::try_from(k1).map_err(|_| Error::BadKey)?;
        let mldsa = ml_dsa::VerifyingKey::<MlDsa87>::decode(&k1);
        let slh = slh_dsa::VerifyingKey::<Shake256f>::try_from(k2).map_err(|_| Error::BadKey)?;
        let ec = p521::ecdsa::VerifyingKey::from_sec1_bytes(k3).map_err(|_| Error::BadKey)?;
        let key = VerifyingKey::from_parts(mldsa, slh, ec);
        // Bara en exakt, kanonisk kodning godkänns.
        if key.bytes != b {
            return Err(Error::BadKey);
        }
        Ok(key)
    }

    /// Kort fingeravtryck av nyckeln, för protokoll och registrering.
    pub fn fingerprint(&self) -> String {
        crate::hash::fingerprint(&crate::hash::hash("VOTUM/v2/nyckelavtryck", &self.bytes))
    }
}

type Sigs = (
    ml_dsa::Signature<MlDsa87>,
    slh_dsa::Signature<Shake256f>,
    p521::ecdsa::Signature,
);

fn parse_sig(sig: &[u8]) -> Result<Sigs, Error> {
    let bad = |_| Error::BadSignature;
    let mut d = Dec::new("VOTUM/v2/hybridsignatur", sig).map_err(bad)?;
    let s1 = d.bytes().map_err(bad)?;
    let s2 = d.bytes().map_err(bad)?;
    let s3 = d.bytes().map_err(bad)?;
    d.finish().map_err(bad)?;
    Ok((
        ml_dsa::Signature::<MlDsa87>::try_from(s1).map_err(|_| Error::BadSignature)?,
        slh_dsa::Signature::<Shake256f>::try_from(s2).map_err(|_| Error::BadSignature)?,
        p521::ecdsa::Signature::from_slice(s3).map_err(|_| Error::BadSignature)?,
    ))
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigningKey(<dold>)")
    }
}

impl std::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VerifyingKey({})", self.fingerprint())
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

    /// Byter ut en delsignatur mot motsvarande del från en annan signatur.
    fn splice(sig: &[u8], donor: &[u8], part: usize) -> Vec<u8> {
        let mut d1 = Dec::new("VOTUM/v2/hybridsignatur", sig).unwrap();
        let mut d2 = Dec::new("VOTUM/v2/hybridsignatur", donor).unwrap();
        let a = [
            d1.bytes().unwrap(),
            d1.bytes().unwrap(),
            d1.bytes().unwrap(),
        ];
        let b = [
            d2.bytes().unwrap(),
            d2.bytes().unwrap(),
            d2.bytes().unwrap(),
        ];
        let mut e = Enc::new("VOTUM/v2/hybridsignatur");
        for i in 0..3 {
            e = e.bytes(if i == part { b[i] } else { a[i] });
        }
        e.finish()
    }

    #[test]
    fn varje_delsignatur_kravs() {
        // Om en algoritm knäcks kan angriparen göra en giltig delsignatur
        // för ett eget meddelande. Det ska inte räcka.
        let k = SigningKey::generate();
        let vk = k.verifying_key();
        let real = k.sign(b"ratt");
        let forged = k.sign(b"falskt");
        for part in 0..3 {
            let mixed = splice(&real, &forged, part);
            assert_eq!(
                vk.verify(b"ratt", &mixed),
                Err(Error::BadSignature),
                "del {part}"
            );
        }
    }

    #[test]
    fn delsignatur_fran_annan_nyckel_godtas_inte() {
        let k = SigningKey::generate();
        let other = SigningKey::generate();
        let real = k.sign(b"m");
        let foreign = other.sign(b"m");
        for part in 0..3 {
            let mixed = splice(&real, &foreign, part);
            assert_eq!(
                k.verifying_key().verify(b"m", &mixed),
                Err(Error::BadSignature)
            );
        }
    }

    #[test]
    fn extra_bytes_efter_signaturen_avvisas() {
        let k = SigningKey::generate();
        let mut sig = k.sign(b"m");
        sig.push(0);
        assert_eq!(
            k.verifying_key().verify(b"m", &sig),
            Err(Error::BadSignature)
        );
    }
}
