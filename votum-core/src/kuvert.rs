//! Krypterat och signerat kuvert för allt som lämnar röstningsenheten (B15).
//!
//! Exporten (resultat, röstposter, använda kort och logg) ligger på ett
//! USB-minne mellan vallokalen och valnämnden. Kuvertet ser till att den som
//! hittar, kopierar eller byter ut minnet varken kan läsa eller ändra något.
//!
//! Så här byggs kuvertet:
//!
//! 1. **Nyckelutbyte, tre oberoende vägar.** Enheten kapslar in en nyckel
//!    till valnämnden med ML-KEM-1024 (FIPS 203, gitter) och med Classic
//!    McEliece 8192128 (koder, ISO/IEC 18033-2-förslag, kategori 5), och gör
//!    samtidigt ett ECDH P-521 med en engångsnyckel. Alla tre hemligheterna
//!    går in i HKDF-SHA-512 tillsammans med allt som är publikt i kuvertet.
//!    För att läsa måste en angripare knäcka alla tre. Classic McEliece är
//!    det äldsta kvantsäkra systemet (1978) och har klarat sig i över 45 år;
//!    priset är en publik nyckel på 1,3 MB.
//! 2. **Kryptering i två lager.** Innehållet krypteras först med AES-256-GCM
//!    och sedan en gång till med XChaCha20-Poly1305, med oberoende nycklar.
//!    Två helt olika chiffer (blockchiffer respektive strömchiffer). Varje
//!    lager har 256-bitars nyckel, som även med Grovers algoritm ger ungefär
//!    128 bitars säkerhet mot en kvantdator.
//! 3. **Signatur utanpå.** Enheten signerar hela kuvertet med
//!    hybridsignaturen (B14). Valnämnden kontrollerar signaturen innan den
//!    försöker öppna något, så ett utbytt kuvert avvisas direkt.
//!
//! Varje kuvert har egna nycklar, så nonce kan härledas och aldrig upprepas.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use chacha20poly1305::XChaCha20Poly1305;
use classic_mceliece_rust as mceliece;
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::MlKem1024;
use p521::ecdh::EphemeralSecret;
use p521::elliptic_curve::Generate;
use sha2::Sha512;
use zeroize::{Zeroize, Zeroizing};

use crate::enc::{Dec, Enc};
use crate::error::Error;
use crate::keys::{SigningKey, VerifyingKey};
use crate::rng;

/// Valnämndens privata krypteringsnyckel.
///
/// I ett riktigt val ska den delas mellan flera ledamöter så att ingen ensam
/// kan öppna kuverten (B7). Prototypen har den i ett stycke.
pub struct BoardSecretKey {
    kem: ml_kem::DecapsulationKey<MlKem1024>,
    mce: mceliece::SecretKey<'static>,
    ec: p521::SecretKey,
    public: BoardPublicKey,
}

/// Valnämndens publika krypteringsnyckel. Läggs in i varje röstningsenhet
/// före valet.
#[derive(Clone)]
pub struct BoardPublicKey {
    kem: ml_kem::EncapsulationKey<MlKem1024>,
    mce: std::sync::Arc<mceliece::PublicKey<'static>>,
    ec: p521::PublicKey,
    bytes: Vec<u8>,
}

impl PartialEq for BoardPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl Eq for BoardPublicKey {}

impl BoardSecretKey {
    /// Skapar ett nytt nyckelpar från operativsystemets slumpkälla.
    pub fn generate() -> Self {
        let mut r = rng::os();
        let (kem, ek) = MlKem1024::generate_keypair_from_rng(&mut r);
        let (mce_pk, mce) = mceliece::keypair_boxed(&mut rand_core_06::OsRng);
        let ec = p521::SecretKey::generate_from_rng(&mut r);
        let public = BoardPublicKey::from_parts(ek, mce_pk, ec.public_key());
        BoardSecretKey {
            kem,
            mce,
            ec,
            public,
        }
    }

    /// Den publika halvan.
    pub fn public_key(&self) -> BoardPublicKey {
        self.public.clone()
    }
}

impl BoardPublicKey {
    fn from_parts(
        kem: ml_kem::EncapsulationKey<MlKem1024>,
        mce: mceliece::PublicKey<'static>,
        ec: p521::PublicKey,
    ) -> Self {
        let bytes = Enc::new("VOTUM/v2/kuvertnyckel")
            .bytes(&kem.to_bytes())
            .bytes(mce.as_ref())
            .bytes(&ec.to_sec1_bytes())
            .finish();
        BoardPublicKey {
            kem,
            mce: std::sync::Arc::new(mce),
            ec,
            bytes,
        }
    }

    /// Nyckeln som bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Läser en nyckel från bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let bad = |_| Error::BadKey;
        let mut d = Dec::new("VOTUM/v2/kuvertnyckel", b).map_err(bad)?;
        let k1 = d.bytes().map_err(bad)?;
        let k2 = d.bytes().map_err(bad)?;
        let k3 = d.bytes().map_err(bad)?;
        d.finish().map_err(bad)?;
        let kem =
            ml_kem::EncapsulationKey::<MlKem1024>::new_from_slice(k1).map_err(|_| Error::BadKey)?;
        let mce: Box<[u8; mceliece::CRYPTO_PUBLICKEYBYTES]> = k2
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| Error::BadKey)?;
        let ec = p521::PublicKey::from_sec1_bytes(k3).map_err(|_| Error::BadKey)?;
        let key = BoardPublicKey::from_parts(kem, mceliece::PublicKey::from(mce), ec);
        if key.bytes != b {
            return Err(Error::BadKey);
        }
        Ok(key)
    }
}

/// Ett förseglat kuvert: krypterat innehåll och avsändarens signatur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// Rubrik och krypterat innehåll.
    pub body: Vec<u8>,
    /// Avsändarens hybridsignatur över `body`.
    pub sig: Vec<u8>,
}

impl Sealed {
    /// Hela kuvertet som bytes, så som det skrivs till USB-minnet.
    pub fn to_bytes(&self) -> Vec<u8> {
        Enc::new("VOTUM/v2/kuvertfil")
            .bytes(&self.body)
            .bytes(&self.sig)
            .finish()
    }

    /// Läser ett kuvert från bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let mut d = Dec::new("VOTUM/v2/kuvertfil", b)?;
        let body = d.bytes()?.to_vec();
        let sig = d.bytes()?.to_vec();
        d.finish()?;
        Ok(Sealed { body, sig })
    }
}

/// Nycklar och nonce för de två lagren, härledda ur båda delhemligheterna.
struct LayerKeys(Zeroizing<[u8; 32 + 12 + 32 + 24]>);

impl LayerKeys {
    fn derive(kem_secret: &[u8], mce_secret: &[u8], ec_secret: &[u8], header: &[u8]) -> Self {
        let mut ikm = Zeroizing::new(Vec::with_capacity(
            kem_secret.len() + mce_secret.len() + ec_secret.len(),
        ));
        ikm.extend_from_slice(kem_secret);
        ikm.extend_from_slice(mce_secret);
        ikm.extend_from_slice(ec_secret);
        let hk = Hkdf::<Sha512>::new(Some(b"VOTUM/v2/kuvert/hkdf-salt"), &ikm);
        let mut okm = Zeroizing::new([0u8; 100]);
        hk.expand(header, okm.as_mut())
            .expect("100 bytes ryms i HKDF-SHA-512");
        LayerKeys(okm)
    }
    fn aes(&self) -> (&[u8], &[u8]) {
        (&self.0[..32], &self.0[32..44])
    }
    fn xchacha(&self) -> (&[u8], &[u8]) {
        (&self.0[44..76], &self.0[76..100])
    }
}

fn header(
    context: &[u8],
    recipient: &BoardPublicKey,
    kem_ct: &[u8],
    mce_ct: &[u8],
    eph: &[u8],
) -> Vec<u8> {
    // Mottagarens nyckel ingår som dubbelhash: den är 1,3 MB.
    let to = crate::hash::hash("VOTUM/v2/kuvertmottagare", &recipient.bytes);
    Enc::new("VOTUM/v2/kuvert")
        .bytes(context)
        .bytes(&to)
        .bytes(kem_ct)
        .bytes(mce_ct)
        .bytes(eph)
        .finish()
}

/// Krypterar och signerar `plaintext` till valnämnden.
///
/// `context` binder kuvertet till sitt sammanhang (val, distrikt, enhet).
/// Samma kontext måste anges när kuvertet öppnas.
pub fn seal(
    plaintext: &[u8],
    context: &[u8],
    recipient: &BoardPublicKey,
    sender: &SigningKey,
) -> Sealed {
    let mut r = rng::os();
    let (kem_ct, kem_ss) = recipient.kem.encapsulate_with_rng(&mut r);
    let (mce_ct, mce_ss) = mceliece::encapsulate_boxed(&recipient.mce, &mut rand_core_06::OsRng);
    let eph = EphemeralSecret::generate_from_rng(&mut r);
    let eph_pub = eph.public_key().to_sec1_bytes();
    let ec_ss = eph.diffie_hellman(&recipient.ec);
    let head = header(context, recipient, &kem_ct, mce_ct.as_ref(), &eph_pub);
    let keys = LayerKeys::derive(&kem_ss, mce_ss.as_ref(), ec_ss.raw_secret_bytes(), &head);

    let (k1, n1) = keys.aes();
    let inner = Aes256Gcm::new_from_slice(k1)
        .expect("32 bytes")
        .encrypt(
            n1.try_into().expect("12 bytes"),
            Payload {
                msg: plaintext,
                aad: &head,
            },
        )
        .expect("AES-256-GCM");
    let (k2, n2) = keys.xchacha();
    let outer = XChaCha20Poly1305::new_from_slice(k2)
        .expect("32 bytes")
        .encrypt(
            n2.try_into().expect("24 bytes"),
            Payload {
                msg: &inner,
                aad: &head,
            },
        )
        .expect("XChaCha20-Poly1305");

    let body = Enc::new("VOTUM/v2/kuvertkropp")
        .bytes(&head)
        .bytes(&outer)
        .finish();
    let sig = sender.sign(&body);
    Sealed { body, sig }
}

/// Kontrollerar avsändarens signatur och öppnar kuvertet.
///
/// Signaturen kontrolleras först. Ett kuvert från fel avsändare, för fel
/// sammanhang eller till fel mottagare öppnas aldrig.
pub fn open(
    sealed: &Sealed,
    context: &[u8],
    recipient: &BoardSecretKey,
    sender: &VerifyingKey,
) -> Result<Vec<u8>, Error> {
    sender.verify(&sealed.body, &sealed.sig)?;

    let mut d = Dec::new("VOTUM/v2/kuvertkropp", &sealed.body)?;
    let head = d.bytes()?;
    let outer = d.bytes()?;
    d.finish()?;

    let mut h = Dec::new("VOTUM/v2/kuvert", head)?;
    let ctx = h.bytes()?;
    let to = h.bytes()?;
    let kem_ct = h.bytes()?;
    let mce_ct = h.bytes()?;
    let eph = h.bytes()?;
    h.finish()?;
    let me = crate::hash::hash("VOTUM/v2/kuvertmottagare", &recipient.public.bytes);
    if ctx != context || to != me.as_slice() {
        return Err(Error::Decrypt);
    }

    let kem_ss = recipient
        .kem
        .decapsulate_slice(kem_ct)
        .map_err(|_| Error::Decrypt)?;
    let mce_ct: [u8; mceliece::CRYPTO_CIPHERTEXTBYTES] =
        mce_ct.try_into().map_err(|_| Error::Decrypt)?;
    let mce_ss = mceliece::decapsulate_boxed(&mce_ct.into(), &recipient.mce);
    let eph = p521::PublicKey::from_sec1_bytes(eph).map_err(|_| Error::Decrypt)?;
    let ec_ss = p521::ecdh::diffie_hellman(recipient.ec.to_nonzero_scalar(), eph.as_affine());
    let keys = LayerKeys::derive(&kem_ss, mce_ss.as_ref(), ec_ss.raw_secret_bytes(), head);

    let (k2, n2) = keys.xchacha();
    let mut inner = XChaCha20Poly1305::new_from_slice(k2)
        .map_err(|_| Error::Decrypt)?
        .decrypt(
            n2.try_into().map_err(|_| Error::Decrypt)?,
            Payload {
                msg: outer,
                aad: head,
            },
        )
        .map_err(|_| Error::Decrypt)?;
    let (k1, n1) = keys.aes();
    let plain = Aes256Gcm::new_from_slice(k1)
        .map_err(|_| Error::Decrypt)?
        .decrypt(
            n1.try_into().map_err(|_| Error::Decrypt)?,
            Payload {
                msg: &inner,
                aad: head,
            },
        )
        .map_err(|_| Error::Decrypt);
    inner.zeroize();
    plain
}

impl std::fmt::Debug for BoardSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BoardSecretKey(<dold>)")
    }
}

impl std::fmt::Debug for BoardPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let d = crate::hash::hash("VOTUM/v2/nyckelavtryck", &self.bytes);
        write!(f, "BoardPublicKey({})", crate::hash::fingerprint(&d))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fx {
        board: BoardSecretKey,
        device: SigningKey,
    }

    fn fx() -> Fx {
        Fx {
            board: BoardSecretKey::generate(),
            device: SigningKey::generate(),
        }
    }

    #[test]
    fn tur_och_retur() {
        let f = fx();
        let s = seal(b"hemligt", b"ctx", &f.board.public_key(), &f.device);
        let s = Sealed::from_bytes(&s.to_bytes()).unwrap();
        let p = open(&s, b"ctx", &f.board, &f.device.verifying_key()).unwrap();
        assert_eq!(p, b"hemligt");
    }

    #[test]
    fn klartexten_syns_inte() {
        let f = fx();
        let secret = b"RESULTAT: A=123 B=456 C=789";
        let s = seal(secret, b"ctx", &f.board.public_key(), &f.device);
        let bytes = s.to_bytes();
        assert!(!bytes.windows(secret.len()).any(|w| w == secret));
    }

    #[test]
    fn fel_mottagare_kan_inte_oppna() {
        let f = fx();
        let other = BoardSecretKey::generate();
        let s = seal(b"x", b"ctx", &f.board.public_key(), &f.device);
        assert_eq!(
            open(&s, b"ctx", &other, &f.device.verifying_key()),
            Err(Error::Decrypt)
        );
    }

    #[test]
    fn fel_kontext_oppnas_inte() {
        let f = fx();
        let s = seal(b"x", b"distrikt 1", &f.board.public_key(), &f.device);
        assert_eq!(
            open(&s, b"distrikt 2", &f.board, &f.device.verifying_key()),
            Err(Error::Decrypt)
        );
    }

    #[test]
    fn varje_andrad_byte_avvisas() {
        let f = fx();
        let s = seal(b"innehall", b"ctx", &f.board.public_key(), &f.device);
        let vk = f.device.verifying_key();
        // Stickprov över hela kroppen, inklusive rubrik och chiffertext.
        for i in (0..s.body.len()).step_by(97).chain([s.body.len() - 1]) {
            let mut t = s.clone();
            t.body[i] ^= 0x01;
            assert!(open(&t, b"ctx", &f.board, &vk).is_err(), "byte {i}");
        }
    }

    #[test]
    fn omsignerat_kuvert_fran_angripare_avvisas() {
        let f = fx();
        let attacker = SigningKey::generate();
        let s = seal(b"falskt", b"ctx", &f.board.public_key(), &attacker);
        assert_eq!(
            open(&s, b"ctx", &f.board, &f.device.verifying_key()),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn samma_innehall_ger_olika_kuvert() {
        let f = fx();
        let a = seal(b"x", b"ctx", &f.board.public_key(), &f.device);
        let b = seal(b"x", b"ctx", &f.board.public_key(), &f.device);
        assert_ne!(a.body, b.body);
    }

    #[test]
    fn alla_tre_nyckelutbyten_paverkar_nycklarna() {
        // Om en angripare knäcker ett eller två av nyckelutbytena (ML-KEM,
        // McEliece, ECDH) känner den ändå inte den tredje hemligheten, och
        // då blir nycklarna helt andra.
        let parts = [vec![1u8; 32], vec![2u8; 32], vec![3u8; 66]];
        let base = LayerKeys::derive(&parts[0], &parts[1], &parts[2], b"h");
        for i in 0..3 {
            let mut p = parts.clone();
            p[i][0] ^= 1;
            let other = LayerKeys::derive(&p[0], &p[1], &p[2], b"h");
            assert_ne!(base.0[..], other.0[..], "del {i}");
        }
        let other = LayerKeys::derive(&parts[0], &parts[1], &parts[2], b"annan rubrik");
        assert_ne!(base.0[..], other.0[..]);
    }

    #[test]
    fn mceliece_nyckeln_finns_i_den_publika_nyckeln() {
        let k = BoardSecretKey::generate().public_key();
        assert!(k.to_bytes().len() > mceliece::CRYPTO_PUBLICKEYBYTES);
    }

    #[test]
    fn publik_nyckel_tur_och_retur() {
        let k = BoardSecretKey::generate().public_key();
        assert_eq!(BoardPublicKey::from_bytes(&k.to_bytes()).unwrap(), k);
        assert_eq!(BoardPublicKey::from_bytes(b"skrap"), Err(Error::BadKey));
    }
}
