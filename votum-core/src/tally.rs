//! Aktiveringskort i två halvor (beslut B3 och B12).
//!
//! Idén kommer från gamla kinesiska kontrakt: man skrev och stämplade tvärs
//! över mitten av ett papper och rev det sedan itu. Varje part fick en halva.
//! Bara de två äkta halvorna passar ihop, och stämpeln över rivkanten visar
//! vem som gav ut dem.
//!
//! Här fungerar det så:
//!
//! - Röstlängdsstationen slumpar en hemlighet `S` (64 bytes).
//! - `S` delas i två halvor så att `halva_a XOR halva_b = S`. En halva ensam
//!   säger ingenting om `S`, inte ens för en angripare med kvantdator: det är
//!   informationsteoretiskt säkert, som ett engångsblock.
//! - "Stämpeln över rivkanten" är dubbelhashen (SHA-512 ‖ SHA3-512, B16) av
//!   `S`, signerad av stationen med hybridsignaturen (B14).
//! - Väljaren får [`VoterHalf`]: kort-id, halva A, stämpeln och signaturen.
//! - Personalen behåller [`Stub`]: kort-id och halva B.
//!
//! Röstningsenheten kontrollerar signaturen och att kortet inte är använt.
//! Efter valet lägger valnämnden ihop varje använt kort med sin talong och
//! kontrollerar att hashen av `halva_a XOR halva_b` är lika med stämpeln.
//!
//! Kortet innehåller bara slumptal. Inget i det går att härleda från väljaren.

use zeroize::Zeroize;

use crate::election::Election;
use crate::enc::Enc;
use crate::error::Error;
use crate::hash::{self, Digest};
use crate::keys::{SigningKey, VerifyingKey};
use crate::rng;

/// Kort-id: 32 slumpade bytes.
pub type CardId = [u8; 32];

/// Längden på hemligheten och på varje halva.
pub const SECRET_LEN: usize = 64;

/// Väljarens halva av aktiveringskortet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoterHalf {
    /// Slumpat kort-id.
    pub id: CardId,
    /// Halva A av hemligheten.
    pub half: [u8; SECRET_LEN],
    /// Stämpeln över rivkanten: dubbelhashen av hela hemligheten.
    pub seal: Digest,
    /// Stationens hybridsignatur över val, distrikt, kort-id och stämpel.
    pub sig: Vec<u8>,
}

/// Talongen som personalen behåller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stub {
    /// Samma kort-id som väljarens halva.
    pub id: CardId,
    /// Halva B av hemligheten.
    pub half: [u8; SECRET_LEN],
}

fn seal_message(election: &Election, id: &CardId, seal: &Digest) -> Vec<u8> {
    Enc::new("VOTUM/v2/aktiveringskort")
        .bytes(election.election_id().as_bytes())
        .bytes(election.district().as_bytes())
        .bytes(id)
        .bytes(seal)
        .finish()
}

fn seal_of(id: &CardId, secret: &[u8; SECRET_LEN]) -> Digest {
    // Kort-id ingår, så att en stämpel inte kan flyttas till ett annat kort.
    hash::hash(
        "VOTUM/v2/rivkant",
        &Enc::new("rivkant").bytes(id).bytes(secret).finish(),
    )
}

fn xor(a: &[u8; SECRET_LEN], b: &[u8; SECRET_LEN]) -> [u8; SECRET_LEN] {
    let mut out = [0u8; SECRET_LEN];
    for i in 0..SECRET_LEN {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// Ger ut ett nytt kort. Körs på röstlängdsstationen när väljaren prickas av.
pub fn issue(election: &Election, station: &SigningKey) -> (VoterHalf, Stub) {
    let id: CardId = rng::bytes();
    let mut secret: [u8; SECRET_LEN] = rng::bytes();
    let half_a: [u8; SECRET_LEN] = rng::bytes();
    let half_b = xor(&secret, &half_a);
    let seal = seal_of(&id, &secret);
    // Hela hemligheten behövs inte längre. Den finns bara som två halvor.
    secret.zeroize();
    let sig = station.sign(&seal_message(election, &id, &seal));
    (
        VoterHalf {
            id,
            half: half_a,
            seal,
            sig,
        },
        Stub { id, half: half_b },
    )
}

impl VoterHalf {
    /// Kontrollerar att kortet är utgivet av rätt station för rätt val och
    /// distrikt. Körs i röstningsenheten.
    pub fn verify(&self, election: &Election, station: &VerifyingKey) -> Result<(), Error> {
        station
            .verify(&seal_message(election, &self.id, &self.seal), &self.sig)
            .map_err(|_| Error::CardNotValid)
    }

    /// Sant om den här halvan och talongen är två delar av samma kort.
    /// Körs hos valnämnden efter valet.
    pub fn matches(&self, stub: &Stub) -> bool {
        let mut secret = xor(&self.half, &stub.half);
        let ok = self.id == stub.id && seal_of(&self.id, &secret) == self.seal;
        secret.zeroize();
        ok
    }

    pub(crate) fn encode(&self, e: Enc) -> Enc {
        e.bytes(&self.id)
            .bytes(&self.half)
            .bytes(&self.seal)
            .bytes(&self.sig)
    }

    pub(crate) fn decode(d: &mut crate::enc::Dec<'_>) -> Result<Self, Error> {
        Ok(VoterHalf {
            id: d.array()?,
            half: d.array()?,
            seal: d.array()?,
            sig: d.bytes()?.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn election() -> Election {
        Election::new("test", "d1", &["A", "B"]).unwrap()
    }

    #[test]
    fn akta_halvor_passar() {
        let k = SigningKey::generate();
        let (card, stub) = issue(&election(), &k);
        assert!(card.verify(&election(), &k.verifying_key()).is_ok());
        assert!(card.matches(&stub));
    }

    #[test]
    fn halvor_fran_olika_kort_passar_inte() {
        let k = SigningKey::generate();
        let (card1, _) = issue(&election(), &k);
        let (_, mut stub2) = issue(&election(), &k);
        assert!(!card1.matches(&stub2));
        // Inte heller om någon skriver om talongens id.
        stub2.id = card1.id;
        assert!(!card1.matches(&stub2));
    }

    #[test]
    fn andrat_kort_avvisas() {
        let k = SigningKey::generate();
        let (mut card, _) = issue(&election(), &k);
        card.seal[0] ^= 1;
        assert_eq!(
            card.verify(&election(), &k.verifying_key()),
            Err(Error::CardNotValid)
        );
    }

    #[test]
    fn kort_fran_annat_distrikt_avvisas() {
        let k = SigningKey::generate();
        let other = Election::new("test", "d2", &["A", "B"]).unwrap();
        let (card, _) = issue(&other, &k);
        assert_eq!(
            card.verify(&election(), &k.verifying_key()),
            Err(Error::CardNotValid)
        );
    }
}
