//! Aktiveringskort i två halvor (beslut B3 och B12).
//!
//! Idén kommer från gamla kinesiska kontrakt: man skrev och stämplade tvärs
//! över mitten av ett papper och rev det sedan itu. Varje part fick en halva.
//! Bara de två äkta halvorna passar ihop, och stämpeln över rivkanten visar
//! vem som gav ut dem.
//!
//! Här fungerar det så:
//!
//! - Röstlängdsstationen slumpar en hemlighet `S` (32 bytes).
//! - `S` delas i två halvor så att `halva_a XOR halva_b = S`. En halva ensam
//!   säger ingenting om `S`.
//! - "Stämpeln över rivkanten" är `SHA-256(S)`, signerad av stationen.
//! - Väljaren får [`VoterHalf`]: kort-id, halva A, stämpeln och signaturen.
//! - Personalen behåller [`Stub`]: kort-id och halva B.
//!
//! Röstningsenheten kontrollerar signaturen och att kortet inte är använt.
//! Efter valet lägger valnämnden ihop varje använt kort med sin talong och
//! kontrollerar att `SHA-256(halva_a XOR halva_b)` är lika med stämpeln.
//!
//! Kortet innehåller bara slumptal. Inget i det går att härleda från väljaren.

use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::election::Election;
use crate::enc::Enc;
use crate::error::Error;
use crate::keys::{SigningKey, VerifyingKey};

/// Kort-id: 16 slumpade bytes.
pub type CardId = [u8; 16];

/// Väljarens halva av aktiveringskortet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoterHalf {
    /// Slumpat kort-id.
    pub id: CardId,
    /// Halva A av hemligheten.
    pub half: [u8; 32],
    /// Stämpeln över rivkanten: SHA-256 av hela hemligheten.
    pub seal: [u8; 32],
    /// Stationens signatur över val, distrikt, kort-id och stämpel.
    pub sig: Vec<u8>,
}

/// Talongen som personalen behåller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stub {
    /// Samma kort-id som väljarens halva.
    pub id: CardId,
    /// Halva B av hemligheten.
    pub half: [u8; 32],
}

fn seal_message(election: &Election, id: &CardId, seal: &[u8; 32]) -> Vec<u8> {
    Enc::new("VOTUM/v1/aktiveringskort")
        .bytes(election.election_id().as_bytes())
        .bytes(election.district().as_bytes())
        .bytes(id)
        .bytes(seal)
        .finish()
}

fn seal_of(secret: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(Enc::new("VOTUM/v1/rivkant").bytes(secret).finish());
    h.finalize().into()
}

fn xor(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// Ger ut ett nytt kort. Körs på röstlängdsstationen när väljaren prickas av.
pub fn issue(election: &Election, station: &SigningKey) -> (VoterHalf, Stub) {
    let mut id = [0u8; 16];
    let mut secret = [0u8; 32];
    let mut half_a = [0u8; 32];
    OsRng.fill_bytes(&mut id);
    OsRng.fill_bytes(&mut secret);
    OsRng.fill_bytes(&mut half_a);
    let half_b = xor(&secret, &half_a);
    let seal = seal_of(&secret);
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
        self.id == stub.id && seal_of(&xor(&self.half, &stub.half)) == self.seal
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
