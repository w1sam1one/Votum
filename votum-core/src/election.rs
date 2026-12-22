//! Valdefinitionen: vilket val, vilket distrikt, vilka alternativ.
//!
//! Valnämnden signerar definitionen före valet (beslut B18). Hashen av den
//! ingår i korten, resultatet och kuvertet, så att en enhet med en annan
//! valsedel varken kan starta eller ta emot kort.

use crate::enc::Enc;
use crate::error::Error;
use crate::hash::{self, Digest};
use crate::keys::{SigningKey, VerifyingKey};

/// Ett val i ett distrikt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Election {
    election_id: String,
    district: String,
    choices: Vec<String>,
}

impl Election {
    /// Skapar en valdefinition. Alternativen måste vara minst två och unika.
    pub fn new(election_id: &str, district: &str, choices: &[&str]) -> Result<Self, Error> {
        if election_id.is_empty() || district.is_empty() {
            return Err(Error::BadElection("val och distrikt måste ha namn"));
        }
        if choices.len() < 2 {
            return Err(Error::BadElection("minst två alternativ krävs"));
        }
        let mut sorted: Vec<&str> = choices.to_vec();
        sorted.sort_unstable();
        if sorted.windows(2).any(|w| w[0] == w[1]) || sorted.iter().any(|c| c.is_empty()) {
            return Err(Error::BadElection(
                "alternativen måste vara unika och ha namn",
            ));
        }
        Ok(Election {
            election_id: election_id.to_owned(),
            district: district.to_owned(),
            choices: choices.iter().map(|c| (*c).to_owned()).collect(),
        })
    }

    /// Valets namn.
    pub fn election_id(&self) -> &str {
        &self.election_id
    }

    /// Distriktets namn.
    pub fn district(&self) -> &str {
        &self.district
    }

    /// Alternativen på valsedeln.
    pub fn choices(&self) -> &[String] {
        &self.choices
    }

    /// Sant om alternativet finns på valsedeln.
    pub fn has_choice(&self, choice: &str) -> bool {
        self.choices.iter().any(|c| c == choice)
    }

    /// Hash av hela definitionen: val, distrikt och alternativen i ordning.
    pub fn digest(&self) -> Digest {
        let mut e = Enc::new("valsedel")
            .bytes(self.election_id.as_bytes())
            .bytes(self.district.as_bytes())
            .u64(self.choices.len() as u64);
        for c in &self.choices {
            e = e.bytes(c.as_bytes());
        }
        hash::hash("VOTUM/v3/valsedel", &e.finish())
    }

    /// Valnämnden signerar definitionen.
    pub fn sign(self, board: &SigningKey) -> SignedElection {
        let sig = board.sign(&signed_message(&self));
        SignedElection {
            election: self,
            sig,
        }
    }
}

fn signed_message(election: &Election) -> Vec<u8> {
    Enc::new("VOTUM/v3/signerad-valsedel")
        .bytes(&election.digest())
        .finish()
}

/// En valdefinition med valnämndens signatur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedElection {
    /// Definitionen. Får inte användas innan [`SignedElection::verify`].
    pub election: Election,
    /// Valnämndens hybridsignatur.
    pub sig: Vec<u8>,
}

impl SignedElection {
    /// Lämnar ut definitionen om valnämnden har signerat exakt den.
    pub fn verify(&self, board: &VerifyingKey) -> Result<&Election, Error> {
        board
            .verify(&signed_message(&self.election), &self.sig)
            .map_err(|_| Error::BallotNotSigned)?;
        Ok(&self.election)
    }
}
