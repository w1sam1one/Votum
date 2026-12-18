//! Valdefinitionen: vilket val, vilket distrikt, vilka alternativ.

use crate::error::Error;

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
}
