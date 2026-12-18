//! Röstningsenheten i båset (beslut B1–B4).
//!
//! Enheten vet tre saker: vilket val det är, stationens publika nyckel och
//! sin egen nyckel. Den vet aldrig vem väljaren är.
//!
//! Skydd som är inbyggda i typerna:
//!
//! - En [`Session`] kan bara skapas av [`VotingDevice::activate`] och
//!   förbrukas när rösten läggs. Ett kort ger alltså högst en röst.
//! - [`VotingDevice::close`] förbrukar enheten. Efter stängning går det inte
//!   att lägga fler röster.
//! - Röstposten har inget kort-id, ingen tid och inget löpnummer, och den
//!   läggs på en slumpad plats i urnan.

use std::collections::BTreeMap;

use rand::rngs::OsRng;
use rand::{Rng, RngCore};

use crate::election::Election;
use crate::enc::Enc;
use crate::error::Error;
use crate::keys::{SigningKey, VerifyingKey};
use crate::log::{Entry, Event, Log};
use crate::tally::{CardId, VoterHalf};

/// En röstpost. Samma innehåll skrivs ut på pappersvalsedeln.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ballot {
    /// Väljarens val.
    pub choice: String,
    /// Slumpat nummer som också trycks på pappret. Används vid revision för
    /// att jämföra en pappersvalsedel med sin digitala post. Det har ingen
    /// koppling till kortet eller väljaren.
    pub serial: [u8; 16],
}

/// Rätten att lägga exakt en röst. Kan inte skapas eller kopieras utanför
/// den här modulen.
#[derive(Debug)]
pub struct Session {
    _private: (),
}

/// Enhetens signerade resultat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceResult {
    /// Valets namn.
    pub election_id: String,
    /// Distriktets namn.
    pub district: String,
    /// Antal röster per alternativ, i valsedelns ordning.
    pub counts: Vec<(String, u64)>,
    /// Antal röstposter i urnan.
    pub ballots_total: u64,
    /// Antal använda kort.
    pub cards_spent: u64,
    /// Loggens sista hash.
    pub log_head: [u8; 32],
    /// Enhetens publika nyckel.
    pub device_key: Vec<u8>,
    /// Enhetens signatur över allt ovan.
    pub sig: Vec<u8>,
}

impl DeviceResult {
    /// De bytes som signeras.
    pub(crate) fn message(&self) -> Vec<u8> {
        let mut e = Enc::new("VOTUM/v1/resultat")
            .bytes(self.election_id.as_bytes())
            .bytes(self.district.as_bytes())
            .u64(self.counts.len() as u64);
        for (choice, n) in &self.counts {
            e = e.bytes(choice.as_bytes()).u64(*n);
        }
        e.u64(self.ballots_total)
            .u64(self.cards_spent)
            .bytes(&self.log_head)
            .bytes(&self.device_key)
            .finish()
    }
}

/// Allt som lämnar enheten vid stängning, på signerat USB-minne.
#[derive(Debug, Clone)]
pub struct Export {
    /// Det signerade resultatet.
    pub result: DeviceResult,
    /// Röstposterna, i slumpad ordning.
    pub ballots: Vec<Ballot>,
    /// De använda korten, sorterade efter slumpat id.
    pub spent_cards: Vec<VoterHalf>,
    /// Loggen.
    pub log: Vec<Entry>,
}

/// Röstningsenheten.
#[derive(Debug)]
pub struct VotingDevice {
    election: Election,
    station: VerifyingKey,
    key: SigningKey,
    spent: BTreeMap<CardId, VoterHalf>,
    ballots: Vec<Ballot>,
    log: Log,
    session_open: bool,
}

impl VotingDevice {
    /// Startar enheten för ett val.
    pub fn open(election: Election, station: VerifyingKey, key: SigningKey) -> Self {
        let mut log = Log::new();
        log.append(Event::Opened);
        VotingDevice {
            election,
            station,
            key,
            spent: BTreeMap::new(),
            ballots: Vec::new(),
            log,
            session_open: false,
        }
    }

    /// Enhetens publika nyckel.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// Valet som enheten är startad för.
    pub fn election(&self) -> &Election {
        &self.election
    }

    /// Tar emot väljarens korthalva. Godkänns den förbrukas kortet och
    /// väljaren får lägga en röst.
    pub fn activate(&mut self, card: VoterHalf) -> Result<Session, Error> {
        let checked = self.check_card(&card);
        if let Err(e) = checked {
            self.log.append(Event::CardRejected);
            return Err(e);
        }
        self.spent.insert(card.id, card);
        self.session_open = true;
        self.log.append(Event::CardAccepted);
        Ok(Session { _private: () })
    }

    fn check_card(&self, card: &VoterHalf) -> Result<(), Error> {
        if self.session_open {
            return Err(Error::SessionAlreadyOpen);
        }
        card.verify(&self.election, &self.station)?;
        if self.spent.contains_key(&card.id) {
            return Err(Error::CardAlreadyUsed);
        }
        Ok(())
    }

    /// Lägger väljarens röst. Ger tillbaka röstposten så att den kan skrivas
    /// ut på papper. Vid ogiltigt val får väljaren tillbaka sin session och
    /// kan välja igen.
    pub fn cast(&mut self, session: Session, choice: &str) -> Result<Ballot, (Error, Session)> {
        if !self.election.has_choice(choice) {
            return Err((Error::UnknownChoice, session));
        }
        let mut serial = [0u8; 16];
        OsRng.fill_bytes(&mut serial);
        let ballot = Ballot {
            choice: choice.to_owned(),
            serial,
        };
        // Slumpad plats i urnan, så att ordningen inte säger något om vem
        // som röstade när.
        let pos = OsRng.gen_range(0..=self.ballots.len());
        self.ballots.insert(pos, ballot.clone());
        self.session_open = false;
        self.log.append(Event::BallotCast);
        let Session { _private: () } = session;
        Ok(ballot)
    }

    /// Väljaren lämnade båset utan att rösta. Kortet förblir förbrukat.
    pub fn abandon(&mut self, session: Session) {
        self.session_open = false;
        self.log.append(Event::SessionAbandoned);
        let Session { _private: () } = session;
    }

    /// Stänger enheten, räknar och signerar. Enheten förbrukas.
    ///
    /// Om en väljare fortfarande är i båset räknas den sessionen som avbruten.
    pub fn close(mut self) -> Export {
        if self.session_open {
            self.session_open = false;
            self.log.append(Event::SessionAbandoned);
        }
        self.log.append(Event::Closed);

        let counts: Vec<(String, u64)> = self
            .election
            .choices()
            .iter()
            .map(|c| {
                let n = self.ballots.iter().filter(|b| &b.choice == c).count() as u64;
                (c.clone(), n)
            })
            .collect();

        let mut result = DeviceResult {
            election_id: self.election.election_id().to_owned(),
            district: self.election.district().to_owned(),
            counts,
            ballots_total: self.ballots.len() as u64,
            cards_spent: self.spent.len() as u64,
            log_head: self.log.head(),
            device_key: self.key.verifying_key().to_bytes(),
            sig: Vec::new(),
        };
        result.sig = self.key.sign(&result.message());

        Export {
            result,
            ballots: self.ballots,
            spent_cards: self.spent.into_values().collect(),
            log: self.log.into_entries(),
        }
    }
}
