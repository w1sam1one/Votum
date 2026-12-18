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
//! - Vid stängning krypteras allt till valnämnden och signeras (B15).
//!   Enheten kan själv inte öppna kuvertet igen.

use std::collections::BTreeMap;

use crate::election::Election;
use crate::enc::{Dec, Enc};
use crate::error::Error;
use crate::hash::{self, Digest};
use crate::keys::{SigningKey, VerifyingKey};
use crate::kuvert::{self, BoardPublicKey, Sealed};
use crate::log::{Entry, Event, Log};
use crate::rng;
use crate::tally::{CardId, VoterHalf};

/// En röstpost. Samma innehåll skrivs ut på pappersvalsedeln.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ballot {
    /// Väljarens val.
    pub choice: String,
    /// Slumpat nummer som också trycks på pappret. Används vid revision för
    /// att jämföra en pappersvalsedel med sin digitala post. Det har ingen
    /// koppling till kortet eller väljaren.
    pub serial: [u8; 32],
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
    pub log_head: Digest,
    /// Dubbelhash av alla röstposter, i urnans ordning.
    pub ballots_digest: Digest,
    /// Dubbelhash av alla använda kort.
    pub cards_digest: Digest,
    /// Enhetens publika nyckel.
    pub device_key: Vec<u8>,
    /// Enhetens signatur över allt ovan.
    pub sig: Vec<u8>,
}

impl DeviceResult {
    /// De bytes som signeras.
    pub fn message(&self) -> Vec<u8> {
        let mut e = Enc::new("VOTUM/v2/resultat")
            .bytes(self.election_id.as_bytes())
            .bytes(self.district.as_bytes())
            .u64(self.counts.len() as u64);
        for (choice, n) in &self.counts {
            e = e.bytes(choice.as_bytes()).u64(*n);
        }
        e.u64(self.ballots_total)
            .u64(self.cards_spent)
            .bytes(&self.log_head)
            .bytes(&self.ballots_digest)
            .bytes(&self.cards_digest)
            .bytes(&self.device_key)
            .finish()
    }

    fn decode_unsigned(d: &mut Dec<'_>) -> Result<Self, Error> {
        let election_id = d.string()?;
        let district = d.string()?;
        let n = d.count()?;
        let mut counts = Vec::with_capacity(n);
        for _ in 0..n {
            counts.push((d.string()?, d.u64()?));
        }
        Ok(DeviceResult {
            election_id,
            district,
            counts,
            ballots_total: d.u64()?,
            cards_spent: d.u64()?,
            log_head: d.array()?,
            ballots_digest: d.array()?,
            cards_digest: d.array()?,
            device_key: d.bytes()?.to_vec(),
            sig: Vec::new(),
        })
    }
}

/// Dubbelhash av röstposterna i den ordning de ligger.
pub fn ballots_digest(ballots: &[Ballot]) -> Digest {
    let mut e = Enc::new("urna").u64(ballots.len() as u64);
    for b in ballots {
        e = e.bytes(b.choice.as_bytes()).bytes(&b.serial);
    }
    hash::hash("VOTUM/v2/urna", &e.finish())
}

/// Dubbelhash av de använda korten i den ordning de ligger.
pub fn cards_digest(cards: &[VoterHalf]) -> Digest {
    let mut e = Enc::new("kort").u64(cards.len() as u64);
    for c in cards {
        e = c.encode(e);
    }
    hash::hash("VOTUM/v2/anvanda-kort", &e.finish())
}

/// Sammanhanget som kuvertet binds till: val, distrikt och enhet. Ett
/// kuvert från en enhet går inte att ge ut som ett från en annan.
pub fn seal_context(election: &Election, device: &VerifyingKey) -> Vec<u8> {
    Enc::new("VOTUM/v2/export-kontext")
        .bytes(election.election_id().as_bytes())
        .bytes(election.district().as_bytes())
        .bytes(&device.to_bytes())
        .finish()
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

/// Det som enheten lämnar ifrån sig vid stängning.
#[derive(Debug, Clone)]
pub struct Closing {
    /// Krypterat och signerat kuvert till valnämnden, för USB-minnet.
    pub sealed: Sealed,
    /// Det signerade resultatet med loggens slut-hash, i klartext. Skrivs ut,
    /// sätts upp på dörren och publiceras (B13). Innehåller inga röstposter
    /// och inga kort.
    pub posted: DeviceResult,
}

impl Export {
    /// Exporten som bytes. Det är detta som krypteras.
    pub fn to_bytes(&self) -> Vec<u8> {
        let r = &self.result;
        let mut e = Enc::new("VOTUM/v2/export")
            .bytes(&r.message())
            .bytes(&r.sig)
            .u64(self.ballots.len() as u64);
        for b in &self.ballots {
            e = e.bytes(b.choice.as_bytes()).bytes(&b.serial);
        }
        e = e.u64(self.spent_cards.len() as u64);
        for c in &self.spent_cards {
            e = c.encode(e);
        }
        e = e.u64(self.log.len() as u64);
        for l in &self.log {
            e = l.encode(e);
        }
        e.finish()
    }

    /// Läser en export från bytes. Strikt: allt måste stämma exakt.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let mut d = Dec::new("VOTUM/v2/export", b)?;
        let msg = d.bytes()?;
        let sig = d.bytes()?.to_vec();
        let mut m = Dec::new("VOTUM/v2/resultat", msg)?;
        let mut result = DeviceResult::decode_unsigned(&mut m)?;
        m.finish()?;
        result.sig = sig;
        let mut ballots = Vec::new();
        for _ in 0..d.count()? {
            ballots.push(Ballot {
                choice: d.string()?,
                serial: d.array()?,
            });
        }
        let mut spent_cards = Vec::new();
        for _ in 0..d.count()? {
            spent_cards.push(VoterHalf::decode(&mut d)?);
        }
        let mut log = Vec::new();
        for _ in 0..d.count()? {
            log.push(Entry::decode(&mut d)?);
        }
        d.finish()?;
        Ok(Export {
            result,
            ballots,
            spent_cards,
            log,
        })
    }
}

/// Röstningsenheten.
#[derive(Debug)]
pub struct VotingDevice {
    election: Election,
    station: VerifyingKey,
    key: SigningKey,
    board: BoardPublicKey,
    spent: BTreeMap<CardId, VoterHalf>,
    ballots: Vec<Ballot>,
    log: Log,
    session_open: bool,
}

impl VotingDevice {
    /// Startar enheten för ett val.
    ///
    /// - `station`: röstlängdsstationens publika nyckel, för att kontrollera kort.
    /// - `key`: enhetens egen signeringsnyckel.
    /// - `board`: valnämndens publika krypteringsnyckel, för exporten.
    pub fn open(
        election: Election,
        station: VerifyingKey,
        key: SigningKey,
        board: BoardPublicKey,
    ) -> Self {
        let mut log = Log::new();
        log.append(Event::Opened);
        VotingDevice {
            election,
            station,
            key,
            board,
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
        let serial: [u8; 32] = rng::bytes();
        let ballot = Ballot {
            choice: choice.to_owned(),
            serial,
        };
        // Slumpad plats i urnan, så att ordningen inte säger något om vem
        // som röstade när.
        let pos = rng::up_to(self.ballots.len());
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

    /// Stänger enheten, räknar, signerar och krypterar till valnämnden.
    /// Enheten förbrukas.
    ///
    /// Ger två saker: det krypterade kuvertet med allt, och det signerade
    /// resultatet i klartext som skrivs ut och sätts upp på dörren (B13).
    ///
    /// Om en väljare fortfarande är i båset räknas den sessionen som avbruten.
    pub fn close(mut self) -> Closing {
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
        let spent_cards: Vec<VoterHalf> = std::mem::take(&mut self.spent).into_values().collect();
        let log = std::mem::take(&mut self.log);

        let mut result = DeviceResult {
            election_id: self.election.election_id().to_owned(),
            district: self.election.district().to_owned(),
            counts,
            ballots_total: self.ballots.len() as u64,
            cards_spent: spent_cards.len() as u64,
            log_head: log.head(),
            ballots_digest: ballots_digest(&self.ballots),
            cards_digest: cards_digest(&spent_cards),
            device_key: self.key.verifying_key().to_bytes(),
            sig: Vec::new(),
        };
        result.sig = self.key.sign(&result.message());

        let export = Export {
            result,
            ballots: std::mem::take(&mut self.ballots),
            spent_cards,
            log: log.into_entries(),
        };
        let context = seal_context(&self.election, &self.key.verifying_key());
        let mut plain = export.to_bytes();
        let sealed = kuvert::seal(&plain, &context, &self.board, &self.key);
        zeroize::Zeroize::zeroize(&mut plain);
        Closing {
            sealed,
            posted: export.result.clone(),
        }
    }
}
