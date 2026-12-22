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
//! - Varje händelse sparas krypterat innan enheten svarar (B17). Efter en
//!   omstart fortsätter [`VotingDevice::resume`] där enheten var.
//! - Går det inte att spara stannar enheten och måste startas om.
//! - Valsedeln måste vara signerad av valnämnden (B18).
//! - Vid stängning krypteras allt till valnämnden och signeras (B15).
//!   Enheten kan själv inte öppna kuvertet igen.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::election::{Election, SignedElection};
use crate::enc::{Dec, Enc};
use crate::error::Error;
use crate::hash::{self, Digest};
use crate::keys::{SigningKey, VerifyingKey};
use crate::kuvert::{self, BoardPublicKey, Sealed};
use crate::log::{Entry, Event, Log};
use crate::rng;
use crate::storage::{BlobRef, Storage};
use crate::tally::{CardId, VoterHalf};
use zeroize::Zeroizing;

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
    /// Hash av valsedeln som enheten visade.
    pub election_digest: Digest,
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
        let mut e = Enc::new("VOTUM/v3/resultat")
            .bytes(self.election_id.as_bytes())
            .bytes(self.district.as_bytes())
            .bytes(&self.election_digest)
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

    fn decode(d: &mut Dec<'_>) -> Result<Self, Error> {
        let mut m = Dec::new("VOTUM/v3/resultat", d.bytes()?)?;
        let mut result = DeviceResult::decode_unsigned(&mut m)?;
        m.finish()?;
        result.sig = d.bytes()?.to_vec();
        Ok(result)
    }

    fn decode_unsigned(d: &mut Dec<'_>) -> Result<Self, Error> {
        let election_id = d.string()?;
        let district = d.string()?;
        let election_digest = d.array()?;
        let n = d.count()?;
        let mut counts = Vec::with_capacity(n);
        for _ in 0..n {
            counts.push((d.string()?, d.u64()?));
        }
        Ok(DeviceResult {
            election_id,
            district,
            election_digest,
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
    hash::hash("VOTUM/v3/urna", &e.finish())
}

/// Dubbelhash av de använda korten i den ordning de ligger.
pub fn cards_digest(cards: &[VoterHalf]) -> Digest {
    let mut e = Enc::new("kort").u64(cards.len() as u64);
    for c in cards {
        e = c.encode(e);
    }
    hash::hash("VOTUM/v3/anvanda-kort", &e.finish())
}

/// Sammanhanget som kuvertet binds till: valsedel (med val och distrikt) och enhet. Ett
/// kuvert från en enhet går inte att ge ut som ett från en annan.
pub fn seal_context(election: &Election, device: &VerifyingKey) -> Vec<u8> {
    Enc::new("VOTUM/v3/export-kontext")
        .bytes(&election.digest())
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
        let mut e = Enc::new("VOTUM/v3/export")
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
        let mut d = Dec::new("VOTUM/v3/export", b)?;
        let result = DeviceResult::decode(&mut d)?;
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

/// Det som läggs in i enheten före valet.
#[derive(Debug, Clone)]
pub struct Config {
    /// Valsedeln, signerad av valnämnden.
    pub ballot: SignedElection,
    /// Valnämndens publika signeringsnyckel.
    pub board_signer: VerifyingKey,
    /// Röstlängdsstationens publika nyckel, för att kontrollera kort.
    pub station: VerifyingKey,
    /// Valnämndens publika krypteringsnyckel, för exporten.
    pub board: BoardPublicKey,
}

/// Ett använt kort och filen det är sparat i.
#[derive(Debug)]
struct Spent {
    card: VoterHalf,
    at: BlobRef,
}

/// Röstningsenheten.
#[derive(Debug)]
pub struct VotingDevice {
    election: Election,
    station: VerifyingKey,
    key: Arc<SigningKey>,
    board: BoardPublicKey,
    spent: BTreeMap<CardId, Spent>,
    ballots: Vec<Ballot>,
    log: Log,
    session_open: bool,
    storage: Storage,
    context: Vec<u8>,
    /// Satt om en sparning har misslyckats. Då är det okänt vad som ligger på
    /// disken, och enheten vägrar allt tills den har startats om.
    halted: Option<Error>,
}

/// Det som [`VotingDevice::resume`] hittade.
#[derive(Debug)]
pub enum Resumed {
    /// Valet pågår och enheten kan ta emot fler väljare.
    Open(Box<VotingDevice>),
    /// Enheten var redan stängd. Kuvertet och anslaget lämnas ut igen, men
    /// det går inte att lägga fler röster.
    Closed(Box<Closing>),
}

impl VotingDevice {
    /// Startar enheten för ett nytt val.
    ///
    /// `key` är enhetens egen signeringsnyckel. Finns det redan ett val i
    /// `storage` vägrar enheten, för annars skulle använda kort glömmas. Då
    /// ska [`VotingDevice::resume`] användas.
    pub fn open(
        config: Config,
        key: impl Into<Arc<SigningKey>>,
        storage: Storage,
    ) -> Result<Self, Error> {
        let mut device = Self::prepare(config, key.into(), storage)?;
        if !device.storage.is_empty()? {
            return Err(Error::StorageNotEmpty);
        }
        device.log.append(Event::Opened);
        device.save()?;
        Ok(device)
    }

    /// Fortsätter ett val efter en omstart.
    ///
    /// Var en väljare i båset när enheten stannade räknas den sessionen som
    /// avbruten. Någon annan kan ha gått in sedan dess, så rätten att rösta
    /// lämnas aldrig vidare. Personalen hjälper väljaren enligt reservrutinen.
    pub fn resume(
        config: Config,
        key: impl Into<Arc<SigningKey>>,
        storage: Storage,
    ) -> Result<Resumed, Error> {
        let mut device = Self::prepare(config, key.into(), storage)?;
        let raw = device.storage.load(&device.context)?;
        if let Ok(closing) = decode_closed(&raw) {
            device.storage.sweep(std::iter::empty())?;
            return Ok(Resumed::Closed(Box::new(closing)));
        }
        device.restore(&raw).map_err(|e| match e {
            Error::Storage(_) => e,
            _ => Error::StateDamaged,
        })?;
        device.storage.sweep(device.spent.values().map(|s| &s.at))?;
        device.log.append(Event::Restarted);
        if device.session_open {
            device.session_open = false;
            device.log.append(Event::SessionAbandoned);
        }
        device.save()?;
        Ok(Resumed::Open(Box::new(device)))
    }

    fn prepare(config: Config, key: Arc<SigningKey>, storage: Storage) -> Result<Self, Error> {
        let election = config.ballot.verify(&config.board_signer)?.clone();
        // Det sparade tillståndet går bara att läsa med samma valsedel, enhet
        // och nycklar som när det skrevs.
        let context = Enc::new("VOTUM/v3/lagring-kontext")
            .bytes(&seal_context(&election, &key.verifying_key()))
            .bytes(&config.board_signer.to_bytes())
            .bytes(&config.station.to_bytes())
            .bytes(&hash::hash(
                "VOTUM/v3/lagring-mottagare",
                &config.board.to_bytes(),
            ))
            .finish();
        Ok(VotingDevice {
            election,
            station: config.station,
            key,
            board: config.board,
            spent: BTreeMap::new(),
            ballots: Vec::new(),
            log: Log::new(),
            session_open: false,
            storage,
            context,
            halted: None,
        })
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
        self.running()?;
        if let Err(e) = self.check_card(&card) {
            self.log.append(Event::CardRejected);
            self.save()?;
            return Err(e);
        }
        let raw = card.encode(Enc::new("VOTUM/v3/sparat-kort")).finish();
        let at = match self.storage.put_card(&raw, &self.context) {
            Ok(at) => at,
            Err(e) => return Err(self.halt(e)),
        };
        self.spent.insert(card.id, Spent { card, at });
        self.session_open = true;
        self.log.append(Event::CardAccepted);
        self.save()?;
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
        if let Err(e) = self.running() {
            return Err((e, session));
        }
        if !self.session_open {
            return Err((Error::NoSession, session));
        }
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
        // Sparas innan röstposten lämnas ut för utskrift.
        if let Err(e) = self.save() {
            return Err((e, session));
        }
        let Session { _private: () } = session;
        Ok(ballot)
    }

    /// Väljaren lämnade båset utan att rösta. Kortet förblir förbrukat.
    pub fn abandon(&mut self, session: Session) -> Result<(), Error> {
        let Session { _private: () } = session;
        self.running()?;
        if !self.session_open {
            return Err(Error::NoSession);
        }
        self.session_open = false;
        self.log.append(Event::SessionAbandoned);
        self.save()
    }

    /// Stänger enheten, räknar, signerar och krypterar till valnämnden.
    /// Enheten förbrukas.
    ///
    /// Ger två saker: det krypterade kuvertet med allt, och det signerade
    /// resultatet i klartext som skrivs ut och sätts upp på dörren (B13).
    /// Båda sparas, så att de går att lämna ut igen efter ett avbrott.
    /// Röstposterna finns därefter bara i kuvertet.
    ///
    /// Om en väljare fortfarande är i båset räknas den sessionen som avbruten.
    pub fn close(mut self) -> Result<Closing, Error> {
        self.running()?;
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
        let spent_cards: Vec<VoterHalf> = std::mem::take(&mut self.spent)
            .into_values()
            .map(|s| s.card)
            .collect();
        let log = std::mem::take(&mut self.log);

        let mut result = DeviceResult {
            election_id: self.election.election_id().to_owned(),
            district: self.election.district().to_owned(),
            election_digest: self.election.digest(),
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
        let plain = Zeroizing::new(export.to_bytes());
        let sealed = kuvert::seal(&plain, &context, &self.board, &self.key);
        let closing = Closing {
            sealed,
            posted: export.result,
        };
        self.storage
            .commit(&encode_closed(&closing), &self.context)?;
        self.storage.sweep(std::iter::empty())?;
        Ok(closing)
    }

    fn running(&self) -> Result<(), Error> {
        match &self.halted {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    fn halt(&mut self, e: Error) -> Error {
        self.halted = Some(e.clone());
        e
    }

    /// Sparar allt. Misslyckas det stannar enheten.
    fn save(&mut self) -> Result<(), Error> {
        let raw = Zeroizing::new(self.encode_state());
        self.storage
            .commit(&raw, &self.context)
            .map_err(|e| self.halt(e))
    }

    fn encode_state(&self) -> Vec<u8> {
        let mut e = Enc::new("VOTUM/v3/tillstand")
            .u64(u64::from(self.session_open))
            .u64(self.ballots.len() as u64);
        for b in &self.ballots {
            // Valet sparas som ett nummer. Med namnet i klartext skulle filens
            // storlek avslöja vad den senaste väljaren valde.
            let i = self.election.choices().iter().position(|c| c == &b.choice);
            e = e
                .u64(i.expect("valet är kontrollerat") as u64)
                .bytes(&b.serial);
        }
        e = e.u64(self.spent.len() as u64);
        for (id, s) in &self.spent {
            e = s.at.encode(e.bytes(id));
        }
        e = e.u64(self.log.entries().len() as u64);
        for l in self.log.entries() {
            e = l.encode(e);
        }
        e.finish()
    }

    fn restore(&mut self, raw: &[u8]) -> Result<(), Error> {
        let mut d = Dec::new("VOTUM/v3/tillstand", raw)?;
        self.session_open = match d.u64()? {
            0 => false,
            1 => true,
            _ => return Err(Error::Malformed),
        };
        for _ in 0..d.count()? {
            let i = usize::try_from(d.u64()?).map_err(|_| Error::Malformed)?;
            let choice = self.election.choices().get(i).ok_or(Error::Malformed)?;
            self.ballots.push(Ballot {
                choice: choice.clone(),
                serial: d.array()?,
            });
        }
        for _ in 0..d.count()? {
            let id: CardId = d.array()?;
            let at = BlobRef::decode(&mut d)?;
            let raw = self.storage.get_card(&at, &self.context)?;
            let mut c = Dec::new("VOTUM/v3/sparat-kort", &raw)?;
            let card = VoterHalf::decode(&mut c)?;
            c.finish()?;
            if card.id != id {
                return Err(Error::Malformed);
            }
            self.spent.insert(id, Spent { card, at });
        }
        let mut entries = Vec::new();
        for _ in 0..d.count()? {
            entries.push(Entry::decode(&mut d)?);
        }
        d.finish()?;
        self.log = Log::from_entries(entries)?;
        Ok(())
    }
}

fn encode_closed(c: &Closing) -> Vec<u8> {
    Enc::new("VOTUM/v3/stangd")
        .bytes(&c.sealed.to_bytes())
        .bytes(&c.posted.message())
        .bytes(&c.posted.sig)
        .finish()
}

fn decode_closed(raw: &[u8]) -> Result<Closing, Error> {
    let mut d = Dec::new("VOTUM/v3/stangd", raw)?;
    let sealed = Sealed::from_bytes(d.bytes()?)?;
    let posted = DeviceResult::decode(&mut d)?;
    d.finish()?;
    Ok(Closing { sealed, posted })
}
