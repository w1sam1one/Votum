//! Valnämndens kontroll av det som kommer från en röstningsenhet (B7, B8).
//!
//! Kontrollen litar inte på enheten. Den räknar om allt själv och jämför med
//! talongerna från röstlängdsstationen, som enheten aldrig har sett.
//!
//! Det här ersätter inte papperskontrollen. Pappersvalsedlarna är rösten (B1).

use std::collections::{BTreeMap, BTreeSet};

use crate::device::{self, Export};
use crate::election::Election;
use crate::error::Error;
use crate::keys::VerifyingKey;
use crate::kuvert::{self, BoardSecretKey, Sealed};
use crate::log::{self, Event};
use crate::tally::{CardId, Stub};

/// Resultatet av kontrollen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Fel som gör att enhetens resultat inte får godkännas.
    pub errors: Vec<String>,
    /// Sådant som ska förklaras i protokollet men inte är fel i sig.
    pub notes: Vec<String>,
    /// Valnämndens egen räkning av röstposterna.
    pub recount: Vec<(String, u64)>,
}

impl Report {
    /// Sant om inga fel hittades.
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Öppnar kuvertet från en röstningsenhet.
///
/// Enhetens signatur på kuvertet kontrolleras innan något dekrypteras, och
/// kuvertet måste vara bundet till just det här valet, distriktet och
/// enheten. Därefter ska [`verify`] köras på exporten.
pub fn open(
    election: &Election,
    board: &BoardSecretKey,
    device: &VerifyingKey,
    sealed: &Sealed,
) -> Result<Export, Error> {
    let context = device::seal_context(election, device);
    let plain = zeroize::Zeroizing::new(kuvert::open(sealed, &context, board, device)?);
    Export::from_bytes(&plain)
}

/// Sant om resultatet i kuvertet är exakt det som sattes upp på dörren.
/// Om någon har bytt kuvert på vägen, eller ändrat anslaget, stämmer det inte.
pub fn matches_posted(export: &Export, posted: &crate::device::DeviceResult) -> bool {
    export.result == *posted
}

/// Kontrollerar en enhets export.
///
/// - `device` är den publika nyckel som valnämnden registrerade för enheten
///   före valet. Nyckeln som står i exporten räcker inte, den kan vara utbytt.
/// - `stubs` är talongerna från röstlängdsstationen.
/// - `checked_off` är antalet avprickade väljare i röstlängden.
pub fn verify(
    election: &Election,
    station: &VerifyingKey,
    device: &VerifyingKey,
    export: &Export,
    stubs: &[Stub],
    checked_off: u64,
) -> Report {
    let mut errors = Vec::new();
    let mut notes = Vec::new();
    let r = &export.result;

    // 1. Rätt val, rätt enhet, äkta signatur.
    if r.election_id != election.election_id() || r.district != election.district() {
        errors.push("resultatet gäller ett annat val eller distrikt".to_owned());
    }
    if r.device_key != device.to_bytes() {
        errors.push("resultatet anger en annan enhetsnyckel än den registrerade".to_owned());
    }
    if device.verify(&r.message(), &r.sig).is_err() {
        errors.push("enhetens signatur på resultatet stämmer inte".to_owned());
    }

    // 2. Urnan och korten är exakt de som enheten signerade.
    if device::ballots_digest(&export.ballots) != r.ballots_digest {
        errors.push("röstposterna är inte de som enheten signerade".to_owned());
    }
    if device::cards_digest(&export.spent_cards) != r.cards_digest {
        errors.push("de använda korten är inte de som enheten signerade".to_owned());
    }

    // 3. Loggen är hel och slutar där resultatet säger.
    if let Err(e) = log::verify_chain(&export.log, &r.log_head) {
        errors.push(format!("loggen: {e}"));
    }

    // 4. Egen omräkning av röstposterna.
    let mut tally: BTreeMap<&str, u64> = BTreeMap::new();
    let mut serials = BTreeSet::new();
    for b in &export.ballots {
        if !election.has_choice(&b.choice) {
            errors.push("en röstpost har ett val som inte finns på valsedeln".to_owned());
        }
        if !serials.insert(b.serial) {
            errors.push("två röstposter har samma nummer".to_owned());
        }
        *tally.entry(b.choice.as_str()).or_insert(0) += 1;
    }
    let recount: Vec<(String, u64)> = election
        .choices()
        .iter()
        .map(|c| (c.clone(), tally.get(c.as_str()).copied().unwrap_or(0)))
        .collect();
    if recount != r.counts {
        errors.push("omräkningen ger ett annat resultat än enheten".to_owned());
    }
    let ballots = export.ballots.len() as u64;
    if ballots != r.ballots_total {
        errors.push("antalet röstposter stämmer inte med resultatet".to_owned());
    }

    // 5. Varje använt kort är äkta och passar ihop med en talong.
    let mut stub_by_id: BTreeMap<CardId, &Stub> = BTreeMap::new();
    for s in stubs {
        if stub_by_id.insert(s.id, s).is_some() {
            errors.push("två talonger har samma kort-id".to_owned());
        }
    }
    let mut seen = BTreeSet::new();
    for card in &export.spent_cards {
        if !seen.insert(card.id) {
            errors.push("samma kort finns två gånger bland de använda".to_owned());
            continue;
        }
        if card.verify(election, station).is_err() {
            errors.push("ett använt kort är inte utgivet av stationen".to_owned());
            continue;
        }
        match stub_by_id.get(&card.id) {
            None => errors.push("ett använt kort saknar talong".to_owned()),
            Some(stub) if !card.matches(stub) => {
                errors.push("ett använt kort passar inte ihop med sin talong".to_owned())
            }
            Some(_) => {}
        }
    }
    let cards = export.spent_cards.len() as u64;
    if cards != r.cards_spent {
        errors.push("antalet använda kort stämmer inte med resultatet".to_owned());
    }

    // 6. Loggen ska berätta samma sak som siffrorna.
    if log::count(&export.log, Event::BallotCast) != ballots {
        errors.push("loggen visar ett annat antal lagda röster än urnan".to_owned());
    }
    if log::count(&export.log, Event::CardAccepted) != cards {
        errors.push("loggen visar ett annat antal godkända kort än exporten".to_owned());
    }

    // 7. Avstämning: avprickade = talonger >= använda kort >= röster.
    let issued = stubs.len() as u64;
    if issued != checked_off {
        errors.push(format!(
            "{checked_off} avprickade i röstlängden men {issued} talonger"
        ));
    }
    if ballots > cards {
        errors.push(format!("{ballots} röster men bara {cards} använda kort"));
    }
    if cards > issued {
        errors.push(format!("{cards} använda kort men bara {issued} utgivna"));
    }
    if cards < issued {
        notes.push(format!(
            "{} utgivna kort användes aldrig i den här enheten",
            issued - cards
        ));
    }
    if ballots < cards {
        notes.push(format!(
            "{} väljare lämnade båset utan att rösta",
            cards - ballots
        ));
    }
    let rejected = log::count(&export.log, Event::CardRejected);
    if rejected > 0 {
        notes.push(format!("{rejected} kort avvisades av enheten"));
    }

    Report {
        errors,
        notes,
        recount,
    }
}
