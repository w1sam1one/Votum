//! Valnämndens kontroll av det som kommer från distriktets enheter (B7, B8, B19).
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
/// enheten. Därefter ska [`verify`] köras på alla distriktets exporter
/// tillsammans.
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

/// Siffror som räknas för hand i vallokalen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counted {
    /// Antal avprickade väljare i röstlängden.
    pub checked_off: u64,
    /// Antal pappersvalsedlar i urnan.
    pub paper_ballots: u64,
}

/// Kontrollerar ett helt distrikt.
///
/// Alla enheter kontrolleras tillsammans. En enhet kan inte veta vilka kort
/// som har använts i en annan, så ett kopierat kort syns först här (B19).
///
/// - `registered` är de publika nycklar som valnämnden registrerade för
///   distriktets enheter före valet. Varje enhet måste ha lämnat in exakt en
///   export, även om den aldrig användes.
/// - `stubs` är talongerna från röstlängdsstationen.
/// - `counted` är det som personalen har räknat för hand.
pub fn verify(
    election: &Election,
    station: &VerifyingKey,
    registered: &[VerifyingKey],
    exports: &[Export],
    stubs: &[Stub],
    counted: Counted,
) -> Report {
    let mut errors = Vec::new();
    let mut notes = Vec::new();

    // 1. Varje registrerad enhet har lämnat in exakt en export, och ingen annan.
    if registered.is_empty() {
        errors.push("inga enheter är registrerade för distriktet".to_owned());
    }
    let mut submitted: BTreeMap<Vec<u8>, (&VerifyingKey, Option<&Export>)> = registered
        .iter()
        .map(|k| (k.to_bytes(), (k, None)))
        .collect();
    for export in exports {
        match submitted.get_mut(&export.result.device_key) {
            None => {
                errors.push("resultatet anger en annan enhetsnyckel än den registrerade".to_owned())
            }
            Some((device, Some(_))) => errors.push(format!(
                "enhet {} har lämnat in mer än ett resultat",
                device.fingerprint()
            )),
            Some((_, slot)) => *slot = Some(export),
        }
    }

    // 2. Talongerna är unika.
    let mut stub_by_id: BTreeMap<CardId, &Stub> = BTreeMap::new();
    for s in stubs {
        if stub_by_id.insert(s.id, s).is_some() {
            errors.push("två talonger har samma kort-id".to_owned());
        }
    }

    // 3. Varje enhet för sig, med gemensamma mängder för kort och nummer.
    let mut tally: BTreeMap<&str, u64> = BTreeMap::new();
    let mut serials = BTreeSet::new();
    let mut seen_cards: BTreeMap<CardId, &[u8]> = BTreeMap::new();
    let (mut ballots, mut cards) = (0u64, 0u64);
    for (device, export) in submitted.values() {
        let Some(export) = export else {
            errors.push(format!(
                "enhet {} har inte lämnat in något resultat",
                device.fingerprint()
            ));
            continue;
        };
        let mut own = Vec::new();
        check_device(election, device, export, &mut own, &mut notes);

        for b in &export.ballots {
            if !serials.insert(b.serial) {
                own.push("två röstposter har samma nummer".to_owned());
            }
            *tally.entry(b.choice.as_str()).or_insert(0) += 1;
        }
        let me = export.result.device_key.as_slice();
        for card in &export.spent_cards {
            match seen_cards.insert(card.id, me) {
                Some(other) if other == me => {
                    own.push("samma kort finns två gånger bland de använda".to_owned());
                    continue;
                }
                Some(_) => {
                    own.push(
                        "ett kort har använts i mer än en enhet (kopierat kort, dubbelröstning)"
                            .to_owned(),
                    );
                    continue;
                }
                None => {}
            }
            if card.verify(election, station).is_err() {
                own.push("ett använt kort är inte utgivet av stationen".to_owned());
                continue;
            }
            match stub_by_id.get(&card.id) {
                None => own.push("ett använt kort saknar talong".to_owned()),
                Some(stub) if !card.matches(stub) => {
                    own.push("ett använt kort passar inte ihop med sin talong".to_owned())
                }
                Some(_) => {}
            }
        }
        ballots += export.ballots.len() as u64;
        cards += export.spent_cards.len() as u64;
        errors.extend(
            own.into_iter()
                .map(|e| format!("enhet {}: {e}", device.fingerprint())),
        );
    }
    let recount: Vec<(String, u64)> = election
        .choices()
        .iter()
        .map(|c| (c.clone(), tally.get(c.as_str()).copied().unwrap_or(0)))
        .collect();

    // 4. Avstämning för distriktet (B8):
    //    avprickade = talonger >= använda kort >= röster = valsedlar i urnan.
    let Counted {
        checked_off,
        paper_ballots,
    } = counted;
    let issued = stubs.len() as u64;
    if issued != checked_off {
        errors.push(format!(
            "{checked_off} avprickade i röstlängden men {issued} talonger"
        ));
    }
    if ballots != paper_ballots {
        errors.push(format!(
            "{paper_ballots} valsedlar i urnan men {ballots} digitala röster. Pappret gäller"
        ));
    }
    if ballots > cards {
        errors.push(format!("{ballots} röster men bara {cards} använda kort"));
    }
    if cards > issued {
        errors.push(format!("{cards} använda kort men bara {issued} utgivna"));
    }
    if cards < issued {
        notes.push(format!("{} utgivna kort användes aldrig", issued - cards));
    }
    if ballots < cards {
        notes.push(format!(
            "{} väljare lämnade båset utan att rösta",
            cards - ballots
        ));
    }

    Report {
        errors,
        notes,
        recount,
    }
}

/// Det som går att kontrollera i en enhets export utan att känna till de andra.
fn check_device(
    election: &Election,
    device: &VerifyingKey,
    export: &Export,
    errors: &mut Vec<String>,
    notes: &mut Vec<String>,
) {
    let r = &export.result;

    // Rätt val, rätt valsedel, äkta signatur.
    if r.election_id != election.election_id() || r.district != election.district() {
        errors.push("resultatet gäller ett annat val eller distrikt".to_owned());
    }
    if r.election_digest != election.digest() {
        errors.push("enheten har visat en annan valsedel".to_owned());
    }
    if device.verify(&r.message(), &r.sig).is_err() {
        errors.push("enhetens signatur på resultatet stämmer inte".to_owned());
    }

    // Urnan och korten är exakt de som enheten signerade.
    if device::ballots_digest(&export.ballots) != r.ballots_digest {
        errors.push("röstposterna är inte de som enheten signerade".to_owned());
    }
    if device::cards_digest(&export.spent_cards) != r.cards_digest {
        errors.push("de använda korten är inte de som enheten signerade".to_owned());
    }

    // Loggen är hel och slutar där resultatet säger.
    if let Err(e) = log::verify_chain(&export.log, &r.log_head) {
        errors.push(format!("loggen: {e}"));
    }

    // Egen omräkning av röstposterna.
    if export
        .ballots
        .iter()
        .any(|b| !election.has_choice(&b.choice))
    {
        errors.push("en röstpost har ett val som inte finns på valsedeln".to_owned());
    }
    let recount: Vec<(String, u64)> = election
        .choices()
        .iter()
        .map(|c| {
            let n = export.ballots.iter().filter(|b| &b.choice == c).count() as u64;
            (c.clone(), n)
        })
        .collect();
    if recount != r.counts {
        errors.push("omräkningen ger ett annat resultat än enheten".to_owned());
    }
    let ballots = export.ballots.len() as u64;
    if ballots != r.ballots_total {
        errors.push("antalet röstposter stämmer inte med resultatet".to_owned());
    }
    let cards = export.spent_cards.len() as u64;
    if cards != r.cards_spent {
        errors.push("antalet använda kort stämmer inte med resultatet".to_owned());
    }

    // Loggen ska berätta samma sak som siffrorna.
    if log::count(&export.log, Event::BallotCast) != ballots {
        errors.push("loggen visar ett annat antal lagda röster än urnan".to_owned());
    }
    if log::count(&export.log, Event::CardAccepted) != cards {
        errors.push("loggen visar ett annat antal godkända kort än exporten".to_owned());
    }
    if ballots > cards {
        errors.push(format!("{ballots} röster men bara {cards} använda kort"));
    }

    let name = device.fingerprint();
    let rejected = log::count(&export.log, Event::CardRejected);
    if rejected > 0 {
        notes.push(format!("enhet {name}: {rejected} kort avvisades"));
    }
    let restarts = log::count(&export.log, Event::Restarted);
    if restarts > 0 {
        notes.push(format!("enhet {name}: startades om {restarts} gånger"));
    }
}
