//! Tester som försöker fuska. Varje test är ett hot ur `docs/HOTMODELL.md`.

use votum_core::board::{self, Report};
use votum_core::device::{Ballot, Export, VotingDevice};
use votum_core::keys::{SigningKey, VerifyingKey};
use votum_core::log::Event;
use votum_core::tally::{self, Stub};
use votum_core::{Election, Error};

struct Setup {
    election: Election,
    station: SigningKey,
    station_pub: VerifyingKey,
    device_pub: VerifyingKey,
    device: VotingDevice,
    stubs: Vec<Stub>,
}

fn setup() -> Setup {
    let election = Election::new("test", "d1", &["A", "B", "C"]).unwrap();
    let station = SigningKey::generate();
    let device_key = SigningKey::generate();
    let station_pub = station.verifying_key();
    let device_pub = device_key.verifying_key();
    let device = VotingDevice::open(election.clone(), station_pub.clone(), device_key);
    Setup {
        election,
        station,
        station_pub,
        device_pub,
        device,
        stubs: Vec::new(),
    }
}

impl Setup {
    fn vote(&mut self, choice: &str) -> Ballot {
        let (card, stub) = tally::issue(&self.election, &self.station);
        self.stubs.push(stub);
        let session = self.device.activate(card).unwrap();
        self.device
            .cast(session, choice)
            .map_err(|(e, _)| e)
            .unwrap()
    }

    fn close(self) -> (Export, Closed) {
        let export = self.device.close();
        (
            export,
            Closed {
                election: self.election,
                station_pub: self.station_pub,
                device_pub: self.device_pub,
                stubs: self.stubs,
            },
        )
    }
}

struct Closed {
    election: Election,
    station_pub: VerifyingKey,
    device_pub: VerifyingKey,
    stubs: Vec<Stub>,
}

impl Closed {
    fn check(&self, export: &Export) -> Report {
        board::verify(
            &self.election,
            &self.station_pub,
            &self.device_pub,
            export,
            &self.stubs,
            self.stubs.len() as u64,
        )
    }
}

fn honest() -> (Export, Closed) {
    let mut s = setup();
    for c in ["A", "B", "A", "C", "A"] {
        s.vote(c);
    }
    s.close()
}

#[test]
fn arligt_val_godkanns() {
    let (export, c) = honest();
    let report = c.check(&export);
    assert!(report.ok(), "{:?}", report.errors);
    assert!(report.notes.is_empty(), "{:?}", report.notes);
    assert_eq!(
        report.recount,
        vec![("A".into(), 3), ("B".into(), 1), ("C".into(), 1)]
    );
}

// --- I båset -------------------------------------------------------------

#[test]
fn h5_samma_kort_ger_inte_tva_roster() {
    let mut s = setup();
    let (card, _) = tally::issue(&s.election, &s.station);
    let copy = card.clone();
    let session = s.device.activate(card).unwrap();
    s.device.cast(session, "A").map_err(|(e, _)| e).unwrap();
    assert_eq!(s.device.activate(copy).unwrap_err(), Error::CardAlreadyUsed);
}

#[test]
fn h6_hemgjort_kort_avvisas() {
    let mut s = setup();
    let attacker = SigningKey::generate();
    let (fake, _) = tally::issue(&s.election, &attacker);
    assert_eq!(s.device.activate(fake).unwrap_err(), Error::CardNotValid);
}

#[test]
fn h6_kort_fran_annat_distrikt_avvisas() {
    let mut s = setup();
    let other = Election::new("test", "d2", &["A", "B", "C"]).unwrap();
    let (card, _) = tally::issue(&other, &s.station);
    assert_eq!(s.device.activate(card).unwrap_err(), Error::CardNotValid);
}

#[test]
fn h5_tva_valjare_i_baset_samtidigt_avvisas() {
    let mut s = setup();
    let (c1, _) = tally::issue(&s.election, &s.station);
    let (c2, _) = tally::issue(&s.election, &s.station);
    let _session = s.device.activate(c1).unwrap();
    assert_eq!(
        s.device.activate(c2).unwrap_err(),
        Error::SessionAlreadyOpen
    );
}

#[test]
fn ogiltigt_val_ger_ingen_rost_men_valjaren_far_forsoka_igen() {
    let mut s = setup();
    let (card, stub) = tally::issue(&s.election, &s.station);
    s.stubs.push(stub);
    let session = s.device.activate(card).unwrap();
    let (err, session) = s.device.cast(session, "Z").unwrap_err();
    assert_eq!(err, Error::UnknownChoice);
    s.device.cast(session, "B").map_err(|(e, _)| e).unwrap();
    let (export, c) = s.close();
    assert_eq!(export.ballots.len(), 1);
    assert!(c.check(&export).ok());
}

#[test]
fn avbruten_session_blir_notering_inte_fel() {
    let mut s = setup();
    s.vote("A");
    let (card, stub) = tally::issue(&s.election, &s.station);
    s.stubs.push(stub);
    let session = s.device.activate(card).unwrap();
    s.device.abandon(session);
    let (export, c) = s.close();
    let report = c.check(&export);
    assert!(report.ok(), "{:?}", report.errors);
    assert_eq!(report.notes.len(), 1);
}

// --- Valhemlighet --------------------------------------------------------

#[test]
fn h3_urnans_ordning_ar_inte_rostordningen() {
    let mut s = setup();
    let mut cast_order = Vec::new();
    for i in 0..200 {
        cast_order.push(s.vote(if i < 100 { "A" } else { "B" }).serial);
    }
    let (export, _) = s.close();
    let stored: Vec<_> = export.ballots.iter().map(|b| b.serial).collect();
    assert_ne!(stored, cast_order);
    // De första 100 platserna ska inte bara innehålla A.
    let a_first_half = export.ballots[..100]
        .iter()
        .filter(|b| b.choice == "A")
        .count();
    assert!((20..=80).contains(&a_first_half), "{a_first_half}");
}

#[test]
fn h3_rostposten_delar_inget_med_kortet() {
    let mut s = setup();
    let (card, stub) = tally::issue(&s.election, &s.station);
    let card_bytes = [&card.id[..], &card.half[..], &card.seal[..], &stub.half[..]].concat();
    let session = s.device.activate(card).unwrap();
    let ballot = s.device.cast(session, "A").map_err(|(e, _)| e).unwrap();
    // Röstpostens nummer förekommer inte någonstans i kortets data.
    assert!(!card_bytes
        .windows(ballot.serial.len())
        .any(|w| w == ballot.serial));
}

// --- På vägen till valnämnden och hos en insider --------------------------

#[test]
fn h9_andrade_siffror_upptacks() {
    let (mut export, c) = honest();
    export.result.counts[0].1 -= 1;
    export.result.counts[1].1 += 1;
    assert!(!c.check(&export).ok());
}

#[test]
fn h9_utbytt_enhetsnyckel_upptacks() {
    let (mut export, c) = honest();
    // Angriparen signerar om resultatet med en egen nyckel.
    let attacker = SigningKey::generate();
    export.result.counts[0].1 -= 1;
    export.result.counts[1].1 += 1;
    export
        .ballots
        .iter_mut()
        .find(|b| b.choice == "A")
        .unwrap()
        .choice = "B".into();
    export.result.device_key = attacker.verifying_key().to_bytes();
    // (Kan inte signera rätt meddelande utan åtkomst till kärnans kodning,
    // men även en giltig signatur med fel nyckel ska underkännas.)
    assert!(!c.check(&export).ok());
}

#[test]
fn h1_bytt_val_i_en_rostpost_upptacks() {
    let (mut export, c) = honest();
    export
        .ballots
        .iter_mut()
        .find(|b| b.choice == "A")
        .unwrap()
        .choice = "B".into();
    assert!(!c.check(&export).ok());
}

#[test]
fn h11_extra_rostpost_upptacks() {
    let (mut export, c) = honest();
    export.ballots.push(Ballot {
        choice: "B".into(),
        serial: [7; 16],
    });
    assert!(!c.check(&export).ok());
}

#[test]
fn h11_borttagen_rostpost_upptacks() {
    let (mut export, c) = honest();
    export.ballots.pop();
    assert!(!c.check(&export).ok());
}

#[test]
fn h10_borttagen_loggrad_upptacks() {
    let (mut export, c) = honest();
    let i = export
        .log
        .iter()
        .position(|e| e.event == Event::BallotCast)
        .unwrap();
    export.log.remove(i);
    assert!(!c.check(&export).ok());
}

#[test]
fn h11_talong_utan_avprickning_upptacks() {
    let (export, mut c) = honest();
    // Personal lägger till en talong i efterhand utan att någon prickats av.
    let (_, extra) = tally::issue(&c.election, &SigningKey::generate());
    c.stubs.push(extra);
    let report = board::verify(
        &c.election,
        &c.station_pub,
        &c.device_pub,
        &export,
        &c.stubs,
        5,
    );
    assert!(!report.ok());
}

#[test]
fn h11_utbytt_talong_upptacks() {
    let (export, mut c) = honest();
    // Rätt id, men inte den äkta andra halvan.
    c.stubs[0].half[0] ^= 1;
    assert!(!c.check(&export).ok());
}

#[test]
fn h11_anvant_kort_utan_talong_upptacks() {
    let (export, mut c) = honest();
    c.stubs.remove(0);
    assert!(!c.check(&export).ok());
}

#[test]
fn resultat_fran_annat_distrikt_underkanns() {
    let (export, mut c) = honest();
    c.election = Election::new("test", "d2", &["A", "B", "C"]).unwrap();
    assert!(!c.check(&export).ok());
}
