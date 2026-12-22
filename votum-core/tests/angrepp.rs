//! Tester som försöker fuska. Varje test är ett hot ur `docs/HOTMODELL.md`.

mod common;

use common::Disk;
use votum_core::board::{self, Counted, Report};
use votum_core::device::{self, Ballot, Closing, Config, Export, VotingDevice};
use votum_core::keys::{SigningKey, VerifyingKey};
use votum_core::kuvert::{self, BoardSecretKey, Sealed};
use votum_core::log::Event;
use votum_core::tally::{self, Stub};
use votum_core::{Election, Error};

struct Setup {
    election: Election,
    station: SigningKey,
    station_pub: VerifyingKey,
    device_pub: VerifyingKey,
    device: VotingDevice,
    board: BoardSecretKey,
    stubs: Vec<Stub>,
    _disk: Disk,
}

fn setup() -> Setup {
    setup_with(Election::new("test", "d1", &["A", "B", "C"]).unwrap())
}

fn setup_with(election: Election) -> Setup {
    let station = SigningKey::generate();
    let device_key = SigningKey::generate();
    let board = BoardSecretKey::generate();
    let station_pub = station.verifying_key();
    let device_pub = device_key.verifying_key();
    let board_signer = SigningKey::generate();
    let disk = Disk::new();
    let device = VotingDevice::open(
        Config {
            ballot: election.clone().sign(&board_signer),
            board_signer: board_signer.verifying_key(),
            station: station_pub.clone(),
            board: board.public_key(),
        },
        device_key,
        disk.storage().unwrap(),
    )
    .unwrap();
    Setup {
        election,
        station,
        station_pub,
        device_pub,
        device,
        board,
        stubs: Vec::new(),
        _disk: disk,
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

    /// Stänger enheten och låter valnämnden öppna kuvertet.
    fn close(self) -> (Export, Closed) {
        let (closing, c) = self.close_sealed();
        let export = c.open(&closing.sealed).expect("äkta kuvert går att öppna");
        assert!(board::matches_posted(&export, &closing.posted));
        (export, c)
    }

    fn close_sealed(self) -> (Closing, Closed) {
        let closing = self.device.close().unwrap();
        (
            closing,
            Closed {
                election: self.election,
                station_pub: self.station_pub,
                device_pub: self.device_pub,
                board: self.board,
                stubs: self.stubs,
            },
        )
    }
}

struct Closed {
    election: Election,
    station_pub: VerifyingKey,
    device_pub: VerifyingKey,
    board: BoardSecretKey,
    stubs: Vec<Stub>,
}

impl Closed {
    fn open(&self, sealed: &Sealed) -> Result<Export, Error> {
        board::open(&self.election, &self.board, &self.device_pub, sealed)
    }

    fn check(&self, export: &Export) -> Report {
        board::verify(
            &self.election,
            &self.station_pub,
            std::slice::from_ref(&self.device_pub),
            std::slice::from_ref(export),
            &self.stubs,
            Counted {
                checked_off: self.stubs.len() as u64,
                paper_ballots: export.result.ballots_total,
            },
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
    s.device.abandon(session).unwrap();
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
    // 60 röster: varje kort kostar en SLH-DSA-signatur (under en sekund).
    for i in 0..60 {
        cast_order.push(s.vote(if i < 30 { "A" } else { "B" }).serial);
    }
    let (export, _) = s.close();
    let stored: Vec<_> = export.ballots.iter().map(|b| b.serial).collect();
    assert_ne!(stored, cast_order);
    // De första 30 platserna ska inte bara innehålla A. Förväntat är 15,
    // och 5–25 ligger mer än fem standardavvikelser ut.
    let a_first_half = export.ballots[..30]
        .iter()
        .filter(|b| b.choice == "A")
        .count();
    assert!((5..=25).contains(&a_first_half), "{a_first_half}");
}

#[test]
fn h3_rostposten_delar_inget_med_kortet() {
    let mut s = setup();
    let (card, stub) = tally::issue(&s.election, &s.station);
    let card_bytes = [
        &card.id[..],
        &card.half[..],
        &card.seal[..],
        &card.sig[..],
        &stub.half[..],
    ]
    .concat();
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
fn h9_omsignerat_resultat_med_egen_nyckel_upptacks() {
    // En insider ändrar siffrorna och röstposterna så att allt går ihop,
    // räknar om sammanfattningarna och signerar om med en egen nyckel.
    let (mut export, c) = honest();
    let attacker = SigningKey::generate();
    export
        .ballots
        .iter_mut()
        .find(|b| b.choice == "A")
        .unwrap()
        .choice = "B".into();
    export.result.counts[0].1 -= 1;
    export.result.counts[1].1 += 1;
    export.result.ballots_digest = device::ballots_digest(&export.ballots);
    export.result.device_key = attacker.verifying_key().to_bytes();
    export.result.sig = attacker.sign(&export.result.message());
    let report = c.check(&export);
    assert!(!report.ok());
    assert!(report
        .errors
        .iter()
        .any(|e| e.contains("annan enhetsnyckel")));
}

#[test]
fn h9_bytta_nummer_mellan_rostposter_upptacks() {
    // Siffrorna stämmer fortfarande, men urnan är inte den enheten signerade.
    let (mut export, c) = honest();
    let s0 = export.ballots[0].serial;
    export.ballots[0].serial = export.ballots[1].serial;
    export.ballots[1].serial = s0;
    let report = c.check(&export);
    assert!(report
        .errors
        .iter()
        .any(|e| e.contains("röstposterna är inte de som enheten signerade")));
}

// --- Kuvertet på vägen (B15) ----------------------------------------------

#[test]
fn h17_anslaget_pa_dorren_avslojar_inga_roster_eller_kort() {
    let mut s = setup();
    s.vote("A");
    let (closing, c) = s.close_sealed();
    let export = c.open(&closing.sealed).unwrap();
    let posted = closing.posted.message();
    for b in &export.ballots {
        assert!(!posted.windows(32).any(|w| w == b.serial));
    }
    for k in &export.spent_cards {
        assert!(!posted.windows(32).any(|w| w == k.id));
    }
}

#[test]
fn h17_utbytt_anslag_upptacks() {
    let mut s = setup();
    s.vote("A");
    s.vote("B");
    let (closing, c) = s.close_sealed();
    let export = c.open(&closing.sealed).unwrap();
    let mut posted = closing.posted.clone();
    posted.counts[0].1 += 1;
    assert!(!board::matches_posted(&export, &posted));
}

#[test]
fn h17_usb_minnet_avslojar_inga_roster() {
    let election = Election::new("test", "d1", &["Robert", "Johan", "Simon"]).unwrap();
    let mut s = setup_with(election);
    for c in ["Robert", "Johan", "Simon", "Robert"] {
        s.vote(c);
    }
    let (closing, c) = s.close_sealed();
    let sealed = closing.sealed;
    let bytes = sealed.to_bytes();
    for name in ["Robert", "Johan", "Simon"] {
        assert!(
            !bytes.windows(name.len()).any(|w| w == name.as_bytes()),
            "{name} syns i klartext"
        );
    }
    assert!(c.open(&sealed).is_ok());
}

#[test]
fn h17_andrat_kuvert_avvisas() {
    let mut s = setup();
    s.vote("A");
    let (closing, c) = s.close_sealed();
    let sealed = closing.sealed;
    for i in [0, sealed.body.len() / 2, sealed.body.len() - 1] {
        let mut t = sealed.clone();
        t.body[i] ^= 0x80;
        assert!(c.open(&t).is_err(), "byte {i}");
    }
    let mut t = sealed.clone();
    let last = t.sig.len() - 1;
    t.sig[last] ^= 0x01;
    assert_eq!(c.open(&t).unwrap_err(), Error::BadSignature);
}

#[test]
fn h17_falskt_kuvert_fran_angripare_avvisas() {
    // Angriparen känner valnämndens publika nyckel och bygger en egen export,
    // men har inte enhetens privata nyckel.
    let mut s = setup();
    s.vote("A");
    let (closing, c) = s.close_sealed();
    let sealed = closing.sealed;
    let real = c.open(&sealed).unwrap();
    let attacker = SigningKey::generate();
    let context = device::seal_context(&c.election, &c.device_pub);
    let forged = kuvert::seal(&real.to_bytes(), &context, &c.board.public_key(), &attacker);
    assert_eq!(c.open(&forged).unwrap_err(), Error::BadSignature);
}

#[test]
fn h17_kuvert_kan_inte_oppnas_av_fel_valnamnd() {
    let mut s = setup();
    s.vote("A");
    let (closing, c) = s.close_sealed();
    let sealed = closing.sealed;
    let other = BoardSecretKey::generate();
    assert_eq!(
        board::open(&c.election, &other, &c.device_pub, &sealed).unwrap_err(),
        Error::Decrypt
    );
}

#[test]
fn h17_kuvert_fran_annat_distrikt_avvisas() {
    let mut s = setup();
    s.vote("A");
    let (closing, c) = s.close_sealed();
    let sealed = closing.sealed;
    let d2 = Election::new("test", "d2", &["A", "B", "C"]).unwrap();
    assert!(board::open(&d2, &c.board, &c.device_pub, &sealed).is_err());
}

#[test]
fn h17_kuvert_fran_annan_enhet_avvisas() {
    // Två enheter i samma distrikt. Kuvertet från den ena kan inte lämnas in
    // som den andras.
    let mut s1 = setup();
    s1.vote("A");
    let other_device = SigningKey::generate().verifying_key();
    let (closing, c) = s1.close_sealed();
    let sealed = closing.sealed;
    assert!(board::open(&c.election, &c.board, &other_device, &sealed).is_err());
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
        serial: [7; 32],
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
        std::slice::from_ref(&c.device_pub),
        std::slice::from_ref(&export),
        &c.stubs,
        Counted {
            checked_off: 5,
            paper_ballots: 5,
        },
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
