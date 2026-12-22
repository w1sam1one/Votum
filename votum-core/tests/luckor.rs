//! Angrepp på flödet runt kryptografin: flera enheter i samma distrikt,
//! omstart mitt under valdagen, fel valsedel och urnans innehåll
//! (beslut B17–B19, hot H20–H23).

mod common;

use std::fs;
use std::sync::Arc;

use common::{Disk, MemSlot};
use votum_core::board::{self, Counted, Report};
use votum_core::device::{Closing, Config, Export, Resumed, VotingDevice};
use votum_core::keys::SigningKey;
use votum_core::kuvert::BoardSecretKey;
use votum_core::log::{self, Event};
use votum_core::storage::{FileKeySlot, Storage};
use votum_core::tally::{self, Stub, VoterHalf};
use votum_core::{Election, Error};

/// Valnämnden och röstlängdsstationen i ett distrikt.
struct District {
    election: Election,
    signer: SigningKey,
    board: BoardSecretKey,
    station: SigningKey,
    stubs: Vec<Stub>,
}

/// En enhet: nyckeln (i TPM på riktigt) och disken överlever en omstart.
struct Unit {
    key: Arc<SigningKey>,
    disk: Disk,
}

impl Unit {
    fn new() -> Self {
        Unit {
            key: Arc::new(SigningKey::generate()),
            disk: Disk::new(),
        }
    }
    fn open(&self, config: Config) -> Result<VotingDevice, Error> {
        VotingDevice::open(config, self.key.clone(), self.disk.storage()?)
    }
    fn resume(&self, config: Config) -> Result<Resumed, Error> {
        VotingDevice::resume(config, self.key.clone(), self.disk.storage()?)
    }
    fn resume_open(&self, config: Config) -> VotingDevice {
        match self.resume(config).unwrap() {
            Resumed::Open(d) => *d,
            Resumed::Closed(_) => panic!("enheten är stängd"),
        }
    }
}

fn district_with(choices: &[&str]) -> District {
    District {
        election: Election::new("test", "d1", choices).unwrap(),
        signer: SigningKey::generate(),
        board: BoardSecretKey::generate(),
        station: SigningKey::generate(),
        stubs: Vec::new(),
    }
}

fn district() -> District {
    district_with(&["A", "B"])
}

impl District {
    fn config(&self) -> Config {
        self.config_for(self.election.clone(), &self.signer)
    }
    fn config_for(&self, election: Election, signer: &SigningKey) -> Config {
        Config {
            ballot: election.sign(signer),
            board_signer: self.signer.verifying_key(),
            station: self.station.verifying_key(),
            board: self.board.public_key(),
        }
    }
    fn card(&mut self) -> VoterHalf {
        let (card, stub) = tally::issue(&self.election, &self.station);
        self.stubs.push(stub);
        card
    }
    fn vote(&mut self, d: &mut VotingDevice, choice: &str) {
        let card = self.card();
        put(d, card, choice);
    }
    fn export(&self, unit: &Unit, closing: &Closing) -> Export {
        let key = unit.key.verifying_key();
        board::open(&self.election, &self.board, &key, &closing.sealed).unwrap()
    }
    fn verify(&self, units: &[&Unit], exports: &[Export], paper_ballots: u64) -> Report {
        let keys: Vec<_> = units.iter().map(|u| u.key.verifying_key()).collect();
        board::verify(
            &self.election,
            &self.station.verifying_key(),
            &keys,
            exports,
            &self.stubs,
            Counted {
                checked_off: self.stubs.len() as u64,
                paper_ballots,
            },
        )
    }
}

fn put(d: &mut VotingDevice, card: VoterHalf, choice: &str) {
    let s = d.activate(card).unwrap();
    d.cast(s, choice).map_err(|(e, _)| e).unwrap();
}

fn has(report: &Report, text: &str) -> bool {
    report.errors.iter().any(|e| e.contains(text))
}

// --- H20: samma kort i två enheter -----------------------------------------

#[test]
fn h20_kopierat_kort_i_tva_enheter_upptacks() {
    let mut d = district();
    let (u1, u2) = (Unit::new(), Unit::new());
    let mut d1 = u1.open(d.config()).unwrap();
    let mut d2 = u2.open(d.config()).unwrap();
    // Två väljare prickas av. Den ena kopierar sitt kort och röstar i båda
    // enheterna, den andra röstar aldrig. Alla totalsummor stämmer.
    let card = d.card();
    let _unused = d.card();
    put(&mut d1, card.clone(), "A");
    put(&mut d2, card, "A");
    let exports = [
        d.export(&u1, &d1.close().unwrap()),
        d.export(&u2, &d2.close().unwrap()),
    ];
    let report = d.verify(&[&u1, &u2], &exports, 2);
    assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
    assert!(has(&report, "mer än en enhet"));
}

#[test]
fn h20_tva_arliga_enheter_godkanns_och_raknas_ihop() {
    let mut d = district();
    let (u1, u2) = (Unit::new(), Unit::new());
    let mut d1 = u1.open(d.config()).unwrap();
    let mut d2 = u2.open(d.config()).unwrap();
    d.vote(&mut d1, "A");
    d.vote(&mut d1, "B");
    d.vote(&mut d2, "A");
    let e1 = d.export(&u1, &d1.close().unwrap());
    let e2 = d.export(&u2, &d2.close().unwrap());
    let report = d.verify(&[&u1, &u2], &[e1.clone(), e2.clone()], 3);
    assert!(report.ok(), "{:?}", report.errors);
    assert_eq!(report.recount, vec![("A".into(), 2), ("B".into(), 1)]);

    // Den ena enhetens resultat "försvinner", eller lämnas in två gånger.
    let missing = d.verify(&[&u1, &u2], std::slice::from_ref(&e1), 2);
    assert!(has(&missing, "inte lämnat in"));
    let twice = d.verify(&[&u1, &u2], &[e1.clone(), e1, e2], 3);
    assert!(has(&twice, "mer än ett resultat"));
}

// --- H21: omstart ------------------------------------------------------------

#[test]
fn h21_anvant_kort_fungerar_inte_efter_omstart() {
    let mut d = district();
    let u = Unit::new();
    let mut dev = u.open(d.config()).unwrap();
    let card = d.card();
    put(&mut dev, card.clone(), "A");
    drop(dev); // strömavbrott

    let mut dev = u.resume_open(d.config());
    assert_eq!(dev.activate(card).unwrap_err(), Error::CardAlreadyUsed);
    d.vote(&mut dev, "B");
    let export = d.export(&u, &dev.close().unwrap());
    let report = d.verify(&[&u], std::slice::from_ref(&export), 2);
    assert!(report.ok(), "{:?}", report.errors);
    assert_eq!(report.recount, vec![("A".into(), 1), ("B".into(), 1)]);
    assert!(report.notes.iter().any(|n| n.contains("startades om 1")));
}

#[test]
fn h21_enheten_kan_inte_borja_om_pa_ett_paborjat_val() {
    let mut d = district();
    let u = Unit::new();
    let mut dev = u.open(d.config()).unwrap();
    d.vote(&mut dev, "A");
    drop(dev);
    assert_eq!(u.open(d.config()).unwrap_err(), Error::StorageNotEmpty);
    // Inte ens om någon tömmer nyckelplatsen.
    let wiped = Storage::new(&u.disk.dir, Box::new(MemSlot::default())).unwrap();
    assert_eq!(
        VotingDevice::open(d.config(), u.key.clone(), wiped).unwrap_err(),
        Error::StorageNotEmpty
    );
}

#[test]
fn h21_tva_processer_kan_inte_dela_lagring() {
    let d = district();
    let u = Unit::new();
    let _dev = u.open(d.config()).unwrap();
    assert_eq!(u.resume(d.config()).unwrap_err(), Error::StorageBusy);
}

#[test]
fn h21_aterspelat_gammalt_tillstand_avvisas() {
    let mut d = district();
    let u = Unit::new();
    let mut dev = u.open(d.config()).unwrap();
    let (old_path, old) = u.disk.state_file();
    d.vote(&mut dev, "A");
    drop(dev);
    // Angriparen lägger tillbaka filen från före rösten, först under sitt
    // gamla namn (den städas bort) och sedan i stället för den nya.
    fs::write(&old_path, &old).unwrap();
    drop(u.resume_open(d.config()));
    assert!(!old_path.exists());
    let (now, _) = u.disk.state_file();
    fs::write(&now, &old).unwrap();
    assert_eq!(u.resume(d.config()).unwrap_err(), Error::StateDamaged);
}

#[test]
fn h21_andrad_eller_borttagen_fil_upptacks() {
    let mut d = district();
    let u = Unit::new();
    let mut dev = u.open(d.config()).unwrap();
    d.vote(&mut dev, "A");
    drop(dev);
    for (path, data) in u.disk.files() {
        let mut bad = data.clone();
        bad[data.len() / 2] ^= 1;
        fs::write(&path, &bad).unwrap();
        assert_eq!(u.resume(d.config()).unwrap_err(), Error::StateDamaged);
        fs::remove_file(&path).unwrap();
        assert_eq!(u.resume(d.config()).unwrap_err(), Error::StateDamaged);
        fs::write(&path, &data).unwrap();
    }
    u.resume_open(d.config());
}

#[test]
fn h21_avbrott_mitt_i_en_rost_lamnar_ingen_halv_rost() {
    let mut d = district();
    let u = Unit::new();
    let mut dev = u.open(d.config()).unwrap();
    d.vote(&mut dev, "A");
    let card = d.card();
    let session = dev.activate(card.clone()).unwrap();
    u.disk.slot.set_broken(true);
    let (err, session) = dev.cast(session, "B").unwrap_err();
    assert!(matches!(err, Error::Storage(_)));
    // Enheten har stannat: inget fungerar, inte heller när disken är tillbaka.
    u.disk.slot.set_broken(false);
    assert!(dev.cast(session, "B").is_err());
    let other = d.card();
    assert!(dev.activate(other.clone()).is_err());
    assert!(dev.close().is_err());

    // Efter omstart: första rösten finns kvar, den avbrutna finns inte, och
    // nästa person i båset kan inte ta över sessionen.
    let mut dev = u.resume_open(d.config());
    assert_eq!(dev.activate(card).unwrap_err(), Error::CardAlreadyUsed);
    put(&mut dev, other, "B");
    let export = d.export(&u, &dev.close().unwrap());
    assert_eq!(log::count(&export.log, Event::SessionAbandoned), 1);
    let report = d.verify(&[&u], &[export], 2);
    assert!(report.ok(), "{:?}", report.errors);
}

#[test]
fn h21_avbrott_nar_kortet_tas_emot_forbrukar_det_inte() {
    let mut d = district();
    let u = Unit::new();
    let mut dev = u.open(d.config()).unwrap();
    let card = d.card();
    u.disk.slot.set_broken(true);
    assert!(dev.activate(card.clone()).is_err());
    u.disk.slot.set_broken(false);
    drop(dev);
    // Väljaren fick aldrig rösta, så kortet ska fungera.
    let mut dev = u.resume_open(d.config());
    put(&mut dev, card, "A");
}

#[test]
fn h21_stangd_enhet_kan_inte_oppnas_igen() {
    let mut d = district();
    let u = Unit::new();
    let mut dev = u.open(d.config()).unwrap();
    d.vote(&mut dev, "A");
    let closing = dev.close().unwrap();
    // USB-minnet gick sönder: samma kuvert och anslag går att få ut igen.
    match u.resume(d.config()).unwrap() {
        Resumed::Closed(again) => assert_eq!(*again, closing),
        Resumed::Open(_) => panic!("en stängd enhet får inte ta emot fler röster"),
    }
    assert_eq!(u.open(d.config()).unwrap_err(), Error::StorageNotEmpty);
    // Korten ligger inte kvar utanför kuvertet.
    assert_eq!(u.disk.files().len(), 1);
}

#[test]
fn h21_avbrott_vid_stangning_gar_att_gora_om() {
    let mut d = district();
    let u = Unit::new();
    let mut dev = u.open(d.config()).unwrap();
    d.vote(&mut dev, "A");
    u.disk.slot.set_broken(true);
    assert!(dev.close().is_err());
    u.disk.slot.set_broken(false);
    let export = d.export(&u, &u.resume_open(d.config()).close().unwrap());
    assert!(d.verify(&[&u], &[export], 1).ok());
}

#[test]
fn h21_nyckelplats_i_fil_overlever_omstart() {
    let mut d = district();
    let u = Unit::new();
    let storage = || {
        let slot = FileKeySlot::new(u.disk.dir.join("nyckelplats"));
        Storage::new(&u.disk.dir, Box::new(slot)).unwrap()
    };
    let mut dev = VotingDevice::open(d.config(), u.key.clone(), storage()).unwrap();
    let card = d.card();
    put(&mut dev, card.clone(), "A");
    drop(dev);
    match VotingDevice::resume(d.config(), u.key.clone(), storage()).unwrap() {
        Resumed::Open(mut dev) => {
            assert_eq!(dev.activate(card).unwrap_err(), Error::CardAlreadyUsed)
        }
        Resumed::Closed(_) => panic!("enheten är stängd"),
    }
}

#[test]
fn h3_disken_avslojar_varken_val_eller_kort() {
    // Namnen är minst 9 bytes. Ett kortare kan dyka upp av en slump i 55 kB
    // krypterad data.
    let mut d = district_with(&["Kort namn", "Ett mycket längre partinamn"]);
    // Två enheter får samma antal röster men på olika alternativ. Filerna
    // ska vara lika stora, annars avslöjar storleken vad någon valde.
    let sizes: Vec<usize> = ["Kort namn", "Ett mycket längre partinamn"]
        .iter()
        .map(|choice| {
            let u = Unit::new();
            let mut dev = u.open(d.config()).unwrap();
            let card = d.card();
            let id = card.id;
            put(&mut dev, card, choice);
            for (_, data) in u.disk.files() {
                assert!(!data.windows(id.len()).any(|w| w == id));
                assert!(!data.windows(choice.len()).any(|w| w == choice.as_bytes()));
            }
            u.disk.state_file().1.len()
        })
        .collect();
    assert_eq!(sizes[0], sizes[1]);
}

// --- H22: fel valsedel --------------------------------------------------------

#[test]
fn h22_enheten_startar_inte_med_osignerad_eller_andrad_valsedel() {
    let d = district();
    let u = Unit::new();
    let forged = d.config_for(d.election.clone(), &SigningKey::generate());
    assert_eq!(u.open(forged).unwrap_err(), Error::BallotNotSigned);

    // Äkta signatur, men någon har bytt ett alternativ efteråt.
    let mut changed = d.config();
    changed.ballot.election = Election::new("test", "d1", &["A", "C"]).unwrap();
    assert_eq!(u.open(changed).unwrap_err(), Error::BallotNotSigned);
}

#[test]
fn h22_kort_for_en_annan_valsedel_avvisas() {
    // Båda valsedlarna är signerade (en rättades efteråt), men enheten har
    // fått den gamla. Samma val och distrikt, annan partilista eller ordning.
    let mut d = district();
    for old in [&["A", "C"], &["B", "A"]] {
        let u = Unit::new();
        let old = Election::new("test", "d1", old).unwrap();
        let mut dev = u.open(d.config_for(old, &d.signer)).unwrap();
        let card = d.card();
        assert_eq!(dev.activate(card).unwrap_err(), Error::CardNotValid);
    }
}

// --- H23: urnans innehåll -------------------------------------------------------

#[test]
fn h23_fel_antal_valsedlar_i_urnan_upptacks() {
    let mut d = district();
    let u = Unit::new();
    let mut dev = u.open(d.config()).unwrap();
    d.vote(&mut dev, "A");
    d.vote(&mut dev, "B");
    let export = d.export(&u, &dev.close().unwrap());
    let check = |paper| d.verify(&[&u], std::slice::from_ref(&export), paper);
    assert!(check(2).ok());
    for paper in [0, 1, 3] {
        let report = check(paper);
        assert_eq!(report.errors.len(), 1);
        assert!(has(&report, "valsedlar i urnan"));
    }
}

// --- Sessioner ------------------------------------------------------------------

#[test]
fn h5_session_fran_en_annan_enhet_ger_ingen_rost() {
    let mut d = district();
    let (u1, u2) = (Unit::new(), Unit::new());
    let mut d1 = u1.open(d.config()).unwrap();
    let mut d2 = u2.open(d.config()).unwrap();
    let card = d.card();
    let session = d1.activate(card).unwrap();
    let (err, _) = d2.cast(session, "A").unwrap_err();
    assert_eq!(err, Error::NoSession);
}
