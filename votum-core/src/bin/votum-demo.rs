//! Kör ett litet låtsasval från början till slut, med ett strömavbrott på vägen.
//!
//! `cargo run --release --bin votum-demo`

use std::sync::Arc;
use std::time::Instant;

use votum_core::board::Counted;
use votum_core::device::{Config, Resumed, VotingDevice};
use votum_core::hash;
use votum_core::keys::SigningKey;
use votum_core::kuvert::BoardSecretKey;
use votum_core::storage::{FileKeySlot, Storage};
use votum_core::{board, tally, Election};

fn main() {
    let election = Election::new(
        "Bästa läraren 2026",
        "Trollhättan 1",
        &["Robert", "Johan", "Simon"],
    )
    .expect("giltig valdefinition");

    println!(
        "VOTUM demo – {} – {}",
        election.election_id(),
        election.district()
    );
    println!("PROTOTYP. Får inte användas i ett riktigt val.\n");

    // Före valet: nycklar skapas, valnämnden registrerar de publika.
    println!("Kryptografi (B14–B16):");
    println!("  Signaturer: ML-DSA-87 + SLH-DSA-SHAKE-256f + ECDSA P-521, alla tre krävs");
    println!("  Kuvert:     ML-KEM-1024 + Classic McEliece 8192128 + ECDH P-521 -> HKDF-SHA-512");
    println!("              AES-256-GCM inuti XChaCha20-Poly1305");
    println!("  Hash:       SHA-512 ‖ SHA3-512\n");

    let t = Instant::now();
    let station_key = SigningKey::generate();
    let device_key = Arc::new(SigningKey::generate());
    let signer_key = SigningKey::generate();
    let board_key = BoardSecretKey::generate();
    let station_pub = station_key.verifying_key();
    let device_pub = device_key.verifying_key();
    println!("Nycklar skapade på {:.1} s", t.elapsed().as_secs_f64());
    println!("  Röstlängdsstationen: {}", station_pub.fingerprint());
    println!("  Röstningsenheten:    {}", device_pub.fingerprint());
    println!(
        "  Publik signeringsnyckel:          {} bytes",
        device_pub.to_bytes().len()
    );
    println!(
        "  Valnämndens publika kuvertnyckel: {} bytes\n",
        board_key.public_key().to_bytes().len()
    );

    // Valnämnden signerar valsedeln. Enheten startar inte utan den.
    let config = Config {
        ballot: election.clone().sign(&signer_key),
        board_signer: signer_key.verifying_key(),
        station: station_pub.clone(),
        board: board_key.public_key(),
    };
    let dir = std::env::temp_dir().join(format!("votum-demo-{}", std::process::id()));
    let storage = || {
        let slot = FileKeySlot::new(dir.join("nyckelplats"));
        Storage::new(&dir, Box::new(slot)).expect("lagring")
    };
    let mut device = VotingDevice::open(config.clone(), device_key.clone(), storage())
        .expect("signerad valsedel");
    let mut stubs = Vec::new();
    let mut checked_off = 0u64;
    let mut paper_ballots = 0u64;

    // Valdagen. Väljarna har inga namn här: enheten ser dem aldrig.
    let wishes = ["Robert", "Johan", "Robert", "Simon", "Robert", "Johan"];
    let mut card_size = 0;
    let t = Instant::now();
    for wish in wishes {
        // Röstlängdsstationen: pricka av, riv kortet i två halvor.
        let (card, stub) = tally::issue(&election, &station_key);
        card_size = card.sig.len() + card.half.len() + card.seal.len() + card.id.len();
        stubs.push(stub);
        checked_off += 1;

        // Båset: kortet in, val på skärmen, valsedel ut.
        let session = device.activate(card).expect("äkta kort");
        let ballot = device.cast(session, wish).expect("giltigt val");
        paper_ballots += 1;
        println!(
            "Valsedel utskriven: {:<7} nr {}",
            ballot.choice,
            hex::encode(&ballot.serial[..4])
        );
    }
    println!(
        "({} väljare på {:.1} s, varje kort är {} bytes)",
        wishes.len(),
        t.elapsed().as_secs_f64(),
        card_size
    );

    // Strömavbrott. Enheten läser in det krypterade tillståndet och fortsätter.
    drop(device);
    let Resumed::Open(mut device) =
        VotingDevice::resume(config, device_key, storage()).expect("sparat tillstånd")
    else {
        unreachable!("enheten är inte stängd")
    };
    println!("\nStrömavbrott och omstart: röster och använda kort finns kvar.");

    // Två försök att fuska.
    let (card, stub) = tally::issue(&election, &station_key);
    stubs.push(stub);
    checked_off += 1;
    let copy = card.clone();
    let session = device.activate(card).expect("äkta kort");
    device.abandon(session).expect("lagring");
    println!(
        "\nKopierat kort används igen: {}",
        device.activate(copy).unwrap_err()
    );
    let fake_station = SigningKey::generate();
    let (fake, _) = tally::issue(&election, &fake_station);
    println!(
        "Hemgjort kort:              {}",
        device.activate(fake).unwrap_err()
    );

    // Stängning: enheten räknar, signerar och krypterar.
    let closing = device.close().expect("lagring");
    let _ = std::fs::remove_dir_all(&dir);
    let posted = &closing.posted;
    println!("\nAnslag på dörren (signerat, i klartext):");
    for (choice, n) in &posted.counts {
        println!("  {choice:<7} {n}");
    }
    println!(
        "  Loggens slut-hash: {}…",
        hash::fingerprint(&posted.log_head)
    );
    println!(
        "Krypterat kuvert till USB-minnet: {} bytes",
        closing.sealed.to_bytes().len()
    );

    // Valnämnden: öppnar kuvertet och kontrollerar allt själv.
    let export = match board::open(&election, &board_key, &device_pub, &closing.sealed) {
        Ok(e) => e,
        Err(e) => {
            println!("\nValnämnden kan inte öppna kuvertet: {e}");
            return;
        }
    };
    println!(
        "\nValnämnden öppnade kuvertet. Samma resultat som på dörren: {}",
        if board::matches_posted(&export, posted) {
            "ja"
        } else {
            "NEJ"
        }
    );
    let report = board::verify(
        &election,
        &station_pub,
        &[device_pub],
        &[export],
        &stubs,
        Counted {
            checked_off,
            paper_ballots,
        },
    );
    println!(
        "Valnämndens kontroll: {}",
        if report.ok() {
            "GODKÄND"
        } else {
            "UNDERKÄND"
        }
    );
    for e in &report.errors {
        println!("  FEL: {e}");
    }
    for n in &report.notes {
        println!("  Notering: {n}");
    }
    println!("\nNästa steg i ett riktigt flöde: jämför med pappersvalsedlarna. Pappret gäller.");
}
