//! Kör ett litet låtsasval från början till slut i minnet.
//!
//! `cargo run --bin votum-demo`

use votum_core::device::VotingDevice;
use votum_core::keys::SigningKey;
use votum_core::{board, tally, Election};

fn main() {
    let election = Election::new(
        "Bästa läraren 2026",
        "Trollhättan 1",
        &["Robert", "Johan", "Simon"],
    )
    .expect("giltig valdefinition");

    // Före valet: nycklar skapas, valnämnden registrerar de publika.
    let station_key = SigningKey::generate();
    let device_key = SigningKey::generate();
    let station_pub = station_key.verifying_key();
    let device_pub = device_key.verifying_key();

    let mut device = VotingDevice::open(election.clone(), station_pub.clone(), device_key);
    let mut stubs = Vec::new();
    let mut checked_off = 0u64;

    println!(
        "VOTUM demo – {} – {}",
        election.election_id(),
        election.district()
    );
    println!("PROTOTYP. Får inte användas i ett riktigt val.\n");

    // Valdagen. Väljarna har inga namn här: enheten ser dem aldrig.
    let wishes = ["Robert", "Johan", "Robert", "Simon", "Robert", "Johan"];
    for wish in wishes {
        // Röstlängdsstationen: pricka av, riv kortet i två halvor.
        let (card, stub) = tally::issue(&election, &station_key);
        stubs.push(stub);
        checked_off += 1;

        // Båset: kortet in, val på skärmen, valsedel ut.
        let session = device.activate(card).expect("äkta kort");
        let ballot = device.cast(session, wish).expect("giltigt val");
        println!(
            "Valsedel utskriven: {:<7} nr {}",
            ballot.choice,
            hex::encode(&ballot.serial[..4])
        );
    }

    // Två försök att fuska.
    let (card, stub) = tally::issue(&election, &station_key);
    stubs.push(stub);
    checked_off += 1;
    let copy = card.clone();
    let session = device.activate(card).expect("äkta kort");
    device.abandon(session);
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

    // Stängning: enheten räknar och signerar.
    let export = device.close();
    println!("\nEnhetens resultat:");
    for (choice, n) in &export.result.counts {
        println!("  {choice:<7} {n}");
    }
    println!("Loggens slut-hash (sätts upp på dörren):");
    println!("  {}", hex::encode(export.result.log_head));

    // Valnämnden kontrollerar allt själv.
    let report = board::verify(
        &election,
        &station_pub,
        &device_pub,
        &export,
        &stubs,
        checked_off,
    );
    println!(
        "\nValnämndens kontroll: {}",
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
