//! Hashkedjad händelselogg (beslut B7).
//!
//! Kedjan använder dubbelhashen SHA-512 ‖ SHA3-512 (B16).
//!
//! Varje rad innehåller hashen av raden före. Tar någon bort eller ändrar en
//! rad stämmer inte kedjan längre. Sista hashen ("huvudet") signeras i
//! resultatet och ska skrivas ut och sättas upp när vallokalen stänger (B13).
//!
//! Loggen har löpnummer men ingen klocktid, och den innehåller aldrig kort-id
//! eller val. Annars skulle den kunna användas för att koppla väljare till röst.

use crate::enc::{Dec, Enc};
use crate::error::Error;
use crate::hash::{self, Digest, LEN};

/// Händelser som loggas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Enheten har startat för ett val.
    Opened,
    /// Ett giltigt kort togs emot.
    CardAccepted,
    /// Ett kort avvisades.
    CardRejected,
    /// En röst lades i urnan.
    BallotCast,
    /// Väljaren lämnade båset utan att rösta.
    SessionAbandoned,
    /// Enheten startades om och läste in det sparade tillståndet.
    Restarted,
    /// Enheten stängdes.
    Closed,
}

impl Event {
    fn code(self) -> &'static str {
        match self {
            Event::Opened => "oppnad",
            Event::CardAccepted => "kort-godkant",
            Event::CardRejected => "kort-avvisat",
            Event::BallotCast => "rost-lagd",
            Event::SessionAbandoned => "session-avbruten",
            Event::Restarted => "omstartad",
            Event::Closed => "stangd",
        }
    }

    fn from_code(code: &[u8]) -> Result<Self, Error> {
        [
            Event::Opened,
            Event::CardAccepted,
            Event::CardRejected,
            Event::BallotCast,
            Event::SessionAbandoned,
            Event::Restarted,
            Event::Closed,
        ]
        .into_iter()
        .find(|e| e.code().as_bytes() == code)
        .ok_or(Error::Malformed)
    }
}

/// En rad i loggen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Löpnummer från 0.
    pub seq: u64,
    /// Vad som hände.
    pub event: Event,
    /// Hashen av raden före (nollor för första raden).
    pub prev: Digest,
    /// Hashen av den här raden.
    pub hash: Digest,
}

fn entry_hash(seq: u64, event: Event, prev: &Digest) -> Digest {
    hash::hash(
        "VOTUM/v3/logg",
        &Enc::new("rad")
            .u64(seq)
            .bytes(event.code().as_bytes())
            .bytes(prev)
            .finish(),
    )
}

impl Entry {
    pub(crate) fn encode(&self, e: Enc) -> Enc {
        e.u64(self.seq)
            .bytes(self.event.code().as_bytes())
            .bytes(&self.prev)
            .bytes(&self.hash)
    }

    pub(crate) fn decode(d: &mut Dec<'_>) -> Result<Self, Error> {
        Ok(Entry {
            seq: d.u64()?,
            event: Event::from_code(d.bytes()?)?,
            prev: d.array()?,
            hash: d.array()?,
        })
    }
}

/// Loggen i enheten. Det går bara att lägga till rader.
#[derive(Debug, Default)]
pub struct Log {
    entries: Vec<Entry>,
}

impl Log {
    /// Tom logg.
    pub fn new() -> Self {
        Log::default()
    }

    /// Lägger till en händelse.
    pub fn append(&mut self, event: Event) {
        let seq = self.entries.len() as u64;
        let prev = self.head();
        let hash = entry_hash(seq, event, &prev);
        self.entries.push(Entry {
            seq,
            event,
            prev,
            hash,
        });
    }

    /// Återställer en sparad logg. Kedjan kontrolleras.
    pub(crate) fn from_entries(entries: Vec<Entry>) -> Result<Self, Error> {
        let head = entries.last().map(|e| e.hash).unwrap_or([0u8; LEN]);
        verify_chain(&entries, &head)?;
        Ok(Log { entries })
    }

    /// Raderna.
    pub(crate) fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Hashen av sista raden (nollor om loggen är tom).
    pub fn head(&self) -> Digest {
        self.entries.last().map(|e| e.hash).unwrap_or([0u8; LEN])
    }

    /// Lämnar ut raderna.
    pub fn into_entries(self) -> Vec<Entry> {
        self.entries
    }
}

/// Kontrollerar en hel kedja mot ett känt huvud.
pub fn verify_chain(entries: &[Entry], expected_head: &Digest) -> Result<(), Error> {
    let mut prev = [0u8; LEN];
    for (i, e) in entries.iter().enumerate() {
        let seq = i as u64;
        if e.seq != seq || e.prev != prev || e.hash != entry_hash(seq, e.event, &prev) {
            return Err(Error::LogBroken(seq));
        }
        prev = e.hash;
    }
    if &prev != expected_head {
        return Err(Error::LogBroken(entries.len() as u64));
    }
    Ok(())
}

/// Räknar hur många gånger en händelse förekommer.
pub fn count(entries: &[Entry], event: Event) -> u64 {
    entries.iter().filter(|e| e.event == event).count() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (Vec<Entry>, Digest) {
        let mut log = Log::new();
        for ev in [
            Event::Opened,
            Event::CardAccepted,
            Event::BallotCast,
            Event::Closed,
        ] {
            log.append(ev);
        }
        let head = log.head();
        (log.into_entries(), head)
    }

    #[test]
    fn hel_kedja_godkanns() {
        let (entries, head) = sample();
        assert!(verify_chain(&entries, &head).is_ok());
    }

    #[test]
    fn borttagen_rad_upptacks() {
        let (mut entries, head) = sample();
        entries.remove(1);
        assert!(verify_chain(&entries, &head).is_err());
    }

    #[test]
    fn avklippt_slut_upptacks() {
        let (mut entries, head) = sample();
        entries.pop();
        assert!(verify_chain(&entries, &head).is_err());
    }

    #[test]
    fn andrad_rad_upptacks() {
        let (mut entries, head) = sample();
        entries[2].event = Event::SessionAbandoned;
        assert_eq!(verify_chain(&entries, &head), Err(Error::LogBroken(2)));
    }
}
