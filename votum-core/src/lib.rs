//! VOTUM – kärnan.
//!
//! Prototyp för forskning och demonstration. Får inte användas i ett riktigt val.
//!
//! Flödet (se `docs/BESLUT.md`):
//!
//! 1. Röstlängdsstationen ger ut ett aktiveringskort i två halvor ([`tally`]).
//!    Väljaren får den ena, personalen behåller talongen.
//! 2. Röstningsenheten ([`device`]) godkänner kortet, tar emot ett val och
//!    lägger en röstpost i urnan. Enheten vet aldrig vem väljaren är.
//! 3. Vid stängning signerar enheten resultatet.
//! 4. Valnämnden ([`board`]) kontrollerar signatur, logg, räkning och att
//!    varje använt kort passar ihop med en talong.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod board;
pub mod device;
pub mod election;
mod enc;
pub mod error;
pub mod keys;
pub mod log;
pub mod tally;

pub use election::Election;
pub use error::Error;
