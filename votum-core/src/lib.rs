//! VOTUM – kärnan.
//!
//! Prototyp för forskning och demonstration. Får inte användas i ett riktigt val.
//!
//! Flödet (se `docs/BESLUT.md`):
//!
//! 0. Före valet signerar valnämnden valsedeln ([`SignedElection`]). En enhet
//!    startar inte utan rätt signatur.
//! 1. Röstlängdsstationen ger ut ett aktiveringskort i två halvor ([`tally`]).
//!    Väljaren får den ena, personalen behåller talongen.
//! 2. Röstningsenheten ([`device`]) godkänner kortet, tar emot ett val och
//!    lägger en röstpost i urnan. Enheten vet aldrig vem väljaren är. Allt
//!    sparas krypterat så att det överlever en omstart ([`storage`]).
//! 3. Vid stängning signerar enheten resultatet, skriver ut det för dörren
//!    och krypterar allt till valnämnden i ett signerat kuvert ([`kuvert`]).
//! 4. Valnämnden ([`board`]) öppnar kuverten från alla enheter i distriktet
//!    och kontrollerar signatur, logg, räkning, att varje kort har använts en
//!    enda gång och passar ihop med en talong, och att antalet pappers-
//!    valsedlar i urnan stämmer.
//!
//! Kryptografin är kvantsäker med marginal (B14–B16): se [`keys`],
//! [`kuvert`] och [`hash`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod board;
pub mod device;
pub mod election;
mod enc;
pub mod error;
pub mod hash;
pub mod keys;
pub mod kuvert;
mod lager;
pub mod log;
mod rng;
pub mod storage;
pub mod tally;

pub use election::{Election, SignedElection};
pub use error::Error;
