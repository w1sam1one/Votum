//! Fel som kärnan kan ge.

use std::fmt;

/// Alla fel i `votum-core`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Signaturen stämmer inte.
    BadSignature,
    /// Nyckeln går inte att läsa.
    BadKey,
    /// Kortet hör till ett annat val eller distrikt, eller är förfalskat.
    CardNotValid,
    /// Kortet har redan använts.
    CardAlreadyUsed,
    /// En väljare är redan i båset.
    SessionAlreadyOpen,
    /// Valet finns inte på valsedeln.
    UnknownChoice,
    /// Valdefinitionen är ogiltig.
    BadElection(&'static str),
    /// Loggens kedja är bruten vid angiven rad.
    LogBroken(u64),
    /// Data har fel format.
    Malformed,
    /// Valsedeln är inte signerad av valnämnden.
    BallotNotSigned,
    /// Ingen väljare är i båset.
    NoSession,
    /// Lagringen går inte att läsa eller skriva. Enheten måste startas om.
    Storage(std::io::ErrorKind),
    /// Lagringen används redan av en annan enhet.
    StorageBusy,
    /// Lagringen innehåller redan ett val. Det ska återupptas, inte börjas om.
    StorageNotEmpty,
    /// Det sparade tillståndet saknas, är ändrat, är gammalt eller hör till
    /// något annat.
    StateDamaged,
    /// Det krypterade kuvertet går inte att öppna: fel nyckel, eller så har
    /// någon ändrat i det.
    Decrypt,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadSignature => write!(f, "signaturen stämmer inte"),
            Error::BadKey => write!(f, "nyckeln går inte att läsa"),
            Error::CardNotValid => write!(f, "aktiveringskortet är inte giltigt här"),
            Error::CardAlreadyUsed => write!(f, "aktiveringskortet har redan använts"),
            Error::SessionAlreadyOpen => write!(f, "en väljare är redan i båset"),
            Error::UnknownChoice => write!(f, "valet finns inte på valsedeln"),
            Error::BadElection(why) => write!(f, "ogiltig valdefinition: {why}"),
            Error::LogBroken(seq) => write!(f, "loggens kedja är bruten vid rad {seq}"),
            Error::Malformed => write!(f, "data har fel format"),
            Error::BallotNotSigned => write!(f, "valsedeln är inte signerad av valnämnden"),
            Error::NoSession => write!(f, "ingen väljare är i båset"),
            Error::Storage(kind) => write!(f, "lagringen fungerar inte: {kind}"),
            Error::StorageBusy => write!(f, "lagringen används redan av en annan enhet"),
            Error::StorageNotEmpty => write!(f, "lagringen innehåller redan ett val"),
            Error::StateDamaged => write!(f, "det sparade tillståndet är skadat eller utbytt"),
            Error::Decrypt => write!(f, "kuvertet går inte att öppna"),
        }
    }
}

impl std::error::Error for Error {}
