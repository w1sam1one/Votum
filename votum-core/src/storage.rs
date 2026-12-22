//! Enhetens krypterade lagring, så att en omstart varken glömmer använda
//! kort eller tappar röster (beslut B17).
//!
//! Så här fungerar det:
//!
//! - Efter varje händelse skrivs hela tillståndet till en ny fil, krypterad
//!   med en **ny slumpad nyckel**. Nyckeln läggs i ett [`KeySlot`] och
//!   ersätter den förra. Bytet av nyckel är det som gör ändringen giltig, så
//!   ett strömavbrott lämnar alltid antingen det gamla eller det nya
//!   tillståndet, aldrig något däremellan.
//! - En gammal fil går inte att läsa, eftersom dess nyckel är borta. Annars
//!   skulle man kunna jämföra två versioner efter varandra och se i vilken
//!   ordning rösterna lades. Av samma skäl går det inte att spela tillbaka
//!   en gammal fil för att få använda kort att fungera igen.
//! - Kort är stora (55 kB) och ligger i egna filer med egna nycklar.
//!   Nycklarna finns bara i tillståndet.
//!
//! På riktig hårdvara ska [`KeySlot`] vara TPM:ens skyddade minne.
//! [`FileKeySlot`] är prototypens ersättare. Den som kan kopiera och lägga
//! tillbaka både den filen och tillståndet kan spela tillbaka tiden.

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use zeroize::{Zeroize, Zeroizing};

use crate::enc::{Dec, Enc};
use crate::error::Error;
use crate::lager::LayerKeys;
use crate::rng;

const STATE: &str = "tillstand-";
const CARD: &str = "kort-";
const LOCK: &str = "las";

/// Pekar ut en krypterad fil och nyckeln som öppnar den.
#[derive(Clone, PartialEq, Eq)]
pub struct BlobRef {
    name: [u8; 16],
    key: [u8; 32],
}

impl Drop for BlobRef {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl std::fmt::Debug for BlobRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BlobRef(<dold>)")
    }
}

impl BlobRef {
    fn fresh() -> Self {
        BlobRef {
            name: rng::bytes(),
            key: rng::bytes(),
        }
    }

    fn file(&self, prefix: &str) -> String {
        format!("{prefix}{}", hex::encode(self.name))
    }

    pub(crate) fn encode(&self, e: Enc) -> Enc {
        e.bytes(&self.name).bytes(&self.key)
    }

    pub(crate) fn decode(d: &mut Dec<'_>) -> Result<Self, Error> {
        Ok(BlobRef {
            name: d.array()?,
            key: d.array()?,
        })
    }

    fn keys(&self) -> LayerKeys {
        LayerKeys::derive(&self.key, b"VOTUM/v3/lagring/hkdf-salt", &self.name)
    }
}

/// Platsen för nyckeln till det senaste tillståndet.
///
/// Ett byte måste vara odelbart: efter ett strömavbrott finns antingen det
/// gamla eller det nya värdet. Det gamla ska inte gå att få tillbaka.
pub trait KeySlot: std::fmt::Debug {
    /// Läser värdet. `None` om inget har sparats än.
    fn load(&self) -> Result<Option<BlobRef>, Error>;
    /// Ersätter värdet.
    fn replace(&mut self, value: &BlobRef) -> Result<(), Error>;
}

/// Nyckelplats i en fil. Bara för prototypen, se modulens beskrivning.
/// Filen bör ligga på ett annat medium än tillståndet.
#[derive(Debug)]
pub struct FileKeySlot {
    path: PathBuf,
}

impl FileKeySlot {
    /// Använder filen `path`. Katalogen måste finnas.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        FileKeySlot { path: path.into() }
    }
}

impl KeySlot for FileKeySlot {
    fn load(&self) -> Result<Option<BlobRef>, Error> {
        let raw = match fs::read(&self.path) {
            Ok(b) => Zeroizing::new(b),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        let read = || {
            let mut d = Dec::new("VOTUM/v3/nyckelplats", &raw)?;
            let value = BlobRef::decode(&mut d)?;
            d.finish()?;
            Ok(Some(value))
        };
        read().map_err(|_: Error| Error::StateDamaged)
    }

    fn replace(&mut self, value: &BlobRef) -> Result<(), Error> {
        let raw = Zeroizing::new(value.encode(Enc::new("VOTUM/v3/nyckelplats")).finish());
        let tmp = self.path.with_extension("ny");
        // En rest från ett tidigare avbrott gäller inte och får skrivas över.
        match fs::remove_file(&tmp) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(io(e)),
            _ => {}
        }
        write_new(&tmp, &raw)?;
        fs::rename(&tmp, &self.path).map_err(io)?;
        let dir = match self.path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        sync_dir(dir)
    }
}

/// En katalog med krypterade filer och platsen för nyckeln.
///
/// Katalogen är låst så länge värdet lever, så att två enheter inte kan köra
/// på samma tillstånd.
#[derive(Debug)]
pub struct Storage {
    dir: PathBuf,
    slot: Box<dyn KeySlot>,
    _lock: File,
}

impl Storage {
    /// Öppnar (eller skapar) katalogen `dir`.
    pub fn new(dir: impl Into<PathBuf>, slot: Box<dyn KeySlot>) -> Result<Self, Error> {
        let dir = dir.into();
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(io)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(dir.join(LOCK))
            .map_err(io)?;
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => Error::StorageBusy,
            TryLockError::Error(e) => io(e),
        })?;
        Ok(Storage {
            dir,
            slot,
            _lock: lock,
        })
    }

    /// Sant om inget val har sparats här.
    pub(crate) fn is_empty(&self) -> Result<bool, Error> {
        Ok(self.slot.load()?.is_none() && self.files()?.is_empty())
    }

    /// Sparar ett nytt tillstånd och gör det gamla oläsbart.
    pub(crate) fn commit(&mut self, state: &[u8], context: &[u8]) -> Result<(), Error> {
        let old = self.slot.load()?;
        let new = self.write_blob(STATE, state, context)?;
        self.slot.replace(&new)?;
        // Härifrån gäller det nya. Den gamla filen går inte längre att läsa,
        // så det gör inget om den blir kvar.
        if let Some(old) = old {
            let _ = fs::remove_file(self.dir.join(old.file(STATE)));
        }
        Ok(())
    }

    /// Läser det senaste tillståndet.
    pub(crate) fn load(&self, context: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let at = self.slot.load()?.ok_or(Error::StateDamaged)?;
        self.read_blob(STATE, &at, context)
    }

    /// Sparar ett använt kort i en egen fil. Det räknas först när
    /// tillståndet som pekar på det har sparats.
    pub(crate) fn put_card(&self, card: &[u8], context: &[u8]) -> Result<BlobRef, Error> {
        self.write_blob(CARD, card, context)
    }

    /// Läser ett använt kort.
    pub(crate) fn get_card(
        &self,
        at: &BlobRef,
        context: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.read_blob(CARD, at, context)
    }

    /// Tar bort filer som inget pekar på: rester från ett avbrott, eller
    /// korten när enheten är stängd.
    pub(crate) fn sweep<'a>(&self, cards: impl Iterator<Item = &'a BlobRef>) -> Result<(), Error> {
        let mut keep: Vec<String> = cards.map(|c| c.file(CARD)).collect();
        keep.extend(self.slot.load()?.map(|s| s.file(STATE)));
        keep.sort_unstable();
        for name in self.files()? {
            if keep.binary_search(&name).is_err() {
                fs::remove_file(self.dir.join(name)).map_err(io)?;
            }
        }
        Ok(())
    }

    fn files(&self) -> Result<Vec<String>, Error> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(io)? {
            if let Ok(name) = entry.map_err(io)?.file_name().into_string() {
                if name.starts_with(STATE) || name.starts_with(CARD) {
                    out.push(name);
                }
            }
        }
        Ok(out)
    }

    fn write_blob(&self, kind: &str, data: &[u8], context: &[u8]) -> Result<BlobRef, Error> {
        let at = BlobRef::fresh();
        let blob = at.keys().encrypt(data, &aad(kind, context));
        write_new(&self.dir.join(at.file(kind)), &blob)?;
        sync_dir(&self.dir)?;
        Ok(at)
    }

    fn read_blob(
        &self,
        kind: &str,
        at: &BlobRef,
        context: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let blob = fs::read(self.dir.join(at.file(kind))).map_err(|e| match e.kind() {
            ErrorKind::NotFound => Error::StateDamaged,
            _ => io(e),
        })?;
        at.keys()
            .decrypt(&blob, &aad(kind, context))
            .map(Zeroizing::new)
            .map_err(|_| Error::StateDamaged)
    }
}

fn aad(kind: &str, context: &[u8]) -> Vec<u8> {
    Enc::new("VOTUM/v3/lagring")
        .bytes(kind.as_bytes())
        .bytes(context)
        .finish()
}

fn io(e: std::io::Error) -> Error {
    Error::Storage(e.kind())
}

/// Skriver en ny fil och väntar tills den verkligen ligger på disken.
fn write_new(path: &Path, data: &[u8]) -> Result<(), Error> {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(io)?;
    f.write_all(data).map_err(io)?;
    f.sync_all().map_err(io)
}

fn sync_dir(dir: &Path) -> Result<(), Error> {
    File::open(dir).and_then(|d| d.sync_all()).map_err(io)
}
