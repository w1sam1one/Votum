//! Gemensamt för testerna: tillfällig lagring och en nyckelplats i minnet.
#![allow(dead_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use votum_core::storage::{BlobRef, KeySlot, Storage};
use votum_core::Error;

/// Nyckelplats som beter sig som TPM:ens minne: den överlever en omstart av
/// enheten, och ett gammalt värde går inte att få tillbaka.
#[derive(Debug, Clone, Default)]
pub struct MemSlot {
    value: Arc<Mutex<Option<BlobRef>>>,
    broken: Arc<Mutex<bool>>,
}

impl MemSlot {
    /// Låter alla kommande byten misslyckas, som vid ett strömavbrott precis
    /// innan ändringen blir giltig.
    pub fn set_broken(&self, broken: bool) {
        *self.broken.lock().unwrap() = broken;
    }
}

impl KeySlot for MemSlot {
    fn load(&self) -> Result<Option<BlobRef>, Error> {
        Ok(self.value.lock().unwrap().clone())
    }
    fn replace(&mut self, value: &BlobRef) -> Result<(), Error> {
        if *self.broken.lock().unwrap() {
            return Err(Error::Storage(std::io::ErrorKind::Other));
        }
        *self.value.lock().unwrap() = Some(value.clone());
        Ok(())
    }
}

/// En enhets disk. Tas bort när testet är klart.
#[derive(Debug)]
pub struct Disk {
    pub dir: PathBuf,
    pub slot: MemSlot,
}

impl Disk {
    pub fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("votum-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Disk {
            dir,
            slot: MemSlot::default(),
        }
    }

    pub fn storage(&self) -> Result<Storage, Error> {
        Storage::new(&self.dir, Box::new(self.slot.clone()))
    }

    /// Alla filer med innehåll, utom låset.
    pub fn files(&self) -> Vec<(PathBuf, Vec<u8>)> {
        fs::read_dir(&self.dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| !p.ends_with("las"))
            .map(|p| (p.clone(), fs::read(&p).unwrap()))
            .collect()
    }

    /// Filen med det senaste tillståndet.
    pub fn state_file(&self) -> (PathBuf, Vec<u8>) {
        let mut f: Vec<_> = self
            .files()
            .into_iter()
            .filter(|(p, _)| {
                let name = p.file_name().unwrap().to_str().unwrap();
                name.starts_with("tillstand-")
            })
            .collect();
        assert_eq!(f.len(), 1, "bara det senaste tillståndet ska finnas kvar");
        f.remove(0)
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
