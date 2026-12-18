//! Entydig byte-kodning för allt som hashas eller signeras.
//!
//! Varje meddelande börjar med en domänsträng, och varje fält har ett
//! längdprefix. Då kan två olika meddelanden aldrig ge samma bytes, och en
//! signatur för en sak kan inte återanvändas för en annan.

pub(crate) struct Enc(Vec<u8>);

impl Enc {
    pub(crate) fn new(domain: &str) -> Self {
        Enc(Vec::new()).bytes(domain.as_bytes())
    }

    pub(crate) fn bytes(mut self, b: &[u8]) -> Self {
        self.0.extend_from_slice(&(b.len() as u64).to_be_bytes());
        self.0.extend_from_slice(b);
        self
    }

    pub(crate) fn u64(mut self, n: u64) -> Self {
        self.0.extend_from_slice(&n.to_be_bytes());
        self
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn faltgranser_spelar_roll() {
        let a = Enc::new("d").bytes(b"ab").bytes(b"c").finish();
        let b = Enc::new("d").bytes(b"a").bytes(b"bc").finish();
        assert_ne!(a, b);
    }

    #[test]
    fn doman_spelar_roll() {
        let a = Enc::new("x").bytes(b"m").finish();
        let b = Enc::new("y").bytes(b"m").finish();
        assert_ne!(a, b);
    }
}
