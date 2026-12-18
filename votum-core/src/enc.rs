//! Entydig byte-kodning för allt som hashas, signeras eller krypteras.
//!
//! Varje meddelande börjar med en domänsträng, och varje fält har ett
//! längdprefix. Då kan två olika meddelanden aldrig ge samma bytes, och en
//! signatur för en sak kan inte återanvändas för en annan.
//!
//! [`Dec`] läser samma format tillbaka. Den är strikt: fel domän, fel längd
//! eller bytes som blir över ger fel, aldrig en gissning.

use crate::error::Error;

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

/// Läsare för bytes skrivna med [`Enc`].
pub(crate) struct Dec<'a>(&'a [u8]);

impl<'a> Dec<'a> {
    /// Börjar läsa och kräver att meddelandet har rätt domän.
    pub(crate) fn new(domain: &str, data: &'a [u8]) -> Result<Self, Error> {
        let mut d = Dec(data);
        if d.bytes()? != domain.as_bytes() {
            return Err(Error::Malformed);
        }
        Ok(d)
    }

    pub(crate) fn u64(&mut self) -> Result<u64, Error> {
        if self.0.len() < 8 {
            return Err(Error::Malformed);
        }
        let (n, rest) = self.0.split_at(8);
        self.0 = rest;
        Ok(u64::from_be_bytes(
            n.try_into().map_err(|_| Error::Malformed)?,
        ))
    }

    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let len = usize::try_from(self.u64()?).map_err(|_| Error::Malformed)?;
        if self.0.len() < len {
            return Err(Error::Malformed);
        }
        let (b, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(b)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.bytes()?.try_into().map_err(|_| Error::Malformed)
    }

    pub(crate) fn string(&mut self) -> Result<String, Error> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| Error::Malformed)
    }

    /// Antal element i en lista. Begränsas av hur många bytes som finns kvar,
    /// så att en förfalskad längd inte kan få läsaren att reservera mycket minne.
    pub(crate) fn count(&mut self) -> Result<usize, Error> {
        let n = usize::try_from(self.u64()?).map_err(|_| Error::Malformed)?;
        if n > self.0.len() / 8 {
            return Err(Error::Malformed);
        }
        Ok(n)
    }

    /// Avslutar och kräver att inga bytes blev över.
    pub(crate) fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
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

    #[test]
    fn tur_och_retur() {
        let data = Enc::new("d").bytes(b"hej").u64(7).finish();
        let mut d = Dec::new("d", &data).unwrap();
        assert_eq!(d.bytes().unwrap(), b"hej");
        assert_eq!(d.u64().unwrap(), 7);
        assert!(d.finish().is_ok());
    }

    #[test]
    fn strikt_lasning() {
        let data = Enc::new("d").bytes(b"hej").finish();
        assert!(Dec::new("e", &data).is_err());
        let mut d = Dec::new("d", &data[..data.len() - 1]).unwrap();
        assert!(d.bytes().is_err());
        let mut extra = data.clone();
        extra.push(0);
        let mut d = Dec::new("d", &extra).unwrap();
        d.bytes().unwrap();
        assert!(d.finish().is_err());
    }
}
