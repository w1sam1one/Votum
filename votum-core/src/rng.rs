//! Slump direkt från operativsystemet (getrandom), utan mellanliggande
//! slumpgenerator i användarläge. Misslyckas operativsystemets slumpkälla
//! avbryts programmet hellre än att det fortsätter med dålig slump.

use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;

/// Operativsystemets slumpkälla.
pub(crate) fn os() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

/// `N` slumpade bytes.
pub(crate) fn bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    os().fill_bytes(&mut b);
    b
}

/// Slumpat tal i `0..=max`, utan snedfördelning.
pub(crate) fn up_to(max: usize) -> usize {
    use rand::RngExt;
    os().random_range(0..=max)
}
