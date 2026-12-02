//! Wiping of secrets after use: real with the `zeroize` feature, a no-op
//! without it. Call `.zeroize()` with `Wipe` in scope.

#[cfg(feature = "zeroize")]
pub(crate) use zeroize::Zeroize as Wipe;

#[cfg(not(feature = "zeroize"))]
pub(crate) trait Wipe {
    fn zeroize(&mut self) {}
}

#[cfg(not(feature = "zeroize"))]
impl<T: ?Sized> Wipe for T {}
