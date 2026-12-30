//! Per-device environment. Staged sessions isolate storage while sharing the
//! advancing entropy stream; failed transactions must never rewind randomness.
use openmls::prelude::{LeafNodeLifetimePolicy, Lifetime};
use openmls_rust_crypto::{MemoryStorage, RustCrypto};
pub use openmls_traits::clock::{OpenMlsClock, SystemClock};
use openmls_traits::{random::OpenMlsRand, OpenMlsProvider};
use rand::{seq::SliceRandom, SeedableRng, TryCryptoRng, TryRng};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use vor_core::UnixSeconds;

/// Inclusive bounds validated once, before sampling. This samples a delay;
/// callers must persist the selected deadline before performing durable work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JitterWindow {
    minimum: u64,
    width: std::num::NonZeroU64,
}
impl JitterWindow {
    ///
    /// # Errors
    /// Returns [`crate::CryptoError::InvalidSchedule`] for reversed bounds
    /// or an inclusive width that cannot fit in `u64`.
    pub fn between_seconds(minimum: u64, maximum: u64) -> Result<Self, crate::CryptoError> {
        let width = maximum
            .checked_sub(minimum)
            .and_then(|n| n.checked_add(1))
            .and_then(std::num::NonZeroU64::new)
            .ok_or(crate::CryptoError::InvalidSchedule)?;
        Ok(Self { minimum, width })
    }
    ///
    /// # Errors
    /// Returns [`crate::CryptoError::EntropyUnavailable`] if a random draw
    /// fails. A window with one possible value needs no entropy.
    pub fn sample(self, provider: &Provider) -> Result<u64, crate::CryptoError> {
        let width = self.width.get();
        if width == 1 {
            return Ok(self.minimum);
        }
        // Unbiased rejection sampling, with fallible injected entropy.
        let threshold = width.wrapping_neg() % width;
        loop {
            let value = u64::from_le_bytes(provider.random_array()?);
            if value >= threshold {
                return Ok(self.minimum + value % width);
            }
        }
    }
    ///
    /// # Errors
    /// Returns [`crate::CryptoError::InvalidSchedule`] if any deadline in
    /// the window is unrepresentable, or propagates a sampling entropy failure.
    pub fn due_at(
        self,
        provider: &Provider,
        now: UnixSeconds,
    ) -> Result<UnixSeconds, crate::CryptoError> {
        // Reject an unrepresentable window before consuming entropy; do not
        // make overflow depend on which random sample happened to be chosen.
        now.checked_add(Duration::from_secs(self.minimum + (self.width.get() - 1)))
            .ok_or(crate::CryptoError::InvalidSchedule)?;
        now.checked_add(Duration::from_secs(self.sample(provider)?))
            .ok_or(crate::CryptoError::InvalidSchedule)
    }
}

/// How long a key package made now is good for, and how far back it starts,
/// for a clock that is behind: what `OpenMLS` gives one by default.
const KEY_PACKAGE_LIFETIME: Duration = Duration::from_hours(24 * 28 * 3);
const KEY_PACKAGE_MARGIN: Duration = Duration::from_hours(1);

pub struct Provider {
    crypto: Arc<RustCrypto>,
    clock: Arc<dyn OpenMlsClock>,
    storage: MemoryStorage,
    peers: Arc<Mutex<PeerEntropy>>,
}

enum PeerEntropy {
    Ready(Box<rand::rngs::StdRng>),
    Unavailable,
}
impl PeerEntropy {
    fn new(crypto: &RustCrypto) -> Self {
        use sha2::{Digest, Sha256};
        let Ok(seed) = crypto.random_array::<32>() else {
            return Self::Unavailable;
        };
        let seed = zeroize::Zeroizing::new(seed);
        let mut hash = Sha256::new();
        hash.update(b"vor.peer-selection.v1");
        hash.update(seed.as_ref());
        Self::Ready(Box::new(rand::rngs::StdRng::from_seed(
            hash.finalize().into(),
        )))
    }
}

impl Default for Provider {
    fn default() -> Self {
        Self::new(RustCrypto::default(), Arc::new(SystemClock))
    }
}

impl Provider {
    /// The clock's reading, decoded once: a clock that gives no time, or a
    /// time outside [`UnixSeconds`], is unavailable.
    ///
    /// # Errors
    /// Returns [`crate::CryptoError::TimeUnavailable`] if the clock has no
    /// reading or its reading is outside the supported timestamp range.
    pub fn unix_seconds(&self) -> Result<UnixSeconds, crate::CryptoError> {
        self.clock
            .unix_seconds()
            .and_then(UnixSeconds::new)
            .ok_or(crate::CryptoError::TimeUnavailable)
    }

    /// How `OpenMLS` is to check key packages' lifetimes: at this clock's
    /// time, never the system's.
    ///
    /// # Errors
    /// Returns [`crate::CryptoError::TimeUnavailable`] as
    /// [`Self::unix_seconds`] does.
    pub(crate) fn lifetimes(&self) -> Result<LeafNodeLifetimePolicy, crate::CryptoError> {
        let now = self.unix_seconds()?;
        Ok(LeafNodeLifetimePolicy::VerifyAt(now.as_secs()))
    }

    /// The lifetime of a key package made at this clock's time.
    ///
    /// # Errors
    /// Returns [`crate::CryptoError::TimeUnavailable`] as
    /// [`Self::unix_seconds`] does, or if the lifetime's end is no time.
    pub(crate) fn key_package_lifetime(&self) -> Result<Lifetime, crate::CryptoError> {
        let now = self.unix_seconds()?;
        let end = now
            .checked_add(KEY_PACKAGE_LIFETIME)
            .ok_or(crate::CryptoError::TimeUnavailable)?;
        let start = now.as_secs().saturating_sub(KEY_PACKAGE_MARGIN.as_secs());
        Ok(Lifetime::init(start, end.as_secs()))
    }

    pub fn new(crypto: RustCrypto, clock: Arc<dyn OpenMlsClock>) -> Self {
        let peers = Arc::new(Mutex::new(PeerEntropy::new(&crypto)));
        Self {
            peers,
            crypto: Arc::new(crypto),
            clock,
            storage: MemoryStorage::default(),
        }
    }

    /// Fresh storage for restoring or staging a session, without duplicating
    /// or resetting the environment's entropy stream.
    #[must_use]
    pub fn fresh_storage(&self) -> Self {
        Self {
            peers: Arc::clone(&self.peers),
            crypto: Arc::clone(&self.crypto),
            clock: Arc::clone(&self.clock),
            storage: MemoryStorage::default(),
        }
    }

    ///
    /// # Errors
    /// Returns [`crate::CryptoError::EntropyUnavailable`] if the entropy
    /// provider cannot fill the array.
    pub fn random_array<const N: usize>(&self) -> Result<[u8; N], crate::CryptoError> {
        self.crypto
            .random_array()
            .map_err(|_| crate::CryptoError::EntropyUnavailable)
    }

    /// Private named peer-selection stream, independent of later crypto draws.
    /// Staged sessions share it, so rollback never rewinds traversal entropy.
    ///
    /// # Errors
    /// Returns [`crate::CryptoError::EntropyUnavailable`] if the private
    /// peer-selection stream could not be seeded.
    pub fn shuffle_peers<T>(&self, peers: &mut [T]) -> Result<(), crate::CryptoError> {
        let mut entropy = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &mut *entropy {
            PeerEntropy::Ready(rng) => {
                peers.shuffle(rng);
                Ok(())
            }
            PeerEntropy::Unavailable => Err(crate::CryptoError::EntropyUnavailable),
        }
    }

    /// Borrow the shared advancing entropy stream for application cryptography.
    pub fn rng(&self) -> impl TryCryptoRng + '_ {
        ProviderRng(self)
    }
}

impl OpenMlsProvider for Provider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;
    fn crypto(&self) -> &RustCrypto {
        &self.crypto
    }
    fn rand(&self) -> &RustCrypto {
        &self.crypto
    }
    fn storage(&self) -> &MemoryStorage {
        &self.storage
    }
    fn clock(&self) -> &dyn OpenMlsClock {
        self.clock.as_ref()
    }
}

/// `vor_test_fixtures::provider` for this crate's own unit tests, which see
/// this crate's `Provider` rather than the one the fixtures link.
#[cfg(test)]
pub(crate) fn seeded(seed: u64, label: &str) -> Provider {
    Provider::new(
        RustCrypto::with_rng(vor_sim::Seed(seed).stream(label)),
        Arc::new(vor_sim::Clock::new(
            vor_core::UnixSeconds::new(vor_test_fixtures::BASE_TIME).unwrap(),
        )),
    )
}

struct ProviderRng<'a>(&'a Provider);
impl TryCryptoRng for ProviderRng<'_> {}
impl TryRng for ProviderRng<'_> {
    type Error = <RustCrypto as OpenMlsRand>::Error;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.0.crypto.random_array().map(u32::from_le_bytes)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0.crypto.random_array().map(u64::from_le_bytes)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.crypto.fill_bytes(dest)
    }
}

#[cfg(test)]
mod tests {
    use rand::TryRng;

    #[test]
    fn peer_selection_is_independent_of_crypto_draws_and_staging() {
        let first = super::seeded(91, "peer-selection");
        let second = super::seeded(91, "peer-selection");
        let mut a: Vec<_> = (0..32).collect();
        let mut b = a.clone();
        first.shuffle_peers(&mut a).unwrap();
        for _ in 0..100 {
            second.random_array::<32>().unwrap();
        }
        second.shuffle_peers(&mut b).unwrap();
        assert_eq!(a, b);
        let staged = first.fresh_storage();
        staged.shuffle_peers(&mut a).unwrap();
        second.shuffle_peers(&mut b).unwrap();
        assert_eq!(a, b, "staging must not rewind peer selection");
    }

    /// The provider's generator writes the shared stream's next draw
    /// straight into the caller's buffer.
    #[test]
    fn rng_fills_straight_from_the_shared_stream() {
        let provider = super::seeded(1, "fill");
        let twin = super::seeded(1, "fill");
        let mut filled = [0; 48];
        provider.rng().try_fill_bytes(&mut filled).unwrap();
        let mut direct = [0; 48];
        twin.crypto.fill_bytes(&mut direct).unwrap();
        assert_eq!(filled, direct);
    }
}
