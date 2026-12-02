//! Wall-clock time as whole seconds since the Unix epoch.
use borsh::{BorshDeserialize, BorshSerialize};
use std::time::Duration;

/// Seconds since the Unix epoch, from `0` to `i64::MAX`, so every value binds
/// to a signed SQL integer and survives the round trip.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, serde::Serialize,
)]
#[serde(transparent)]
pub struct UnixSeconds(u64);

/// A number of seconds outside `0..=i64::MAX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("time is outside 0..=i64::MAX seconds since the Unix epoch")]
pub struct OutOfRange;

impl UnixSeconds {
    pub const EPOCH: Self = Self(0);
    pub const MAX: Self = Self(i64::MAX.unsigned_abs());

    #[must_use]
    pub const fn new(seconds: u64) -> Option<Self> {
        if seconds <= Self::MAX.0 {
            Some(Self(seconds))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn as_secs(self) -> u64 {
        self.0
    }

    #[must_use]
    pub fn checked_add(self, duration: Duration) -> Option<Self> {
        Self::new(self.0.checked_add(duration.as_secs())?)
    }

    #[must_use]
    pub fn checked_sub(self, duration: Duration) -> Option<Self> {
        self.0.checked_sub(duration.as_secs()).map(Self)
    }

    /// The time from `self` until `later`, when `later` is not earlier.
    #[must_use]
    pub fn duration_until(self, later: Self) -> Option<Duration> {
        later.0.checked_sub(self.0).map(Duration::from_secs)
    }
}

impl TryFrom<u64> for UnixSeconds {
    type Error = OutOfRange;
    fn try_from(seconds: u64) -> Result<Self, OutOfRange> {
        Self::new(seconds).ok_or(OutOfRange)
    }
}

impl TryFrom<i64> for UnixSeconds {
    type Error = OutOfRange;
    fn try_from(seconds: i64) -> Result<Self, OutOfRange> {
        u64::try_from(seconds).map(Self).map_err(|_| OutOfRange)
    }
}

impl From<UnixSeconds> for i64 {
    fn from(time: UnixSeconds) -> Self {
        i64::try_from(time.0).expect("UnixSeconds holds at most i64::MAX")
    }
}

impl BorshDeserialize for UnixSeconds {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        Self::try_from(u64::deserialize_reader(reader)?)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
    }
}

impl<'de> serde::Deserialize<'de> for UnixSeconds {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::try_from(<u64 as serde::Deserialize>::deserialize(deserializer)?)
            .map_err(serde::de::Error::custom)
    }
}
