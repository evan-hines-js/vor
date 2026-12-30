use base64::{engine::general_purpose as base64_engine, Engine as _};
use jiff::civil::DateTime;
use serde::{Deserialize, Serialize, Serializer};

/// In KDBX4, timestamps are stored as seconds, Base64 encoded, since 0001-01-01 00:00:00.
/// This function returns the epoch baseline used by KDBX for date serialization.
pub fn get_epoch_baseline() -> DateTime {
    jiff::civil::date(1, 1, 1).at(0, 0, 0, 0)
}

#[derive(Debug, Clone, Copy)]
pub enum TimestampMode {
    Base64,
    Iso8601,
}

#[derive(Debug)]
pub struct Timestamp {
    pub mode: TimestampMode,
    pub time: DateTime,
}

impl Timestamp {
    pub fn new_base64(time: DateTime) -> Self {
        Timestamp {
            mode: TimestampMode::Base64,
            time,
        }
    }

    pub fn new_iso8601(time: DateTime) -> Self {
        Timestamp {
            mode: TimestampMode::Iso8601,
            time,
        }
    }
}

impl Default for Timestamp {
    fn default() -> Self {
        Timestamp::new_base64(crate::db::Times::epoch())
    }
}

impl From<Timestamp> for DateTime {
    fn from(t: Timestamp) -> Self {
        t.time
    }
}

impl From<DateTime> for Timestamp {
    fn from(t: DateTime) -> Self {
        // always use base64 for serialization since that seems to be most compatible with keepass
        Timestamp::new_base64(t)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let t = String::deserialize(deserializer)?;

        // Some writers leave a timestamp empty when it does not apply: Passbolt's
        // KDBX export puts `<ExpiryTime></ExpiryTime>` on every entry that never
        // expires. KeePass reads that as the epoch baseline, so do the same here
        // instead of slicing an empty buffer below.
        if t.is_empty() {
            return Ok(Timestamp::new_base64(get_epoch_baseline()));
        }

        match DateTime::strptime("%Y-%m-%dT%H:%M:%SZ", &t) {
            Ok(ndt) => Ok(Timestamp::new_iso8601(ndt)),

            // If we don't have a valid ISO 8601 string, assume we have found a Base64 encoded int.
            _ => {
                let v = base64_engine::STANDARD
                    .decode(t)
                    .map_err(serde::de::Error::custom)?;

                // The decoded value comes from the file: it may be shorter than eight bytes, and
                // adding its seconds to the epoch may overflow, both of which used to panic.
                let a: [u8; 8] = v
                    .get(0..8)
                    .and_then(crate::format::exactly)
                    .ok_or_else(|| serde::de::Error::custom("timestamp is shorter than 8 bytes"))?;
                // Use calendar days for the long epoch offset: duration-to-date
                // conversion otherwise bounds the offset as Unix epoch days.
                let seconds = i64::from_le_bytes(a);
                let ndt = jiff::Span::new()
                    .try_days(seconds.div_euclid(86_400))
                    .and_then(|span| span.try_seconds(seconds.rem_euclid(86_400)))
                    .and_then(|span| get_epoch_baseline().checked_add(span))
                    .map_err(|_| serde::de::Error::custom("timestamp out of range"))?;

                Ok(Timestamp::new_base64(ndt))
            }
        }
    }
}

impl Serialize for Timestamp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.mode {
            TimestampMode::Iso8601 => {
                let s = self.time.strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
                serializer.serialize_str(&s)
            }
            TimestampMode::Base64 => {
                let seconds = self.time.duration_since(get_epoch_baseline()).as_secs();
                let b = seconds.to_le_bytes();
                let b64 = base64_engine::STANDARD.encode(b);
                serializer.serialize_str(&b64)
            }
        }
    }
}

#[allow(clippy::unwrap_used)]
#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Test<T>(T);

    #[test]
    fn missing_timestamps_keep_the_unix_epoch_default() {
        let epoch = jiff::civil::date(1970, 1, 1).at(0, 0, 0, 0);
        assert_eq!(Timestamp::default().time, epoch);
        assert_eq!(crate::db::Times::default().expiry, epoch);
    }

    #[test]
    fn calendar_and_kdbx_seconds_agree_at_format_boundaries() {
        for (text, seconds) in [
            ("0001-01-01T00:00:00Z", 0_i64),
            ("1970-01-01T00:00:00Z", 62_135_596_800),
            ("9999-12-31T23:59:59Z", 315_537_897_599),
        ] {
            let calendar: Timestamp = quick_xml::de::from_str(text).unwrap();
            let encoded = base64_engine::STANDARD.encode(seconds.to_le_bytes());
            let binary: Timestamp =
                quick_xml::de::from_str(&encoded).unwrap_or_else(|error| panic!("{}: {}", text, error));
            assert_eq!(calendar.time, binary.time);
            assert_eq!(
                quick_xml::se::to_string(&Test(calendar)).unwrap(),
                format!("<Test>{text}</Test>")
            );
            assert_eq!(
                quick_xml::se::to_string(&Test(binary)).unwrap(),
                format!("<Test>{encoded}</Test>")
            );
        }
    }

    #[test]
    fn test_deserialize_timestamp_iso8601() {
        let ts_str = "2023-10-05T12:34:56Z";
        let ts: Timestamp = quick_xml::de::from_str(ts_str).unwrap();
        assert_eq!(
            ts.time,
            DateTime::strptime("%Y-%m-%dT%H:%M:%S", "2023-10-05T12:34:56").unwrap()
        );
        match ts.mode {
            TimestampMode::Iso8601 => (),
            _ => panic!("Expected Iso8601 mode"),
        }
    }

    #[test]
    fn test_deserialize_timestamp_base64() {
        let ts_str = "AQAAAAAAAAA="; // Base64 for 1 second since epoch
        let ts: Timestamp = quick_xml::de::from_str(ts_str).unwrap();
        assert_eq!(
            ts.time,
            get_epoch_baseline() + jiff::SignedDuration::from_secs(1)
        );
        match ts.mode {
            TimestampMode::Base64 => (),
            _ => panic!("Expected Base64 mode"),
        }
    }

    #[test]
    fn test_deserialize_empty_timestamp_is_the_baseline() {
        use serde::de::value::{Error, StrDeserializer};
        use serde::de::IntoDeserializer;

        let de: StrDeserializer<'_, Error> = "".into_deserializer();
        let ts = Timestamp::deserialize(de).unwrap();
        assert_eq!(ts.time, get_epoch_baseline());
        match ts.mode {
            TimestampMode::Base64 => (),
            _ => panic!("Expected Base64 mode"),
        }
    }

    #[test]
    fn test_deserialize_short_base64_timestamp_is_an_error() {
        use serde::de::value::{Error, StrDeserializer};
        use serde::de::IntoDeserializer;

        // Four bytes, not the eight an i64 needs: an error, never a panic.
        let de: StrDeserializer<'_, Error> = "AQAAAA==".into_deserializer();
        assert!(Timestamp::deserialize(de).is_err());
    }

    #[test]
    fn test_deserialize_timestamp_base64_out_of_range() {
        // Too short for eight bytes, and seconds that overflow the date.
        for ts_str in ["AQAA", "////////f38="] {
            assert!(
                quick_xml::de::from_str::<Timestamp>(ts_str).is_err(),
                "{}",
                ts_str
            );
        }
    }

    #[test]
    fn test_serialize_timestamp_iso8601() {
        let ts = Timestamp {
            mode: TimestampMode::Iso8601,
            time: DateTime::strptime("%Y-%m-%dT%H:%M:%S", "2023-10-05T12:34:56").unwrap(),
        };
        let serialized = quick_xml::se::to_string(&Test(ts)).unwrap();
        assert_eq!(serialized, "<Test>2023-10-05T12:34:56Z</Test>");
    }

    #[test]
    fn test_serialize_timestamp_base64() {
        let ts = Timestamp {
            mode: TimestampMode::Base64,
            time: get_epoch_baseline() + jiff::SignedDuration::from_secs(1),
        };

        let serialized = quick_xml::se::to_string(&Test(ts)).unwrap();
        assert_eq!(serialized, "<Test>AQAAAAAAAAA=</Test>");
    }
}
