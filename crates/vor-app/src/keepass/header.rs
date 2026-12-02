//! The `KeePass` outer header, read before the file reaches the `KeePass`
//! parser: which format it is, and how much key derivation work it asks for.
//! The parser derives the key as soon as it has read the header, so this is
//! where a database that would make Vor allocate gigabytes or run for
//! minutes is refused, before any of that work starts. It reads every
//! header field the parser reads as a number, and refuses one of the wrong
//! length, so the parser never meets one.
use super::KeepassError;
use std::collections::BTreeMap;

/// The most memory Argon2 may use, in bytes.
pub(super) const MAX_ARGON2_MEMORY_BYTES: u64 = 1 << 30;
/// The most Argon2 work: memory in KiB times passes. 16 GiB is 1 GiB for
/// 16 passes, or `KeePassXC`'s 64 MiB default for 256.
pub(super) const MAX_ARGON2_WORK_KIB: u64 = 16 << 20;
/// The most Argon2 lanes, each a thread.
pub(super) const MAX_ARGON2_LANES: u32 = 64;
/// The most AES-KDF rounds.
pub(super) const MAX_AES_ROUNDS: u64 = 300_000_000;

/// The KDBX formats Vor imports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Format {
    Kdbx3,
    Kdbx4,
}

const SIGNATURE: [u8; 4] = [0x03, 0xd9, 0xa2, 0x9a];
const KEEPASS_1: [u8; 4] = [0x65, 0xfb, 0x4b, 0xb5];
const KEEPASS_2_PRERELEASE: [u8; 4] = [0x66, 0xfb, 0x4b, 0xb5];
const KEEPASS_2: [u8; 4] = [0x67, 0xfb, 0x4b, 0xb5];
const VERSION_BYTES: usize = 12;

const AES_KDBX3: [u8; 16] = [
    0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea,
];
const AES_KDBX4: [u8; 16] = [
    0x7c, 0x02, 0xbb, 0x82, 0x79, 0xa7, 0x4a, 0xc0, 0x92, 0x7d, 0x11, 0x4a, 0x00, 0x64, 0x82, 0x38,
];
const ARGON2D: [u8; 16] = [
    0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c,
];
const ARGON2ID: [u8; 16] = [
    0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6,
];

/// `N` bytes of `file` at `at`.
fn bytes<const N: usize>(file: &[u8], at: usize) -> Option<[u8; N]> {
    file.get(at..at.checked_add(N)?)?.try_into().ok()
}

/// The format of `file`, once its header is one the parser reads safely and
/// its key derivation is within Vor's limits.
pub(super) fn check(file: &[u8]) -> Result<Format, KeepassError> {
    if bytes::<4>(file, 0) != Some(SIGNATURE) {
        return Err(KeepassError::NotKeepass);
    }
    let kind = bytes::<4>(file, 4).ok_or(KeepassError::Damaged)?;
    if kind == KEEPASS_1 || kind == KEEPASS_2_PRERELEASE {
        return Err(KeepassError::Unsupported);
    }
    if kind != KEEPASS_2 {
        return Err(KeepassError::NotKeepass);
    }
    let major = u16::from_le_bytes(bytes(file, 10).ok_or(KeepassError::Damaged)?);
    match major {
        3 => kdbx3(file).map(|()| Format::Kdbx3),
        4 => kdbx4(file).map(|()| Format::Kdbx4),
        _ => Err(KeepassError::Unsupported),
    }
}

/// One header field: its type and value, and where the next one starts.
fn field(file: &[u8], at: usize, wide: bool) -> Result<(u8, &[u8], usize), KeepassError> {
    let kind = *file.get(at).ok_or(KeepassError::Damaged)?;
    let (length, start) = if wide {
        let length = u32::from_le_bytes(bytes(file, at + 1).ok_or(KeepassError::Damaged)?);
        (
            usize::try_from(length).map_err(|_| KeepassError::Damaged)?,
            at + 5,
        )
    } else {
        let length = u16::from_le_bytes(bytes(file, at + 1).ok_or(KeepassError::Damaged)?);
        (usize::from(length), at + 3)
    };
    let end = start.checked_add(length).ok_or(KeepassError::Damaged)?;
    let value = file.get(start..end).ok_or(KeepassError::Damaged)?;
    Ok((kind, value, end))
}

fn exactly(value: &[u8], length: usize) -> Result<(), KeepassError> {
    if value.len() == length {
        Ok(())
    } else {
        Err(KeepassError::Damaged)
    }
}

/// KDBX 3.1: 16-bit field lengths, and AES-KDF rounds in field 6. Every
/// rounds field counts, since the parser keeps the last one.
fn kdbx3(file: &[u8]) -> Result<(), KeepassError> {
    let mut at = VERSION_BYTES;
    let mut rounds = false;
    loop {
        let (kind, value, next) = field(file, at, false)?;
        at = next;
        match kind {
            0 => break,
            3 | 10 => exactly(value, 4)?,
            6 => {
                let value = value.try_into().map_err(|_| KeepassError::Damaged)?;
                aes_rounds(u64::from_le_bytes(value))?;
                rounds = true;
            }
            1 | 2 | 4 | 5 | 7 | 8 | 9 => {}
            _ => return Err(KeepassError::Damaged),
        }
    }
    if rounds {
        Ok(())
    } else {
        Err(KeepassError::Damaged)
    }
}

/// KDBX 4: 32-bit field lengths, and the key derivation parameters in field
/// 11, a variant dictionary.
fn kdbx4(file: &[u8]) -> Result<(), KeepassError> {
    let mut at = VERSION_BYTES;
    let mut derivation = false;
    loop {
        let (kind, value, next) = field(file, at, true)?;
        at = next;
        match kind {
            0 => break,
            3 => exactly(value, 4)?,
            11 => {
                key_derivation(&dictionary(value)?)?;
                derivation = true;
            }
            12 => {
                dictionary(value)?;
            }
            1 | 2 | 4 | 7 => {}
            _ => return Err(KeepassError::Damaged),
        }
    }
    if derivation {
        Ok(())
    } else {
        Err(KeepassError::Damaged)
    }
}

/// One variant dictionary value, as far as the limits read it.
enum Item<'a> {
    U32(u32),
    U64(u64),
    Bytes(&'a [u8]),
    Other,
}

/// A KDBX 4 variant dictionary, read the way the parser reads it: entries
/// while more than nine bytes remain, a later key replacing an earlier one,
/// then the end byte. Every number must have exactly its width.
fn dictionary(value: &[u8]) -> Result<BTreeMap<String, Item<'_>>, KeepassError> {
    if bytes::<2>(value, 0) != Some([0x00, 0x01]) {
        return Err(KeepassError::Damaged);
    }
    let mut at = 2;
    let mut items = BTreeMap::new();
    while at + 9 < value.len() {
        let kind = *value.get(at).ok_or(KeepassError::Damaged)?;
        let (key, after_key) = sized(value, at + 1)?;
        let (item, after_item) = sized(value, after_key)?;
        at = after_item;
        let item = match kind {
            0x04 => Item::U32(u32::from_le_bytes(
                item.try_into().map_err(|_| KeepassError::Damaged)?,
            )),
            0x05 => Item::U64(u64::from_le_bytes(
                item.try_into().map_err(|_| KeepassError::Damaged)?,
            )),
            0x0c => {
                exactly(item, 4)?;
                Item::Other
            }
            0x0d => {
                exactly(item, 8)?;
                Item::Other
            }
            0x08 | 0x18 => Item::Other,
            0x42 => Item::Bytes(item),
            _ => return Err(KeepassError::Damaged),
        };
        items.insert(String::from_utf8_lossy(key).into_owned(), item);
    }
    if value.get(at) != Some(&0) {
        return Err(KeepassError::Damaged);
    }
    Ok(items)
}

/// A 32-bit length and that many bytes at `at`, and where they end.
fn sized(value: &[u8], at: usize) -> Result<(&[u8], usize), KeepassError> {
    let length = u32::from_le_bytes(bytes(value, at).ok_or(KeepassError::Damaged)?);
    let start = at + 4;
    let end = start
        .checked_add(usize::try_from(length).map_err(|_| KeepassError::Damaged)?)
        .ok_or(KeepassError::Damaged)?;
    Ok((value.get(start..end).ok_or(KeepassError::Damaged)?, end))
}

fn aes_rounds(rounds: u64) -> Result<(), KeepassError> {
    if rounds > MAX_AES_ROUNDS {
        return Err(KeepassError::KdfTooCostly);
    }
    Ok(())
}

fn key_derivation(parameters: &BTreeMap<String, Item<'_>>) -> Result<(), KeepassError> {
    let u64_of = |key: &str| match parameters.get(key) {
        Some(Item::U64(value)) => Ok(*value),
        _ => Err(KeepassError::Damaged),
    };
    let Some(Item::Bytes(kdf)) = parameters.get("$UUID") else {
        return Err(KeepassError::Damaged);
    };
    if *kdf == AES_KDBX3 || *kdf == AES_KDBX4 {
        return aes_rounds(u64_of("R")?);
    }
    if *kdf != ARGON2D && *kdf != ARGON2ID {
        return Err(KeepassError::Damaged);
    }
    let memory = u64_of("M")?;
    let passes = u64_of("I")?;
    let Some(Item::U32(lanes)) = parameters.get("P") else {
        return Err(KeepassError::Damaged);
    };
    let work = (memory / 1024).max(1).checked_mul(passes);
    if memory > MAX_ARGON2_MEMORY_BYTES
        || *lanes > MAX_ARGON2_LANES
        || work.is_none_or(|work| work > MAX_ARGON2_WORK_KIB)
    {
        return Err(KeepassError::KdfTooCostly);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: u8, key: &str, value: &[u8]) -> Vec<u8> {
        let mut out = vec![kind];
        out.extend(u32::try_from(key.len()).unwrap().to_le_bytes());
        out.extend(key.as_bytes());
        out.extend(u32::try_from(value.len()).unwrap().to_le_bytes());
        out.extend(value);
        out
    }

    fn argon2(memory: u64, passes: u64, lanes: u32) -> Vec<u8> {
        let mut out = vec![0x00, 0x01];
        out.extend(entry(0x42, "$UUID", &ARGON2ID));
        out.extend(entry(0x05, "M", &memory.to_le_bytes()));
        out.extend(entry(0x05, "I", &passes.to_le_bytes()));
        out.extend(entry(0x04, "P", &lanes.to_le_bytes()));
        out.extend(entry(0x42, "S", &[7; 32]));
        out.extend(entry(0x04, "V", &0x13u32.to_le_bytes()));
        out.push(0);
        out
    }

    fn kdbx4_with(parameters: &[u8]) -> Vec<u8> {
        let mut file = [SIGNATURE, KEEPASS_2].concat();
        file.extend([1, 0, 4, 0]);
        let mut put = |kind: u8, value: &[u8]| {
            file.push(kind);
            file.extend(u32::try_from(value.len()).unwrap().to_le_bytes());
            file.extend(value);
        };
        put(2, &[0; 16]);
        put(3, &1u32.to_le_bytes());
        put(4, &[0; 32]);
        put(7, &[0; 12]);
        put(11, parameters);
        put(0, b"\r\n\r\n");
        file
    }

    fn kdbx3_with(rounds: &[u8]) -> Vec<u8> {
        let mut file = [SIGNATURE, KEEPASS_2].concat();
        file.extend([1, 0, 3, 0]);
        let mut put = |kind: u8, value: &[u8]| {
            file.push(kind);
            file.extend(u16::try_from(value.len()).unwrap().to_le_bytes());
            file.extend(value);
        };
        put(2, &[0; 16]);
        put(3, &1u32.to_le_bytes());
        put(4, &[0; 32]);
        put(5, &[0; 32]);
        put(6, rounds);
        put(7, &[0; 16]);
        put(10, &2u32.to_le_bytes());
        put(0, b"\r\n\r\n");
        file
    }

    #[test]
    fn modest_key_derivation_passes() {
        assert_eq!(
            check(&kdbx4_with(&argon2(64 << 20, 10, 2))),
            Ok(Format::Kdbx4)
        );
        assert_eq!(
            check(&kdbx4_with(&argon2(
                MAX_ARGON2_MEMORY_BYTES,
                16,
                MAX_ARGON2_LANES
            ))),
            Ok(Format::Kdbx4)
        );
        assert_eq!(
            check(&kdbx3_with(&60_000u64.to_le_bytes())),
            Ok(Format::Kdbx3)
        );
        assert_eq!(
            check(&kdbx3_with(&MAX_AES_ROUNDS.to_le_bytes())),
            Ok(Format::Kdbx3)
        );
    }

    #[test]
    fn costly_key_derivation_is_refused_before_it_runs() {
        for parameters in [
            argon2(MAX_ARGON2_MEMORY_BYTES + 1024, 1, 1),
            argon2(u64::MAX, 1, 1),
            argon2(64 << 20, 257, 1),
            argon2(1 << 20, u64::MAX, 1),
            argon2(64 << 20, 2, MAX_ARGON2_LANES + 1),
        ] {
            assert_eq!(
                check(&kdbx4_with(&parameters)),
                Err(KeepassError::KdfTooCostly)
            );
        }
        let mut aes = vec![0x00, 0x01];
        aes.extend(entry(0x42, "$UUID", &AES_KDBX4));
        aes.extend(entry(0x05, "R", &(MAX_AES_ROUNDS + 1).to_le_bytes()));
        aes.extend(entry(0x42, "S", &[7; 32]));
        aes.push(0);
        assert_eq!(check(&kdbx4_with(&aes)), Err(KeepassError::KdfTooCostly));
        assert_eq!(
            check(&kdbx3_with(&u64::MAX.to_le_bytes())),
            Err(KeepassError::KdfTooCostly)
        );
    }

    #[test]
    fn a_later_parameter_is_the_one_checked() {
        let mut parameters = argon2(64 << 20, 2, 1);
        parameters.pop();
        parameters.extend(entry(0x05, "M", &u64::MAX.to_le_bytes()));
        parameters.push(0);
        assert_eq!(
            check(&kdbx4_with(&parameters)),
            Err(KeepassError::KdfTooCostly)
        );
    }

    #[test]
    fn a_number_of_the_wrong_width_is_damage() {
        let mut parameters = vec![0x00, 0x01];
        parameters.extend(entry(0x42, "$UUID", &ARGON2ID));
        parameters.extend(entry(0x05, "M", &[1, 2, 3]));
        parameters.push(0);
        assert_eq!(check(&kdbx4_with(&parameters)), Err(KeepassError::Damaged));
        assert_eq!(check(&kdbx3_with(&[1, 2, 3])), Err(KeepassError::Damaged));
        let mut short_compression = kdbx4_with(&argon2(64 << 20, 2, 1));
        // Field 3 is the second field, after the 16-byte cipher field.
        let at = VERSION_BYTES + 5 + 16;
        short_compression[at + 1] = 2;
        assert_eq!(check(&short_compression), Err(KeepassError::Damaged));
    }

    #[test]
    fn other_files_and_formats_are_told_apart() {
        assert_eq!(check(b""), Err(KeepassError::NotKeepass));
        assert_eq!(
            check(b"PK\x03\x04 a zip file"),
            Err(KeepassError::NotKeepass)
        );
        let mut keepass_1 = [SIGNATURE, KEEPASS_1].concat();
        keepass_1.extend([0; 120]);
        assert_eq!(check(&keepass_1), Err(KeepassError::Unsupported));
        let mut kdbx5 = kdbx4_with(&argon2(64 << 20, 2, 1));
        kdbx5[10] = 5;
        assert_eq!(check(&kdbx5), Err(KeepassError::Unsupported));
        let truncated = kdbx4_with(&argon2(64 << 20, 2, 1));
        assert_eq!(check(&truncated[..40]), Err(KeepassError::Damaged));
    }
}
