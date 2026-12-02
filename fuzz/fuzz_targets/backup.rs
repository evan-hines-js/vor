//! Raw archives and authenticated, attacker-controlled manifests. The latter
//! exercise inventory validation beyond AEAD rejection. No password KDF runs
//! inside the allocation-capped target.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::io::{self, Cursor};
use vor_keys::{MasterKey, SealPurpose};
use vor_vault::backup::{header, Verified};

fuzz_target!(|input: &[u8]| {
    if input.len() > 1024 * 1024 {
        return;
    }
    let Some((&mode, data)) = input.split_first() else {
        return;
    };
    let mut rng = ChaCha20Rng::seed_from_u64(731);
    let key = MasterKey::generate(&mut rng).unwrap();
    let vault = vor_test_fixtures::group(17);
    let archive = match mode {
        0 => data.to_vec(),
        1 => {
            let Some((length, body)) = data.split_first_chunk::<4>() else {
                return;
            };
            let length = u32::from_le_bytes(*length) as usize;
            if length > body.len() {
                return;
            }
            let (prefix, manifest) = body.split_at(length);
            let sealed = key
                .seal(SealPurpose::PrivateBackup, manifest, &mut rng)
                .unwrap();
            let mut archive = prefix.to_vec();
            archive.extend_from_slice(sealed.as_bytes());
            archive.extend_from_slice(&(sealed.as_bytes().len() as u64).to_le_bytes());
            archive
        }
        _ => return,
    };
    let _ = header(&mut Cursor::new(&archive));
    if let Ok(mut verified) = Verified::open(Cursor::new(&archive), &key, vault) {
        let parts: Vec<_> = verified.parts().collect();
        for part in parts {
            // The immutable bytes already passed verification: extraction must
            // agree, including offsets, lengths, and each component's digest.
            verified.copy(part, &mut io::sink()).unwrap();
        }
    }
});
