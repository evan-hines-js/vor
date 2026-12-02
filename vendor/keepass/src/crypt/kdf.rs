use std::convert::{TryFrom, TryInto};

use aes::Aes256;
use cipher::{BlockCipherEncrypt, KeyInit};
use hybrid_array::{typenum::U32, Array as GenericArray};
use sha2::{Digest, Sha256};

use super::CryptographyError;
use crate::secret::secret;

pub(crate) trait Kdf {
    fn transform_key(
        &self,
        composite_key: &GenericArray<u8, U32>,
    ) -> Result<GenericArray<u8, U32>, CryptographyError>;
}

pub struct AesKdf {
    pub seed: Vec<u8>,
    pub rounds: u64,
}

impl Kdf for AesKdf {
    #[allow(clippy::indexing_slicing)] // Slicing is safe because composite_key is always 32 bytes
    fn transform_key(
        &self,
        composite_key: &GenericArray<u8, U32>,
    ) -> Result<GenericArray<u8, U32>, CryptographyError> {
        let seed_arr = self
            .seed
            .as_slice()
            .try_into()
            .map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))?;
        let cipher = Aes256::new(&seed_arr);
        let block1: GenericArray<u8, _> = composite_key[..16]
            .try_into()
            .map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))?;
        let block2: GenericArray<u8, _> = composite_key[16..]
            .try_into()
            .map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))?;
        let mut block1 = secret(block1);
        let mut block2 = secret(block2);
        for _ in 0..self.rounds {
            cipher.encrypt_block(&mut block1);
            cipher.encrypt_block(&mut block2);
        }

        let mut digest = Sha256::new();

        digest.update(block1);
        digest.update(block2);

        Ok(digest.finalize())
    }
}

pub struct Argon2Kdf {
    pub memory: u64,
    pub salt: Vec<u8>,
    pub iterations: u64,
    pub parallelism: u32,
    pub version: argon2::Version,
    pub algorithm: argon2::Algorithm,
}

impl Kdf for Argon2Kdf {
    fn transform_key(
        &self,
        composite_key: &GenericArray<u8, U32>,
    ) -> Result<GenericArray<u8, U32>, CryptographyError> {
        // KDBX stores the memory in bytes and Argon2 counts it in KiB. Values that do not fit
        // Argon2's 32-bit parameters are refused rather than truncated.
        let memory =
            u32::try_from(self.memory / 1024).map_err(|_| CryptographyError::KdfParameterOutOfRange)?;
        let iterations =
            u32::try_from(self.iterations).map_err(|_| CryptographyError::KdfParameterOutOfRange)?;
        let params = argon2::Params::new(memory, iterations, self.parallelism, Some(32))?;

        // The working memory is allocated here, as a Secret, so the zeroize feature wipes it once
        // the key is derived: its blocks are computed from the composite key. A reservation that
        // cannot be met is an error rather than an abort.
        let mut blocks = Vec::new();
        blocks
            .try_reserve_exact(params.block_count())
            .map_err(|_| argon2::Error::OutOfMemory)?;
        blocks.resize(params.block_count(), argon2::Block::new());
        let mut blocks = secret(blocks);

        let mut key = secret(GenericArray::<u8, U32>::default());
        argon2::Argon2::new(self.algorithm, self.version, params).hash_password_into_with_memory(
            composite_key,
            &self.salt,
            &mut key,
            blocks.as_mut_slice(),
        )?;

        Ok(GenericArray::clone(&key))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use argon2::{Algorithm, Version};
    use hybrid_array::{typenum::U32, Array as GenericArray};

    use super::{Argon2Kdf, Kdf};

    fn kdf(memory: u64, iterations: u64, parallelism: u32) -> Argon2Kdf {
        Argon2Kdf {
            memory,
            salt: vec![9_u8; 32],
            iterations,
            parallelism,
            version: Version::V0x13,
            algorithm: Algorithm::Argon2id,
        }
    }

    #[test]
    fn argon2_memory_is_interpreted_as_bytes() {
        let composite_key = GenericArray::<u8, U32>::from([7_u8; 32]);

        let mut expected = [0u8; 32];
        argon2::Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            argon2::Params::new(64, 1, 1, Some(32)).expect("params"),
        )
        .hash_password_into(&composite_key, &[9_u8; 32], &mut expected)
        .expect("argon2 test vector should derive successfully");

        let actual = kdf(64 * 1024, 1, 1)
            .transform_key(&composite_key)
            .expect("argon2 kdf should derive successfully");

        assert_eq!(actual.as_slice(), expected.as_slice());
    }

    #[test]
    fn parameters_past_argon2s_range_are_errors() {
        let composite_key = GenericArray::<u8, U32>::from([7_u8; 32]);
        for kdf in [
            kdf(u64::MAX, 1, 1),
            kdf(64 * 1024, u64::MAX, 1),
            kdf(64 * 1024, 1, 0),
        ] {
            assert!(kdf.transform_key(&composite_key).is_err());
        }
    }
}
