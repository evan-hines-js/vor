//! Values that hold key material or decrypted data.
//!
//! With the `zeroize` feature, a [Secret] is [zeroize::Zeroizing]: it is wiped when it is dropped.
//! Without it, a [Secret] is the plain value and nothing else changes. Code that handles such a
//! value wraps it with [secret] as it is created, and reaches it through deref coercion (`&value`
//! where a `&[u8]` or `&T` is expected), so the same code compiles either way.

/// A value holding key material or decrypted data
#[cfg(feature = "zeroize")]
pub(crate) type Secret<T> = zeroize::Zeroizing<T>;

/// A value holding key material or decrypted data
#[cfg(not(feature = "zeroize"))]
pub(crate) type Secret<T> = T;

/// `value` as a [Secret]
#[cfg(feature = "zeroize")]
pub(crate) fn secret<T: zeroize::Zeroize>(value: T) -> Secret<T> {
    zeroize::Zeroizing::new(value)
}

/// `value` as a [Secret]
#[cfg(not(feature = "zeroize"))]
pub(crate) fn secret<T>(value: T) -> Secret<T> {
    value
}

/// The bytes inside `bytes`, moved out without a copy, for a value that keeps them.
#[cfg(feature = "zeroize")]
pub(crate) fn into_inner(mut bytes: Secret<Vec<u8>>) -> Vec<u8> {
    std::mem::take(&mut *bytes)
}

/// The bytes inside `bytes`, moved out without a copy, for a value that keeps them.
#[cfg(not(feature = "zeroize"))]
pub(crate) fn into_inner(bytes: Secret<Vec<u8>>) -> Vec<u8> {
    bytes
}

/// `bytes` as text, replacing invalid UTF-8 as [String::from_utf8_lossy] does. Valid UTF-8 moves
/// into the string without a copy; invalid bytes are copied once and the original is wiped.
pub(crate) fn into_string_lossy(bytes: Secret<Vec<u8>>) -> String {
    match String::from_utf8(into_inner(bytes)) {
        Ok(text) => text,
        Err(error) => {
            let bytes = secret(error.into_bytes());
            String::from_utf8_lossy(&bytes).into_owned()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_moves_out_and_invalid_bytes_are_replaced() {
        assert_eq!(into_string_lossy(secret(b"hunter2".to_vec())), "hunter2");
        assert_eq!(into_string_lossy(secret(vec![b'a', 0xff, b'b'])), "a\u{fffd}b");
    }

    #[cfg(feature = "zeroize")]
    #[test]
    fn with_the_feature_secrets_wipe_themselves() {
        fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        wipes_on_drop(&secret(vec![1u8]));
        wipes_on_drop(&secret(crate::crypt::calculate_sha256(&[b"key"])));
    }
}
