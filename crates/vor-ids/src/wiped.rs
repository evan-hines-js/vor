//! Encodings of secrets into wiped buffers allocated once at their exact
//! size: a growing buffer frees partial copies of its contents unwiped.

use zeroize::Zeroizing;

/// `value`'s borsh encoding in one wiped buffer of exactly its length.
///
/// # Errors
/// Returns the serializer's I/O error if measuring or encoding the value
/// fails, including lengths that Borsh cannot represent.
pub fn to_borsh<T: borsh::BorshSerialize + ?Sized>(
    value: &T,
) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(borsh::object_length(value)?));
    value.serialize(&mut *bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_encoding_fills_one_exact_allocation() {
        let value = (
            vec![7u8; 5000],
            String::from("secret"),
            vec![vec![1u8; 300]; 9],
        );
        let bytes = super::to_borsh(&value).unwrap();
        assert_eq!(*bytes, borsh::to_vec(&value).unwrap());
        assert_eq!(bytes.capacity(), bytes.len());
    }
}
