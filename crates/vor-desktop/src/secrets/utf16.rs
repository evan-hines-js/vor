//! Native secret text conversions allocate their complete buffer before writing
//! plaintext, so growth cannot leave an unwiped earlier allocation behind.
use zeroize::Zeroizing;

pub(super) fn terminated(text: &str) -> Zeroizing<Vec<u16>> {
    let capacity = text.encode_utf16().count().saturating_add(1);
    let mut units = Zeroizing::new(Vec::with_capacity(capacity));
    units.extend(text.encode_utf16());
    units.push(0);
    units
}

pub(super) fn lossy(units: &[u16]) -> Zeroizing<String> {
    collect(
        char::decode_utf16(units.iter().copied())
            .map(|decoded| decoded.unwrap_or(char::REPLACEMENT_CHARACTER)),
    )
}

pub(super) fn crlf(text: &str) -> Zeroizing<String> {
    collect(text.chars().flat_map(|ch| {
        (ch == '\n')
            .then_some('\r')
            .into_iter()
            .chain(std::iter::once(ch))
    }))
}

pub(super) fn review(label: &str, value: &str) -> Zeroizing<String> {
    collect(label.chars().chain("\n\n".chars()).chain(value.chars()))
}

fn collect(chars: impl Iterator<Item = char> + Clone) -> Zeroizing<String> {
    let capacity = chars
        .clone()
        .fold(0usize, |size, ch| size.saturating_add(ch.len_utf8()));
    let mut text = Zeroizing::new(String::with_capacity(capacity));
    text.extend(chars);
    text
}

#[cfg(test)]
mod tests {
    use super::{crlf, lossy, review, terminated};

    #[test]
    fn long_review_and_line_breaks_allocate_their_final_size_before_writing() {
        let value = "秘密\n🔐".repeat(128);
        let message = review("Approve", &value);
        assert_eq!(message.as_str(), format!("Approve\n\n{value}"));
        assert_eq!(message.capacity(), message.len());
        let windows = crlf(&message);
        assert_eq!(windows.as_str(), message.replace('\n', "\r\n"));
        assert_eq!(windows.capacity(), windows.len());
    }

    #[test]
    fn native_text_has_one_complete_allocation_for_every_unicode_width() {
        for text in ["", "password", "é".repeat(31).as_str(), "秘密🔐"] {
            let encoded = terminated(text);
            assert_eq!(encoded.last(), Some(&0));
            assert_eq!(encoded.capacity(), encoded.len());
            let decoded = lossy(&encoded[..encoded.len() - 1]);
            assert_eq!(decoded.as_str(), text);
            assert_eq!(decoded.capacity(), decoded.len());
        }
    }

    #[test]
    fn malformed_surrogates_keep_lossy_behavior_without_buffer_growth() {
        let units = [0xd800, 0x61, 0xdc00, 0xd83d, 0xdd10];
        let decoded = lossy(&units);
        assert_eq!(decoded.as_str(), "�a�🔐");
        assert_eq!(decoded.capacity(), decoded.len());
    }
}
