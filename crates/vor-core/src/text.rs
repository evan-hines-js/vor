//! The one rule for names people read and compare: keys and file names.
//! Text that renders identically must be spelled identically, so a visible
//! name is NFC and contains only characters that render.

/// NFC text in which every character renders and none reorders or breaks the
/// text around it.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct VisibleText(String);

impl std::fmt::Debug for VisibleText {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("VisibleText([REDACTED])")
    }
}

/// Text that is not NFC or holds a character that does not render.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("text must be NFC and contain only characters that render")]
pub struct InvisibleText;

impl VisibleText {
    ///
    /// # Errors
    /// Returns [`InvisibleText`] if the text is not NFC or contains controls,
    /// noncharacters, or characters that hide, reorder, or break surrounding text.
    pub fn new(text: String) -> Result<Self, InvisibleText> {
        if !unicode_normalization::is_nfc(&text)
            || text
                .chars()
                .any(|character| hides_or_reorders(character) || is_noncharacter(character))
        {
            return Err(InvisibleText);
        }
        Ok(Self(text))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_string(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

/// The 66 Unicode noncharacters: U+FDD0..U+FDEF and the last two code points
/// of every plane.
fn is_noncharacter(character: char) -> bool {
    let code = u32::from(character);
    (0xFDD0..=0xFDEF).contains(&code) || code & 0xFFFE == 0xFFFE
}

/// Controls, line and paragraph separators, and every Unicode
/// `Default_Ignorable_Code_Point` (`DerivedCoreProperties`), which covers the
/// bidirectional controls, zero-width characters, fillers, variation
/// selectors, and tags.
fn hides_or_reorders(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{2028}'
                | '\u{2029}'
                | '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFF8}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

impl Drop for VisibleText {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

#[cfg(test)]
mod debug_tests {
    #[test]
    fn names_are_not_exposed_by_debug_formatting() {
        let text = super::VisibleText::new("private.example".to_owned()).unwrap();
        assert_eq!(format!("{text:?}"), "VisibleText([REDACTED])");
        let path = crate::vault::EntryPath::new("private.example/username".to_owned()).unwrap();
        assert!(!format!("{path:?}").contains("private.example"));
    }
}
