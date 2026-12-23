//! NFC for olpc-cjson, which oci-client writes a pushed manifest with: the one crate here that
//! asks for unicode-normalization, and for no more than this. The real one brings its own tables
//! (110 kB in kithd); idna has the same ones in kithd already, in icu_normalizer.

use icu_normalizer::{ComposingNormalizerBorrowed, Composition};
use std::str::Chars;

pub trait UnicodeNormalization {
    /// The text's characters in Normalization Form C.
    fn nfc(self) -> impl Iterator<Item = char>;
}

impl UnicodeNormalization for &str {
    fn nfc(self) -> impl Iterator<Item = char> {
        let composed: Composition<'static, Chars<'_>> =
            const { ComposingNormalizerBorrowed::new_nfc() }.normalize_iter(self.chars());
        composed
    }
}

#[cfg(test)]
mod tests {
    use super::UnicodeNormalization;

    /// Cases of the kinds Unicode's NormalizationTest.txt has: (as written, in NFC).
    #[test]
    fn text_is_composed() {
        for (written, composed) in [
            ("", ""),
            ("kith.dev/v1 \"\\\n", "kith.dev/v1 \"\\\n"),
            ("e\u{301}", "\u{e9}"),
            ("\u{e9}", "\u{e9}"),
            // Marks are put in their order first, and a blocked one stays.
            ("D\u{307}\u{323}", "\u{1e0c}\u{307}"),
            ("a\u{315}\u{300}\u{5ae}\u{300}b", "\u{e0}\u{5ae}\u{300}\u{315}b"),
            // One character that is another, and one that is never composed again.
            ("\u{212b}", "\u{c5}"),
            ("\u{958}", "\u{915}\u{93c}"),
            // Hangul.
            ("\u{1112}\u{1161}\u{11ab}", "\u{d55c}"),
            // Compatibility forms are not NFC's to change.
            ("\u{fb01}\u{2460}", "\u{fb01}\u{2460}"),
            ("\u{1d15e}", "\u{1d157}\u{1d165}"),
        ] {
            assert_eq!(written.nfc().collect::<String>(), composed, "{written:?}");
        }
    }
}
