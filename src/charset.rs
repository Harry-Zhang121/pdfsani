//! Character-level filtering and sanitization
//!
//! This module handles:
//! - Zero-width character removal (U+200B-U+200F, U+2060-U+2064, U+FEFF, U+00AD, U+180E)
//! - Unicode tag block removal (U+E0000-U+E007F)
//! - RTL/bidirectional control character removal (U+202A-U+202E, U+2066-U+2069)
//! - Private Use Area (PUA) removal (U+E000-U+F8FF)
//! - C0 control character removal (U+0000-U+001F, preserving \n \r \t)
//! - C1 control character removal (U+0080-U+009F)
//! - NFKC normalization

use unicode_normalization::UnicodeNormalization;

/// Character filtering statistics
#[derive(Debug, Default, Clone)]
pub struct FilterStats {
    /// Number of zero-width characters removed
    pub zero_width_removed: usize,
    /// Number of unicode tag characters removed
    pub unicode_tags_removed: usize,
    /// Number of RTL/bidi control characters removed
    pub bidi_control_removed: usize,
    /// Number of PUA characters removed
    pub pua_removed: usize,
    /// Number of control characters removed
    pub control_chars_removed: usize,
}

/// Complete list of zero-width characters to filter.
/// Used by tests to verify `is_zero_width` covers every entry.
#[cfg(test)]
const ZERO_WIDTH_CHARS: &[char] = &[
    '\u{200B}', // Zero-Width Space
    '\u{200C}', // Zero-Width Non-Joiner
    '\u{200D}', // Zero-Width Joiner
    '\u{200E}', // Left-to-Right Mark
    '\u{200F}', // Right-to-Left Mark
    '\u{FEFF}', // BOM / Zero-Width No-Break Space
    '\u{00AD}', // Soft Hyphen
    '\u{2060}', // Word Joiner
    '\u{2061}', // Function Application
    '\u{2062}', // Invisible Times
    '\u{2063}', // Invisible Separator
    '\u{2064}', // Invisible Plus
    '\u{180E}', // Mongolian Vowel Separator
];

/// Classify a character and return which blacklist category it belongs to, if any.
/// Returns None if the character should be kept.
fn classify_char(c: char) -> Option<CharCategory> {
    let cp = c as u32;

    // Zero-width characters (fast match via pattern)
    if is_zero_width(c) {
        return Some(CharCategory::ZeroWidth);
    }

    // Unicode tags block: U+E0000 - U+E007F
    if (0xE0000..=0xE007F).contains(&cp) {
        return Some(CharCategory::UnicodeTags);
    }

    // RTL/Bidi control characters: U+202A-U+202E, U+2066-U+2069
    if (0x202A..=0x202E).contains(&cp) || (0x2066..=0x2069).contains(&cp) {
        return Some(CharCategory::BidiControl);
    }

    // Private Use Area: U+E000-U+F8FF
    if (0xE000..=0xF8FF).contains(&cp) {
        return Some(CharCategory::PrivateUseArea);
    }

    // C0 control characters: U+0000-U+001F (preserve \t=0x09, \n=0x0A, \r=0x0D)
    if (0x0000..=0x001F).contains(&cp) && cp != 0x09 && cp != 0x0A && cp != 0x0D {
        return Some(CharCategory::ControlChar);
    }

    // C1 control characters: U+0080-U+009F
    if (0x0080..=0x009F).contains(&cp) {
        return Some(CharCategory::ControlChar);
    }

    None
}

/// Check if a character is a zero-width / invisible character.
/// Uses a compile-time `matches!` pattern for O(1) dispatch.
#[inline]
fn is_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{200B}' // Zero-Width Space
        | '\u{200C}' // Zero-Width Non-Joiner
        | '\u{200D}' // Zero-Width Joiner
        | '\u{200E}' // Left-to-Right Mark
        | '\u{200F}' // Right-to-Left Mark
        | '\u{FEFF}' // BOM / Zero-Width No-Break Space
        | '\u{00AD}' // Soft Hyphen
        | '\u{2060}' // Word Joiner
        | '\u{2061}' // Function Application
        | '\u{2062}' // Invisible Times
        | '\u{2063}' // Invisible Separator
        | '\u{2064}' // Invisible Plus
        | '\u{180E}' // Mongolian Vowel Separator
    )
}

/// Internal character category for classification
enum CharCategory {
    ZeroWidth,
    UnicodeTags,
    BidiControl,
    PrivateUseArea,
    ControlChar,
}

/// Filter dangerous characters from text
///
/// Removes zero-width characters, unicode tags, bidi control characters,
/// PUA characters, and dangerous control characters.
///
/// # Arguments
/// * `text` - Input text to filter
///
/// # Returns
/// * Filtered text and statistics
pub fn filter_text(text: &str) -> (String, FilterStats) {
    let mut stats = FilterStats::default();
    let mut result = String::with_capacity(text.len());

    for c in text.chars() {
        match classify_char(c) {
            Some(CharCategory::ZeroWidth) => {
                stats.zero_width_removed += 1;
            }
            Some(CharCategory::UnicodeTags) => {
                stats.unicode_tags_removed += 1;
            }
            Some(CharCategory::BidiControl) => {
                stats.bidi_control_removed += 1;
            }
            Some(CharCategory::PrivateUseArea) => {
                stats.pua_removed += 1;
            }
            Some(CharCategory::ControlChar) => {
                stats.control_chars_removed += 1;
            }
            None => {
                result.push(c);
            }
        }
    }

    let total_removed = stats.zero_width_removed
        + stats.unicode_tags_removed
        + stats.bidi_control_removed
        + stats.pua_removed
        + stats.control_chars_removed;

    if total_removed > 0 {
        log::info!(
            "Character filtering: removed {} chars (zero_width={}, unicode_tags={}, bidi={}, pua={}, control={})",
            total_removed,
            stats.zero_width_removed,
            stats.unicode_tags_removed,
            stats.bidi_control_removed,
            stats.pua_removed,
            stats.control_chars_removed
        );
    } else {
        log::debug!("Character filtering: no dangerous characters found");
    }

    (result, stats)
}

/// Apply NFKC normalization to text
///
/// NFKC normalization converts homoglyphs to standard ASCII equivalents
/// and converts fullwidth characters to halfwidth.
///
/// # Arguments
/// * `text` - Input text to normalize
///
/// # Returns
/// * Normalized text
pub fn normalize_nfkc(text: &str) -> String {
    let normalized: String = text.nfkc().collect();
    log::debug!(
        "NFKC normalization: input={} chars, output={} chars",
        text.chars().count(),
        normalized.chars().count()
    );
    normalized
}

/// Combined sanitization: NFKC normalization followed by character filtering
///
/// The order is important: NFKC normalization is applied first because it
/// may produce new characters that need to be filtered (e.g., decomposition
/// of a character might yield a control character).
///
/// # Arguments
/// * `text` - Input text to sanitize
///
/// # Returns
/// * Sanitized text and filtering statistics
pub fn sanitize_text(text: &str) -> (String, FilterStats) {
    log::info!("Starting character-level sanitization...");

    // Step 1: NFKC normalization
    let normalized = normalize_nfkc(text);

    // Step 2: Character filtering
    let (filtered, stats) = filter_text(&normalized);

    log::info!("Character-level sanitization complete");
    (filtered, stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_filter_zero_width_chars() {
        // Test all zero-width characters
        let input = "Hello\u{200B}\u{200C}\u{200D}\u{200E}\u{200F}World";
        let (result, stats) = filter_text(input);
        assert_eq!(result, "HelloWorld");
        assert_eq!(stats.zero_width_removed, 5);
    }

    #[test]
    fn test_filter_bom_and_soft_hyphen() {
        let input = "\u{FEFF}Hello\u{00AD}World";
        let (result, stats) = filter_text(input);
        assert_eq!(result, "HelloWorld");
        assert_eq!(stats.zero_width_removed, 2);
    }

    #[test]
    fn test_filter_word_joiner_and_invisibles() {
        let input = "A\u{2060}B\u{2061}C\u{2062}D\u{2063}E\u{2064}F";
        let (result, stats) = filter_text(input);
        assert_eq!(result, "ABCDEF");
        assert_eq!(stats.zero_width_removed, 5);
    }

    #[test]
    fn test_filter_mongolian_vowel_separator() {
        let input = "Hello\u{180E}World";
        let (result, stats) = filter_text(input);
        assert_eq!(result, "HelloWorld");
        assert_eq!(stats.zero_width_removed, 1);
    }

    #[test]
    fn test_filter_unicode_tags() {
        let input = "Hello\u{E0001}\u{E0020}\u{E007F}World";
        let (result, stats) = filter_text(input);
        assert_eq!(result, "HelloWorld");
        assert_eq!(stats.unicode_tags_removed, 3);
    }

    #[test]
    fn test_filter_bidi_control() {
        // U+202A-U+202E (LRE, RLE, PDF, LRO, RLO)
        let input = "Hello\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}World";
        let (result, stats) = filter_text(input);
        assert_eq!(result, "HelloWorld");
        assert_eq!(stats.bidi_control_removed, 5);
    }

    #[test]
    fn test_filter_bidi_isolates() {
        // U+2066-U+2069 (LRI, RLI, FSI, PDI)
        let input = "Hello\u{2066}\u{2067}\u{2068}\u{2069}World";
        let (result, stats) = filter_text(input);
        assert_eq!(result, "HelloWorld");
        assert_eq!(stats.bidi_control_removed, 4);
    }

    #[test]
    fn test_filter_pua() {
        let input = "Hello\u{E000}\u{F000}\u{F8FF}World";
        let (result, stats) = filter_text(input);
        assert_eq!(result, "HelloWorld");
        assert_eq!(stats.pua_removed, 3);
    }

    #[test]
    fn test_filter_c0_control_preserves_whitespace() {
        // \t (0x09), \n (0x0A), \r (0x0D) should be preserved
        let input = "Hello\t\n\rWorld";
        let (result, stats) = filter_text(input);
        assert_eq!(result, "Hello\t\n\rWorld");
        assert_eq!(stats.control_chars_removed, 0);
    }

    #[test]
    fn test_filter_c0_control_removes_dangerous() {
        // Null (0x00), Bell (0x07), Backspace (0x08) should be removed
        let input = "Hello\x00\x07\x08World";
        let (result, stats) = filter_text(input);
        assert_eq!(result, "HelloWorld");
        assert_eq!(stats.control_chars_removed, 3);
    }

    #[test]
    fn test_filter_c1_control() {
        let input = "Hello\u{0080}\u{0085}\u{009F}World";
        let (result, stats) = filter_text(input);
        assert_eq!(result, "HelloWorld");
        assert_eq!(stats.control_chars_removed, 3);
    }

    #[test]
    fn test_filter_clean_text() {
        let input = "Hello, World! This is a normal sentence.";
        let (result, stats) = filter_text(input);
        assert_eq!(result, input);
        assert_eq!(stats.zero_width_removed, 0);
        assert_eq!(stats.unicode_tags_removed, 0);
        assert_eq!(stats.bidi_control_removed, 0);
        assert_eq!(stats.pua_removed, 0);
        assert_eq!(stats.control_chars_removed, 0);
    }

    #[test]
    fn test_filter_mixed_categories() {
        let input = "A\u{200B}B\u{E0001}C\u{202A}D\u{E000}E\x00F";
        let (result, stats) = filter_text(input);
        assert_eq!(result, "ABCDEF");
        assert_eq!(stats.zero_width_removed, 1);
        assert_eq!(stats.unicode_tags_removed, 1);
        assert_eq!(stats.bidi_control_removed, 1);
        assert_eq!(stats.pua_removed, 1);
        assert_eq!(stats.control_chars_removed, 1);
    }

    #[test]
    fn test_nfkc_fullwidth_to_halfwidth() {
        // Fullwidth Latin letters should convert to ASCII
        let input = "\u{FF21}\u{FF22}\u{FF23}"; // ＡＢＣ
        let result = normalize_nfkc(input);
        assert_eq!(result, "ABC");
    }

    #[test]
    fn test_nfkc_compatibility_decomposition() {
        // fi ligature (U+FB01) should decompose to "fi"
        let input = "\u{FB01}";
        let result = normalize_nfkc(input);
        assert_eq!(result, "fi");
    }

    #[test]
    fn test_nfkc_normal_text_unchanged() {
        let input = "Hello, World!";
        let result = normalize_nfkc(input);
        assert_eq!(result, "Hello, World!");
    }

    #[test]
    fn test_sanitize_text_combined() {
        // Combine NFKC + filtering: fullwidth + zero-width
        let input = "\u{FF21}\u{200B}\u{FF22}\u{200C}\u{FF23}";
        let (result, stats) = sanitize_text(input);
        assert_eq!(result, "ABC");
        assert_eq!(stats.zero_width_removed, 2);
    }

    #[test]
    fn test_sanitize_text_empty() {
        let input = "";
        let (result, stats) = sanitize_text(input);
        assert_eq!(result, "");
        assert_eq!(stats.zero_width_removed, 0);
    }

    #[test]
    fn test_sanitize_text_all_dangerous() {
        // All characters are dangerous
        let input = "\u{200B}\u{200C}\u{200D}";
        let (result, stats) = sanitize_text(input);
        assert_eq!(result, "");
        assert_eq!(stats.zero_width_removed, 3);
    }

    #[test]
    fn test_all_zero_width_chars_covered() {
        // Ensure every character in ZERO_WIDTH_CHARS is actually filtered
        for &c in ZERO_WIDTH_CHARS {
            let input = format!("A{}B", c);
            let (result, stats) = filter_text(&input);
            assert_eq!(result, "AB", "Failed to filter U+{:04X}", c as u32);
            assert_eq!(
                stats.zero_width_removed, 1,
                "Stats wrong for U+{:04X}",
                c as u32
            );
        }
    }
}
