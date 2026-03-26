//! Datamarking / Spotlighting functionality
//!
//! This module generates random punctuation sequences to wrap sanitized text,
//! creating clear data boundaries for LLM/RAG pipelines (Spotlighting technique).
//!
//! A datamark is a sequence of 5 unique, uncommon punctuation characters drawn
//! without replacement from a pool of 20 candidates.  The same sequence is
//! placed verbatim at the very beginning and at the very end of the output,
//! so the consumer can unambiguously identify the extent of the sanitized data.

use rand::seq::SliceRandom;

/// Uncommon punctuation characters for datamarking
const DATAMARK_CHARS: &[char] = &[
    '§', // Section sign
    '¶', // Pilcrow sign
    '†', // Dagger
    '‡', // Double dagger
    '※', // Reference mark
    '‣', // Triangular bullet
    '⁂', // Asterism
    '⁕', // Flower punctuation mark
    '⁖', // Three dot punctuation
    '⁘', // Four dot punctuation
    '⁙', // Five dot punctuation
    '⁛', // Four dot mark
    '⁜', // Dotted cross
    '☞', // White right pointing index
    '☛', // Black right pointing index
    '✽', // Heavy teardrop-spoked asterisk
    '✾', // Six petalled black and white florette
    '❧', // Rotated floral heart bullet
    '❦', // Floral heart
    '◆', // Black diamond
];

/// Generate a random datamark sequence
///
/// Selects 5 **distinct** characters from [`DATAMARK_CHARS`] without
/// replacement and concatenates them into a single string.
///
/// # Returns
/// * A string of 5 unique uncommon punctuation characters
pub fn generate_datamark() -> String {
    let mut rng = rand::thread_rng();
    let mut pool: Vec<char> = DATAMARK_CHARS.to_vec();
    pool.shuffle(&mut rng);
    pool[..5].iter().collect()
}

/// Wrap text with datamark at beginning and end
///
/// # Arguments
/// * `text` - Text to wrap
/// * `datamark` - The datamark sequence to use
///
/// # Returns
/// * Text wrapped with datamark
pub fn wrap_with_datamark(text: &str, datamark: &str) -> String {
    format!("{}\n{}\n{}", datamark, text, datamark)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    // ---- generate_datamark -----------------------------------------------

    #[test]
    fn test_generate_datamark_length() {
        let dm = generate_datamark();
        assert_eq!(
            dm.chars().count(),
            5,
            "Datamark must be exactly 5 characters"
        );
    }

    #[test]
    fn test_generate_datamark_chars_from_pool() {
        let pool: HashSet<char> = DATAMARK_CHARS.iter().copied().collect();
        let dm = generate_datamark();
        for c in dm.chars() {
            assert!(
                pool.contains(&c),
                "Character '{}' is not in DATAMARK_CHARS pool",
                c
            );
        }
    }

    #[test]
    fn test_generate_datamark_no_duplicates() {
        // Run several times to catch probabilistic failures in the old impl.
        for _ in 0..20 {
            let dm = generate_datamark();
            let unique: HashSet<char> = dm.chars().collect();
            assert_eq!(
                unique.len(),
                5,
                "Datamark '{}' contains duplicate characters",
                dm
            );
        }
    }

    #[test]
    fn test_generate_datamark_randomness() {
        // With 20-choose-5 = 15504 possibilities the chance of getting the
        // same string twice in 10 independent draws is negligible.
        let marks: HashSet<String> = (0..10).map(|_| generate_datamark()).collect();
        assert!(
            marks.len() > 1,
            "generate_datamark appears non-random; got identical marks 10 times"
        );
    }

    // ---- wrap_with_datamark ----------------------------------------------

    #[test]
    fn test_wrap_with_datamark_contains_content() {
        let text = "Hello, world!";
        let datamark = "§¶†‡※";
        let wrapped = wrap_with_datamark(text, datamark);
        assert!(
            wrapped.contains(text),
            "Wrapped output must contain the original text"
        );
    }

    #[test]
    fn test_wrap_with_datamark_starts_and_ends() {
        let text = "Hello, world!";
        let datamark = "§¶†‡※";
        let wrapped = wrap_with_datamark(text, datamark);
        assert!(
            wrapped.starts_with(datamark),
            "Wrapped output must start with the datamark"
        );
        assert!(
            wrapped.ends_with(datamark),
            "Wrapped output must end with the datamark"
        );
    }

    #[test]
    fn test_wrap_with_datamark_exact_format() {
        // Expected format:  "<datamark>\n<text>\n<datamark>"
        let text = "content";
        let datamark = "§¶†‡※";
        let wrapped = wrap_with_datamark(text, datamark);
        let expected = format!("{}\n{}\n{}", datamark, text, datamark);
        assert_eq!(
            wrapped, expected,
            "Wrapped format must be datamark + newline + text + newline + datamark"
        );
    }

    #[test]
    fn test_wrap_with_datamark_empty_text() {
        let wrapped = wrap_with_datamark("", "§¶†‡※");
        assert!(wrapped.starts_with("§¶†‡※"));
        assert!(wrapped.ends_with("§¶†‡※"));
    }
}
