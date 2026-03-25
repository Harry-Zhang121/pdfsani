//! Datamarking / Spotlighting functionality
//!
//! This module generates random punctuation sequences to wrap
//! sanitized text, creating clear data boundaries.
//!
//! Implementation planned for Phase 4.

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
/// # Returns
/// * A string of 5 random uncommon punctuation characters
pub fn generate_datamark() -> String {
    let mut rng = rand::thread_rng();
    let mut chars: Vec<char> = Vec::with_capacity(5);
    
    for _ in 0..5 {
        if let Some(&c) = DATAMARK_CHARS.choose(&mut rng) {
            chars.push(c);
        }
    }
    
    chars.into_iter().collect()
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

    #[test]
    fn test_generate_datamark_length() {
        let dm = generate_datamark();
        assert_eq!(dm.chars().count(), 5);
    }

    #[test]
    fn test_wrap_with_datamark() {
        let text = "Hello, world!";
        let datamark = "§¶†‡※";
        let wrapped = wrap_with_datamark(text, datamark);
        assert!(wrapped.starts_with(datamark));
        assert!(wrapped.ends_with(datamark));
        assert!(wrapped.contains(text));
    }
}
