//! Output formatting (plain text and JSON)
//!
//! This module formats the fully-sanitized text for consumption:
//!
//! * [`format_text`] – returns the plain-text string, optionally wrapped with a
//!   datamark boundary (see [`crate::datamark`]).
//! * [`format_json`] – serializes all processing statistics and the cleaned text
//!   into a pretty-printed JSON document.
//!
//! The [`OutputFormat`] enum is used by the CLI to select the mode at runtime.

use serde::Serialize;

use crate::charset::FilterStats;
use crate::extractor::ExtractStats;
use crate::sanitizer::SanitizeStats;

/// Output format enumeration
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
}

impl std::str::FromStr for OutputFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "text" => Ok(OutputFormat::Text),
            "json" => Ok(OutputFormat::Json),
            _ => Err(format!("Invalid format: {}. Expected 'text' or 'json'", s)),
        }
    }
}

/// Top-level JSON output structure
#[derive(Debug, Serialize)]
pub struct JsonOutput {
    /// Whether processing succeeded
    pub success: bool,
    /// Sanitized text content
    pub text: String,
    /// Removal / filtering statistics
    pub removed: RemovedStats,
    /// Wall-clock processing time in milliseconds
    pub processing_time_ms: u64,
    /// Datamark sequence used for Spotlighting (omitted when `--datamark` is not set)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub datamark: Option<String>,
}

/// Aggregated statistics about every element that was removed or filtered
#[derive(Debug, Serialize)]
pub struct RemovedStats {
    /// Whether PDF metadata (/Info, /Metadata, XMP) was stripped
    pub metadata: bool,
    /// Number of form objects (/AcroForm) removed
    pub forms: usize,
    /// Number of annotation objects removed
    pub annotations: usize,
    /// Number of hidden OCG layers removed
    pub hidden_layers: usize,
    /// Character-level filtering counts
    pub characters: CharacterStats,
    /// Content-stream–level hidden-text filtering counts
    pub content_filtered: ContentFilterStats,
}

/// Per-category character filtering counts
#[derive(Debug, Serialize)]
pub struct CharacterStats {
    pub zero_width: usize,
    pub unicode_tags: usize,
    pub bidi_control: usize,
    pub private_use_area: usize,
    pub control_chars: usize,
}

impl From<&FilterStats> for CharacterStats {
    fn from(stats: &FilterStats) -> Self {
        CharacterStats {
            zero_width: stats.zero_width_removed,
            unicode_tags: stats.unicode_tags_removed,
            bidi_control: stats.bidi_control_removed,
            private_use_area: stats.pua_removed,
            control_chars: stats.control_chars_removed,
        }
    }
}

/// Hidden-text filtering counts gathered during content-stream parsing
#[derive(Debug, Serialize)]
pub struct ContentFilterStats {
    /// White / near-white text instances filtered (RGB fill > 0.90)
    pub white_text: usize,
    /// Micro-font text instances filtered (font size < 3 pt)
    pub micro_text: usize,
    /// Off-page text instances filtered (position outside MediaBox)
    pub offpage_text: usize,
    /// Hidden OCG-layer text instances filtered
    pub ocg_text: usize,
}

impl From<&ExtractStats> for ContentFilterStats {
    fn from(stats: &ExtractStats) -> Self {
        ContentFilterStats {
            white_text: stats.white_text_filtered,
            micro_text: stats.micro_text_filtered,
            offpage_text: stats.offpage_text_filtered,
            ocg_text: stats.ocg_text_filtered,
        }
    }
}

/// Format output as plain text
///
/// If `datamark` is `Some`, the text is wrapped with
/// [`crate::datamark::wrap_with_datamark`]; otherwise the string is returned
/// unchanged.
pub fn format_text(text: &str, datamark: Option<&str>) -> String {
    match datamark {
        Some(dm) => crate::datamark::wrap_with_datamark(text, dm),
        None => text.to_string(),
    }
}

/// Format output as a pretty-printed JSON string
///
/// # Arguments
/// * `text`               – sanitized text content
/// * `sanitize_stats`     – structure-level removal statistics
/// * `filter_stats`       – character-level filtering statistics
/// * `extract_stats`      – content-stream hidden-text filtering statistics
/// * `processing_time_ms` – elapsed wall-clock time in milliseconds
/// * `datamark`           – optional Spotlighting marker
pub fn format_json(
    text: &str,
    sanitize_stats: &SanitizeStats,
    filter_stats: &FilterStats,
    extract_stats: &ExtractStats,
    processing_time_ms: u64,
    datamark: Option<&str>,
) -> serde_json::Result<String> {
    let output = JsonOutput {
        success: true,
        text: text.to_string(),
        removed: RemovedStats {
            metadata: sanitize_stats.metadata_removed,
            forms: sanitize_stats.forms_removed,
            annotations: sanitize_stats.annotations_removed,
            hidden_layers: sanitize_stats.hidden_layers_removed,
            characters: CharacterStats::from(filter_stats),
            content_filtered: ContentFilterStats::from(extract_stats),
        },
        processing_time_ms,
        datamark: datamark.map(String::from),
    };

    serde_json::to_string_pretty(&output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::charset::FilterStats;
    use crate::extractor::ExtractStats;
    use crate::sanitizer::SanitizeStats;

    // ── helpers ────────────────────────────────────────────────────────────

    fn default_sanitize_stats() -> SanitizeStats {
        SanitizeStats::default()
    }

    fn default_filter_stats() -> FilterStats {
        FilterStats::default()
    }

    fn default_extract_stats() -> ExtractStats {
        ExtractStats::default()
    }

    // ── OutputFormat::from_str ─────────────────────────────────────────────

    #[test]
    fn test_output_format_from_str_text() {
        use std::str::FromStr;
        assert_eq!(OutputFormat::from_str("text").unwrap(), OutputFormat::Text);
        assert_eq!(OutputFormat::from_str("TEXT").unwrap(), OutputFormat::Text);
        assert_eq!(OutputFormat::from_str("Text").unwrap(), OutputFormat::Text);
    }

    #[test]
    fn test_output_format_from_str_json() {
        use std::str::FromStr;
        assert_eq!(OutputFormat::from_str("json").unwrap(), OutputFormat::Json);
        assert_eq!(OutputFormat::from_str("JSON").unwrap(), OutputFormat::Json);
    }

    #[test]
    fn test_output_format_from_str_invalid() {
        use std::str::FromStr;
        assert!(OutputFormat::from_str("xml").is_err());
        assert!(OutputFormat::from_str("").is_err());
        assert!(OutputFormat::from_str("markdown").is_err());
    }

    // ── CharacterStats::from ───────────────────────────────────────────────

    #[test]
    fn test_character_stats_from_filter_stats() {
        let fs = FilterStats {
            zero_width_removed: 3,
            unicode_tags_removed: 1,
            bidi_control_removed: 2,
            pua_removed: 4,
            control_chars_removed: 5,
        };
        let cs = CharacterStats::from(&fs);
        assert_eq!(cs.zero_width, 3);
        assert_eq!(cs.unicode_tags, 1);
        assert_eq!(cs.bidi_control, 2);
        assert_eq!(cs.private_use_area, 4);
        assert_eq!(cs.control_chars, 5);
    }

    // ── ContentFilterStats::from ───────────────────────────────────────────

    #[test]
    fn test_content_filter_stats_from_extract_stats() {
        let es = ExtractStats {
            total_pages: 2,
            white_text_filtered: 7,
            micro_text_filtered: 3,
            offpage_text_filtered: 1,
            ocg_text_filtered: 2,
        };
        let cfs = ContentFilterStats::from(&es);
        assert_eq!(cfs.white_text, 7);
        assert_eq!(cfs.micro_text, 3);
        assert_eq!(cfs.offpage_text, 1);
        assert_eq!(cfs.ocg_text, 2);
    }

    // ── format_text ────────────────────────────────────────────────────────

    #[test]
    fn test_format_text_no_datamark() {
        let result = format_text("hello", None);
        assert_eq!(result, "hello");
    }

    #[test]
    fn test_format_text_with_datamark() {
        let result = format_text("hello", Some("§¶†‡※"));
        assert!(result.starts_with("§¶†‡※"));
        assert!(result.ends_with("§¶†‡※"));
        assert!(result.contains("hello"));
    }

    #[test]
    fn test_format_text_datamark_exact_format() {
        let result = format_text("body", Some("AB"));
        assert_eq!(result, "AB\nbody\nAB");
    }

    // ── format_json ────────────────────────────────────────────────────────

    #[test]
    fn test_format_json_is_valid_json() {
        let json = format_json(
            "text content",
            &default_sanitize_stats(),
            &default_filter_stats(),
            &default_extract_stats(),
            42,
            None,
        )
        .unwrap();
        // Must parse without error
        let _: serde_json::Value = serde_json::from_str(&json).expect("Output must be valid JSON");
    }

    #[test]
    fn test_format_json_required_fields() {
        let json = format_json(
            "some text",
            &default_sanitize_stats(),
            &default_filter_stats(),
            &default_extract_stats(),
            100,
            None,
        )
        .unwrap();

        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(v.get("success").is_some(), "Missing 'success'");
        assert!(v.get("text").is_some(), "Missing 'text'");
        assert!(v.get("removed").is_some(), "Missing 'removed'");
        assert!(
            v.get("processing_time_ms").is_some(),
            "Missing 'processing_time_ms'"
        );
    }

    #[test]
    fn test_format_json_removed_has_content_filtered() {
        let json = format_json(
            "text",
            &default_sanitize_stats(),
            &default_filter_stats(),
            &default_extract_stats(),
            0,
            None,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        let removed = v.get("removed").unwrap();
        assert!(
            removed.get("content_filtered").is_some(),
            "removed.content_filtered must be present"
        );
    }

    #[test]
    fn test_format_json_success_true() {
        let json = format_json(
            "",
            &default_sanitize_stats(),
            &default_filter_stats(),
            &default_extract_stats(),
            0,
            None,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["success"], true);
    }

    #[test]
    fn test_format_json_text_field() {
        let json = format_json(
            "expected content",
            &default_sanitize_stats(),
            &default_filter_stats(),
            &default_extract_stats(),
            0,
            None,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["text"], "expected content");
    }

    #[test]
    fn test_format_json_processing_time() {
        let json = format_json(
            "",
            &default_sanitize_stats(),
            &default_filter_stats(),
            &default_extract_stats(),
            123,
            None,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["processing_time_ms"], 123);
    }

    #[test]
    fn test_format_json_with_datamark_field_present() {
        let json = format_json(
            "text",
            &default_sanitize_stats(),
            &default_filter_stats(),
            &default_extract_stats(),
            0,
            Some("§¶†‡※"),
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            v["datamark"], "§¶†‡※",
            "datamark field must be present and correct when supplied"
        );
    }

    #[test]
    fn test_format_json_without_datamark_field_absent() {
        let json = format_json(
            "text",
            &default_sanitize_stats(),
            &default_filter_stats(),
            &default_extract_stats(),
            0,
            None,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(
            v.get("datamark").is_none(),
            "datamark field must be absent when not supplied"
        );
    }

    #[test]
    fn test_format_json_content_filter_stats_values() {
        let mut es = default_extract_stats();
        es.white_text_filtered = 5;
        es.micro_text_filtered = 2;
        es.offpage_text_filtered = 1;
        es.ocg_text_filtered = 3;

        let json = format_json(
            "",
            &default_sanitize_stats(),
            &default_filter_stats(),
            &es,
            0,
            None,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        let cf = &v["removed"]["content_filtered"];
        assert_eq!(cf["white_text"], 5);
        assert_eq!(cf["micro_text"], 2);
        assert_eq!(cf["offpage_text"], 1);
        assert_eq!(cf["ocg_text"], 3);
    }

    #[test]
    fn test_format_json_sanitize_stats_values() {
        let mut ss = default_sanitize_stats();
        ss.metadata_removed = true;
        ss.forms_removed = 2;
        ss.annotations_removed = 7;
        ss.hidden_layers_removed = 1;

        let json = format_json(
            "",
            &ss,
            &default_filter_stats(),
            &default_extract_stats(),
            0,
            None,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["removed"]["metadata"], true);
        assert_eq!(v["removed"]["forms"], 2);
        assert_eq!(v["removed"]["annotations"], 7);
        assert_eq!(v["removed"]["hidden_layers"], 1);
    }
}
