//! Output formatting (text and JSON)
//!
//! This module handles formatting the sanitized output
//! in either plain text or JSON format.
//!
//! Implementation planned for Phase 4.

use serde::Serialize;

use crate::charset::FilterStats;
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

/// JSON output structure
#[derive(Debug, Serialize)]
pub struct JsonOutput {
    /// Whether processing succeeded
    pub success: bool,
    /// Sanitized text content
    pub text: String,
    /// Removal statistics
    pub removed: RemovedStats,
    /// Processing time in milliseconds
    pub processing_time_ms: u64,
    /// Datamark sequence (if enabled)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub datamark: Option<String>,
}

/// Statistics about removed elements
#[derive(Debug, Serialize)]
pub struct RemovedStats {
    /// Whether metadata was removed
    pub metadata: bool,
    /// Number of forms removed
    pub forms: usize,
    /// Number of annotations removed
    pub annotations: usize,
    /// Number of hidden layers removed
    pub hidden_layers: usize,
    /// Character filtering stats
    pub characters: CharacterStats,
}

/// Character filtering statistics for JSON output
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

/// Format output as plain text
pub fn format_text(text: &str, datamark: Option<&str>) -> String {
    match datamark {
        Some(dm) => crate::datamark::wrap_with_datamark(text, dm),
        None => text.to_string(),
    }
}

/// Format output as JSON
pub fn format_json(
    text: &str,
    sanitize_stats: &SanitizeStats,
    filter_stats: &FilterStats,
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
        },
        processing_time_ms,
        datamark: datamark.map(String::from),
    };

    serde_json::to_string_pretty(&output)
}
