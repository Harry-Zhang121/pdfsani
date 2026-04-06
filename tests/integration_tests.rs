//! Integration tests for pdfsani
//!
//! Covers:
//!  1. CLI argument validation (subprocess invocations via `std::process::Command`)
//!  2. Error handling for invalid / missing input files
//!  3. Library-level API surface (sanitize_pdf_structure, extract_text, clean_content_streams)
//!  4. Valid PDF round-trip: sanitize → extract → clean
//!  5. JSON output format and field presence
//!  6. Character sanitization through the full extract pipeline

use std::path::{Path, PathBuf};
use std::process::Command;

use lopdf::content::{Content, Operation};
use lopdf::{dictionary, Document, Object, Stream};

use pdfsani::charset::sanitize_text;
use pdfsani::cleaner::clean_content_streams;
use pdfsani::error::PdfsaniError;
use pdfsani::extractor::extract_text;
use pdfsani::sanitizer::sanitize_pdf_structure;

// ============================================================
// Helpers
// ============================================================

/// Return a `Command` for the pdfsani binary.
fn pdfsani_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pdfsani"))
}

/// Return a unique temp-file path with the given suffix.
fn tmp(suffix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("pdfsani_itest_{}{}", std::process::id(), suffix))
}

/// Remove a file if it exists (best-effort cleanup).
fn cleanup(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// Build a minimal, fully-valid single-page PDF that contains `text` as
/// visible body text.  The PDF has no metadata, annotations, or forms.
fn make_minimal_pdf(text: &str) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();

    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });

    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! { "F1" => font_id },
    });

    let content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            Operation::new("Tj", vec![Object::string_literal(text)]),
            Operation::new("ET", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(dictionary! {}, content.encode().unwrap()));

    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "Contents" => content_id,
        "Resources" => resources_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
    });

    let pages = dictionary! {
        "Type" => "Pages",
        "Kids" => vec![page_id.into()],
        "Count" => 1,
    };
    doc.objects.insert(pages_id, Object::Dictionary(pages));

    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);

    let mut buf = Vec::new();
    doc.save_to(&mut buf).unwrap();
    buf
}

/// Like `make_minimal_pdf` but also embeds `/Info` metadata so the sanitizer
/// has something to strip.
fn make_pdf_with_metadata(text: &str) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();

    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! { "F1" => font_id },
    });
    let content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            Operation::new("Tj", vec![Object::string_literal(text)]),
            Operation::new("ET", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(dictionary! {}, content.encode().unwrap()));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "Contents" => content_id,
        "Resources" => resources_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
    });
    let pages = dictionary! {
        "Type" => "Pages",
        "Kids" => vec![page_id.into()],
        "Count" => 1,
    };
    doc.objects.insert(pages_id, Object::Dictionary(pages));

    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);

    let info_id = doc.add_object(dictionary! {
        "Title"  => Object::string_literal("Secret Title"),
        "Author" => Object::string_literal("Secret Author"),
    });
    doc.trailer.set("Info", info_id);

    let mut buf = Vec::new();
    doc.save_to(&mut buf).unwrap();
    buf
}

// ============================================================
// Section 1 – CLI argument validation
// ============================================================

/// `pdfsani` with no arguments should exit non-zero and print usage/error.
#[test]
fn cli_no_args_exits_nonzero() {
    let output = pdfsani_cmd().output().unwrap();
    assert!(
        !output.status.success(),
        "Expected non-zero exit with no arguments"
    );
    // Either stdout or stderr should contain something helpful.
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        !combined.is_empty(),
        "Expected some output when invoked with no arguments"
    );
}

/// `pdfsani extract` with no input file should exit non-zero.
#[test]
fn cli_extract_no_input_exits_nonzero() {
    let output = pdfsani_cmd().args(["extract"]).output().unwrap();
    assert!(
        !output.status.success(),
        "extract with no input should fail"
    );
}

/// `pdfsani clean` with no input file should exit non-zero.
#[test]
fn cli_clean_no_input_exits_nonzero() {
    let output = pdfsani_cmd().args(["clean"]).output().unwrap();
    assert!(!output.status.success(), "clean with no input should fail");
}

/// `pdfsani clean input.pdf` without `-o` should error with the required
/// "Output file (-o/--output) is required" message.
#[test]
fn cli_clean_missing_output_flag() {
    // We pass a non-existent path — the output-required check fires first.
    let output = pdfsani_cmd()
        .args(["clean", "nonexistent_for_flag_test.pdf"])
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "clean without -o should exit non-zero"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Output file") || stderr.contains("required"),
        "stderr should mention output requirement; got: {stderr}"
    );
}

/// `pdfsani extract input.pdf --format xml` should fail: only `text`/`json`
/// are valid format values.
#[test]
fn cli_extract_invalid_format() {
    let output = pdfsani_cmd()
        .args(["extract", "dummy.pdf", "--format", "xml"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "invalid --format should exit non-zero"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    // clap will mention the invalid value
    assert!(
        stderr.contains("xml") || stderr.contains("invalid") || stderr.contains("error"),
        "stderr should explain the bad format; got: {stderr}"
    );
}

// ============================================================
// Section 2 – Error handling for invalid input
// ============================================================

/// Non-existent file path should produce an error containing "not found".
#[test]
fn cli_extract_nonexistent_file() {
    let output = pdfsani_cmd()
        .args(["extract", "this_file_does_not_exist_xyz.pdf"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.to_lowercase().contains("not found") || stderr.to_lowercase().contains("error"),
        "Expected 'not found' in stderr; got: {stderr}"
    );
}

/// Random binary bytes that don't form a valid PDF should produce an error.
#[test]
fn cli_extract_random_bytes_errors() {
    let path = tmp("_random.pdf");
    std::fs::write(
        &path,
        b"\x89PNG\r\n\x1a\nSOME_RANDOM_BINARY_GARBAGE_DATA_NOT_PDF\x00\xFF",
    )
    .unwrap();

    let output = pdfsani_cmd()
        .args(["extract", path.to_str().unwrap()])
        .output()
        .unwrap();

    cleanup(&path);

    assert!(
        !output.status.success(),
        "Random bytes should not be processed as a valid PDF"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.to_lowercase().contains("invalid")
            || stderr.to_lowercase().contains("corrupted")
            || stderr.to_lowercase().contains("error"),
        "Expected an error about invalid/corrupted PDF; got: {stderr}"
    );
}

/// A zero-byte (empty) file should produce an "empty" error.
#[test]
fn cli_extract_empty_file_errors() {
    let path = tmp("_empty.pdf");
    std::fs::write(&path, b"").unwrap();

    let output = pdfsani_cmd()
        .args(["extract", path.to_str().unwrap()])
        .output()
        .unwrap();

    cleanup(&path);

    assert!(!output.status.success(), "Empty file should exit non-zero");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.to_lowercase().contains("empty") || stderr.to_lowercase().contains("error"),
        "Expected 'empty' in stderr; got: {stderr}"
    );
}

/// A plain-text file that isn't a PDF should fail.
#[test]
fn cli_extract_text_file_errors() {
    let path = tmp("_text.pdf");
    std::fs::write(&path, b"Hello world, I am not a PDF\n").unwrap();

    let output = pdfsani_cmd()
        .args(["extract", path.to_str().unwrap()])
        .output()
        .unwrap();

    cleanup(&path);

    assert!(
        !output.status.success(),
        "Plain text file should not parse as PDF"
    );
}

// ============================================================
// Section 3 – Library-level API tests
// ============================================================

/// `sanitize_pdf_structure` on empty bytes returns an error.
#[test]
fn lib_sanitize_empty_bytes_errors() {
    let result = sanitize_pdf_structure(&[]);
    assert!(result.is_err(), "Empty bytes should return an error");
}

/// `sanitize_pdf_structure` on random bytes returns `InvalidPdf`.
#[test]
fn lib_sanitize_random_bytes_invalid_pdf() {
    let random = b"XRANDOMBYTESNOTAPDF\x00\x01\x02\x03\xFF\xFE";
    let result = sanitize_pdf_structure(random);
    assert!(result.is_err());
    match result.unwrap_err() {
        PdfsaniError::InvalidPdf(_) | PdfsaniError::PdfParseError(_) => {}
        other => panic!("Expected InvalidPdf or PdfParseError, got: {other:?}"),
    }
}

/// `extract_text` on random bytes returns an error.
#[test]
fn lib_extract_random_bytes_errors() {
    let result = extract_text(b"NOT A PDF AT ALL \x00\x01\x02");
    assert!(result.is_err(), "extract_text should fail on random bytes");
}

/// `clean_content_streams` on random bytes returns an error.
#[test]
fn lib_clean_random_bytes_errors() {
    let result = clean_content_streams(b"GARBAGE\xFF\x00\x01\x02");
    assert!(
        result.is_err(),
        "clean_content_streams should fail on garbage bytes"
    );
}

// ============================================================
// Section 4 – Valid PDF round-trip tests
// ============================================================

/// `sanitize_pdf_structure` on a valid minimal PDF succeeds and returns
/// non-empty bytes and a valid `SanitizeStats`.
#[test]
fn lib_sanitize_minimal_pdf_succeeds() {
    let pdf = make_minimal_pdf("Hello round-trip");
    let (sanitized, stats) = sanitize_pdf_structure(&pdf).expect("sanitize should succeed");

    assert!(
        !sanitized.is_empty(),
        "Sanitized output should not be empty"
    );
    // Minimal PDF has no metadata/forms/annotations — flags should be false/0.
    assert!(!stats.metadata_removed);
    assert_eq!(stats.forms_removed, 0);
    assert_eq!(stats.annotations_removed, 0);
    assert_eq!(stats.hidden_layers_removed, 0);

    // The output must itself be a valid PDF.
    Document::load_mem(&sanitized).expect("Sanitized output must be a valid PDF");
}

/// Metadata in `/Info` is stripped by `sanitize_pdf_structure`.
#[test]
fn lib_sanitize_strips_metadata() {
    let pdf = make_pdf_with_metadata("Some text");
    let (sanitized, stats) = sanitize_pdf_structure(&pdf).expect("sanitize should succeed");

    assert!(stats.metadata_removed, "Metadata should have been removed");

    let doc = Document::load_mem(&sanitized).expect("Sanitized PDF must be valid");
    assert!(
        !doc.trailer.has(b"Info"),
        "/Info must be absent after sanitization"
    );
}

/// `extract_text` on a valid minimal PDF returns the embedded text.
#[test]
fn lib_extract_text_from_minimal_pdf() {
    let pdf = make_minimal_pdf("Security test body text");
    let (text, stats) = extract_text(&pdf).expect("extract_text should succeed");

    assert!(
        text.contains("Security test body text"),
        "Expected body text in extracted output; got: {text:?}"
    );
    assert_eq!(stats.total_pages, 1);
    // Nothing hidden in this clean PDF.
    assert_eq!(stats.white_text_filtered, 0);
    assert_eq!(stats.micro_text_filtered, 0);
    assert_eq!(stats.offpage_text_filtered, 0);
    assert_eq!(stats.ocg_text_filtered, 0);
}

/// `clean_content_streams` on a valid minimal PDF produces a loadable PDF.
#[test]
fn lib_clean_minimal_pdf_produces_valid_pdf() {
    let pdf = make_minimal_pdf("Clean pipeline test");
    let (cleaned, stats) =
        clean_content_streams(&pdf).expect("clean_content_streams should succeed");

    assert!(!cleaned.is_empty());
    Document::load_mem(&cleaned).expect("Cleaned output must be a valid PDF");

    // Clean PDF has nothing to filter.
    assert_eq!(stats.white_text_filtered, 0);
    assert_eq!(stats.micro_text_filtered, 0);
    assert_eq!(stats.offpage_text_filtered, 0);
    assert_eq!(stats.zwc_removed, 0);
}

/// Full extract pipeline: sanitize → extract_text → sanitize_text.
/// The visible body text should survive intact.
#[test]
fn lib_full_extract_pipeline() {
    let pdf = make_pdf_with_metadata("Pipeline test content");

    // Phase 1: structure sanitization
    let (sanitized, sanitize_stats) = sanitize_pdf_structure(&pdf).unwrap();
    assert!(sanitize_stats.metadata_removed);

    // Phase 2: text extraction
    let (raw_text, _extract_stats) = extract_text(&sanitized).unwrap();

    // Phase 3: character sanitization
    let (clean_text, filter_stats) = sanitize_text(&raw_text);

    assert!(
        clean_text.contains("Pipeline test content"),
        "Visible text must survive full pipeline; got: {clean_text:?}"
    );
    // No dangerous characters in this clean input.
    assert_eq!(filter_stats.zero_width_removed, 0);
    assert_eq!(filter_stats.bidi_control_removed, 0);
}

/// Full clean pipeline: sanitize → clean_content_streams → loadable PDF.
#[test]
fn lib_full_clean_pipeline() {
    let pdf = make_pdf_with_metadata("Clean command test");

    let (structure_cleaned, _) = sanitize_pdf_structure(&pdf).unwrap();
    let (final_pdf, _) = clean_content_streams(&structure_cleaned).unwrap();

    Document::load_mem(&final_pdf).expect("Final cleaned PDF must be loadable");
    assert!(!final_pdf.is_empty());
}

// ============================================================
// Section 5 – JSON output tests
// ============================================================

/// `pdfsani extract --format json` on a minimal PDF produces valid JSON with
/// all required top-level fields.
#[test]
fn cli_json_output_valid_and_complete() {
    let pdf = make_minimal_pdf("JSON output test");
    let pdf_path = tmp("_json_test.pdf");
    std::fs::write(&pdf_path, &pdf).unwrap();

    let output = pdfsani_cmd()
        .args(["extract", pdf_path.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();

    cleanup(&pdf_path);

    assert!(
        output.status.success(),
        "extract --format json should succeed; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("Output must be valid JSON");

    // Required fields
    assert!(v.get("success").is_some(), "Missing 'success' field");
    assert!(v.get("text").is_some(), "Missing 'text' field");
    assert!(v.get("removed").is_some(), "Missing 'removed' field");
    assert!(
        v.get("processing_time_ms").is_some(),
        "Missing 'processing_time_ms' field"
    );
    assert_eq!(v["success"], true, "'success' must be true");
}

/// `--datamark` flag causes the JSON output to include a `datamark` field.
#[test]
fn cli_json_datamark_field_present() {
    let pdf = make_minimal_pdf("Datamark JSON test");
    let pdf_path = tmp("_dm_json_test.pdf");
    std::fs::write(&pdf_path, &pdf).unwrap();

    let output = pdfsani_cmd()
        .args([
            "extract",
            pdf_path.to_str().unwrap(),
            "--format",
            "json",
            "--datamark",
        ])
        .output()
        .unwrap();

    cleanup(&pdf_path);

    assert!(
        output.status.success(),
        "extract with --datamark should succeed; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();

    assert!(
        v.get("datamark").is_some(),
        "JSON output must contain 'datamark' field when --datamark is used"
    );
    let dm = v["datamark"].as_str().unwrap();
    assert_eq!(
        dm.chars().count(),
        5,
        "Datamark must be exactly 5 characters; got: {dm:?}"
    );
}

/// Without `--datamark`, the `datamark` field must be absent from JSON output.
#[test]
fn cli_json_no_datamark_field_absent() {
    let pdf = make_minimal_pdf("No datamark test");
    let pdf_path = tmp("_no_dm_test.pdf");
    std::fs::write(&pdf_path, &pdf).unwrap();

    let output = pdfsani_cmd()
        .args(["extract", pdf_path.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();

    cleanup(&pdf_path);

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        v.get("datamark").is_none(),
        "datamark field must be absent when --datamark is not used"
    );
}

/// JSON output `removed` sub-object must contain `metadata`, `forms`,
/// `annotations`, `hidden_layers`, `characters`, and `content_filtered`.
#[test]
fn cli_json_removed_subfields_present() {
    let pdf = make_minimal_pdf("Removed subfields test");
    let pdf_path = tmp("_removed_fields.pdf");
    std::fs::write(&pdf_path, &pdf).unwrap();

    let output = pdfsani_cmd()
        .args(["extract", pdf_path.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();

    cleanup(&pdf_path);

    assert!(output.status.success());
    let v: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&output.stdout)).unwrap();
    let removed = &v["removed"];

    for field in &[
        "metadata",
        "forms",
        "annotations",
        "hidden_layers",
        "characters",
        "content_filtered",
    ] {
        assert!(
            removed.get(field).is_some(),
            "removed.{field} must be present in JSON output"
        );
    }
}

// ============================================================
// Section 6 – Character sanitization through the full pipeline
// ============================================================

/// A PDF containing zero-width characters (U+200B, U+FEFF) in its text stream
/// should have those characters stripped from the `extract` output.
#[test]
fn full_pipeline_zero_width_chars_removed() {
    // Build a PDF whose text stream contains ZWCs embedded in the string.
    // We inject them directly into the string_literal bytes.
    let mut payload = Vec::new();
    payload.extend_from_slice(b"Safe");
    // U+200B in UTF-8 is 0xE2 0x80 0x8B
    payload.extend_from_slice("\u{200B}".as_bytes());
    payload.extend_from_slice(b"Text");
    // U+FEFF in UTF-8 is 0xEF 0xBB 0xBF
    payload.extend_from_slice("\u{FEFF}".as_bytes());

    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();

    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! { "F1" => font_id },
    });
    let content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            Operation::new(
                "Tj",
                vec![Object::String(payload, lopdf::StringFormat::Literal)],
            ),
            Operation::new("ET", vec![]),
        ],
    };
    let content_id = doc.add_object(Stream::new(dictionary! {}, content.encode().unwrap()));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "Contents" => content_id,
        "Resources" => resources_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
    });
    let pages = dictionary! {
        "Type" => "Pages",
        "Kids" => vec![page_id.into()],
        "Count" => 1,
    };
    doc.objects.insert(pages_id, Object::Dictionary(pages));
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);

    let mut pdf_bytes = Vec::new();
    doc.save_to(&mut pdf_bytes).unwrap();

    // Run through the full extract pipeline.
    let (sanitized, _) = sanitize_pdf_structure(&pdf_bytes).unwrap();
    let (raw_text, _) = extract_text(&sanitized).unwrap();
    let (clean_text, filter_stats) = sanitize_text(&raw_text);

    assert!(
        filter_stats.zero_width_removed > 0,
        "At least one ZWC should have been removed; raw text was: {raw_text:?}"
    );
    assert!(
        !clean_text.contains('\u{200B}'),
        "U+200B must be absent from clean text"
    );
    assert!(
        !clean_text.contains('\u{FEFF}'),
        "U+FEFF must be absent from clean text"
    );
    // The visible word tokens must survive.
    assert!(
        clean_text.contains("Safe") || clean_text.contains("Text"),
        "Visible text should survive ZWC removal; got: {clean_text:?}"
    );
}

/// A PDF containing bidi control characters (U+202E Right-to-Left Override)
/// in its text should have them removed by the charset sanitizer.
#[test]
fn full_pipeline_bidi_control_chars_removed() {
    // Embed a U+202E (RLO) between words.
    let text_with_bidi = format!("Hello\u{202E}World");

    let (clean_text, stats) = sanitize_text(&text_with_bidi);

    assert_eq!(
        stats.bidi_control_removed, 1,
        "One bidi control character should be removed"
    );
    assert!(
        !clean_text.contains('\u{202E}'),
        "U+202E must be absent after sanitization"
    );
    assert!(
        clean_text.contains("Hello") && clean_text.contains("World"),
        "Surrounding text must survive; got: {clean_text:?}"
    );
}

/// Normal ASCII text must survive the full extract pipeline completely intact.
#[test]
fn full_pipeline_ascii_text_preserved() {
    let body = "The quick brown fox jumps over the lazy dog.";
    let pdf = make_minimal_pdf(body);

    let (sanitized, _) = sanitize_pdf_structure(&pdf).unwrap();
    let (raw_text, _) = extract_text(&sanitized).unwrap();
    let (clean_text, filter_stats) = sanitize_text(&raw_text);

    assert!(
        clean_text.contains(body),
        "Plain ASCII text must be preserved exactly; got: {clean_text:?}"
    );
    // Nothing should be stripped.
    assert_eq!(filter_stats.zero_width_removed, 0);
    assert_eq!(filter_stats.unicode_tags_removed, 0);
    assert_eq!(filter_stats.bidi_control_removed, 0);
    assert_eq!(filter_stats.pua_removed, 0);
    assert_eq!(filter_stats.control_chars_removed, 0);
}

/// Unicode tag block characters (U+E0041 = TAG LATIN CAPITAL LETTER A) must
/// be removed by the charset sanitizer.
#[test]
fn charset_unicode_tags_removed() {
    // These can't easily be embedded in a PDF content stream via lopdf's
    // standard string helpers, so we test the charset layer directly.
    let tagged = format!("Normal\u{E0041}\u{E0042}Text");
    let (clean, stats) = sanitize_text(&tagged);
    assert_eq!(stats.unicode_tags_removed, 2);
    assert_eq!(clean, "NormalText");
}

/// Private Use Area characters (U+E000–U+F8FF) must be stripped.
#[test]
fn charset_pua_chars_removed() {
    let with_pua = format!("A\u{E001}B\u{F000}C");
    let (clean, stats) = sanitize_text(&with_pua);
    assert_eq!(stats.pua_removed, 2);
    assert_eq!(clean, "ABC");
}

/// C0 control characters (other than \t \n \r) must be stripped; whitespace
/// chars must be preserved.
#[test]
fn charset_c0_control_stripped_whitespace_preserved() {
    // \x00 (NUL) and \x07 (BEL) must go; \t \n \r must stay.
    let mixed = "A\x00B\x07C\t\nD";
    let (clean, stats) = sanitize_text(mixed);
    assert_eq!(stats.control_chars_removed, 2);
    assert!(clean.contains('\t'));
    assert!(clean.contains('\n'));
    assert!(!clean.contains('\x00'));
    assert!(!clean.contains('\x07'));
}

// ============================================================
// Section 7 – CLI end-to-end happy paths
// ============================================================

/// `pdfsani extract <pdf>` on a valid PDF exits 0 and emits non-empty text.
#[test]
fn cli_extract_valid_pdf_succeeds() {
    let pdf = make_minimal_pdf("CLI happy-path text");
    let pdf_path = tmp("_happy_extract.pdf");
    std::fs::write(&pdf_path, &pdf).unwrap();

    let output = pdfsani_cmd()
        .args(["extract", pdf_path.to_str().unwrap()])
        .output()
        .unwrap();

    cleanup(&pdf_path);

    assert!(
        output.status.success(),
        "extract on valid PDF should succeed; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.trim().is_empty(),
        "extract should produce some text output"
    );
}

/// `pdfsani clean <pdf> -o <out>` on a valid PDF exits 0 and writes a valid PDF.
#[test]
fn cli_clean_valid_pdf_produces_output_file() {
    let pdf = make_minimal_pdf("CLI clean test");
    let pdf_path = tmp("_clean_input.pdf");
    let out_path = tmp("_clean_output.pdf");
    std::fs::write(&pdf_path, &pdf).unwrap();

    let output = pdfsani_cmd()
        .args([
            "clean",
            pdf_path.to_str().unwrap(),
            "-o",
            out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    cleanup(&pdf_path);

    assert!(
        output.status.success(),
        "clean on valid PDF should succeed; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out_path.exists(), "clean should create the output file");

    let out_bytes = std::fs::read(&out_path).unwrap();
    cleanup(&out_path);

    Document::load_mem(&out_bytes).expect("Output of clean must be a valid PDF");
}

/// `pdfsani extract <pdf> -o <file>` writes the result to the specified file.
#[test]
fn cli_extract_to_output_file() {
    let pdf = make_minimal_pdf("Output file test");
    let pdf_path = tmp("_out_file_input.pdf");
    let out_path = tmp("_out_file_output.txt");
    std::fs::write(&pdf_path, &pdf).unwrap();

    let output = pdfsani_cmd()
        .args([
            "extract",
            pdf_path.to_str().unwrap(),
            "-o",
            out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    cleanup(&pdf_path);

    assert!(
        output.status.success(),
        "extract -o should succeed; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out_path.exists(), "Output file should be created");

    let content = std::fs::read_to_string(&out_path).unwrap();
    cleanup(&out_path);

    assert!(
        !content.trim().is_empty(),
        "Output file should contain extracted text"
    );
}

/// `--datamark` flag on text output wraps the result with a 5-char delimiter.
#[test]
fn cli_extract_text_datamark_wraps_output() {
    let pdf = make_minimal_pdf("Datamark text wrap test");
    let pdf_path = tmp("_dm_text_test.pdf");
    std::fs::write(&pdf_path, &pdf).unwrap();

    let output = pdfsani_cmd()
        .args(["extract", pdf_path.to_str().unwrap(), "--datamark"])
        .output()
        .unwrap();

    cleanup(&pdf_path);

    assert!(
        output.status.success(),
        "extract with --datamark should succeed"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    // Format is: "<datamark>\n<text>\n<datamark>"
    // So the first and last non-empty lines should be equal.
    let first = lines.first().copied().unwrap_or("");
    let last = lines.last().copied().unwrap_or("");
    assert_eq!(
        first, last,
        "Text output with --datamark must start and end with the same datamark; got first={first:?} last={last:?}"
    );
    assert_eq!(
        first.chars().count(),
        5,
        "Datamark must be exactly 5 characters; got: {first:?}"
    );
}
