//! PDF content stream sanitizer (Phase 5)
//!
//! This module rewrites PDF content streams to remove hidden text operations
//! while preserving all visible content (images, vector graphics, fonts, layout).
//!
//! Hidden text detection mirrors the same logic as `extractor.rs`:
//! - White/near-white text (fill RGB all > 0.90)
//! - Micro font (< 3.0pt)
//! - Off-page text (outside MediaBox with 10pt margin)
//! - OCG hidden layer text (inside BDC /OC blocks)
//!
//! Additionally, zero-width characters are stripped from the byte payload of
//! every text-showing operator whose text IS visible.

use crate::error::{PdfsaniError, Result};
use lopdf::content::{Content, Operation};
use lopdf::{Dictionary, Document, Object, ObjectId, Stream};

// ============================================================
// Public statistics struct
// ============================================================

/// Statistics produced by content-stream cleaning
#[derive(Debug, Default, Clone)]
pub struct CleanStats {
    /// Total pages processed
    pub total_pages: usize,
    /// Text operations dropped because fill colour was near-white
    pub white_text_filtered: usize,
    /// Text operations dropped because font size < 3pt
    pub micro_text_filtered: usize,
    /// Text operations dropped because text position was outside MediaBox
    pub offpage_text_filtered: usize,
    /// Text operations dropped because they were inside an OCG /OC block
    pub ocg_text_filtered: usize,
    /// Zero-width character bytes removed from visible text strings
    pub zwc_removed: usize,
}

// ============================================================
// Internal graphics-state types  (re-implemented to avoid
// touching the existing extractor.rs)
// ============================================================

#[derive(Debug, Clone)]
struct GraphicsState {
    fill_r: f64,
    fill_g: f64,
    fill_b: f64,
    font_size: f64,
    text_x: f64,
    text_y: f64,
    line_x: f64,
    line_y: f64,
    text_leading: f64,
}

impl Default for GraphicsState {
    fn default() -> Self {
        Self {
            fill_r: 0.0,
            fill_g: 0.0,
            fill_b: 0.0,
            font_size: 12.0,
            text_x: 0.0,
            text_y: 0.0,
            line_x: 0.0,
            line_y: 0.0,
            text_leading: 0.0,
        }
    }
}

#[derive(Debug, Clone)]
struct MediaBox {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

impl Default for MediaBox {
    fn default() -> Self {
        Self {
            x: 0.0,
            y: 0.0,
            width: 612.0,
            height: 792.0,
        }
    }
}

// ============================================================
// Filter reason
// ============================================================

#[derive(Debug)]
enum FilterReason {
    WhiteText,
    MicroFont,
    OffPage,
    OcgHidden,
}

fn check_visibility(gs: &GraphicsState, mb: &MediaBox, in_ocg: bool) -> Option<FilterReason> {
    if in_ocg {
        return Some(FilterReason::OcgHidden);
    }
    if gs.fill_r > 0.90 && gs.fill_g > 0.90 && gs.fill_b > 0.90 {
        return Some(FilterReason::WhiteText);
    }
    if gs.font_size < 3.0 {
        return Some(FilterReason::MicroFont);
    }
    let margin = 10.0;
    let x = gs.text_x;
    let y = gs.text_y;
    if x < mb.x - margin || y < mb.y - margin || x > mb.width + margin || y > mb.height + margin {
        return Some(FilterReason::OffPage);
    }
    None
}

fn bump_stats(stats: &mut CleanStats, reason: &FilterReason) {
    match reason {
        FilterReason::WhiteText => stats.white_text_filtered += 1,
        FilterReason::MicroFont => stats.micro_text_filtered += 1,
        FilterReason::OffPage => stats.offpage_text_filtered += 1,
        FilterReason::OcgHidden => stats.ocg_text_filtered += 1,
    }
}

// ============================================================
// Helper: operand → f64
// ============================================================

fn op_f64(obj: &Object) -> Option<f64> {
    match obj {
        Object::Integer(i) => Some(*i as f64),
        Object::Real(f) => Some(*f as f64),
        _ => None,
    }
}

// ============================================================
// Zero-width character stripping at the PDF byte level
// ============================================================

/// Strip zero-width character byte sequences from a raw PDF string.
///
/// PDF strings can be encoded as:
///   - Single-byte PDFDocEncoding / Latin-1
///   - UTF-16BE (starts with BOM 0xFE 0xFF)
///
/// For single-byte strings we remove the single byte 0xAD (soft hyphen U+00AD).
///
/// For UTF-16BE strings we remove the 2-byte code units for every ZWC from
/// the charset module's list.  The BOM itself (0xFE 0xFF at offset 0) is
/// preserved.
///
/// Returns the sanitised byte vector and how many bytes were removed.
fn strip_zwc_bytes(bytes: &[u8]) -> (Vec<u8>, usize) {
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        strip_zwc_utf16be(bytes)
    } else {
        strip_zwc_singlebyte(bytes)
    }
}

/// UTF-16BE ZWC code units to remove (each is 2 bytes)
/// These correspond to:
///   U+200B Zero-Width Space
///   U+200C Zero-Width Non-Joiner
///   U+200D Zero-Width Joiner
///   U+200E Left-to-Right Mark
///   U+200F Right-to-Left Mark
///   U+2060 Word Joiner
///   U+2061 Function Application
///   U+2062 Invisible Times
///   U+2063 Invisible Separator
///   U+2064 Invisible Plus
///   U+180E Mongolian Vowel Separator
///   U+FEFF BOM / Zero-Width No-Break Space  (only when NOT the leading BOM)
///   U+00AD Soft Hyphen
const ZWC_UTF16BE: &[[u8; 2]] = &[
    [0x20, 0x0B], // U+200B
    [0x20, 0x0C], // U+200C
    [0x20, 0x0D], // U+200D
    [0x20, 0x0E], // U+200E
    [0x20, 0x0F], // U+200F
    [0x20, 0x60], // U+2060
    [0x20, 0x61], // U+2061
    [0x20, 0x62], // U+2062
    [0x20, 0x63], // U+2063
    [0x20, 0x64], // U+2064
    [0x18, 0x0E], // U+180E
    [0xFE, 0xFF], // U+FEFF  (non-BOM occurrence)
    [0x00, 0xAD], // U+00AD  soft hyphen in UTF-16BE
];

fn strip_zwc_utf16be(bytes: &[u8]) -> (Vec<u8>, usize) {
    // Keep the BOM
    let mut out: Vec<u8> = vec![0xFE, 0xFF];
    let mut removed = 0usize;
    let data = &bytes[2..]; // skip BOM

    let mut i = 0;
    while i + 1 < data.len() {
        let pair = [data[i], data[i + 1]];
        if ZWC_UTF16BE.contains(&pair) {
            removed += 2;
        } else {
            out.push(data[i]);
            out.push(data[i + 1]);
        }
        i += 2;
    }
    // If there's a trailing lone byte (malformed UTF-16) keep it
    if i < data.len() {
        out.push(data[i]);
    }
    (out, removed)
}

fn strip_zwc_singlebyte(bytes: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(bytes.len());
    let mut removed = 0usize;
    for &b in bytes {
        if b == 0xAD {
            // soft hyphen U+00AD
            removed += 1;
        } else {
            out.push(b);
        }
    }
    (out, removed)
}

/// Apply ZWC stripping to an Object::String in-place, returning bytes removed.
/// If the object is not a string the function is a no-op.
fn sanitize_string_object(obj: &mut Object) -> usize {
    if let Object::String(bytes, _fmt) = obj {
        let (clean, removed) = strip_zwc_bytes(bytes);
        *bytes = clean;
        return removed;
    }
    0
}

// ============================================================
// MediaBox helpers (mirrors extractor.rs)
// ============================================================

fn get_page_media_box(doc: &Document, page_id: ObjectId) -> MediaBox {
    if let Ok(page_dict) = doc.get_dictionary(page_id) {
        if let Some(mb) = parse_media_box_from_dict(doc, page_dict) {
            return mb;
        }
        // Walk up to parent
        if let Ok(parent_ref) = page_dict.get(b"Parent") {
            if let Ok(parent_id) = parent_ref.as_reference() {
                if let Ok(parent_dict) = doc.get_dictionary(parent_id) {
                    if let Some(mb) = parse_media_box_from_dict(doc, parent_dict) {
                        return mb;
                    }
                }
            }
        }
    }
    MediaBox::default()
}

fn parse_media_box_from_dict(doc: &Document, dict: &Dictionary) -> Option<MediaBox> {
    let mb_obj = dict.get(b"MediaBox").ok()?;
    let arr = resolve_array(doc, mb_obj)?;
    if arr.len() < 4 {
        return None;
    }
    Some(MediaBox {
        x: obj_f64(doc, &arr[0]).unwrap_or(0.0),
        y: obj_f64(doc, &arr[1]).unwrap_or(0.0),
        width: obj_f64(doc, &arr[2]).unwrap_or(612.0),
        height: obj_f64(doc, &arr[3]).unwrap_or(792.0),
    })
}

fn resolve_array<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Vec<Object>> {
    match obj {
        Object::Array(arr) => Some(arr),
        Object::Reference(id) => {
            if let Ok(Object::Array(arr)) = doc.get_object(*id) {
                Some(arr)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn obj_f64(doc: &Document, obj: &Object) -> Option<f64> {
    match obj {
        Object::Integer(i) => Some(*i as f64),
        Object::Real(f) => Some(*f as f64),
        Object::Reference(id) => {
            if let Ok(resolved) = doc.get_object(*id) {
                obj_f64(doc, resolved)
            } else {
                None
            }
        }
        _ => None,
    }
}

// ============================================================
// Core per-page content stream filter
// ============================================================

/// Rewrite a single page's content stream, dropping hidden text ops and
/// sanitizing ZWC bytes from visible text ops.
///
/// Returns the rewritten content stream bytes and updates `stats`.
fn clean_page_content(
    content_bytes: &[u8],
    media_box: &MediaBox,
    stats: &mut CleanStats,
) -> Result<Vec<u8>> {
    if content_bytes.is_empty() {
        return Ok(Vec::new());
    }

    let content = match Content::decode(content_bytes) {
        Ok(c) => c,
        Err(e) => {
            log::warn!(
                "Failed to decode content stream: {}. Passing through unchanged.",
                e
            );
            return Ok(content_bytes.to_vec());
        }
    };

    let mut gs = GraphicsState::default();
    let mut gs_stack: Vec<GraphicsState> = Vec::new();
    let mut in_text_block = false;
    let mut in_ocg_block = false;
    let mut ocg_depth: usize = 0;

    let mut out_ops: Vec<Operation> = Vec::with_capacity(content.operations.len());

    for op in content.operations {
        let operator = op.operator.as_str();

        match operator {
            // ---- Graphics state save / restore ----
            "q" => {
                gs_stack.push(gs.clone());
                out_ops.push(op);
            }
            "Q" => {
                if let Some(saved) = gs_stack.pop() {
                    gs = saved;
                }
                out_ops.push(op);
            }

            // ---- Text block begin / end ----
            "BT" => {
                in_text_block = true;
                gs.text_x = 0.0;
                gs.text_y = 0.0;
                gs.line_x = 0.0;
                gs.line_y = 0.0;
                out_ops.push(op);
            }
            "ET" => {
                in_text_block = false;
                out_ops.push(op);
            }

            // ---- Marked content (OCG) ----
            "BDC" => {
                if let Some(Object::Name(tag)) = op.operands.first() {
                    if tag == b"OC" {
                        in_ocg_block = true;
                        ocg_depth += 1;
                        log::debug!("Entered OCG block (depth={})", ocg_depth);
                        // Drop the BDC operator itself — together with everything
                        // inside we suppress the OCG block from the output.
                        // We do NOT emit BDC; we'll also drop EMC below.
                        continue;
                    }
                }
                out_ops.push(op);
            }
            "BMC" => {
                // Simple marked content — pass through unless inside OCG
                if !in_ocg_block {
                    out_ops.push(op);
                }
            }
            "EMC" => {
                if in_ocg_block {
                    ocg_depth = ocg_depth.saturating_sub(1);
                    if ocg_depth == 0 {
                        in_ocg_block = false;
                        log::debug!("Exited OCG block");
                    }
                    // Drop the EMC that closes the OCG block
                    continue;
                }
                out_ops.push(op);
            }

            // ---- Font / size ----
            "Tf" => {
                if op.operands.len() >= 2 {
                    if let Some(size) = op_f64(&op.operands[1]) {
                        gs.font_size = size.abs();
                    }
                }
                out_ops.push(op);
            }

            // ---- Text leading ----
            "TL" => {
                if let Some(leading) = op.operands.first().and_then(op_f64) {
                    gs.text_leading = leading;
                }
                out_ops.push(op);
            }

            // ---- Text position operators ----
            "Td" => {
                if op.operands.len() >= 2 {
                    let tx = op_f64(&op.operands[0]).unwrap_or(0.0);
                    let ty = op_f64(&op.operands[1]).unwrap_or(0.0);
                    gs.line_x += tx;
                    gs.line_y += ty;
                    gs.text_x = gs.line_x;
                    gs.text_y = gs.line_y;
                }
                out_ops.push(op);
            }
            "TD" => {
                if op.operands.len() >= 2 {
                    let tx = op_f64(&op.operands[0]).unwrap_or(0.0);
                    let ty = op_f64(&op.operands[1]).unwrap_or(0.0);
                    gs.line_x += tx;
                    gs.line_y += ty;
                    gs.text_x = gs.line_x;
                    gs.text_y = gs.line_y;
                    gs.text_leading = -ty;
                }
                out_ops.push(op);
            }
            "Tm" => {
                if op.operands.len() >= 6 {
                    gs.text_x = op_f64(&op.operands[4]).unwrap_or(0.0);
                    gs.text_y = op_f64(&op.operands[5]).unwrap_or(0.0);
                    gs.line_x = gs.text_x;
                    gs.line_y = gs.text_y;
                }
                out_ops.push(op);
            }
            "T*" => {
                gs.line_y -= gs.text_leading;
                gs.text_x = gs.line_x;
                gs.text_y = gs.line_y;
                out_ops.push(op);
            }

            // ---- Colour operators ----
            "rg" => {
                if op.operands.len() >= 3 {
                    gs.fill_r = op_f64(&op.operands[0]).unwrap_or(0.0);
                    gs.fill_g = op_f64(&op.operands[1]).unwrap_or(0.0);
                    gs.fill_b = op_f64(&op.operands[2]).unwrap_or(0.0);
                }
                out_ops.push(op);
            }
            "g" => {
                if let Some(gray) = op.operands.first().and_then(op_f64) {
                    gs.fill_r = gray;
                    gs.fill_g = gray;
                    gs.fill_b = gray;
                }
                out_ops.push(op);
            }
            "k" => {
                if op.operands.len() >= 4 {
                    let c = op_f64(&op.operands[0]).unwrap_or(0.0);
                    let m = op_f64(&op.operands[1]).unwrap_or(0.0);
                    let y = op_f64(&op.operands[2]).unwrap_or(0.0);
                    let k = op_f64(&op.operands[3]).unwrap_or(0.0);
                    gs.fill_r = (1.0 - c) * (1.0 - k);
                    gs.fill_g = (1.0 - m) * (1.0 - k);
                    gs.fill_b = (1.0 - y) * (1.0 - k);
                }
                out_ops.push(op);
            }
            // Stroke colour operators (tracked by extractor; pass through)
            "RG" | "G" | "K" => {
                out_ops.push(op);
            }

            // ---- Text showing operators ----
            "Tj" => {
                if !in_text_block {
                    out_ops.push(op);
                    continue;
                }
                if let Some(reason) = check_visibility(&gs, media_box, in_ocg_block) {
                    bump_stats(stats, &reason);
                    log::debug!("Tj: dropping hidden text ({:?})", reason);
                    // Emit nothing — operator is suppressed
                } else if !op.operands.is_empty() {
                    let mut new_op = op;
                    stats.zwc_removed += sanitize_string_object(&mut new_op.operands[0]);
                    out_ops.push(new_op);
                } else {
                    out_ops.push(op);
                }
            }
            "TJ" => {
                if !in_text_block {
                    out_ops.push(op);
                    continue;
                }
                if let Some(reason) = check_visibility(&gs, media_box, in_ocg_block) {
                    bump_stats(stats, &reason);
                    log::debug!("TJ: dropping hidden text ({:?})", reason);
                } else if !op.operands.is_empty() {
                    let mut new_op = op;
                    if let Some(Object::Array(arr)) = new_op.operands.first_mut() {
                        for item in arr.iter_mut() {
                            stats.zwc_removed += sanitize_string_object(item);
                        }
                    }
                    out_ops.push(new_op);
                } else {
                    out_ops.push(op);
                }
            }
            "'" => {
                // Move to next line (like T*) then show text
                gs.line_y -= gs.text_leading;
                gs.text_x = gs.line_x;
                gs.text_y = gs.line_y;

                if !in_text_block {
                    out_ops.push(op);
                    continue;
                }
                if let Some(reason) = check_visibility(&gs, media_box, in_ocg_block) {
                    bump_stats(stats, &reason);
                    log::debug!("': dropping hidden text ({:?})", reason);
                } else if !op.operands.is_empty() {
                    let mut new_op = op;
                    stats.zwc_removed += sanitize_string_object(&mut new_op.operands[0]);
                    out_ops.push(new_op);
                } else {
                    out_ops.push(op);
                }
            }
            "\"" => {
                // Set word/char spacing, move to next line, show text
                gs.line_y -= gs.text_leading;
                gs.text_x = gs.line_x;
                gs.text_y = gs.line_y;

                if !in_text_block {
                    out_ops.push(op);
                    continue;
                }
                // operands: aw ac string
                if let Some(reason) = check_visibility(&gs, media_box, in_ocg_block) {
                    bump_stats(stats, &reason);
                    log::debug!("\": dropping hidden text ({:?})", reason);
                } else if op.operands.len() >= 3 {
                    let mut new_op = op;
                    stats.zwc_removed += sanitize_string_object(&mut new_op.operands[2]);
                    out_ops.push(new_op);
                } else {
                    out_ops.push(op);
                }
            }

            // Everything else (graphics, images, paths, …) passes through
            _ => {
                out_ops.push(op);
            }
        }
    }

    let out_content = Content {
        operations: out_ops,
    };
    out_content
        .encode()
        .map_err(|e| PdfsaniError::PdfParseError(format!("Failed to encode content stream: {}", e)))
}

// ============================================================
// Public entry point
// ============================================================

/// Clean content streams of all pages in a PDF document.
///
/// This operates at the content-stream operator level:
/// - Hidden text operators are dropped entirely.
/// - Visible text operators have their string payloads sanitized to remove
///   zero-width characters.
/// - Non-text operators (graphics, images, paths) are passed through unchanged.
///
/// Structure-level cleaning (metadata, forms, annotations, OCG objects) should
/// be applied first via `sanitize_pdf_structure()`.
///
/// # Arguments
/// * `pdf_data` - Raw PDF bytes (structure-sanitized is preferred but not required)
///
/// # Returns
/// * Cleaned PDF bytes and statistics
pub fn clean_content_streams(pdf_data: &[u8]) -> Result<(Vec<u8>, CleanStats)> {
    log::info!("Starting content-stream cleaning from bytes...");

    let mut doc = Document::load_mem(pdf_data).map_err(|e| {
        PdfsaniError::PdfParseError(format!("Failed to load PDF for content cleaning: {}", e))
    })?;

    let stats = clean_content_streams_doc(&mut doc)?;
    let out_bytes = save_doc(&mut doc)?;
    Ok((out_bytes, stats))
}

/// Clean content streams of an already-loaded PDF Document in-place.
/// Returns cleaning statistics. Does NOT serialize the document —
/// the caller is responsible for saving when done.
pub fn clean_content_streams_doc(doc: &mut Document) -> Result<CleanStats> {
    log::info!("Starting content-stream cleaning...");

    let pages = doc.get_pages();
    let mut stats = CleanStats {
        total_pages: pages.len(),
        ..Default::default()
    };

    log::info!("Content-stream cleaning: {} pages", pages.len());

    // Sort pages by page number so we process them in order
    let mut sorted_pages: Vec<(u32, ObjectId)> = pages.into_iter().collect();
    sorted_pages.sort_by_key(|(num, _)| *num);

    for (page_num, page_id) in &sorted_pages {
        log::debug!("Cleaning page {}", page_num);

        let media_box = get_page_media_box(doc, *page_id);

        // Retrieve the raw content bytes for the page
        let content_bytes = match doc.get_page_content(*page_id) {
            Ok(bytes) => bytes,
            Err(e) => {
                log::warn!(
                    "Failed to get content for page {}: {}. Skipping.",
                    page_num,
                    e
                );
                continue;
            }
        };

        let cleaned_bytes = clean_page_content(&content_bytes, &media_box, &mut stats)?;

        // Replace the page's content stream in the document
        replace_page_content(doc, *page_id, cleaned_bytes)?;
    }

    log::info!(
        "Content-stream cleaning complete: white={}, micro={}, offpage={}, ocg={}, zwc_bytes={}",
        stats.white_text_filtered,
        stats.micro_text_filtered,
        stats.offpage_text_filtered,
        stats.ocg_text_filtered,
        stats.zwc_removed,
    );

    Ok(stats)
}

/// Replace a page's content stream(s) with new bytes.
///
/// A page's /Contents may be:
///  - A direct reference to a single stream object
///  - An array of stream references (concatenated content streams)
///
/// In both cases we replace with a single fresh stream.
fn replace_page_content(doc: &mut Document, page_id: ObjectId, new_bytes: Vec<u8>) -> Result<()> {
    // Build a new uncompressed stream with the cleaned bytes
    let new_stream = Stream::new(lopdf::dictionary! {}, new_bytes);
    let new_stream_id = doc.add_object(new_stream);

    // Point the page's /Contents to the new stream
    if let Ok(page_dict) = doc.get_dictionary_mut(page_id) {
        page_dict.set(b"Contents", Object::Reference(new_stream_id));
    }

    Ok(())
}

/// Serialize the document back to bytes
fn save_doc(doc: &mut Document) -> Result<Vec<u8>> {
    // Prune unreferenced objects and renumber for a clean output
    let pruned = doc.prune_objects();
    if !pruned.is_empty() {
        log::debug!(
            "Pruned {} unused objects after content cleaning",
            pruned.len()
        );
    }
    doc.renumber_objects();

    let mut buf = Vec::new();
    doc.save_to(&mut buf)
        .map_err(|e| PdfsaniError::PdfParseError(format!("Failed to save cleaned PDF: {}", e)))?;

    log::info!("Saved cleaned PDF ({} bytes)", buf.len());
    Ok(buf)
}

// ============================================================
// Tests
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::content::{Content, Operation};
    use lopdf::{dictionary, Stream};

    // ------------------------------------------------------------------
    // Helper: build a minimal single-page PDF from a list of operations
    // ------------------------------------------------------------------

    fn make_pdf(ops: Vec<Operation>) -> Vec<u8> {
        make_pdf_with_box(ops, vec![0.into(), 0.into(), 612.into(), 792.into()])
    }

    fn make_pdf_with_box(ops: Vec<Operation>, media_box: Vec<Object>) -> Vec<u8> {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();

        let font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });

        let resources_id = doc.add_object(dictionary! {
            "Font" => dictionary! {
                "F1" => font_id,
            },
        });

        let content = Content { operations: ops };
        let content_id = doc.add_object(Stream::new(dictionary! {}, content.encode().unwrap()));

        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Contents" => content_id,
            "Resources" => resources_id,
            "MediaBox" => media_box,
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

    /// Extract all text from a PDF after cleaning (for assertion helpers)
    fn extract_after_clean(pdf: &[u8]) -> String {
        use crate::extractor::extract_text;
        // We feed the cleaned PDF directly to the extractor.
        // Note: the cleaned PDF has already had hidden ops removed, so the
        // extractor should see only visible text.
        let (text, _) = extract_text(pdf).unwrap_or_default();
        text
    }

    // ------------------------------------------------------------------
    // Test: empty content stream
    // ------------------------------------------------------------------
    #[test]
    fn test_empty_content_stream() {
        let pdf = make_pdf(vec![]);
        let (cleaned_pdf, stats) = clean_content_streams(&pdf).unwrap();
        assert!(!cleaned_pdf.is_empty(), "Cleaned PDF should not be empty");
        assert_eq!(stats.white_text_filtered, 0);
        assert_eq!(stats.micro_text_filtered, 0);
        assert!(
            Document::load_mem(&cleaned_pdf).is_ok(),
            "Must be valid PDF"
        );
    }

    // ------------------------------------------------------------------
    // Test: white text is removed, visible text survives
    // ------------------------------------------------------------------
    #[test]
    fn test_white_text_removal() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            // White fill — hidden text
            Operation::new(
                "rg",
                vec![Object::Real(1.0), Object::Real(1.0), Object::Real(1.0)],
            ),
            Operation::new("Tj", vec![Object::string_literal("HIDDEN WHITE TEXT")]),
            // Reset to black — visible text
            Operation::new(
                "rg",
                vec![Object::Real(0.0), Object::Real(0.0), Object::Real(0.0)],
            ),
            Operation::new("Tj", vec![Object::string_literal("Visible text")]),
            Operation::new("ET", vec![]),
        ];

        let pdf = make_pdf(ops);
        let (cleaned_pdf, stats) = clean_content_streams(&pdf).unwrap();
        assert_eq!(
            stats.white_text_filtered, 1,
            "One white-text op should be filtered"
        );
        assert!(Document::load_mem(&cleaned_pdf).is_ok());

        let text = extract_after_clean(&cleaned_pdf);
        assert!(
            !text.contains("HIDDEN WHITE TEXT"),
            "White text must be absent; got: {:?}",
            text
        );
        assert!(
            text.contains("Visible text"),
            "Visible text must survive; got: {:?}",
            text
        );
    }

    // ------------------------------------------------------------------
    // Test: micro font text is removed
    // ------------------------------------------------------------------
    #[test]
    fn test_micro_font_removal() {
        let ops = vec![
            Operation::new("BT", vec![]),
            // Micro font (1pt) — hidden
            Operation::new("Tf", vec!["F1".into(), Object::Real(1.0)]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            Operation::new("Tj", vec![Object::string_literal("MICRO HIDDEN")]),
            // Normal font — visible
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Tj", vec![Object::string_literal("Normal visible")]),
            Operation::new("ET", vec![]),
        ];

        let pdf = make_pdf(ops);
        let (cleaned_pdf, stats) = clean_content_streams(&pdf).unwrap();
        assert_eq!(stats.micro_text_filtered, 1);
        assert!(Document::load_mem(&cleaned_pdf).is_ok());

        let text = extract_after_clean(&cleaned_pdf);
        assert!(!text.contains("MICRO HIDDEN"), "Micro text must be gone");
        assert!(text.contains("Normal visible"), "Normal text must survive");
    }

    // ------------------------------------------------------------------
    // Test: off-page text is removed
    // ------------------------------------------------------------------
    #[test]
    fn test_offpage_text_removal() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            // Far off-page (negative x)
            Operation::new("Td", vec![Object::Integer(-5000), Object::Integer(700)]),
            Operation::new("Tj", vec![Object::string_literal("OFF PAGE")]),
            // Back on page
            Operation::new("ET", vec![]),
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            Operation::new("Tj", vec![Object::string_literal("On page")]),
            Operation::new("ET", vec![]),
        ];

        let pdf = make_pdf(ops);
        let (cleaned_pdf, stats) = clean_content_streams(&pdf).unwrap();
        assert_eq!(stats.offpage_text_filtered, 1);
        assert!(Document::load_mem(&cleaned_pdf).is_ok());

        let text = extract_after_clean(&cleaned_pdf);
        assert!(!text.contains("OFF PAGE"), "Off-page text must be gone");
        assert!(text.contains("On page"), "On-page text must survive");
    }

    // ------------------------------------------------------------------
    // Test: OCG block text is removed
    // ------------------------------------------------------------------
    #[test]
    fn test_ocg_text_removal() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            // Enter OCG block
            Operation::new(
                "BDC",
                vec![
                    Object::Name(b"OC".to_vec()),
                    Object::Name(b"Layer1".to_vec()),
                ],
            ),
            Operation::new("Tj", vec![Object::string_literal("OCG HIDDEN TEXT")]),
            Operation::new("EMC", vec![]),
            // Visible text outside OCG
            Operation::new("Tj", vec![Object::string_literal("Visible after OCG")]),
            Operation::new("ET", vec![]),
        ];

        let pdf = make_pdf(ops);
        let (cleaned_pdf, stats) = clean_content_streams(&pdf).unwrap();
        assert_eq!(stats.ocg_text_filtered, 1);
        assert!(Document::load_mem(&cleaned_pdf).is_ok());

        let text = extract_after_clean(&cleaned_pdf);
        assert!(
            !text.contains("OCG HIDDEN TEXT"),
            "OCG text must be gone; got: {:?}",
            text
        );
        assert!(
            text.contains("Visible after OCG"),
            "Text after OCG block must survive; got: {:?}",
            text
        );
    }

    // ------------------------------------------------------------------
    // Test: ZWC bytes are stripped from visible text strings
    // ------------------------------------------------------------------
    #[test]
    fn test_zwc_stripped_from_visible_text() {
        // Inject a soft-hyphen (0xAD) byte into a string
        let mut payload = b"Hel".to_vec();
        payload.push(0xAD); // soft hyphen
        payload.extend_from_slice(b"lo");

        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            Operation::new(
                "Tj",
                vec![Object::String(payload, lopdf::StringFormat::Literal)],
            ),
            Operation::new("ET", vec![]),
        ];

        let pdf = make_pdf(ops);
        let (cleaned_pdf, stats) = clean_content_streams(&pdf).unwrap();
        assert_eq!(stats.zwc_removed, 1, "One ZWC byte should be stripped");
        assert!(Document::load_mem(&cleaned_pdf).is_ok());
    }

    // ------------------------------------------------------------------
    // Test: UTF-16BE ZWC bytes are stripped
    // ------------------------------------------------------------------
    #[test]
    fn test_zwc_utf16be_stripped() {
        // UTF-16BE: BOM + "Hi" + U+200B (ZWC) + "!"
        // BOM=FEFF, H=0048, i=0069, ZWC=200B, !=0021
        let payload: Vec<u8> = vec![
            0xFE, 0xFF, // BOM
            0x00, 0x48, // H
            0x00, 0x69, // i
            0x20, 0x0B, // U+200B zero-width space
            0x00, 0x21, // !
        ];

        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            Operation::new(
                "Tj",
                vec![Object::String(payload, lopdf::StringFormat::Literal)],
            ),
            Operation::new("ET", vec![]),
        ];

        let pdf = make_pdf(ops);
        let (cleaned_pdf, stats) = clean_content_streams(&pdf).unwrap();
        // 2 bytes for U+200B removed
        assert_eq!(stats.zwc_removed, 2, "Two ZWC bytes should be stripped");
        assert!(Document::load_mem(&cleaned_pdf).is_ok());
    }

    // ------------------------------------------------------------------
    // Test: mixed visible + hidden (several techniques)
    // ------------------------------------------------------------------
    #[test]
    fn test_mixed_visible_and_hidden() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            // Visible
            Operation::new("Tj", vec![Object::string_literal("Hello")]),
            // White hidden
            Operation::new(
                "rg",
                vec![Object::Real(1.0), Object::Real(1.0), Object::Real(1.0)],
            ),
            Operation::new("Tj", vec![Object::string_literal("SECRET1")]),
            // Reset
            Operation::new(
                "rg",
                vec![Object::Real(0.0), Object::Real(0.0), Object::Real(0.0)],
            ),
            // Micro hidden
            Operation::new("Tf", vec!["F1".into(), Object::Real(0.5)]),
            Operation::new("Tj", vec![Object::string_literal("SECRET2")]),
            // Normal font again — visible
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Tj", vec![Object::string_literal("World")]),
            Operation::new("ET", vec![]),
        ];

        let pdf = make_pdf(ops);
        let (cleaned_pdf, stats) = clean_content_streams(&pdf).unwrap();
        assert_eq!(stats.white_text_filtered, 1);
        assert_eq!(stats.micro_text_filtered, 1);
        assert!(Document::load_mem(&cleaned_pdf).is_ok());

        let text = extract_after_clean(&cleaned_pdf);
        assert!(!text.contains("SECRET1"), "WHITE text must be gone");
        assert!(!text.contains("SECRET2"), "MICRO text must be gone");
        assert!(text.contains("Hello"), "Visible 'Hello' must survive");
        assert!(text.contains("World"), "Visible 'World' must survive");
    }

    // ------------------------------------------------------------------
    // Test: graphics state save/restore with colour change
    // ------------------------------------------------------------------
    #[test]
    fn test_graphics_state_save_restore() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            // Save state
            Operation::new("q", vec![]),
            // White inside saved state
            Operation::new(
                "rg",
                vec![Object::Real(1.0), Object::Real(1.0), Object::Real(1.0)],
            ),
            Operation::new("Tj", vec![Object::string_literal("HIDDEN")]),
            // Restore state — back to black
            Operation::new("Q", vec![]),
            Operation::new("Tj", vec![Object::string_literal("Visible after restore")]),
            Operation::new("ET", vec![]),
        ];

        let pdf = make_pdf(ops);
        let (cleaned_pdf, stats) = clean_content_streams(&pdf).unwrap();
        assert_eq!(stats.white_text_filtered, 1);
        assert!(Document::load_mem(&cleaned_pdf).is_ok());

        let text = extract_after_clean(&cleaned_pdf);
        assert!(!text.contains("HIDDEN"), "Hidden text must be gone");
        assert!(
            text.contains("Visible after restore"),
            "Text after Q must survive"
        );
    }

    // ------------------------------------------------------------------
    // Test: valid PDF is produced even for a complex stream
    // ------------------------------------------------------------------
    #[test]
    fn test_output_is_valid_pdf() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            Operation::new("Tj", vec![Object::string_literal("Test content")]),
            Operation::new("ET", vec![]),
        ];

        let pdf = make_pdf(ops);
        let (cleaned_pdf, _stats) = clean_content_streams(&pdf).unwrap();
        assert!(
            Document::load_mem(&cleaned_pdf).is_ok(),
            "Output must be a valid PDF"
        );
    }

    // ------------------------------------------------------------------
    // Test: strip_zwc_bytes unit tests
    // ------------------------------------------------------------------
    #[test]
    fn test_strip_zwc_singlebyte_no_zwc() {
        let bytes = b"Hello World".to_vec();
        let (out, removed) = strip_zwc_bytes(&bytes);
        assert_eq!(out, bytes);
        assert_eq!(removed, 0);
    }

    #[test]
    fn test_strip_zwc_singlebyte_with_soft_hyphen() {
        let bytes = vec![b'H', b'e', 0xAD, b'l', b'l', b'o'];
        let (out, removed) = strip_zwc_bytes(&bytes);
        assert_eq!(out, b"Hello");
        assert_eq!(removed, 1);
    }

    #[test]
    fn test_strip_zwc_utf16be_bom_preserved() {
        // BOM only, no ZWC
        let bytes = vec![0xFE, 0xFF, 0x00, 0x41]; // BOM + 'A'
        let (out, removed) = strip_zwc_bytes(&bytes);
        assert_eq!(out, vec![0xFE, 0xFF, 0x00, 0x41]);
        assert_eq!(removed, 0);
    }

    #[test]
    fn test_strip_zwc_utf16be_removes_zwsp() {
        // BOM + U+200B + 'A'
        let bytes = vec![0xFE, 0xFF, 0x20, 0x0B, 0x00, 0x41];
        let (out, removed) = strip_zwc_bytes(&bytes);
        assert_eq!(out, vec![0xFE, 0xFF, 0x00, 0x41]);
        assert_eq!(removed, 2);
    }

    // ------------------------------------------------------------------
    // Test: TJ array with hidden text
    // ------------------------------------------------------------------
    #[test]
    fn test_tj_array_hidden_filtered() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            // White hidden TJ array
            Operation::new(
                "rg",
                vec![Object::Real(1.0), Object::Real(1.0), Object::Real(1.0)],
            ),
            Operation::new(
                "TJ",
                vec![Object::Array(vec![
                    Object::string_literal("SEC"),
                    Object::Integer(-10),
                    Object::string_literal("RET"),
                ])],
            ),
            Operation::new(
                "rg",
                vec![Object::Real(0.0), Object::Real(0.0), Object::Real(0.0)],
            ),
            Operation::new(
                "TJ",
                vec![Object::Array(vec![
                    Object::string_literal("Visi"),
                    Object::Integer(-10),
                    Object::string_literal("ble"),
                ])],
            ),
            Operation::new("ET", vec![]),
        ];

        let pdf = make_pdf(ops);
        let (cleaned_pdf, stats) = clean_content_streams(&pdf).unwrap();
        assert_eq!(
            stats.white_text_filtered, 1,
            "TJ hidden op should be counted"
        );
        assert!(Document::load_mem(&cleaned_pdf).is_ok());

        let text = extract_after_clean(&cleaned_pdf);
        assert!(!text.contains("SECRET"), "Hidden TJ text must be gone");
        assert!(text.contains("Visible"), "Visible TJ text must survive");
    }
}
