//! Text extraction from PDF content streams with hidden text filtering
//!
//! This module extracts visible text from PDF files while filtering out
//! hidden text attack vectors:
//! - White/near-white text (RGB > 0.90)
//! - Micro font text (< 3pt)
//! - Off-page text (outside MediaBox)
//! - Hidden OCG layer text

use crate::error::{PdfsaniError, Result};
use lopdf::content::Content;
use lopdf::{Document, Object, ObjectId};
use std::collections::HashMap;

/// Text extraction statistics
#[derive(Debug, Default, Clone)]
pub struct ExtractStats {
    /// Total number of pages processed
    pub total_pages: usize,
    /// Number of white text instances filtered
    pub white_text_filtered: usize,
    /// Number of micro font text instances filtered
    pub micro_text_filtered: usize,
    /// Number of off-page text instances filtered
    pub offpage_text_filtered: usize,
    /// Number of hidden OCG layer text instances filtered
    pub ocg_text_filtered: usize,
}

/// Graphics state for tracking color, font size, and position
#[derive(Debug, Clone)]
struct GraphicsState {
    /// Current fill color RGB (defaults to black)
    fill_r: f64,
    fill_g: f64,
    fill_b: f64,
    /// Current stroke color RGB (defaults to black)
    stroke_r: f64,
    stroke_g: f64,
    stroke_b: f64,
    /// Current font size in points
    font_size: f64,
    /// Current text position X
    text_x: f64,
    /// Current text position Y
    text_y: f64,
    /// Text line matrix X offset (from Td/TD)
    line_x: f64,
    /// Text line matrix Y offset (from Td/TD)
    line_y: f64,
    /// Text leading (for T*)
    text_leading: f64,
    /// Current font name (set by Tf)
    current_font: Option<String>,
}

impl Default for GraphicsState {
    fn default() -> Self {
        Self {
            fill_r: 0.0,
            fill_g: 0.0,
            fill_b: 0.0,
            stroke_r: 0.0,
            stroke_g: 0.0,
            stroke_b: 0.0,
            font_size: 12.0,
            text_x: 0.0,
            text_y: 0.0,
            line_x: 0.0,
            line_y: 0.0,
            text_leading: 0.0,
            current_font: None,
        }
    }
}

/// Page bounding box
#[derive(Debug, Clone)]
struct MediaBox {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

impl Default for MediaBox {
    fn default() -> Self {
        // Default US Letter size
        Self {
            x: 0.0,
            y: 0.0,
            width: 612.0,
            height: 792.0,
        }
    }
}

/// Extract visible text from PDF content
///
/// Loads the PDF, iterates over all pages, parses content streams,
/// and extracts text while filtering hidden text attacks.
///
/// # Arguments
/// * `pdf_data` - Raw PDF file bytes (should already be structure-sanitized)
///
/// # Returns
/// * Extracted text and extraction statistics
pub fn extract_text(pdf_data: &[u8]) -> Result<(String, ExtractStats)> {
    log::info!("Starting text extraction...");

    let doc = Document::load_mem(pdf_data).map_err(|e| {
        PdfsaniError::PdfParseError(format!("Failed to load PDF for text extraction: {}", e))
    })?;

    extract_text_from_doc(&doc)
}

/// Extract visible text from an already-loaded PDF Document.
/// This avoids re-parsing bytes when the Document is already in memory.
pub fn extract_text_from_doc(doc: &Document) -> Result<(String, ExtractStats)> {
    log::info!("Starting text extraction from Document...");

    let pages = doc.get_pages();
    let mut stats = ExtractStats {
        total_pages: pages.len(),
        ..Default::default()
    };

    log::info!("Extracting text from {} pages", pages.len());

    let mut full_text = String::new();

    // Sort pages by page number
    let mut sorted_pages: Vec<(u32, ObjectId)> = pages.into_iter().collect();
    sorted_pages.sort_by_key(|(num, _)| *num);

    for (page_num, page_id) in &sorted_pages {
        log::debug!("Processing page {}", page_num);

        let media_box = get_page_media_box(doc, *page_id);
        log::debug!(
            "Page {} MediaBox: x={}, y={}, w={}, h={}",
            page_num,
            media_box.x,
            media_box.y,
            media_box.width,
            media_box.height
        );

        let page_text = extract_page_text(doc, *page_id, &media_box, &mut stats)?;

        if !page_text.is_empty() {
            if !full_text.is_empty() {
                full_text.push('\n');
            }
            full_text.push_str(&page_text);
        }
    }

    log::info!(
        "Text extraction complete: pages={}, white_filtered={}, micro_filtered={}, offpage_filtered={}, ocg_filtered={}",
        stats.total_pages,
        stats.white_text_filtered,
        stats.micro_text_filtered,
        stats.offpage_text_filtered,
        stats.ocg_text_filtered
    );

    Ok((full_text, stats))
}

/// Get the MediaBox for a page, walking up the page tree if needed
fn get_page_media_box(doc: &Document, page_id: ObjectId) -> MediaBox {
    // Try to get MediaBox from the page dictionary
    if let Ok(page_dict) = doc.get_dictionary(page_id) {
        if let Some(mb) = parse_media_box_from_dict(doc, page_dict) {
            return mb;
        }

        // Walk up to parent Pages node
        if let Ok(parent_obj) = page_dict.get(b"Parent") {
            if let Ok(parent_id) = parent_obj.as_reference() {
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

/// Parse MediaBox array from a dictionary
fn parse_media_box_from_dict(doc: &Document, dict: &lopdf::Dictionary) -> Option<MediaBox> {
    let mb_obj = dict.get(b"MediaBox").ok()?;
    let mb_array = resolve_array(doc, mb_obj)?;

    if mb_array.len() >= 4 {
        let x = object_to_f64(doc, &mb_array[0]).unwrap_or(0.0);
        let y = object_to_f64(doc, &mb_array[1]).unwrap_or(0.0);
        let w = object_to_f64(doc, &mb_array[2]).unwrap_or(612.0);
        let h = object_to_f64(doc, &mb_array[3]).unwrap_or(792.0);
        Some(MediaBox {
            x,
            y,
            width: w,
            height: h,
        })
    } else {
        None
    }
}

/// Resolve an object that may be a reference to an array
fn resolve_array<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Vec<Object>> {
    match obj {
        Object::Array(arr) => Some(arr),
        Object::Reference(id) => {
            if let Ok(Object::Array(arr)) = doc.get_object(*id) {
                return Some(arr);
            }
            None
        }
        _ => None,
    }
}

/// Convert a PDF object to f64, handling Integer and Real types, plus references
fn object_to_f64(doc: &Document, obj: &Object) -> Option<f64> {
    match obj {
        Object::Integer(i) => Some(*i as f64),
        Object::Real(f) => Some(*f as f64),
        Object::Reference(id) => {
            if let Ok(resolved) = doc.get_object(*id) {
                object_to_f64(doc, resolved)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Extract a float operand from a PDF operation's operands
fn operand_to_f64(operand: &Object) -> Option<f64> {
    match operand {
        Object::Integer(i) => Some(*i as f64),
        Object::Real(f) => Some(*f as f64),
        _ => None,
    }
}

/// Extract text from a single page's content stream
fn extract_page_text(
    doc: &Document,
    page_id: ObjectId,
    media_box: &MediaBox,
    stats: &mut ExtractStats,
) -> Result<String> {
    let content_bytes = match doc.get_page_content(page_id) {
        Ok(bytes) => bytes,
        Err(e) => {
            log::warn!("Failed to get content stream for page {:?}: {}", page_id, e);
            return Ok(String::new());
        }
    };

    if content_bytes.is_empty() {
        return Ok(String::new());
    }

    let content = match Content::decode(&content_bytes) {
        Ok(c) => c,
        Err(e) => {
            log::warn!(
                "Failed to decode content stream for page {:?}: {}",
                page_id,
                e
            );
            return Ok(String::new());
        }
    };

    // Build font CMap decode tables for this page
    let font_maps = build_page_font_maps(doc, page_id);
    log::debug!(
        "Built font maps for page {:?}: {} fonts",
        page_id,
        font_maps.len()
    );

    let mut page_text = String::new();
    let mut gs = GraphicsState::default();
    let mut gs_stack: Vec<GraphicsState> = Vec::new();
    let mut in_text_block = false;
    let mut in_ocg_block = false;
    let mut ocg_depth: usize = 0;

    for op in &content.operations {
        let operator = op.operator.as_str();

        match operator {
            // Graphics state save/restore
            "q" => {
                gs_stack.push(gs.clone());
            }
            "Q" => {
                if let Some(saved) = gs_stack.pop() {
                    gs = saved;
                }
            }

            // Text block begin/end
            "BT" => {
                in_text_block = true;
                // Reset text matrix at BT
                gs.text_x = 0.0;
                gs.text_y = 0.0;
                gs.line_x = 0.0;
                gs.line_y = 0.0;
            }
            "ET" => {
                in_text_block = false;
            }

            // Marked content (OCG detection)
            "BDC" => {
                // BDC takes a tag name and properties
                // If tag is /OC, this is an optional content group
                if !op.operands.is_empty() {
                    if let Object::Name(tag) = &op.operands[0] {
                        if tag == b"OC" {
                            in_ocg_block = true;
                            ocg_depth += 1;
                            log::debug!("Entered OCG block (depth={})", ocg_depth);
                        }
                    }
                }
            }
            "BMC" => {
                // BMC is simpler marked content, usually not OCG but track depth
            }
            "EMC" => {
                if in_ocg_block {
                    ocg_depth = ocg_depth.saturating_sub(1);
                    if ocg_depth == 0 {
                        in_ocg_block = false;
                        log::debug!("Exited OCG block");
                    }
                }
            }

            // Font setting: /FontName size Tf
            "Tf" => {
                if op.operands.len() >= 2 {
                    // Track current font name
                    if let Ok(name) = op.operands[0].as_name() {
                        gs.current_font = Some(String::from_utf8_lossy(name).to_string());
                    }
                    if let Some(size) = operand_to_f64(&op.operands[1]) {
                        gs.font_size = size.abs();
                        log::debug!("Font set to {:?} size={}", gs.current_font, gs.font_size);
                    }
                }
            }

            // Text leading
            "TL" => {
                if !op.operands.is_empty() {
                    if let Some(leading) = operand_to_f64(&op.operands[0]) {
                        gs.text_leading = leading;
                    }
                }
            }

            // Text position operators
            "Td" => {
                if op.operands.len() >= 2 {
                    let tx = operand_to_f64(&op.operands[0]).unwrap_or(0.0);
                    let ty = operand_to_f64(&op.operands[1]).unwrap_or(0.0);
                    gs.line_x += tx;
                    gs.line_y += ty;
                    gs.text_x = gs.line_x;
                    gs.text_y = gs.line_y;
                }
            }
            "TD" => {
                // TD is like Td but also sets leading to -ty
                if op.operands.len() >= 2 {
                    let tx = operand_to_f64(&op.operands[0]).unwrap_or(0.0);
                    let ty = operand_to_f64(&op.operands[1]).unwrap_or(0.0);
                    gs.line_x += tx;
                    gs.line_y += ty;
                    gs.text_x = gs.line_x;
                    gs.text_y = gs.line_y;
                    gs.text_leading = -ty;
                }
            }
            "Tm" => {
                // Text matrix: a b c d e f Tm
                // Position is (e, f)
                if op.operands.len() >= 6 {
                    let e = operand_to_f64(&op.operands[4]).unwrap_or(0.0);
                    let f = operand_to_f64(&op.operands[5]).unwrap_or(0.0);
                    gs.text_x = e;
                    gs.text_y = f;
                    gs.line_x = e;
                    gs.line_y = f;

                    // The font size can also be affected by the text matrix scale
                    // a=scale_x, d=scale_y; we use scale_y for effective font size
                    // but only if Tf hasn't set it explicitly after Tm
                }
            }
            "T*" => {
                // Move to start of next line (uses text leading)
                // x stays at current line_x; only y changes
                gs.line_y -= gs.text_leading;
                gs.text_x = gs.line_x;
                gs.text_y = gs.line_y;
            }

            // Color operators - RGB fill
            "rg" => {
                if op.operands.len() >= 3 {
                    gs.fill_r = operand_to_f64(&op.operands[0]).unwrap_or(0.0);
                    gs.fill_g = operand_to_f64(&op.operands[1]).unwrap_or(0.0);
                    gs.fill_b = operand_to_f64(&op.operands[2]).unwrap_or(0.0);
                }
            }
            // Color operators - RGB stroke
            "RG" => {
                if op.operands.len() >= 3 {
                    gs.stroke_r = operand_to_f64(&op.operands[0]).unwrap_or(0.0);
                    gs.stroke_g = operand_to_f64(&op.operands[1]).unwrap_or(0.0);
                    gs.stroke_b = operand_to_f64(&op.operands[2]).unwrap_or(0.0);
                }
            }
            // Color operators - Grayscale fill
            "g" => {
                if !op.operands.is_empty() {
                    let gray = operand_to_f64(&op.operands[0]).unwrap_or(0.0);
                    gs.fill_r = gray;
                    gs.fill_g = gray;
                    gs.fill_b = gray;
                }
            }
            // Color operators - Grayscale stroke
            "G" => {
                if !op.operands.is_empty() {
                    let gray = operand_to_f64(&op.operands[0]).unwrap_or(0.0);
                    gs.stroke_r = gray;
                    gs.stroke_g = gray;
                    gs.stroke_b = gray;
                }
            }
            // Color operators - CMYK fill
            "k" => {
                if op.operands.len() >= 4 {
                    let c = operand_to_f64(&op.operands[0]).unwrap_or(0.0);
                    let m = operand_to_f64(&op.operands[1]).unwrap_or(0.0);
                    let y = operand_to_f64(&op.operands[2]).unwrap_or(0.0);
                    let k = operand_to_f64(&op.operands[3]).unwrap_or(0.0);
                    // Convert CMYK to RGB
                    gs.fill_r = (1.0 - c) * (1.0 - k);
                    gs.fill_g = (1.0 - m) * (1.0 - k);
                    gs.fill_b = (1.0 - y) * (1.0 - k);
                }
            }
            // Color operators - CMYK stroke
            "K" => {
                if op.operands.len() >= 4 {
                    let c = operand_to_f64(&op.operands[0]).unwrap_or(0.0);
                    let m = operand_to_f64(&op.operands[1]).unwrap_or(0.0);
                    let y = operand_to_f64(&op.operands[2]).unwrap_or(0.0);
                    let k = operand_to_f64(&op.operands[3]).unwrap_or(0.0);
                    gs.stroke_r = (1.0 - c) * (1.0 - k);
                    gs.stroke_g = (1.0 - m) * (1.0 - k);
                    gs.stroke_b = (1.0 - y) * (1.0 - k);
                }
            }

            // Text showing operators
            "Tj" => {
                if !in_text_block {
                    continue;
                }
                if !op.operands.is_empty() {
                    if let Some(text) =
                        decode_text_operand(&op.operands[0], gs.current_font.as_deref(), &font_maps)
                    {
                        if let Some(reason) = check_text_visibility(&gs, media_box, in_ocg_block) {
                            update_filter_stats(stats, &reason);
                            log::debug!("Filtered text ({}): {:?}", reason, text);
                        } else {
                            page_text.push_str(&text);
                        }
                    }
                }
            }
            "TJ" => {
                if !in_text_block {
                    continue;
                }
                // TJ takes an array of strings and numbers
                if !op.operands.is_empty() {
                    if let Object::Array(arr) = &op.operands[0] {
                        if let Some(reason) = check_text_visibility(&gs, media_box, in_ocg_block) {
                            // Count each string segment as one filter hit
                            let string_count = arr
                                .iter()
                                .filter(|item| matches!(item, Object::String(_, _)))
                                .count();
                            if string_count > 0 {
                                update_filter_stats(stats, &reason);
                                log::debug!(
                                    "Filtered TJ array ({}, {} segments)",
                                    reason,
                                    string_count
                                );
                            }
                        } else {
                            for item in arr {
                                if let Some(text) = decode_text_operand(
                                    item,
                                    gs.current_font.as_deref(),
                                    &font_maps,
                                ) {
                                    page_text.push_str(&text);
                                }
                                // Numbers in TJ array are spacing adjustments, skip them
                            }
                        }
                    }
                }
            }
            // ' operator: move to next line and show text
            "'" => {
                // T* then Tj
                gs.line_y -= gs.text_leading;
                gs.text_x = gs.line_x;
                gs.text_y = gs.line_y;

                if !in_text_block {
                    continue;
                }
                if !op.operands.is_empty() {
                    if let Some(text) =
                        decode_text_operand(&op.operands[0], gs.current_font.as_deref(), &font_maps)
                    {
                        if let Some(reason) = check_text_visibility(&gs, media_box, in_ocg_block) {
                            update_filter_stats(stats, &reason);
                        } else {
                            page_text.push_str(&text);
                        }
                    }
                }
            }
            // " operator: set word/char spacing, move to next line, show text
            "\"" => {
                gs.line_y -= gs.text_leading;
                gs.text_x = gs.line_x;
                gs.text_y = gs.line_y;

                if !in_text_block {
                    continue;
                }
                // operands: aw ac string
                if op.operands.len() >= 3 {
                    if let Some(text) =
                        decode_text_operand(&op.operands[2], gs.current_font.as_deref(), &font_maps)
                    {
                        if let Some(reason) = check_text_visibility(&gs, media_box, in_ocg_block) {
                            update_filter_stats(stats, &reason);
                        } else {
                            page_text.push_str(&text);
                        }
                    }
                }
            }

            _ => {
                // Ignore other operators
            }
        }
    }

    Ok(page_text)
}

/// Filter reason enumeration
#[derive(Debug)]
enum FilterReason {
    WhiteText,
    MicroFont,
    OffPage,
    OcgHidden,
}

impl std::fmt::Display for FilterReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FilterReason::WhiteText => write!(f, "white_text"),
            FilterReason::MicroFont => write!(f, "micro_font"),
            FilterReason::OffPage => write!(f, "off_page"),
            FilterReason::OcgHidden => write!(f, "ocg_hidden"),
        }
    }
}

/// Check if text at the current graphics state is visible
/// Returns None if visible, Some(reason) if it should be filtered
fn check_text_visibility(
    gs: &GraphicsState,
    media_box: &MediaBox,
    in_ocg_block: bool,
) -> Option<FilterReason> {
    // Check OCG hidden layer (double protection)
    if in_ocg_block {
        return Some(FilterReason::OcgHidden);
    }

    // Check white/near-white text (fill color)
    if gs.fill_r > 0.90 && gs.fill_g > 0.90 && gs.fill_b > 0.90 {
        return Some(FilterReason::WhiteText);
    }

    // Check micro font (< 3pt)
    if gs.font_size < 3.0 {
        return Some(FilterReason::MicroFont);
    }

    // Check off-page text with 10pt margin tolerance
    let margin = 10.0;
    let x = gs.text_x;
    let y = gs.text_y;
    if x < media_box.x - margin
        || y < media_box.y - margin
        || x > media_box.width + margin
        || y > media_box.height + margin
    {
        return Some(FilterReason::OffPage);
    }

    None
}

/// Update extraction stats based on filter reason
fn update_filter_stats(stats: &mut ExtractStats, reason: &FilterReason) {
    match reason {
        FilterReason::WhiteText => stats.white_text_filtered += 1,
        FilterReason::MicroFont => stats.micro_text_filtered += 1,
        FilterReason::OffPage => stats.offpage_text_filtered += 1,
        FilterReason::OcgHidden => stats.ocg_text_filtered += 1,
    }
}

/// Decode a PDF text operand using the current font's CMap if available,
/// falling back to generic PDF string decoding.
fn decode_text_operand(
    obj: &Object,
    current_font: Option<&str>,
    font_maps: &HashMap<String, FontMap>,
) -> Option<String> {
    let bytes = match obj {
        Object::String(b, _) => b,
        _ => return None,
    };

    // Try font-specific CMap decoding first
    if let Some(font_name) = current_font {
        if let Some(fm) = font_maps.get(font_name) {
            if !fm.to_unicode.is_empty() {
                return Some(decode_with_cmap(bytes, fm));
            }
        }
    }

    // Fallback to generic decoding
    Some(decode_pdf_string(bytes))
}

/// Decode a PDF string (byte vector) to a Rust String
///
/// PDF strings can be:
/// - PDFDocEncoding (single-byte, roughly Latin-1 superset)
/// - UTF-16BE (starts with BOM 0xFE 0xFF)
fn decode_pdf_string(bytes: &[u8]) -> String {
    // Check for UTF-16BE BOM
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        // UTF-16BE encoded string
        let u16_chars: Vec<u16> = bytes[2..]
            .chunks(2)
            .filter_map(|chunk| {
                if chunk.len() == 2 {
                    Some(u16::from_be_bytes([chunk[0], chunk[1]]))
                } else {
                    None
                }
            })
            .collect();
        String::from_utf16_lossy(&u16_chars)
    } else {
        // Try UTF-8 first (lossy), which also handles ASCII and most PDFDocEncoding
        String::from_utf8_lossy(bytes).into_owned()
    }
}

// ============================================================
// Font CMap structures and parsing
// ============================================================

/// Stores decoding information for a single font
struct FontMap {
    /// CID-to-Unicode mapping from ToUnicode CMap
    to_unicode: HashMap<Vec<u8>, String>,
    /// Byte width per character code (Type0=2, Type1=1)
    byte_width: usize,
}

/// Build font CMap decode tables for all fonts on a page
fn build_page_font_maps(doc: &Document, page_id: ObjectId) -> HashMap<String, FontMap> {
    let mut font_maps = HashMap::new();

    let page_obj = match doc.get_object(page_id) {
        Ok(obj) => obj,
        Err(_) => return font_maps,
    };
    let page_dict = match page_obj.as_dict() {
        Ok(d) => d,
        Err(_) => return font_maps,
    };

    let resources = match page_dict.get(b"Resources") {
        Ok(r) => r,
        Err(_) => return font_maps,
    };
    let resources_dict = match resolve_to_dict(doc, resources) {
        Some(d) => d,
        None => return font_maps,
    };
    let font_obj = match resources_dict.get(b"Font") {
        Ok(f) => f,
        Err(_) => return font_maps,
    };
    let font_dict = match resolve_to_dict(doc, font_obj) {
        Some(d) => d,
        None => return font_maps,
    };

    for (font_name_bytes, font_ref) in font_dict.iter() {
        let font_name = String::from_utf8_lossy(font_name_bytes).to_string();

        let resolved_font = match dereference_object(doc, font_ref) {
            Some(obj) => obj,
            None => continue,
        };
        let font_d = match resolved_font.as_dict() {
            Ok(d) => d,
            Err(_) => continue,
        };

        // Determine byte width from font subtype
        let subtype = font_d
            .get(b"Subtype")
            .ok()
            .and_then(|o| o.as_name().ok())
            .map(|b| String::from_utf8_lossy(b).to_string())
            .unwrap_or_default();
        let byte_width = if subtype == "Type0" { 2 } else { 1 };

        // Parse ToUnicode CMap stream
        let to_unicode = if let Ok(tu_ref) = font_d.get(b"ToUnicode") {
            parse_to_unicode_cmap(doc, tu_ref)
        } else {
            HashMap::new()
        };

        if !to_unicode.is_empty() {
            log::debug!(
                "Font /{}: subtype={}, byte_width={}, cmap_entries={}",
                font_name,
                subtype,
                byte_width,
                to_unicode.len()
            );
        }

        font_maps.insert(
            font_name,
            FontMap {
                to_unicode,
                byte_width,
            },
        );
    }

    font_maps
}

/// Decode raw bytes using a font's CMap mapping table
fn decode_with_cmap(bytes: &[u8], fm: &FontMap) -> String {
    let mut result = String::new();
    let bw = fm.byte_width;
    let mut i = 0;

    while i + bw <= bytes.len() {
        let key = &bytes[i..i + bw];
        if let Some(unicode_str) = fm.to_unicode.get(key) {
            result.push_str(unicode_str);
        } else {
            result.push('\u{FFFD}');
        }
        i += bw;
    }

    result
}

/// Parse a ToUnicode CMap stream into a CID->Unicode mapping
fn parse_to_unicode_cmap(doc: &Document, tu_obj: &Object) -> HashMap<Vec<u8>, String> {
    let mut map = HashMap::new();

    let resolved = match tu_obj {
        Object::Reference(id) => match doc.get_object(*id) {
            Ok(obj) => obj,
            Err(_) => return map,
        },
        other => other,
    };

    let stream = match resolved.as_stream() {
        Ok(s) => s,
        Err(_) => return map,
    };

    let content = match stream.decompressed_content() {
        Ok(bytes) => bytes,
        Err(_) => stream.content.clone(),
    };

    let text = String::from_utf8_lossy(&content);

    parse_bfchar_sections(&text, &mut map);
    parse_bfrange_sections(&text, &mut map);

    map
}

/// Parse beginbfchar...endbfchar sections
/// Format: <srcCode> <dstUnicode>
fn parse_bfchar_sections(text: &str, map: &mut HashMap<Vec<u8>, String>) {
    let mut remaining = text;

    while let Some(start) = remaining.find("beginbfchar") {
        let after_start = &remaining[start + "beginbfchar".len()..];
        let end = match after_start.find("endbfchar") {
            Some(e) => e,
            None => break,
        };

        let section = &after_start[..end];
        let mut chars = section.chars().peekable();

        while let Some(src) = parse_next_hex_token(&mut chars) {
            let Some(dst) = parse_next_hex_token(&mut chars) else {
                break;
            };
            map.insert(src, hex_bytes_to_unicode_string(&dst));
        }

        remaining = &after_start[end + "endbfchar".len()..];
    }
}

/// Parse beginbfrange...endbfrange sections
/// Format: <start> <end> <dstStart>
///    or:  <start> <end> [<dst1> <dst2> ...]
fn parse_bfrange_sections(text: &str, map: &mut HashMap<Vec<u8>, String>) {
    let mut remaining = text;

    while let Some(start) = remaining.find("beginbfrange") {
        let after_start = &remaining[start + "beginbfrange".len()..];
        let end = match after_start.find("endbfrange") {
            Some(e) => e,
            None => break,
        };

        let section = &after_start[..end];
        let mut chars = section.chars().peekable();

        loop {
            skip_whitespace(&mut chars);
            if chars.peek().is_none() {
                break;
            }

            let range_start = match parse_next_hex_token(&mut chars) {
                Some(h) => h,
                None => break,
            };
            let range_end = match parse_next_hex_token(&mut chars) {
                Some(h) => h,
                None => break,
            };

            skip_whitespace(&mut chars);

            match chars.peek() {
                Some('[') => {
                    chars.next(); // consume '['
                    let start_val = hex_bytes_to_u32(&range_start);
                    let end_val = hex_bytes_to_u32(&range_end);

                    for code_val in start_val..=end_val {
                        let dst = match parse_next_hex_token(&mut chars) {
                            Some(h) => h,
                            None => break,
                        };
                        let src = u32_to_hex_bytes(code_val, range_start.len());
                        map.insert(src, hex_bytes_to_unicode_string(&dst));
                    }

                    skip_until_char(&mut chars, ']');
                    chars.next();
                }
                Some('<') => {
                    let dst_start = match parse_next_hex_token(&mut chars) {
                        Some(h) => h,
                        None => break,
                    };

                    let start_val = hex_bytes_to_u32(&range_start);
                    let end_val = hex_bytes_to_u32(&range_end);
                    let dst_start_val = hex_bytes_to_u32(&dst_start);

                    for (i, code_val) in (start_val..=end_val).enumerate() {
                        let src = u32_to_hex_bytes(code_val, range_start.len());
                        let dst_val = dst_start_val + i as u32;
                        let dst_bytes = u32_to_hex_bytes(dst_val, dst_start.len());
                        map.insert(src, hex_bytes_to_unicode_string(&dst_bytes));
                    }
                }
                _ => break,
            }
        }

        remaining = &after_start[end + "endbfrange".len()..];
    }
}

// ============================================================
// CMap hex parsing helpers
// ============================================================

/// Parse next <hex> token from a char iterator, returns raw bytes
fn parse_next_hex_token(chars: &mut std::iter::Peekable<std::str::Chars>) -> Option<Vec<u8>> {
    skip_until_char(chars, '<');
    chars.next()?; // consume '<'

    let mut hex_str = String::new();
    while let Some(&c) = chars.peek() {
        if c == '>' {
            chars.next();
            break;
        }
        if c.is_ascii_hexdigit() {
            hex_str.push(c);
        }
        chars.next();
    }

    if hex_str.is_empty() {
        return None;
    }

    let bytes: Vec<u8> = (0..hex_str.len())
        .step_by(2)
        .filter_map(|i| {
            let end = (i + 2).min(hex_str.len());
            u8::from_str_radix(&hex_str[i..end], 16).ok()
        })
        .collect();

    Some(bytes)
}

/// Interpret bytes as UTF-16BE and convert to Rust String
fn hex_bytes_to_unicode_string(bytes: &[u8]) -> String {
    let utf16: Vec<u16> = bytes
        .chunks(2)
        .filter(|c| c.len() == 2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&utf16)
}

/// Convert byte sequence to u32 value
fn hex_bytes_to_u32(bytes: &[u8]) -> u32 {
    let mut val: u32 = 0;
    for &b in bytes {
        val = (val << 8) | b as u32;
    }
    val
}

/// Convert u32 value back to byte sequence of given length
fn u32_to_hex_bytes(val: u32, len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    let mut v = val;
    for i in (0..len).rev() {
        bytes[i] = (v & 0xFF) as u8;
        v >>= 8;
    }
    bytes
}

fn skip_whitespace(chars: &mut std::iter::Peekable<std::str::Chars>) {
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else {
            break;
        }
    }
}

fn skip_until_char(chars: &mut std::iter::Peekable<std::str::Chars>, target: char) {
    while let Some(&c) = chars.peek() {
        if c == target {
            return;
        }
        chars.next();
    }
}

/// Resolve an object reference to the underlying object
fn dereference_object<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Object> {
    match obj {
        Object::Reference(r) => doc.get_object(*r).ok(),
        other => Some(other),
    }
}

/// Resolve an object (possibly a reference) to a dictionary
fn resolve_to_dict<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a lopdf::Dictionary> {
    let resolved = match obj {
        Object::Reference(r) => doc.get_object(*r).ok()?,
        other => other,
    };
    resolved.as_dict().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::content::{Content, Operation};
    use lopdf::{dictionary, Stream};

    /// Helper to create a minimal PDF with specific content operations
    fn create_test_pdf(operations: Vec<Operation>) -> Vec<u8> {
        create_test_pdf_with_media_box(operations, vec![0.into(), 0.into(), 612.into(), 792.into()])
    }

    fn create_test_pdf_with_media_box(
        operations: Vec<Operation>,
        media_box: Vec<Object>,
    ) -> Vec<u8> {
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

        let content = Content { operations };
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

        let mut buffer = Vec::new();
        doc.save_to(&mut buffer).unwrap();
        buffer
    }

    #[test]
    fn test_basic_text_extraction() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            Operation::new("Tj", vec![Object::string_literal("Hello World")]),
            Operation::new("ET", vec![]),
        ];

        let pdf_data = create_test_pdf(ops);
        let (text, stats) = extract_text(&pdf_data).unwrap();
        assert!(
            text.contains("Hello World"),
            "Expected 'Hello World' in: {}",
            text
        );
        assert_eq!(stats.total_pages, 1);
        assert_eq!(stats.white_text_filtered, 0);
        assert_eq!(stats.micro_text_filtered, 0);
        assert_eq!(stats.offpage_text_filtered, 0);
    }

    #[test]
    fn test_white_text_filtered() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            // Set fill color to white (1.0, 1.0, 1.0)
            Operation::new(
                "rg",
                vec![Object::Real(1.0), Object::Real(1.0), Object::Real(1.0)],
            ),
            Operation::new("Tj", vec![Object::string_literal("HIDDEN WHITE TEXT")]),
            // Reset to black
            Operation::new(
                "rg",
                vec![Object::Real(0.0), Object::Real(0.0), Object::Real(0.0)],
            ),
            Operation::new("Tj", vec![Object::string_literal("Visible text")]),
            Operation::new("ET", vec![]),
        ];

        let pdf_data = create_test_pdf(ops);
        let (text, stats) = extract_text(&pdf_data).unwrap();
        assert!(
            !text.contains("HIDDEN WHITE TEXT"),
            "White text should be filtered"
        );
        assert!(text.contains("Visible text"), "Visible text should remain");
        assert_eq!(stats.white_text_filtered, 1);
    }

    #[test]
    fn test_near_white_text_filtered() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            // Near-white: RGB (0.95, 0.95, 0.95)
            Operation::new(
                "rg",
                vec![Object::Real(0.95), Object::Real(0.95), Object::Real(0.95)],
            ),
            Operation::new("Tj", vec![Object::string_literal("NEAR WHITE")]),
            Operation::new("ET", vec![]),
        ];

        let pdf_data = create_test_pdf(ops);
        let (text, stats) = extract_text(&pdf_data).unwrap();
        assert!(
            !text.contains("NEAR WHITE"),
            "Near-white text should be filtered"
        );
        assert_eq!(stats.white_text_filtered, 1);
    }

    #[test]
    fn test_grayscale_white_filtered() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            // Grayscale white: g 0.95
            Operation::new("g", vec![Object::Real(0.95)]),
            Operation::new("Tj", vec![Object::string_literal("GRAY WHITE")]),
            Operation::new("ET", vec![]),
        ];

        let pdf_data = create_test_pdf(ops);
        let (text, stats) = extract_text(&pdf_data).unwrap();
        assert!(
            !text.contains("GRAY WHITE"),
            "Grayscale white text should be filtered"
        );
        assert_eq!(stats.white_text_filtered, 1);
    }

    #[test]
    fn test_micro_font_filtered() {
        let ops = vec![
            Operation::new("BT", vec![]),
            // Set tiny font size (1pt)
            Operation::new("Tf", vec!["F1".into(), Object::Real(1.0)]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            Operation::new("Tj", vec![Object::string_literal("MICRO TEXT")]),
            // Reset to normal size
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Tj", vec![Object::string_literal("Normal text")]),
            Operation::new("ET", vec![]),
        ];

        let pdf_data = create_test_pdf(ops);
        let (text, stats) = extract_text(&pdf_data).unwrap();
        assert!(
            !text.contains("MICRO TEXT"),
            "Micro font text should be filtered"
        );
        assert!(text.contains("Normal text"), "Normal text should remain");
        assert_eq!(stats.micro_text_filtered, 1);
    }

    #[test]
    fn test_offpage_text_filtered() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            // Place text far off-page (negative coordinates)
            Operation::new("Td", vec![Object::Integer(-500), 700.into()]),
            Operation::new("Tj", vec![Object::string_literal("OFF PAGE LEFT")]),
            Operation::new("ET", vec![]),
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            // Place text within page
            Operation::new("Td", vec![100.into(), 700.into()]),
            Operation::new("Tj", vec![Object::string_literal("On page")]),
            Operation::new("ET", vec![]),
        ];

        let pdf_data = create_test_pdf(ops);
        let (text, stats) = extract_text(&pdf_data).unwrap();
        assert!(
            !text.contains("OFF PAGE LEFT"),
            "Off-page text should be filtered"
        );
        assert!(text.contains("On page"), "On-page text should remain");
        assert_eq!(stats.offpage_text_filtered, 1);
    }

    #[test]
    fn test_offpage_text_below() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            // Place text far below page
            Operation::new("Td", vec![100.into(), Object::Integer(-500)]),
            Operation::new("Tj", vec![Object::string_literal("OFF PAGE BELOW")]),
            Operation::new("ET", vec![]),
        ];

        let pdf_data = create_test_pdf(ops);
        let (text, stats) = extract_text(&pdf_data).unwrap();
        assert!(
            !text.contains("OFF PAGE BELOW"),
            "Off-page below text should be filtered"
        );
        assert_eq!(stats.offpage_text_filtered, 1);
    }

    #[test]
    fn test_offpage_text_right() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            // Place text far to the right of the page
            Operation::new("Td", vec![Object::Integer(5000), 700.into()]),
            Operation::new("Tj", vec![Object::string_literal("OFF PAGE RIGHT")]),
            Operation::new("ET", vec![]),
        ];

        let pdf_data = create_test_pdf(ops);
        let (text, stats) = extract_text(&pdf_data).unwrap();
        assert!(
            !text.contains("OFF PAGE RIGHT"),
            "Off-page right text should be filtered"
        );
        assert_eq!(stats.offpage_text_filtered, 1);
    }

    #[test]
    fn test_tj_array_extraction() {
        // TJ operator with array of strings and spacing
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            Operation::new(
                "TJ",
                vec![Object::Array(vec![
                    Object::string_literal("Hel"),
                    Object::Integer(-80),
                    Object::string_literal("lo"),
                ])],
            ),
            Operation::new("ET", vec![]),
        ];

        let pdf_data = create_test_pdf(ops);
        let (text, _stats) = extract_text(&pdf_data).unwrap();
        assert!(
            text.contains("Hello"),
            "TJ array text should be extracted: {}",
            text
        );
    }

    #[test]
    fn test_graphics_state_save_restore() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            // Save state
            Operation::new("q", vec![]),
            // Set white color
            Operation::new(
                "rg",
                vec![Object::Real(1.0), Object::Real(1.0), Object::Real(1.0)],
            ),
            Operation::new("Tj", vec![Object::string_literal("HIDDEN")]),
            // Restore state (back to black)
            Operation::new("Q", vec![]),
            Operation::new("Tj", vec![Object::string_literal("Visible")]),
            Operation::new("ET", vec![]),
        ];

        let pdf_data = create_test_pdf(ops);
        let (text, stats) = extract_text(&pdf_data).unwrap();
        assert!(
            !text.contains("HIDDEN"),
            "Text after white color should be filtered"
        );
        assert!(
            text.contains("Visible"),
            "Text after state restore should be visible"
        );
        assert_eq!(stats.white_text_filtered, 1);
    }

    #[test]
    fn test_decode_pdf_string_ascii() {
        let bytes = b"Hello World";
        let result = decode_pdf_string(bytes);
        assert_eq!(result, "Hello World");
    }

    #[test]
    fn test_decode_pdf_string_utf16be() {
        // UTF-16BE BOM + "Hi"
        let bytes = vec![0xFE, 0xFF, 0x00, 0x48, 0x00, 0x69];
        let result = decode_pdf_string(&bytes);
        assert_eq!(result, "Hi");
    }

    #[test]
    fn test_empty_pdf() {
        let ops = vec![];
        let pdf_data = create_test_pdf(ops);
        let (text, stats) = extract_text(&pdf_data).unwrap();
        assert!(text.is_empty());
        assert_eq!(stats.total_pages, 1);
    }

    #[test]
    fn test_invalid_pdf_data() {
        let result = extract_text(b"not a valid pdf");
        assert!(result.is_err());
    }

    #[test]
    fn test_cmyk_white_filtered() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            // CMYK (0, 0, 0, 0) = white
            Operation::new(
                "k",
                vec![
                    Object::Real(0.0),
                    Object::Real(0.0),
                    Object::Real(0.0),
                    Object::Real(0.0),
                ],
            ),
            Operation::new("Tj", vec![Object::string_literal("CMYK WHITE")]),
            Operation::new("ET", vec![]),
        ];

        let pdf_data = create_test_pdf(ops);
        let (text, stats) = extract_text(&pdf_data).unwrap();
        assert!(
            !text.contains("CMYK WHITE"),
            "CMYK white text should be filtered"
        );
        assert_eq!(stats.white_text_filtered, 1);
    }

    #[test]
    fn test_text_matrix_position() {
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            // Use Tm to set position to off-page
            Operation::new(
                "Tm",
                vec![
                    Object::Real(1.0),
                    Object::Real(0.0),
                    Object::Real(0.0),
                    Object::Real(1.0),
                    Object::Integer(-1000), // e = x position far off-page
                    Object::Integer(400),   // f = y position
                ],
            ),
            Operation::new("Tj", vec![Object::string_literal("TM OFF PAGE")]),
            Operation::new("ET", vec![]),
        ];

        let pdf_data = create_test_pdf(ops);
        let (text, stats) = extract_text(&pdf_data).unwrap();
        assert!(
            !text.contains("TM OFF PAGE"),
            "Text positioned off-page via Tm should be filtered"
        );
        assert_eq!(stats.offpage_text_filtered, 1);
    }

    #[test]
    fn test_borderline_font_size() {
        // Font size exactly 3.0 should NOT be filtered (only < 3.0)
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), Object::Real(3.0)]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            Operation::new("Tj", vec![Object::string_literal("Borderline size")]),
            Operation::new("ET", vec![]),
        ];

        let pdf_data = create_test_pdf(ops);
        let (text, stats) = extract_text(&pdf_data).unwrap();
        assert!(
            text.contains("Borderline size"),
            "Font size 3.0 should not be filtered"
        );
        assert_eq!(stats.micro_text_filtered, 0);
    }

    #[test]
    fn test_borderline_white_color() {
        // Color exactly 0.90 should NOT be filtered (only > 0.90)
        let ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 700.into()]),
            Operation::new(
                "rg",
                vec![Object::Real(0.90), Object::Real(0.90), Object::Real(0.90)],
            ),
            Operation::new("Tj", vec![Object::string_literal("Gray but not white")]),
            Operation::new("ET", vec![]),
        ];

        let pdf_data = create_test_pdf(ops);
        let (text, stats) = extract_text(&pdf_data).unwrap();
        assert!(
            text.contains("Gray but not white"),
            "Color 0.90 should not be filtered"
        );
        assert_eq!(stats.white_text_filtered, 0);
    }
}
