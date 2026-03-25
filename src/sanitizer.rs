//! PDF structure-level sanitization (CDR Level 3)
//!
//! This module handles removal of dangerous PDF structures:
//! - Metadata dictionaries (/Info, /Metadata, XMP)
//! - Forms (/AcroForm)
//! - Bookmarks and annotations
//! - Hidden layers (OCG /OFF)

use crate::error::{PdfsaniError, Result};
use lopdf::{Document, Object, ObjectId};

/// Sanitization statistics
#[derive(Debug, Default, Clone)]
pub struct SanitizeStats {
    /// Whether metadata was removed
    pub metadata_removed: bool,
    /// Number of forms removed
    pub forms_removed: usize,
    /// Number of annotations removed
    pub annotations_removed: usize,
    /// Number of hidden layers removed
    pub hidden_layers_removed: usize,
}

/// Sanitize PDF structure by removing dangerous elements
///
/// # Arguments
/// * `pdf_data` - Raw PDF file bytes
///
/// # Returns
/// * Sanitized PDF bytes and statistics
pub fn sanitize_pdf_structure(pdf_data: &[u8]) -> Result<(Vec<u8>, SanitizeStats)> {
    log::info!("Starting PDF structure sanitization...");

    // Load PDF document
    let mut doc = load_pdf(pdf_data)?;

    let mut stats = SanitizeStats::default();

    // Remove metadata
    stats.metadata_removed = remove_metadata(&mut doc);

    // Remove forms
    stats.forms_removed = remove_forms(&mut doc);

    // Remove bookmarks and annotations
    let (bookmarks_removed, annotations_removed) = remove_bookmarks_and_annotations(&mut doc);
    stats.annotations_removed = annotations_removed;
    if bookmarks_removed {
        log::info!("Removed document outlines (bookmarks)");
    }

    // Remove hidden layers
    stats.hidden_layers_removed = remove_hidden_layers(&mut doc);

    // Save sanitized PDF
    let sanitized_data = save_pdf(&mut doc)?;

    log::info!(
        "PDF sanitization complete: metadata_removed={}, forms_removed={}, annotations_removed={}, hidden_layers_removed={}",
        stats.metadata_removed,
        stats.forms_removed,
        stats.annotations_removed,
        stats.hidden_layers_removed
    );

    Ok((sanitized_data, stats))
}

/// Load PDF from bytes and validate
fn load_pdf(pdf_data: &[u8]) -> Result<Document> {
    log::info!("Loading PDF document ({} bytes)...", pdf_data.len());

    let doc = Document::load_mem(pdf_data).map_err(|e| {
        let err_msg = e.to_string();
        if err_msg.contains("encrypted") || err_msg.contains("Encrypt") {
            PdfsaniError::EncryptedPdf
        } else {
            PdfsaniError::InvalidPdf(err_msg)
        }
    })?;

    // Check if document is encrypted
    if doc.is_encrypted() {
        log::error!("PDF is encrypted and cannot be processed");
        return Err(PdfsaniError::EncryptedPdf);
    }

    let pages = doc.get_pages();
    let object_count = doc.objects.len();

    log::info!(
        "PDF loaded successfully: version={}, pages={}, objects={}",
        doc.version,
        pages.len(),
        object_count
    );

    Ok(doc)
}

/// Remove metadata from PDF (/Info, /Metadata, XMP)
fn remove_metadata(doc: &mut Document) -> bool {
    log::info!("Removing metadata dictionaries...");
    let mut removed = false;

    // Remove /Info dictionary reference from trailer
    if let Some(info_ref) = doc.trailer.remove(b"Info") {
        log::debug!("Removed /Info reference from trailer");
        // Delete the actual Info object if it's a reference
        if let Object::Reference(id) = info_ref {
            if doc.delete_object(id).is_some() {
                log::debug!("Deleted Info object {:?}", id);
            }
        }
        removed = true;
    }

    // Remove /Metadata from catalog
    if let Ok(catalog) = doc.catalog_mut() {
        if let Some(metadata_ref) = catalog.remove(b"Metadata") {
            log::debug!("Removed /Metadata reference from catalog");
            // Delete the actual Metadata stream if it's a reference
            if let Object::Reference(id) = metadata_ref {
                if doc.delete_object(id).is_some() {
                    log::debug!("Deleted Metadata stream {:?}", id);
                }
            }
            removed = true;
        }
    }

    // Search for and remove XMP metadata streams in all objects
    let xmp_objects: Vec<ObjectId> = doc
        .objects
        .iter()
        .filter_map(|(id, obj)| {
            if let Object::Stream(stream) = obj {
                // Check if this is an XMP metadata stream
                if stream.dict.has(b"Type") {
                    if let Ok(type_obj) = stream.dict.get(b"Type") {
                        if let Object::Name(name) = type_obj {
                            if name == b"Metadata" {
                                return Some(*id);
                            }
                        }
                    }
                }
                // Also check for Subtype = XML
                if stream.dict.has(b"Subtype") {
                    if let Ok(subtype_obj) = stream.dict.get(b"Subtype") {
                        if let Object::Name(name) = subtype_obj {
                            if name == b"XML" {
                                return Some(*id);
                            }
                        }
                    }
                }
            }
            None
        })
        .collect();

    for id in xmp_objects {
        if doc.delete_object(id).is_some() {
            log::debug!("Deleted XMP metadata stream {:?}", id);
            removed = true;
        }
    }

    if removed {
        log::info!("Metadata removal complete");
    } else {
        log::info!("No metadata found to remove");
    }

    removed
}

/// Remove forms (/AcroForm) from PDF
fn remove_forms(doc: &mut Document) -> usize {
    log::info!("Removing form fields (/AcroForm)...");
    let mut forms_removed = 0;

    // Get AcroForm reference from catalog
    let acroform_id: Option<ObjectId> = if let Ok(catalog) = doc.catalog() {
        if let Ok(acroform_obj) = catalog.get(b"AcroForm") {
            match acroform_obj {
                Object::Reference(id) => Some(*id),
                Object::Dictionary(_) => None, // Inline dictionary, will be removed with catalog entry
                _ => None,
            }
        } else {
            None
        }
    } else {
        None
    };

    // Collect form field IDs to delete
    let mut field_ids: Vec<ObjectId> = Vec::new();

    if let Some(acroform_id) = acroform_id {
        // Get the AcroForm dictionary and collect field references
        if let Ok(acroform_obj) = doc.get_object(acroform_id) {
            if let Object::Dictionary(acroform_dict) = acroform_obj.clone() {
                // Get Fields array
                if let Ok(fields_obj) = acroform_dict.get(b"Fields") {
                    if let Object::Array(fields) = fields_obj {
                        for field in fields {
                            if let Object::Reference(field_id) = field {
                                field_ids.push(*field_id);
                                // Recursively collect child fields
                                collect_form_fields(doc, *field_id, &mut field_ids);
                            }
                        }
                    }
                }
            }
        }
    }

    // Delete form field objects
    for field_id in &field_ids {
        if doc.delete_object(*field_id).is_some() {
            forms_removed += 1;
            log::debug!("Deleted form field {:?}", field_id);
        }
    }

    // Remove AcroForm from catalog
    if let Ok(catalog) = doc.catalog_mut() {
        if catalog.remove(b"AcroForm").is_some() {
            log::debug!("Removed /AcroForm reference from catalog");
            // Delete the AcroForm object itself
            if let Some(id) = acroform_id {
                if doc.delete_object(id).is_some() {
                    log::debug!("Deleted AcroForm object {:?}", id);
                }
            }
        }
    }

    if forms_removed > 0 {
        log::info!("Removed {} form fields", forms_removed);
    } else {
        log::info!("No form fields found to remove");
    }

    forms_removed
}

/// Recursively collect form field IDs (for nested fields)
fn collect_form_fields(doc: &Document, field_id: ObjectId, field_ids: &mut Vec<ObjectId>) {
    if let Ok(field_obj) = doc.get_object(field_id) {
        if let Object::Dictionary(field_dict) = field_obj {
            // Check for Kids (child fields)
            if let Ok(kids_obj) = field_dict.get(b"Kids") {
                if let Object::Array(kids) = kids_obj {
                    for kid in kids {
                        if let Object::Reference(kid_id) = kid {
                            if !field_ids.contains(kid_id) {
                                field_ids.push(*kid_id);
                                collect_form_fields(doc, *kid_id, field_ids);
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Remove bookmarks (/Outlines) and annotations (/Annots) from PDF
fn remove_bookmarks_and_annotations(doc: &mut Document) -> (bool, usize) {
    log::info!("Removing bookmarks and annotations...");
    let mut bookmarks_removed = false;
    let mut annotations_removed = 0;

    // Remove /Outlines from catalog
    let outlines_id: Option<ObjectId> = if let Ok(catalog) = doc.catalog() {
        if let Ok(outlines_obj) = catalog.get(b"Outlines") {
            if let Object::Reference(id) = outlines_obj {
                Some(*id)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    // Collect all outline item IDs
    let mut outline_ids: Vec<ObjectId> = Vec::new();
    if let Some(outlines_id) = outlines_id {
        outline_ids.push(outlines_id);
        collect_outline_items(doc, outlines_id, &mut outline_ids);
    }

    // Remove Outlines reference from catalog
    if let Ok(catalog) = doc.catalog_mut() {
        if catalog.remove(b"Outlines").is_some() {
            log::debug!("Removed /Outlines reference from catalog");
            bookmarks_removed = true;
        }
    }

    // Delete outline objects
    for outline_id in &outline_ids {
        if doc.delete_object(*outline_id).is_some() {
            log::debug!("Deleted outline object {:?}", outline_id);
        }
    }

    // Remove annotations from each page
    let page_ids: Vec<ObjectId> = doc.get_pages().values().copied().collect();

    for page_id in page_ids {
        let annot_ids = get_page_annotations(doc, page_id);

        if !annot_ids.is_empty() {
            log::debug!(
                "Found {} annotations on page {:?}",
                annot_ids.len(),
                page_id
            );

            // Remove Annots array from page dictionary
            if let Ok(page_dict) = doc.get_dictionary_mut(page_id) {
                page_dict.remove(b"Annots");
            }

            // Delete annotation objects
            for annot_id in annot_ids {
                if doc.delete_object(annot_id).is_some() {
                    annotations_removed += 1;
                    log::debug!("Deleted annotation {:?}", annot_id);
                }
            }
        }
    }

    if annotations_removed > 0 {
        log::info!("Removed {} annotations", annotations_removed);
    } else {
        log::info!("No annotations found to remove");
    }

    (bookmarks_removed, annotations_removed)
}

/// Recursively collect outline item IDs
fn collect_outline_items(doc: &Document, outline_id: ObjectId, outline_ids: &mut Vec<ObjectId>) {
    if let Ok(outline_obj) = doc.get_object(outline_id) {
        if let Object::Dictionary(outline_dict) = outline_obj {
            // Check for First (first child)
            if let Ok(first_obj) = outline_dict.get(b"First") {
                if let Object::Reference(first_id) = first_obj {
                    if !outline_ids.contains(first_id) {
                        outline_ids.push(*first_id);
                        collect_outline_items(doc, *first_id, outline_ids);
                    }
                }
            }

            // Check for Next (sibling)
            if let Ok(next_obj) = outline_dict.get(b"Next") {
                if let Object::Reference(next_id) = next_obj {
                    if !outline_ids.contains(next_id) {
                        outline_ids.push(*next_id);
                        collect_outline_items(doc, *next_id, outline_ids);
                    }
                }
            }
        }
    }
}

/// Get annotation IDs from a page
fn get_page_annotations(doc: &Document, page_id: ObjectId) -> Vec<ObjectId> {
    let mut annot_ids = Vec::new();

    if let Ok(page_dict) = doc.get_dictionary(page_id) {
        if let Ok(annots_obj) = page_dict.get(b"Annots") {
            match annots_obj {
                Object::Array(annots) => {
                    for annot in annots {
                        if let Object::Reference(annot_id) = annot {
                            annot_ids.push(*annot_id);
                        }
                    }
                }
                Object::Reference(annots_ref) => {
                    // Annots might be an indirect reference to an array
                    if let Ok(annots_array) = doc.get_object(*annots_ref) {
                        if let Object::Array(annots) = annots_array {
                            for annot in annots {
                                if let Object::Reference(annot_id) = annot {
                                    annot_ids.push(*annot_id);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    annot_ids
}

/// Remove hidden layers (OCG with /OFF state)
fn remove_hidden_layers(doc: &mut Document) -> usize {
    log::info!("Checking for hidden layers (OCG /OFF)...");
    let mut hidden_layers_removed = 0;

    // Get OCProperties from catalog
    let ocproperties_id: Option<ObjectId> = if let Ok(catalog) = doc.catalog() {
        if let Ok(ocprops_obj) = catalog.get(b"OCProperties") {
            if let Object::Reference(id) = ocprops_obj {
                Some(*id)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    if ocproperties_id.is_none() {
        log::info!("No optional content (layers) found");
        return 0;
    }

    let ocproperties_id = ocproperties_id.unwrap();

    // Collect OFF layer IDs
    let mut off_layer_ids: Vec<ObjectId> = Vec::new();

    if let Ok(ocprops_obj) = doc.get_object(ocproperties_id) {
        if let Object::Dictionary(ocprops_dict) = ocprops_obj.clone() {
            // Check D (default configuration) dictionary
            if let Ok(d_obj) = ocprops_dict.get(b"D") {
                let d_dict = match d_obj {
                    Object::Dictionary(dict) => Some(dict.clone()),
                    Object::Reference(id) => {
                        if let Ok(Object::Dictionary(dict)) = doc.get_object(*id) {
                            Some(dict.clone())
                        } else {
                            None
                        }
                    }
                    _ => None,
                };

                if let Some(d_dict) = d_dict {
                    // Get OFF array (layers that are hidden by default)
                    if let Ok(off_obj) = d_dict.get(b"OFF") {
                        if let Object::Array(off_array) = off_obj {
                            for item in off_array {
                                if let Object::Reference(layer_id) = item {
                                    off_layer_ids.push(*layer_id);
                                    log::debug!("Found hidden layer: {:?}", layer_id);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Remove hidden layers
    for layer_id in &off_layer_ids {
        // Remove layer from OCProperties
        remove_layer_from_ocproperties(doc, ocproperties_id, *layer_id);

        // Delete the layer object
        if doc.delete_object(*layer_id).is_some() {
            hidden_layers_removed += 1;
            log::debug!("Deleted hidden layer {:?}", layer_id);
        }
    }

    // Clean up empty OCProperties if all layers were removed
    if hidden_layers_removed > 0 {
        cleanup_ocproperties(doc, ocproperties_id);
    }

    if hidden_layers_removed > 0 {
        log::info!("Removed {} hidden layers", hidden_layers_removed);
    } else {
        log::info!("No hidden layers found to remove");
    }

    hidden_layers_removed
}

/// Remove a layer reference from OCProperties
fn remove_layer_from_ocproperties(doc: &mut Document, ocproperties_id: ObjectId, layer_id: ObjectId) {
    if let Ok(ocprops_obj) = doc.get_object_mut(ocproperties_id) {
        if let Object::Dictionary(ocprops_dict) = ocprops_obj {
            // Remove from OCGs array
            if let Ok(ocgs_obj) = ocprops_dict.get_mut(b"OCGs") {
                if let Object::Array(ocgs) = ocgs_obj {
                    ocgs.retain(|item| {
                        if let Object::Reference(id) = item {
                            *id != layer_id
                        } else {
                            true
                        }
                    });
                }
            }
        }
    }

    // Also update the D dictionary
    if let Ok(ocprops_obj) = doc.get_object(ocproperties_id) {
        if let Object::Dictionary(ocprops_dict) = ocprops_obj.clone() {
            if let Ok(d_obj) = ocprops_dict.get(b"D") {
                if let Object::Reference(d_id) = d_obj {
                    let d_id = *d_id;
                    if let Ok(d_obj_mut) = doc.get_object_mut(d_id) {
                        if let Object::Dictionary(d_dict) = d_obj_mut {
                            // Remove from OFF array
                            if let Ok(off_obj) = d_dict.get_mut(b"OFF") {
                                if let Object::Array(off_array) = off_obj {
                                    off_array.retain(|item| {
                                        if let Object::Reference(id) = item {
                                            *id != layer_id
                                        } else {
                                            true
                                        }
                                    });
                                }
                            }

                            // Remove from ON array
                            if let Ok(on_obj) = d_dict.get_mut(b"ON") {
                                if let Object::Array(on_array) = on_obj {
                                    on_array.retain(|item| {
                                        if let Object::Reference(id) = item {
                                            *id != layer_id
                                        } else {
                                            true
                                        }
                                    });
                                }
                            }

                            // Remove from Order array
                            if let Ok(order_obj) = d_dict.get_mut(b"Order") {
                                if let Object::Array(order_array) = order_obj {
                                    order_array.retain(|item| {
                                        if let Object::Reference(id) = item {
                                            *id != layer_id
                                        } else {
                                            true
                                        }
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Clean up OCProperties if empty
fn cleanup_ocproperties(doc: &mut Document, ocproperties_id: ObjectId) {
    let should_remove = if let Ok(ocprops_obj) = doc.get_object(ocproperties_id) {
        if let Object::Dictionary(ocprops_dict) = ocprops_obj {
            // Check if OCGs array is empty
            if let Ok(ocgs_obj) = ocprops_dict.get(b"OCGs") {
                if let Object::Array(ocgs) = ocgs_obj {
                    ocgs.is_empty()
                } else {
                    false
                }
            } else {
                true // No OCGs array, can remove
            }
        } else {
            false
        }
    } else {
        false
    };

    if should_remove {
        // Remove OCProperties from catalog
        if let Ok(catalog) = doc.catalog_mut() {
            catalog.remove(b"OCProperties");
            log::debug!("Removed empty OCProperties from catalog");
        }

        // Delete the OCProperties object
        doc.delete_object(ocproperties_id);
    }
}

/// Save sanitized PDF to bytes
fn save_pdf(doc: &mut Document) -> Result<Vec<u8>> {
    log::info!("Saving sanitized PDF...");

    // Prune unused objects
    let pruned = doc.prune_objects();
    if !pruned.is_empty() {
        log::debug!("Pruned {} unused objects", pruned.len());
    }

    // Renumber objects for clean output
    doc.renumber_objects();

    // Save to buffer
    let mut buffer = Vec::new();
    doc.save_to(&mut buffer).map_err(|e| {
        PdfsaniError::PdfParseError(format!("Failed to save PDF: {}", e))
    })?;

    log::info!("Saved sanitized PDF ({} bytes)", buffer.len());
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::{dictionary, Stream};
    use lopdf::content::{Content, Operation};

    /// Create a minimal valid PDF for testing
    fn create_minimal_pdf() -> Vec<u8> {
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

        let content = Content {
            operations: vec![
                Operation::new("BT", vec![]),
                Operation::new("Tf", vec!["F1".into(), 12.into()]),
                Operation::new("Td", vec![100.into(), 700.into()]),
                Operation::new("Tj", vec![Object::string_literal("Hello World!")]),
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

        // Add some metadata for testing
        let info_id = doc.add_object(dictionary! {
            "Title" => Object::string_literal("Test Document"),
            "Author" => Object::string_literal("Test Author"),
            "Creator" => Object::string_literal("Test Creator"),
        });
        doc.trailer.set("Info", info_id);

        let mut buffer = Vec::new();
        doc.save_to(&mut buffer).unwrap();
        buffer
    }

    /// Create a PDF with annotations for testing
    fn create_pdf_with_annotations() -> Vec<u8> {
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

        let content = Content {
            operations: vec![
                Operation::new("BT", vec![]),
                Operation::new("Tf", vec!["F1".into(), 12.into()]),
                Operation::new("Td", vec![100.into(), 700.into()]),
                Operation::new("Tj", vec![Object::string_literal("Hello World!")]),
                Operation::new("ET", vec![]),
            ],
        };

        let content_id = doc.add_object(Stream::new(dictionary! {}, content.encode().unwrap()));

        // Create annotation objects
        let annot1_id = doc.add_object(dictionary! {
            "Type" => "Annot",
            "Subtype" => "Text",
            "Rect" => vec![100.into(), 100.into(), 200.into(), 200.into()],
            "Contents" => Object::string_literal("This is a comment"),
        });

        let annot2_id = doc.add_object(dictionary! {
            "Type" => "Annot",
            "Subtype" => "Link",
            "Rect" => vec![200.into(), 200.into(), 300.into(), 250.into()],
        });

        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Contents" => content_id,
            "Resources" => resources_id,
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            "Annots" => vec![Object::Reference(annot1_id), Object::Reference(annot2_id)],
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
    fn test_sanitize_minimal_pdf() {
        let pdf_data = create_minimal_pdf();
        let result = sanitize_pdf_structure(&pdf_data);
        assert!(result.is_ok());

        let (sanitized_data, stats) = result.unwrap();
        assert!(!sanitized_data.is_empty());
        assert!(stats.metadata_removed); // We added metadata, so it should be removed
    }

    #[test]
    fn test_sanitize_pdf_with_annotations() {
        let pdf_data = create_pdf_with_annotations();
        let result = sanitize_pdf_structure(&pdf_data);
        assert!(result.is_ok());

        let (sanitized_data, stats) = result.unwrap();
        assert!(!sanitized_data.is_empty());
        assert_eq!(stats.annotations_removed, 2); // We added 2 annotations

        // Verify the sanitized PDF is valid
        let verify_result = Document::load_mem(&sanitized_data);
        assert!(verify_result.is_ok());
    }

    #[test]
    fn test_load_invalid_pdf() {
        let invalid_data = b"not a valid pdf";
        let result = sanitize_pdf_structure(invalid_data);
        assert!(result.is_err());
    }

    #[test]
    fn test_stats_default() {
        let stats = SanitizeStats::default();
        assert!(!stats.metadata_removed);
        assert_eq!(stats.forms_removed, 0);
        assert_eq!(stats.annotations_removed, 0);
        assert_eq!(stats.hidden_layers_removed, 0);
    }

    #[test]
    fn test_sanitized_pdf_is_valid() {
        let pdf_data = create_minimal_pdf();
        let result = sanitize_pdf_structure(&pdf_data);
        assert!(result.is_ok());

        let (sanitized_data, _stats) = result.unwrap();

        // Load the sanitized PDF to verify it's valid
        let doc_result = Document::load_mem(&sanitized_data);
        assert!(doc_result.is_ok());

        let doc = doc_result.unwrap();
        // Verify metadata is removed
        assert!(!doc.trailer.has(b"Info"));
    }

    #[test]
    fn test_metadata_removal() {
        let pdf_data = create_minimal_pdf();

        // First verify the original has metadata
        let original_doc = Document::load_mem(&pdf_data).unwrap();
        assert!(original_doc.trailer.has(b"Info"));

        // Sanitize
        let (sanitized_data, stats) = sanitize_pdf_structure(&pdf_data).unwrap();
        assert!(stats.metadata_removed);

        // Verify sanitized PDF has no metadata
        let sanitized_doc = Document::load_mem(&sanitized_data).unwrap();
        assert!(!sanitized_doc.trailer.has(b"Info"));
    }
}
