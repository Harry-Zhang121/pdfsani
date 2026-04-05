//! # pdfsani - PDF Prompt Injection Sanitizer
//!
//! A deterministic tool for sanitizing PDF files before feeding them to
//! LLM/RAG pipelines, preventing indirect prompt injection attacks.
//!
//! ## Features
//!
//! - **Structure-level sanitization (CDR Level 3)**:
//!   - Remove metadata, forms, bookmarks, annotations
//!   - Remove hidden layers
//!
//! - **Character-level filtering**:
//!   - Remove zero-width characters
//!   - Remove Unicode tag blocks
//!   - Remove RTL/bidirectional control characters
//!   - Remove Private Use Area characters
//!   - Remove dangerous control characters
//!   - NFKC normalization
//!
//! - **Datamarking**:
//!   - Optional spotlighting with random punctuation boundaries
//!
//! ## Usage
//!
//! ```bash
//! # Extract sanitized text
//! pdfsani extract input.pdf -o clean.txt
//!
//! # Extract as JSON
//! pdfsani extract input.pdf --format json -o result.json
//!
//! # Output sanitized PDF
//! pdfsani clean input.pdf -o sanitized.pdf
//! ```

pub mod charset;
pub mod cleaner;
pub mod datamark;
pub mod error;
pub mod extractor;
pub mod output;
pub mod sanitizer;

pub use error::{PdfsaniError, Result};
