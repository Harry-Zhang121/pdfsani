//! Error types for pdfsani
//!
//! This module defines all error types used throughout the application.

use std::path::PathBuf;
use thiserror::Error;

/// Main error type for pdfsani operations
#[derive(Error, Debug)]
pub enum PdfsaniError {
    /// Input file not found
    #[error("Input file not found: {0}")]
    FileNotFound(PathBuf),

    /// Failed to read input file
    #[error("Failed to read input file '{path}': {source}")]
    ReadError {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Failed to read from stdin
    #[error("Failed to read from stdin: {0}")]
    StdinError(#[source] std::io::Error),

    /// Input data is empty
    #[error("Input PDF is empty (0 bytes)")]
    EmptyInput,

    /// Failed to write output file
    #[error("Failed to write output file '{path}': {source}")]
    WriteError {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Failed to write to stdout
    #[error("Failed to write to stdout: {0}")]
    StdoutError(#[source] std::io::Error),

    /// Invalid PDF file
    #[error("Invalid or corrupted PDF file: {0}")]
    InvalidPdf(String),

    /// Encrypted PDF file
    #[error("PDF file is encrypted and cannot be processed")]
    EncryptedPdf,

    /// PDF parsing error
    #[error("PDF parsing error: {0}")]
    PdfParseError(String),

    /// Output file required but not specified
    #[error("Output file (-o/--output) is required for this operation")]
    OutputRequired,

    /// Invalid output format
    #[error("Invalid output format: {0}. Expected 'text' or 'json'")]
    InvalidFormat(String),
}

/// Result type alias for pdfsani operations
pub type Result<T> = std::result::Result<T, PdfsaniError>;
