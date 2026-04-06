//! pdfsani - PDF Prompt Injection Sanitizer
//!
//! CLI tool for sanitizing PDF files before feeding them to LLM/RAG pipelines.

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};
use log::info;

use pdfsani::charset::sanitize_text;
use pdfsani::datamark::generate_datamark;
use pdfsani::error::{PdfsaniError, Result};
use pdfsani::output::{format_json, format_text};

/// PDF Prompt Injection Sanitizer
///
/// A deterministic tool for sanitizing PDF files before feeding them to
/// LLM/RAG pipelines, preventing indirect prompt injection attacks.
#[derive(Parser, Debug)]
#[command(name = "pdfsani")]
#[command(author, version, about, long_about = None)]
#[command(propagate_version = true)]
struct Cli {
    /// Enable verbose logging output
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Extract sanitized text from a PDF file
    #[command(after_help = "\
Examples:
  pdfsani extract input.pdf
  pdfsani extract input.pdf -o clean.txt
  pdfsani extract input.pdf --format json -o result.json
  pdfsani extract input.pdf --datamark -o safe.txt
  cat input.pdf | pdfsani extract - -o clean.txt
  pdfsani extract input.pdf -v -o clean.txt")]
    Extract {
        /// Input PDF file path, use "-" to read from stdin
        #[arg(value_name = "INPUT")]
        input: String,

        /// Output file path (stdout if not specified)
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,

        /// Output format
        #[arg(long, value_enum, default_value = "text")]
        format: Format,

        /// Enable datamarking (wrap text with random punctuation boundaries)
        #[arg(long)]
        datamark: bool,
    },

    /// Clean a PDF file and output sanitized PDF
    #[command(after_help = "\
Examples:
  pdfsani clean input.pdf -o sanitized.pdf
  cat input.pdf | pdfsani clean - -o sanitized.pdf")]
    Clean {
        /// Input PDF file path, use "-" to read from stdin
        #[arg(value_name = "INPUT")]
        input: String,

        /// Output PDF file path
        #[arg(short, long, value_name = "FILE", required = true)]
        output: PathBuf,
    },
}

/// Output format for the extract command
#[derive(Debug, Clone, Copy, ValueEnum, Default)]
enum Format {
    /// Plain text output
    #[default]
    Text,
    /// JSON output with metadata
    Json,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    // Initialize logging
    init_logger(cli.verbose);

    // Run the appropriate command
    let result = match cli.command {
        Commands::Extract {
            input,
            output,
            format,
            datamark,
        } => run_extract(&input, output.as_deref(), format, datamark),
        Commands::Clean { input, output } => run_clean(&input, &output),
    };

    // Handle result
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {}", e);
            if let Some(hint) = error_hint(&e) {
                eprintln!("  {}", hint);
            }
            ExitCode::FAILURE
        }
    }
}

/// Initialize the logger based on verbosity setting
fn init_logger(verbose: bool) {
    let env = env_logger::Env::default();

    if verbose {
        env_logger::Builder::from_env(env)
            .filter_level(log::LevelFilter::Info)
            .target(env_logger::Target::Stderr)
            .format(|buf, record| writeln!(buf, "[{}] {}", record.level(), record.args()))
            .init();
    } else {
        env_logger::Builder::from_env(env)
            .filter_level(log::LevelFilter::Off)
            .target(env_logger::Target::Stderr)
            .init();
    }
}

/// Provide an actionable hint for a given error
fn error_hint(e: &PdfsaniError) -> Option<String> {
    match e {
        PdfsaniError::FileNotFound(path) => Some(format!(
            "pdfsani extract <existing-file.pdf> -o clean.txt\n  File '{}' does not exist. Check the path.",
            path.display()
        )),
        PdfsaniError::EmptyInput => Some(
            "pdfsani extract <non-empty-file.pdf>\n  The input file has 0 bytes.".to_string(),
        ),
        PdfsaniError::InvalidPdf(_) => Some(
            "Ensure the input is a valid, non-corrupted PDF file.".to_string(),
        ),
        PdfsaniError::EncryptedPdf => Some(
            "Decrypt the PDF first, then retry:\n  pdfsani extract <decrypted.pdf>".to_string(),
        ),
        _ => None,
    }
}

/// Print a one-line success summary to stderr
fn print_summary(parts: &[&str]) {
    eprintln!("{}", parts.join(", "));
}

/// Read input from file or stdin
fn read_input(input: &str) -> Result<Vec<u8>> {
    if input == "-" {
        info!("Reading PDF from stdin");
        if std::io::stdin().is_terminal() {
            eprintln!("Warning: Reading from stdin but terminal is interactive. Pipe data or press Ctrl+D to end input.");
        }
        let mut buffer = Vec::new();
        io::stdin()
            .read_to_end(&mut buffer)
            .map_err(PdfsaniError::StdinError)?;
        info!("Read {} bytes from stdin", buffer.len());
        if buffer.is_empty() {
            return Err(PdfsaniError::EmptyInput);
        }
        Ok(buffer)
    } else {
        let path = PathBuf::from(input);
        info!("Reading PDF from file: {}", path.display());

        if !path.exists() {
            return Err(PdfsaniError::FileNotFound(path));
        }

        let buffer = fs::read(&path).map_err(|e| PdfsaniError::ReadError {
            path: path.clone(),
            source: e,
        })?;

        info!("Read {} bytes from file", buffer.len());
        if buffer.is_empty() {
            return Err(PdfsaniError::EmptyInput);
        }
        Ok(buffer)
    }
}

/// Write output to file or stdout
fn write_output(output: Option<&std::path::Path>, data: &[u8]) -> Result<()> {
    match output {
        Some(path) => {
            info!("Writing output to file: {}", path.display());
            fs::write(path, data).map_err(|e| PdfsaniError::WriteError {
                path: path.to_path_buf(),
                source: e,
            })?;
            info!("Wrote {} bytes to file", data.len());
        }
        None => {
            info!("Writing output to stdout");
            io::stdout()
                .write_all(data)
                .map_err(PdfsaniError::StdoutError)?;
        }
    }
    Ok(())
}

/// Run the extract command
fn run_extract(
    input: &str,
    output: Option<&std::path::Path>,
    format: Format,
    datamark: bool,
) -> Result<()> {
    info!("Starting extract command");
    info!("Input: {}", input);
    info!("Output: {:?}", output);
    info!("Format: {:?}", format);
    info!("Datamark: {}", datamark);

    // Read input PDF
    let pdf_data = read_input(input)?;
    info!("Successfully read {} bytes of PDF data", pdf_data.len());

    // Load PDF once
    let mut doc = pdfsani::sanitizer::load_pdf(&pdf_data)?;

    // Phase 2: Sanitize PDF structure (in-place)
    let stats = pdfsani::sanitizer::sanitize_document(&mut doc);

    info!(
        "Sanitization stats: metadata_removed={}, forms_removed={}, annotations_removed={}, hidden_layers_removed={}",
        stats.metadata_removed,
        stats.forms_removed,
        stats.annotations_removed,
        stats.hidden_layers_removed
    );

    // Phase 3: Extract text from Document (no re-parse)
    let start_time = Instant::now();

    let (raw_text, extract_stats) = pdfsani::extractor::extract_text_from_doc(&doc)?;
    info!(
        "Text extraction stats: white_filtered={}, micro_filtered={}, offpage_filtered={}, ocg_filtered={}",
        extract_stats.white_text_filtered,
        extract_stats.micro_text_filtered,
        extract_stats.offpage_text_filtered,
        extract_stats.ocg_text_filtered
    );

    // Phase 3: Character-level sanitization (NFKC + filtering)
    let (clean_text, filter_stats) = sanitize_text(&raw_text);
    info!(
        "Character filtering stats: zero_width={}, unicode_tags={}, bidi={}, pua={}, control={}",
        filter_stats.zero_width_removed,
        filter_stats.unicode_tags_removed,
        filter_stats.bidi_control_removed,
        filter_stats.pua_removed,
        filter_stats.control_chars_removed
    );

    // Phase 4: Datamarking (optional)
    let datamark_value = if datamark {
        let dm = generate_datamark();
        info!("Generated datamark: {}", dm);
        Some(dm)
    } else {
        None
    };

    let processing_time_ms = start_time.elapsed().as_millis() as u64;

    // Format output
    let output_data = match format {
        Format::Text => format_text(&clean_text, datamark_value.as_deref()),
        Format::Json => format_json(
            &clean_text,
            &stats,
            &filter_stats,
            &extract_stats,
            processing_time_ms,
            datamark_value.as_deref(),
        )
        .map_err(|e| PdfsaniError::PdfParseError(format!("JSON serialization error: {}", e)))?,
    };

    write_output(output, output_data.as_bytes())?;

    // Success summary to stderr
    let threats_found = extract_stats.white_text_filtered
        + extract_stats.micro_text_filtered
        + extract_stats.offpage_text_filtered
        + extract_stats.ocg_text_filtered;
    let chars_removed = filter_stats.zero_width_removed
        + filter_stats.unicode_tags_removed
        + filter_stats.bidi_control_removed
        + filter_stats.pua_removed
        + filter_stats.control_chars_removed;

    let mut summary_parts: Vec<String> = vec![
        format!("pages={}", extract_stats.total_pages),
        format!("threats_filtered={}", threats_found),
        format!("chars_removed={}", chars_removed),
    ];
    if stats.metadata_removed {
        summary_parts.push("metadata=stripped".to_string());
    }
    let refs: Vec<&str> = summary_parts.iter().map(|s| s.as_str()).collect();
    print_summary(&refs);

    info!("Extract command completed successfully");
    Ok(())
}

/// Run the clean command
fn run_clean(input: &str, output_path: &std::path::Path) -> Result<()> {
    info!("Starting clean command");
    info!("Input: {}", input);
    info!("Output: {:?}", output_path);

    // Read input PDF
    let pdf_data = read_input(input)?;
    info!("Successfully read {} bytes of PDF data", pdf_data.len());

    // Load PDF once
    let mut doc = pdfsani::sanitizer::load_pdf(&pdf_data)?;

    // Phase 2: Structure-level sanitization (in-place)
    let sanitize_stats = pdfsani::sanitizer::sanitize_document(&mut doc);
    info!(
        "Structure sanitization: metadata_removed={}, forms_removed={}, annotations_removed={}, hidden_layers_removed={}",
        sanitize_stats.metadata_removed,
        sanitize_stats.forms_removed,
        sanitize_stats.annotations_removed,
        sanitize_stats.hidden_layers_removed,
    );

    // Phase 5: Content-stream level cleaning (in-place)
    let clean_stats = pdfsani::cleaner::clean_content_streams_doc(&mut doc)?;
    info!(
        "Content-stream cleaning: white={}, micro={}, offpage={}, ocg={}, zwc_bytes={}",
        clean_stats.white_text_filtered,
        clean_stats.micro_text_filtered,
        clean_stats.offpage_text_filtered,
        clean_stats.ocg_text_filtered,
        clean_stats.zwc_removed,
    );

    // Save once
    let final_pdf = pdfsani::sanitizer::save_pdf(&mut doc)?;

    // Write sanitized PDF to output file
    fs::write(output_path, &final_pdf).map_err(|e| PdfsaniError::WriteError {
        path: output_path.to_path_buf(),
        source: e,
    })?;

    // Success summary to stderr
    let threats_found = clean_stats.white_text_filtered
        + clean_stats.micro_text_filtered
        + clean_stats.offpage_text_filtered
        + clean_stats.ocg_text_filtered;

    let mut summary_parts: Vec<String> = vec![
        format!(
            "wrote {} ({} bytes)",
            output_path.display(),
            final_pdf.len()
        ),
        format!("threats_filtered={}", threats_found),
        format!("zwc_removed={}", clean_stats.zwc_removed),
    ];
    if sanitize_stats.metadata_removed {
        summary_parts.push("metadata=stripped".to_string());
    }
    if sanitize_stats.hidden_layers_removed > 0 {
        summary_parts.push(format!(
            "hidden_layers_removed={}",
            sanitize_stats.hidden_layers_removed
        ));
    }
    let refs: Vec<&str> = summary_parts.iter().map(|s| s.as_str()).collect();
    print_summary(&refs);

    info!(
        "Clean command completed: wrote {} bytes to {}",
        final_pdf.len(),
        output_path.display()
    );
    Ok(())
}
