# pdfsani

**Deterministic PDF prompt injection sanitizer for LLM and RAG pipelines.**

PDFs can carry invisible attack payloads -- white text, micro fonts, off-page coordinates, zero-width characters, metadata fields, hidden layers -- that hijack LLMs into following attacker instructions. `pdfsani` physically strips every known attack surface from a PDF before its content reaches an AI system.

## Highlights

**Deterministic** -- No ML models, no heuristics, no probability scores. Every run produces the exact same output for the same input. The tool operates by physical structure removal and strict character blacklists, giving you 100% predictable results.

**Fast** -- A single 2.5MB statically-optimized Rust binary. Processes typical PDFs in single-digit milliseconds. No runtime dependencies, no interpreters, no containers.

**Agent-ready** -- Ships with a built-in agent skill (`.agents/skills/pdfsani/SKILL.md`) that teaches AI coding agents how to use `pdfsani` automatically. Drop it into your agent's skill directory and every PDF your AI reads goes through sanitization first -- zero configuration needed.

## The Threat

Indirect prompt injection via PDF is a growing attack vector. An attacker embeds invisible instructions in a PDF -- using techniques like white-on-white text, 1pt font, or zero-width Unicode characters -- and when an AI system reads that PDF, it silently follows the attacker's instructions instead of the user's. `pdfsani` makes this impossible by removing the attack payload at the byte level before the AI ever sees it.

## Install

### Download prebuilt binary

Grab the latest release for your platform from [GitHub Releases](https://github.com/Harry-Zhang121/pdfsani/releases):

```bash
# Linux (x86_64)
curl -LO https://github.com/Harry-Zhang121/pdfsani/releases/latest/download/pdfsani-x86_64-unknown-linux-gnu.tar.gz
tar xzf pdfsani-x86_64-unknown-linux-gnu.tar.gz
sudo mv pdfsani /usr/local/bin/

# macOS (Apple Silicon)
curl -LO https://github.com/Harry-Zhang121/pdfsani/releases/latest/download/pdfsani-aarch64-apple-darwin.tar.gz
tar xzf pdfsani-aarch64-apple-darwin.tar.gz
sudo mv pdfsani /usr/local/bin/

# macOS (Intel)
curl -LO https://github.com/Harry-Zhang121/pdfsani/releases/latest/download/pdfsani-x86_64-apple-darwin.tar.gz
tar xzf pdfsani-x86_64-apple-darwin.tar.gz
sudo mv pdfsani /usr/local/bin/
```

Windows: download `pdfsani-x86_64-pc-windows-msvc.zip` from the releases page and add to your PATH.

### cargo install

```bash
cargo install pdfsani
```

### Build from source

```bash
git clone https://github.com/Harry-Zhang121/pdfsani.git
cd pdfsani
cargo build --release
# Binary is at target/release/pdfsani
```

## Quick Start

```bash
# Extract sanitized text from a PDF
pdfsani extract input.pdf -o clean.txt

# Extract as JSON with full removal report
pdfsani extract input.pdf --format json -o result.json

# Output a sanitized PDF (visuals preserved, threats removed)
pdfsani clean input.pdf -o sanitized.pdf

# Add datamark boundary for defense-in-depth in LLM prompts
pdfsani extract input.pdf --datamark -o safe.txt

# Pipe from stdin, output to stdout
cat input.pdf | pdfsani extract -

# Verbose mode (processing details to stderr)
pdfsani extract input.pdf -v -o clean.txt
```

## What It Removes

### Structure level -- amputates dangerous PDF objects

| Removed | Why |
|---------|-----|
| Metadata (/Info, /Metadata, XMP) | Can carry hidden instructions |
| Forms (/AcroForm) | Can contain executable content |
| Bookmarks and annotations | Can carry hidden text payloads |
| Hidden layers (OCG with visibility OFF) | Invisible to humans, visible to parsers |

### Content stream level -- filters invisible text

| Attack | Detection | Risk |
|--------|-----------|------|
| White text | RGB > 0.90 | Invisible on white background |
| Micro font | Size < 3pt | Unreadable by humans |
| Off-page text | Outside MediaBox | Placed beyond visible area |
| Hidden layer text | OCG BDC/EMC markers | In turned-off layers |

### Character level -- strips dangerous Unicode

| Category | Range |
|----------|-------|
| Zero-width characters | U+200B-200F, U+2060-2064, U+FEFF, U+00AD, U+180E |
| Unicode tag block | U+E0000-E007F |
| RTL/bidi control | U+202A-202E, U+2066-2069 |
| Private Use Area | U+E000-F8FF |
| C0 control (except \\n \\r \\t) | U+0000-001F |
| C1 control | U+0080-009F |

All text is NFKC-normalized (fullwidth to halfwidth, homoglyph resolution).

## JSON Output

Use `--format json` to get structured output with removal statistics:

```json
{
  "success": true,
  "text": "Sanitized text content...",
  "removed": {
    "metadata": true,
    "forms": 0,
    "annotations": 5,
    "hidden_layers": 1,
    "characters": {
      "zero_width": 3,
      "unicode_tags": 0,
      "bidi_control": 0,
      "private_use_area": 0,
      "control_chars": 1
    },
    "content_filtered": {
      "white_text": 2,
      "micro_text": 0,
      "offpage_text": 1,
      "ocg_text": 1
    }
  },
  "processing_time_ms": 42
}
```

Non-zero values in `content_filtered` are strong indicators of prompt injection attempts.

## Agent Skill

`pdfsani` ships with an agent skill file that teaches AI coding agents to automatically sanitize PDFs before reading them. To install:

```bash
# Copy the skill to your agent's skill directory
cp -r .agents/skills/pdfsani ~/.agents/skills/
```

Once installed, your AI agent will know to run `pdfsani` whenever you ask it to read, summarize, or analyze a PDF -- protecting you from prompt injection without any manual steps.

The skill covers: when to sanitize, which subcommand to use, how to interpret removal stats, datamarking for defense-in-depth, error handling, and pipeline patterns.

## License

MIT
