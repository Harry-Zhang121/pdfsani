<div align="center">

# pdfsani

**Deterministic PDF prompt injection sanitizer for LLM and RAG pipelines.**

[![CI](https://github.com/Harry-Zhang121/pdfsani/actions/workflows/ci.yml/badge.svg)](https://github.com/Harry-Zhang121/pdfsani/actions/workflows/ci.yml)
[![Release](https://github.com/Harry-Zhang121/pdfsani/actions/workflows/release.yml/badge.svg)](https://github.com/Harry-Zhang121/pdfsani/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Rust](https://img.shields.io/badge/Rust-stable-orange.svg)](https://www.rust-lang.org)

[English](README.md) | [中文](README_CN.md)

---

Indirect prompt injection via PDF is a growing attack vector. An attacker embeds invisible instructions in a PDF -- white-on-white text, 1pt font, zero-width Unicode characters, hidden layers, metadata payloads -- and when an AI system reads that PDF, it silently follows the attacker's instructions instead of the user's. `pdfsani` physically strips every known attack surface from a PDF at the byte level before its content ever reaches an AI system, making this class of attack impossible.

</div>

## Highlights

<table>
<tr>
<td width="33%" valign="top">

### Deterministic

No ML models, no heuristics, no probability scores. Every run produces the exact same output for the same input. Physical structure removal + strict character blacklists = **100% predictable results**.

</td>
<td width="33%" valign="top">

### Blazing Fast

A single **2.5MB** statically-optimized Rust binary. Processes typical PDFs in **single-digit milliseconds**. No runtime dependencies, no interpreters, no containers.

</td>
<td width="33%" valign="top">

### Agent-Ready

Ships with a built-in **agent skill** that teaches AI coding agents to use `pdfsani` automatically. Drop it in and every PDF your AI reads is sanitized first -- **zero config**.

</td>
</tr>
</table>

## Install

### Download prebuilt binary

Grab the latest release for your platform from [GitHub Releases](https://github.com/Harry-Zhang121/pdfsani/releases):

<details>
<summary><b>Linux (x86_64)</b></summary>

```bash
curl -LO https://github.com/Harry-Zhang121/pdfsani/releases/latest/download/pdfsani-x86_64-unknown-linux-gnu.tar.gz
tar xzf pdfsani-x86_64-unknown-linux-gnu.tar.gz
sudo mv pdfsani /usr/local/bin/
```

</details>

<details>
<summary><b>macOS (Apple Silicon)</b></summary>

```bash
curl -LO https://github.com/Harry-Zhang121/pdfsani/releases/latest/download/pdfsani-aarch64-apple-darwin.tar.gz
tar xzf pdfsani-aarch64-apple-darwin.tar.gz
sudo mv pdfsani /usr/local/bin/
```

</details>

<details>
<summary><b>macOS (Intel)</b></summary>

```bash
curl -LO https://github.com/Harry-Zhang121/pdfsani/releases/latest/download/pdfsani-x86_64-apple-darwin.tar.gz
tar xzf pdfsani-x86_64-apple-darwin.tar.gz
sudo mv pdfsani /usr/local/bin/
```

</details>

<details>
<summary><b>Windows (x86_64)</b></summary>

Download `pdfsani-x86_64-pc-windows-msvc.zip` from the [releases page](https://github.com/Harry-Zhang121/pdfsani/releases), extract, and add to your PATH.

</details>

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

## Agent Skill

> **This is the recommended way to use `pdfsani`** -- let your AI agent handle sanitization automatically.

`pdfsani` ships with an agent skill file that teaches AI coding agents to automatically sanitize PDFs before reading them. To install:

```bash
cp -r .agents/skills/pdfsani ~/.agents/skills/
```

Once installed, your AI agent will know to run `pdfsani` whenever you ask it to read, summarize, or analyze a PDF -- protecting you from prompt injection without any manual steps.

The skill covers: when to sanitize, which subcommand to use, how to interpret removal stats, datamarking for defense-in-depth, error handling, and pipeline patterns.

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

`pdfsani` operates at three levels of defense, ensuring no attack vector survives:

<details open>
<summary><b>Structure level -- amputates dangerous PDF objects</b></summary>

| Removed | Why |
|---------|-----|
| Metadata (/Info, /Metadata, XMP) | Can carry hidden instructions |
| Forms (/AcroForm) | Can contain executable content |
| Bookmarks and annotations | Can carry hidden text payloads |
| Hidden layers (OCG with visibility OFF) | Invisible to humans, visible to parsers |

</details>

<details open>
<summary><b>Content stream level -- filters invisible text</b></summary>

| Attack | Detection | Risk |
|--------|-----------|------|
| White text | RGB > 0.90 | Invisible on white background |
| Micro font | Size < 3pt | Unreadable by humans |
| Off-page text | Outside MediaBox | Placed beyond visible area |
| Hidden layer text | OCG BDC/EMC markers | In turned-off layers |

</details>

<details open>
<summary><b>Character level -- strips dangerous Unicode</b></summary>

| Category | Range |
|----------|-------|
| Zero-width characters | U+200B-200F, U+2060-2064, U+FEFF, U+00AD, U+180E |
| Unicode tag block | U+E0000-E007F |
| RTL/bidi control | U+202A-202E, U+2066-2069 |
| Private Use Area | U+E000-F8FF |
| C0 control (except \n \r \t) | U+0000-001F |
| C1 control | U+0080-009F |

All text is NFKC-normalized (fullwidth to halfwidth, homoglyph resolution).

</details>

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

> Non-zero values in `content_filtered` are strong indicators of prompt injection attempts.

## License

MIT
