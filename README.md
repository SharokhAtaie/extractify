# Extractify

Extractify extracts **endpoints**, **URLs**, and **secrets** from JavaScript and other text—via HTTP URLs, local files, or directories. It is aimed at security reviews, reconnaissance, and quick asset discovery.

## Features

- **Concurrent scanning** for URL lists (configurable workers)
- **Multiple inputs**: single URL, URL list file, directory walk, or stdin
- **Selectable extractors**: endpoints (`-ee`), URLs (`-eu`), secrets (`-es`), or all (`-ea` / default)
- **Secret engine powered by [betterleaks](https://github.com/betterleaks/betterleaks)**: 500+ maintained rules plus extractify extras, Aho-Corasick keyword prefilters, entropy and assignment guards, confidence classification, and optional base64/hex decode passes
- **JSON output**: write with `-o` or print to stdout with `-json` (`-j`)
- **Cross-file deduplication** with `-dedup` (first occurrence wins)
- **Custom secret rules**: native betterleaks TOML (`-p rules.toml`) or legacy extractify JSON (`-p patterns.json`)
- **Endpoint noise reduction** (post-processing only; core regex unchanged): date masks, IANA timezones, common JS regex artifacts, MIME-like strings, and configurable extension filtering
- **Configurable excludes** for URL/endpoint findings (substring, glob, or regex) and directory/binary file skipping

## Installation

```bash
go install github.com/SharokhAtaie/extractify@latest
```

## Usage

Run `extractify -h` for the full flag list. Common flags:

| Flag | Short | Description |
|------|-------|-------------|
| `-url` | `-u` | Scan one URL |
| `-list` | `-l` | File of URLs (whitespace-separated) |
| `-file` | `-f` | File or directory to scan |
| `-endpoints` | `-ee` | Include endpoints |
| `-urls` | `-eu` | Include URLs |
| `-secrets` | `-es` | Include secrets |
| `-all` | `-ea` | All extract types |
| `-output` | `-o` | Write **JSON** to file |
| `-json` | `-j` | JSON to **stdout** when `-o` is omitted; with `-o`, JSON file only (no human-readable console) |
| `-dedup` | | Deduplicate URLs, endpoints, and secret **match strings** across sources (first occurrence wins; JSON omits rows with nothing left) |
| `-no-color` | `-nc` | Plain terminal output |
| `-concurrent` | `-c` | Workers for URL mode (default `10`) |
| `-timeout` | `-t` | HTTP timeout seconds (default `20`) |
| `-header` | `-H` | Custom request header (`Name: value`) |
| `-patterns` | `-p` | Custom secret rules file: `.toml` (betterleaks config) or legacy `.json` patterns |
| `-min-confidence` | | Minimum secret confidence level (`low`, `medium`, `high`; default `medium` = low/info findings dropped) |
| `-decode-depth` | | Recursive decode passes (e.g. base64/hex) when scanning secrets (default `0` = off) |
| `-match-context` | | Capture surrounding context per secret (betterleaks grammar, e.g. `1L` or `1L,40C`) |
| `-filter-extension` | `-fe` | Comma-separated extensions to drop from endpoint hits (default `woff2,js,png,svg,webp,mp3,ttf,tsx,json`) |
| `-exclude` | `-ex` | Comma-separated URL/endpoint exclude patterns (substring, glob, or `re:regex`) |
| `-exclude-file` | `-ef` | File of exclude patterns (one per line, `#` comments) |
| `-no-default-excludes` | | Disable built-in default URL/endpoint excludes (e.g. `w3.org`) |
| `-exclude-dir` | `-ed` | Additional directory names to skip in `-f` directory mode |
| `-scan-all-files` | | Disable default directory and binary file skipping in `-f` mode |
| `-version` | `-V` | Print version and exit |

### Extract types

- You can combine `-ee`, `-eu`, and `-es` (e.g. `-ee -es` for endpoints and secrets only).
- If you pass **none** of `-ee`, `-eu`, `-es`, and **not** `-ea`, behavior is the same as **all** types (default).
- `-ea` explicitly enables all three.

### JSON output

- Output is a **JSON array** of objects. Each object has `source` (file path or URL) and only non-empty fields among `urls`, `endpoints`, and `secrets` (for the extract types you enabled).
- Sources with **no** findings for the enabled types are **skipped** in JSON (no empty arrays).
- With **`-dedup`**, values are unique **globally** across the run; each string appears under the **first** source that still lists it after deduplication.

### Human-readable output

- Default (no `-o`, no `-json`): colored sections per source; **empty categories are silent** (no “no results” lines).
- **`-dedup`**: human output is printed **after** the run, using deduplicated data (same ordering rules as JSON).

### Basic examples

```bash
# Scan a URL (all extract types, human output)
extractify -u https://example.com

# Endpoints only, JSON on stdout
extractify -f ./app.js -ee -json

# Directory: secrets only, write JSON file
extractify -f ./dist/ -es -o secrets.json

# All types, dedupe across files, save JSON
extractify -f ./js/ -dedup -o findings.json

# URL list, 20 workers, custom header
extractify -l urls.txt -c 20 -H "Cookie: session=abc"

# Pipe URLs
cat urls.txt | extractify -eu -json
```

### Exclude patterns

`-exclude` / `-ex` and `-exclude-file` / `-ef` drop matching **URLs and endpoints** from results (secrets are never excluded):

- Plain text matches case-insensitively as a **substring**: `goog.`, `schema.org`
- Patterns with `*` or `?` are **globs** (case-insensitive; `*` crosses `/`): `*goog*`, `*.svg`, `countries.json*`
- `re:` prefixes a **Go regular expression**: `re:^/internal/`

Exclude files take one pattern per line; blank lines and `# comments` are ignored:

```text
# vendor noise
w3.org
*goog*
re:^/chunk-[0-9a-f]+\.
```

In `-f` directory mode, extractify skips `node_modules`, `.git`, `.svn`, `.hg`, `.idea`, `.vscode` (add more with `-ed`), binary asset extensions (fonts, images, audio/video, archives, executables), and files whose first 8 KB contain a NUL byte. Use `-scan-all-files` to disable all of this.

### Examples

```bash
# Exclude vendor noise inline
extractify -f ./js/ -fe woff2,js,png -ex "goog.,countries.json" -dedup

# Exclude file
extractify -f ./js/ -ef excludes.txt -dedup -j
```

## Custom secret rules

`-p` accepts two formats, chosen by extension:

### Native betterleaks TOML (`.toml`)

Full betterleaks config power: custom rules, `keywords` for fast prefilters, per-rule `filter` expressions, `valueGroup`, and `[extend]` to build on the default ruleset (including `disabledRules`).

```toml
title = "my rules"

# Build on the default ruleset and turn off what you do not want:
[extend]
useDefault = true
disabledRules = ["jwt"]

[[rules]]
id = "internal-api-key"
description = "Internal API key"
regex = '''internal_[0-9a-f]{32}'''
keywords = ["internal_"]
```

Rules without `[extend]` are additive on top of the defaults (a rule with the same ID as a built-in overrides it).

### Legacy extractify JSON (`.json`)

The original extractify schema still works and is converted to betterleaks rules; `FalsePositives` become per-rule filters and `Poc` joins the description:

```json
[
  {
    "Name": "Custom API Key",
    "Description": "Custom API Key Pattern",
    "Regex": "api_key['\"]?\\s*[:=]\\s*['\"]([0-9a-zA-Z]{32})['\"]",
    "FalsePositives": ["example", "test"],
    "Poc": "Proof of concept example"
  }
]
```

```bash
extractify -u https://example.com -p patterns.json
```

### Secret rule audit

extractify previously shipped ~79 hand-maintained regexes. betterleaks' default ruleset covers most of them; the remainder (bare-token formats the default rules only detect with assignment context, plus the js-miner catch-all) ship embedded as `scanner/extra_rules.toml`. Notable mappings:

| Old extractify pattern | betterleaks rule |
|---|---|
| AWS API Key / Secret / Session | `aws-access-token`, `aws-secret-access-key`, extra `aws-session-token` |
| Github PAT / OAuth / App / Refresh | `github-pat`, `github-oauth`, `github-app-token`, extra rules |
| Slack tokens / webhooks | `slack-*` rules, `discord-webhook-url`, `microsoft-teams-webhook` |
| JWT | `jwt`, `jwt-base64` (entropy-filtered) |
| Generic Keys | `generic-api-key`, `generic-password`, `generic-credential-uri` |
| Google OAuth `ya29.` | extra `google-oauth-access-token` |
| New Relic bare prefixes (`nrak-`, `nrii-`, …) | extra rules (default rules require `newrelic` context) |

Rule names in output are betterleaks rule IDs (e.g. `github-pat`); extractify extras use slug IDs (e.g. `secrets-from-js-miner`).

### Tuned for JavaScript recon

extractify drops default rules that mostly match UI text in bundles: `generic-password` and `generic-username` are disabled out of the box (a custom `-p rules.toml` rule reusing the ID re-enables it), and `-min-confidence` defaults to `medium`, so low-confidence heuristic rules (`generic-api-key`, etc.) stay silent unless you pass `-min-confidence low`. Pass `-min-confidence high` for provider-rules-only output on JavaScript corpora.

## Development

Requires **Go 1.26+** (the toolchain is downloaded automatically by Go when building).

```bash
go test ./... -race
go build -o extractify .
```

## License

This project is licensed under the MIT License—see the LICENSE file.

## Acknowledgments

- [betterleaks](https://github.com/betterleaks/betterleaks) — secret detection engine and ruleset (MIT)
- [Cariddi](https://github.com/edoardottt/cariddi) — original secret detection patterns (ported to `scanner/extra_rules.toml`)
- [LinkFinder](https://github.com/GerbenJavado/LinkFinder) — endpoint extraction ideas
