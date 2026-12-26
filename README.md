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
- **Endpoint noise reduction** (post-processing only; core regex unchanged): date masks, numeric input masks, IANA timezones, common JS regex artifacts, MIME-like strings, and configurable extension filtering
- **Hybrid AST endpoint triage (`-ast`)**: pure-Go [jsluice](https://github.com/praetorian-inc/jsluice) / tree-sitter AST pass combined with the regex pass, classifying findings into deterministic `API_ENDPOINT`, `CLIENT_ROUTE`, `AMBIGUOUS`, and `DROPPED_NOISE` buckets with dual-bounded context windows and per-file size/panic guards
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
| `-ast` | | Enable hybrid AST + regex endpoint analyzer and deterministic 4-bucket triage |
| `-ep-context` | | Dual-bounded endpoint context window, `NL,MC` grammar (default `2L,160C`; `0` disables) |
| `-ambiguous-tsv` | | Write only `AMBIGUOUS` items across all scanned files to a compact TSV file |
| `-include-noise` | | Include `DROPPED_NOISE` items in `-ast` JSON/console output |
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

### AST endpoint triage (`-ast`)

`-ast` runs a pure-Go tree-sitter/jsluice AST pass alongside the unchanged regex extraction and sorts the results into four deterministic buckets:

- **`API_ENDPOINT`** — confirmed HTTP calls (`fetch`, XHR, jQuery, `axios.*`, API-client heuristics) with `method`, `query_params`, `body_params`, `headers`, `content_type`, `source_type`, `line`, and bounded `context`.
- **`CLIENT_ROUTE`** — confirmed SPA routes (`<Route path>`, `<Link to>`, `<NavLink to>`, `<Navigate to>`, `navigate()`/`router.push()`/`router.replace()`, route config objects with `path` + `element|component|lazy`).
- **`AMBIGUOUS`** — regex catches the AST could not prove API, route, or noise; carries a short `ast_hint` (e.g. `const:EP`, `argOf:customBridge.invoke`) and up to 3 scored bounded contexts.
- **`DROPPED_NOISE`** — regex hits excluded by their AST role (JSX noise attributes, `createAsyncThunk`/`console.*`/`Error` calls, noise object keys such as `mask`/`icon`/locale keys). Omitted unless `-include-noise` is set.

Per-file guards: parsing is wrapped in `recover()` and files larger than 5 MB skip the AST pass, falling back cleanly to the regex pass. Context windows (`-ep-context`, default `2L,160C`) are bounded by both lines and bytes per side so 1-line minified bundles stay small.

```bash
# Hybrid AST triage, human output
extractify -f ./dist/ -ast -ee

# Structured JSON with summary counts and per-target buckets
extractify -f ./dist/ -ast -json -include-noise > triage.json

# Export ambiguous items for single-shot LLM batch triage (TSV: id, value, file:line, ast_hint, context)
extractify -f ./dist/ -ast -ee -ambiguous-tsv ambiguous.tsv

# Disable context capture for maximum token savings
extractify -f ./dist/ -ast -json -ep-context 0
```

With `-ast` and `-json`/`-o`, output is a JSON object with `summary` (bucket counts) and `targets`, each holding `source` plus `api_endpoints`, `client_routes`, `ambiguous`, and (with `-include-noise`) `dropped_noise`.

### Cross-file wrapper resolution (2-pass engine)

When `-ast` scans a directory, Extractify runs a deterministic 2-pass, cross-file engine at 0 LLM tokens:

1. **Pass 1 (index)** — each JS/TS file is parsed once; only lightweight strings/structs are retained and the syntax tree is released before the next file, so memory stays bounded on 2,000+ unpacked Webpack/Next.js/Vite modules. The `CrossFileIndex` records:
   - exported string constants, templates, concatenations, and flat string-map objects (`ENDPOINTS.USERS`), plus 1-hop `export { X } from "./module-Y.js"` re-exports;
   - exported HTTP wrapper functions/arrows/class methods/object properties that call a known sink (`fetch`, `axios`, `XHR.open`, `$fetch`, `ofetch`, `ky`, `this.http.*`, or a file-local `axios.create`/`ky.create`/`ofetch.create` instance) with a URL argument derived from one of their own parameters — positional or options-object (`path`/`url`/`endpoint`/`uri`/`route`) — including 1-hop wrapper chaining (wrapper B calling imported wrapper A and inheriting A's `BaseURL`/sink);
   - exported React Context providers/hooks that call `createContext`/`useContext` as `indirect_wrappers` for optional Serena LSP follow-up.
   - files are indexed by normalized relative path and by numeric Webpack module ID (`module-200.js` → `"200"`).
   - **raw Webpack/Next.js chunks** (not Wakaru-unpacked): inline module factories like `{ 43215: function(e,t,n){...} }` inside `__LOADABLE_LOADED_CHUNKS__`/`webpackChunk*.push`, exports through `n.d(t, { aG: () => local })` / `n.d(t, {}, { ... })`, and numeric `n(43215)` requires are indexed too. Inline module wrappers are reported as `<moduleID>.<export>` (e.g. `43215.aG`) and resolved across chunk files by module ID.
2. **Pass 2 (resolve)** — each file's ESM namespace/named/default imports, CommonJS `require("...")`, and Wakaru numeric `require(200)` bindings are resolved against the index. Wrapper call sites (`Ds.aG(...)`, `aG(...)`, `req({ path, ... })`, `export default { aG: ... }` property calls, aliased imports) are evaluated with 1-hop cross-file constant folding in templates, `+` concatenation, array `.join("/")`, and direct arguments. Unresolved runtime variables stay as `${varName}`.

Resolved calls are emitted directly into `API_ENDPOINT` with `source_type: "wrapper:<targetFile>#<exportName>"` (for example `wrapper:module-200.js#aG`) even when the resolved path has no slash or remains a template (`https://api.example.com/v1/orders/${fg}`), and the consumed call-site strings/templates are classified so they are not duplicated into `AMBIGUOUS`. Calls to unrelated imported helpers that never invoke an HTTP sink are never promoted.

`AMBIGUOUS` output is bounded: `ast_hint` values are collapsed to a single line and capped (anonymous/IIFE callees show as `<anonymous>` instead of echoing the function body), and contexts are limited by `-ep-context` (`2L,160C` default), so large minified bundles do not dump source text into console or JSON output.

With `-ast -json` in directory mode, two optional fields are added (omitted when empty):

- **`detected_wrappers`** — `file`, `export_name`, `method`, `base_url`, `param_style` (`positional` or `options_object`), and `line`.
- **`indirect_wrappers`** — `file`, `export_name`, `kind` (`react_context_hook`), `line`, and bounded `context`.

They appear both as top-level document arrays and on each per-file target.

### GraphQL AST & persisted queries (`rpc_and_realtime`)

`-ast` also deterministically extracts compiled GraphQL documents and persisted-query metadata:

- **`graphql_ast`** — compiled `graphql-tag` / Apollo `DocumentNode` object literals containing `kind: "OperationDefinition"`. Emits `operation` (`query`/`mutation`/`subscription`, default `query`), `name_or_url` (`name.value`, or `anonymous:<firstRootField>`), `method: "POST"`, `variables` from `variableDefinitions`, and `root_fields` from `selectionSet.selections` (`__typename` excluded). Fragment definitions, `possibleTypes` schema maps, and bare `Field` objects are ignored.
- **`graphql_persisted`** — Apollo APQ / urql persisted-query payloads carrying `operationName` plus a sibling from `{query, variables, extensions, persistedQuery, sha256Hash, documentId}`. Emits `sha256_hash` (from `extensions.persistedQuery.sha256Hash`, `persistedQuery.sha256Hash`, `sha256Hash`, or `documentId`) and `variables` from the `variables` object.
- **`graphql_operation`** — operation payloads with `operationName` + `query` but no persisted hash; `operation` is inferred from the query string (`query`/`mutation`/`subscription`) or `operationName` mutation verb, else `unknown`.

Standalone `{ sha256Hash, name|operationName|id }` descriptors are also matched. Hits are deduplicated per file by `(operation, name_or_url)`, merging `variables`, `root_fields`, and `sha256_hash` across AST and persisted metadata. Telemetry/logging objects with only `operationName` are ignored.

Output appears as `rpc_and_realtime` on each `-ast -json` target and at the top level, with `summary.rpc_and_realtime` counting hits. Each hit carries `kind`, `operation`, `name_or_url`, `method`, `variables`, `root_fields`, `sha256_hash`, `line`, and bounded `context`.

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
