package scanner

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/projectdiscovery/gologger"
)

// EndpointsMatchWithOptions extracts endpoints from byte data based on regex patterns
// The main extraction regex below must stay unchanged: noise reduction happens
// strictly in post-processing (README: "post-processing only; core regex unchanged").
func EndpointsMatchWithOptions(Body []byte, FilterExtensions []string, excluder *Excluder) []string {
	normalizedExts := ensureNormalizedExtensions(FilterExtensions)
	bodyStr := string(Body)

	matches := endpointsRe.FindAllStringSubmatch(bodyStr, -1)

	var cleanedMatches []string
	seenLines := make(map[string]struct{}, len(matches))
	pinLargeBody := len(Body) > largeBodyCloneThreshold

	for _, match := range matches {
		// The regex captures the URL/path in match[1]
		if len(match) > 1 {
			cleanedMatch := match[1]

			if !endpointCandidateAllowed(cleanedMatch, normalizedExts, excluder, false) {
				continue
			}

			// Check for duplicates; clone hits from large bodies so the input
			// buffer is not pinned by small substrings
			if _, dup := seenLines[cleanedMatch]; !dup {
				if pinLargeBody {
					cleanedMatch = strings.Clone(cleanedMatch)
				}
				cleanedMatches = append(cleanedMatches, cleanedMatch)
				seenLines[cleanedMatch] = struct{}{}
			}
		}
	}

	return cleanedMatches
}

// endpointCandidateAllowed runs the post-processing filters shared by the
// legacy regex extractor and EndpointsMatchDetailed. keepNumericMask keeps
// numeric input masks (e.g. "99/99/9999") so the AST triage can record them
// as DROPPED_NOISE instead of silently losing them.
func endpointCandidateAllowed(cleanedMatch string, normalizedExts []string, excluder *Excluder, keepNumericMask bool) bool {
	// Skip empty matches
	if cleanedMatch == "" {
		return false
	}

	// Skip giant encoded base64 blobs (e.g. window.atob("...") with / chars)
	if looksLikeBase64Blob(cleanedMatch) {
		return false
	}

	// Skip pure MIME type strings and media-type prefixes
	lower := asciiLower(cleanedMatch)
	if isMimeTypeString(lower) {
		return false
	}

	// Skip numeric/symbol input masks (99/99/9999, ##/##/####) without changing the main regex
	if !keepNumericMask && looksLikeNumericDateMask(cleanedMatch) {
		return false
	}

	// Skip date format placeholders (e.g. M/d/yyyy, YYYY-MM-DD) without changing the main regex
	if looksLikeDateFormatPlaceholder(cleanedMatch) {
		return false
	}

	// Skip RegExp.prototype fragments captured as paths, e.g. /.source, /.exec, /.test
	if looksLikeRegExpProtoFragment(cleanedMatch) {
		return false
	}

	// Skip JS regex literal tails, e.g. /g), /gi, /g, /g.test( (not /graph, /g.json)
	if looksLikeJSRegexTail(cleanedMatch) {
		return false
	}

	if strings.HasPrefix(cleanedMatch, "//") {
		return false
	}

	// Skip IANA timezone IDs (e.g. Europe/London, America/New_York, Etc/GMT-0)
	if looksLikeIANATimeZoneID(cleanedMatch) {
		return false
	}

	// Skip user-configured excludes
	if excluder.Match(cleanedMatch) {
		return false
	}

	// Check if the cleanedMatch has an excluded extension, ignoring
	// any query string or fragment (e.g. /app.js?v=1, /font.woff2#h)
	extCandidate := lower
	if i := strings.IndexAny(extCandidate, "?#"); i >= 0 {
		extCandidate = extCandidate[:i]
	}
	for _, ext := range normalizedExts {
		if hasExcludedExtension(extCandidate, ext) {
			return false
		}
	}

	return true
}

// EndpointOccurrence is a byte span and 1-based line number where an endpoint
// value appeared in the source body.
type EndpointOccurrence struct {
	Start int `json:"start"`
	End   int `json:"end"`
	Line  int `json:"line"`
}

// RegexEndpointHit is one unique regex endpoint candidate with bounded,
// scored contexts and the byte range/line of its best-scoring occurrence.
type RegexEndpointHit struct {
	Value       string               `json:"value"`
	Line        int                  `json:"line"`
	Contexts    []string             `json:"contexts,omitempty"`
	Start       int                  `json:"start"`
	End         int                  `json:"end"`
	Occurrences []EndpointOccurrence `json:"occurrences,omitempty"`
}

type scoredContext struct {
	text  string
	score int
	order int
}

// endpointHitBuilder accumulates distinct scored contexts and the best
// occurrence while scanning regex matches.
type endpointHitBuilder struct {
	hit           RegexEndpointHit
	contextScores []scoredContext
	bestScore     int
	bestOrder     int
	hasBest       bool
}

func (b *endpointHitBuilder) insertContext(ctx string, score int, order *int) {
	if ctx == "" {
		return
	}
	score = scoreContext(ctx)
	for _, c := range b.contextScores {
		if c.text == ctx {
			return
		}
	}
	c := scoredContext{text: ctx, score: score, order: *order}
	*order++
	b.contextScores = append(b.contextScores, c)

	// Order contexts by score (desc), discovery order on ties, keep top 3.
	sort.SliceStable(b.contextScores, func(i, j int) bool {
		if b.contextScores[i].score != b.contextScores[j].score {
			return b.contextScores[i].score > b.contextScores[j].score
		}
		return b.contextScores[i].order < b.contextScores[j].order
	})
	if len(b.contextScores) > 3 {
		b.contextScores = b.contextScores[:3]
	}
	b.hit.Contexts = b.hit.Contexts[:0]
	for _, c := range b.contextScores {
		b.hit.Contexts = append(b.hit.Contexts, c.text)
	}
}

func (b *endpointHitBuilder) considerBest(line, start, end, score, order int) {
	if !b.hasBest || score > b.bestScore || (score == b.bestScore && order < b.bestOrder) {
		b.hasBest = true
		b.bestScore = score
		b.bestOrder = order
		b.hit.Line = line
		b.hit.Start = start
		b.hit.End = end
	}
}

// EndpointsMatchDetailed extracts endpoint candidates with the same regex and
// filters as EndpointsMatchWithOptions, but retains up to 3 highest-scoring
// distinct bounded contexts per value and the line of the best occurrence.
func EndpointsMatchDetailed(body []byte, filterExts []string, excluder *Excluder, maxLines, maxChars int) []RegexEndpointHit {
	return endpointsMatchDetailed(body, filterExts, excluder, maxLines, maxChars, false)
}

func endpointsMatchDetailed(body []byte, filterExts []string, excluder *Excluder, maxLines, maxChars int, keepNumericMask bool) []RegexEndpointHit {
	normalizedExts := ensureNormalizedExtensions(filterExts)
	bodyStr := string(body)
	indices := endpointsRe.FindAllStringSubmatchIndex(bodyStr, -1)
	if len(indices) == 0 {
		return nil
	}

	pinLargeBody := len(body) > largeBodyCloneThreshold
	builders := make([]*endpointHitBuilder, 0, len(indices))
	byValue := make(map[string]*endpointHitBuilder, len(indices))
	contextOrder := 0

	line := 1
	linePos := 0

	for _, idx := range indices {
		if len(idx) < 4 {
			continue
		}
		start, end := idx[2], idx[3]
		if start < 0 || end < 0 || end > len(bodyStr) || start > end {
			continue
		}

		if start > linePos {
			line += strings.Count(bodyStr[linePos:start], "\n")
			linePos = start
		}

		value := bodyStr[start:end]
		if !endpointCandidateAllowed(value, normalizedExts, excluder, keepNumericMask) {
			continue
		}

		ctx := extractBoundedContext(bodyStr, start, end, maxLines, maxChars)
		if ctx == "" {
			ctx = bodyStr[start:end]
		}
		score := scoreContext(ctx)
		order := contextOrder
		if ctx != "" {
			contextOrder++
		}

		b := byValue[value]
		if b == nil {
			if pinLargeBody {
				value = strings.Clone(value)
				ctx = strings.Clone(ctx)
			}
			b = &endpointHitBuilder{hit: RegexEndpointHit{Value: value}}
			byValue[value] = b
			builders = append(builders, b)
		}

		if len(b.hit.Occurrences) < 32 {
			b.hit.Occurrences = append(b.hit.Occurrences, EndpointOccurrence{Start: start, End: end, Line: line})
		}
		b.insertContext(ctx, score, &contextOrder)
		b.considerBest(line, start, end, score, order)
	}

	out := make([]RegexEndpointHit, 0, len(builders))
	for _, b := range builders {
		out = append(out, b.hit)
	}
	return out
}

// looksLikeNumericDateMask reports pure numeric/symbol input masks such as
// "99/99/9999", "00/00/0000", or "##/##/####": two or more segments separated
// by '/' or '-' where every character is one of 9, 0, #, _.
func looksLikeNumericDateMask(s string) bool {
	if !strings.ContainsAny(s, "/-") {
		return false
	}
	var parts []string
	if strings.Contains(s, "/") && strings.Contains(s, "-") {
		return false
	}
	if strings.Contains(s, "/") {
		parts = strings.Split(s, "/")
	} else {
		parts = strings.Split(s, "-")
	}
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			switch p[i] {
			case '9', '0', '#', '_':
			default:
				return false
			}
		}
	}
	return true
}

// ParseContextWindow parses the "NL,MC" dual-bounded context grammar shared
// with -match-context (e.g. "2L,160C"). "0" or "" disables the context.
// Returns maxLines and maxChars; unspecified bounds are zero (meaning that
// bound is not applied).
func ParseContextWindow(spec string) (maxLines, maxChars int, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "0" {
		return 0, 0, nil
	}
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return 0, 0, fmt.Errorf("empty token in context window %q", spec)
		}
		if len(tok) < 2 {
			return 0, 0, fmt.Errorf("invalid context window token %q", tok)
		}
		unit := tok[len(tok)-1]
		numStr := strings.TrimSpace(tok[:len(tok)-1])
		numStr = strings.TrimPrefix(strings.TrimPrefix(numStr, "+"), "-")
		n, convErr := strconv.Atoi(numStr)
		if convErr != nil || n < 0 {
			return 0, 0, fmt.Errorf("invalid context window token %q", tok)
		}
		switch unit {
		case 'L', 'l':
			maxLines = n
		case 'C', 'c':
			maxChars = n
		default:
			return 0, 0, fmt.Errorf("invalid context window unit %q", tok)
		}
	}
	return maxLines, maxChars, nil
}

// extractBoundedContext returns context around body[start:end] spanning at
// most maxLines lines AND at most maxChars bytes on each side. Both bounds are
// clipped to UTF-8 rune boundaries. maxLines<=0 or maxChars<=0 means that bound
// is not applied; if both are <=0, "" is returned.
func extractBoundedContext(body string, start, end, maxLines, maxChars int) string {
	if start < 0 {
		start = 0
	}
	if end > len(body) {
		end = len(body)
	}
	if start > end {
		return ""
	}
	if maxLines <= 0 && maxChars <= 0 {
		return ""
	}

	// Line bounds: up to maxLines complete lines before and after the line
	// containing the match. Char bounds then clip each side to maxChars.
	left := start
	if maxLines > 0 {
		lineStart := strings.LastIndexByte(body[:start], '\n') + 1
		left = lineStart
		cur := lineStart
		for i := 0; i < maxLines && cur > 0; i++ {
			cur = strings.LastIndexByte(body[:cur-1], '\n') + 1
			left = cur
		}
	}
	right := end
	if maxLines > 0 {
		lineEnd := len(body)
		if nl := strings.IndexByte(body[end:], '\n'); nl >= 0 {
			lineEnd = end + nl
		}
		right = lineEnd
		cur := lineEnd
		for i := 0; i < maxLines && cur < len(body); i++ {
			nl := strings.IndexByte(body[cur+1:], '\n')
			if nl < 0 {
				right = len(body)
				cur = len(body)
				break
			}
			cur = cur + 1 + nl
			right = cur
		}
	}
	if maxChars > 0 {
		if start-left > maxChars {
			left = start - maxChars
		}
		if right-end > maxChars {
			right = end + maxChars
		}
	}
	for left < start && !utf8.RuneStart(body[left]) {
		left++
	}
	for right > end && right < len(body) && !utf8.RuneStart(body[right]) {
		right--
	}

	return body[left:right]
}

// scoreContext scores a context snippet: HTTP/routing call sites score high,
// UI/noise contexts are penalized.
func scoreContext(ctx string) int {
	if ctx == "" {
		return 0
	}
	lower := asciiLower(ctx)
	score := 0
	for _, p := range contextScoreHighSignals {
		if strings.Contains(lower, p) {
			score += 4
		}
	}
	for _, p := range contextScoreNoiseSignals {
		if strings.Contains(lower, p) {
			score -= 3
		}
	}
	return score
}

var contextScoreHighSignals = [...]string{
	"fetch(", "axios", ".post(", ".put(", ".patch(", ".delete(", ".get(",
	"request(", "url:", "endpoint", "route", "navigate(", "path:",
}

var contextScoreNoiseSignals = [...]string{
	"icon", "placeholder", "mask", "createasyncthunk", "classname", "data-testid",
}

// EndpointsMatch extracts endpoints from byte data, filtering out the given
// file extensions. Kept for backwards compatibility.
func EndpointsMatch(Body []byte, FilterExtensions []string) []string {
	return EndpointsMatchWithOptions(Body, NormalizeExtensions(FilterExtensions), nil)
}

// NormalizeExtensions normalizes a user-supplied extension list: trims spaces,
// lowercases, strips leading dots, drops empties, deduplicates.
func NormalizeExtensions(exts []string) []string {
	seen := make(map[string]struct{}, len(exts))
	normalized := make([]string, 0, len(exts))
	for _, ext := range exts {
		ext = strings.ToLower(strings.TrimSpace(ext))
		ext = strings.TrimPrefix(ext, ".")
		if ext == "" {
			continue
		}
		if _, dup := seen[ext]; dup {
			continue
		}
		seen[ext] = struct{}{}
		normalized = append(normalized, ext)
	}
	return normalized
}

// ensureNormalizedExtensions returns exts untouched when already normalized
// (the hot path from Scanner), avoiding extra allocations while keeping direct
// callers of EndpointsMatchWithOptions safe against ".js" or " PNG ".
func ensureNormalizedExtensions(exts []string) []string {
	for _, ext := range exts {
		if ext == "" || ext[0] == '.' || ext[len(ext)-1] == ' ' || ext[0] == ' ' || asciiLower(ext) != ext {
			return NormalizeExtensions(exts)
		}
	}
	return exts
}

// looksLikeBase64Blob reports whether a non-URL match is a long base64 string
// (e.g. window.atob("RAAQAAQARQ...") whose '/' characters trick the path regex).
func looksLikeBase64Blob(s string) bool {
	if len(s) < 128 || strings.Contains(s, "://") {
		return false
	}
	var slashes, upper, lower, digits int
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		case c >= '0' && c <= '9':
			digits++
		case c == '/':
			slashes++
		case c == '+' || c == '=' || c == '_' || c == '-':
			// valid base64 / base64url char
		default:
			// Any space, '.', '?', '#', etc. means it is not a pure base64 blob.
			return false
		}
	}
	return slashes >= 1 && upper >= 4 && lower >= 4 && digits >= 4
}

// hasExcludedExtension reports whether the (already lowercased, query/fragment
// stripped) string ends in "."+ext.
func hasExcludedExtension(lower string, ext string) bool {
	return strings.HasSuffix(lower, "."+ext)
}

// largeBodyCloneThreshold is the body size above which matched substrings are
// cloned so multi-MB inputs can be garbage-collected promptly.
const largeBodyCloneThreshold = 64 * 1024

// endpointsRe is the endpoint/URL extraction regex, compiled once.
// Its pattern is intentionally unchanged (see EndpointsMatchWithOptions).
var endpointsRe = mustCompileEndpointsRe()

func mustCompileEndpointsRe() *regexp.Regexp {
	pattern := strings.Join([]string{
		// Opening context - path must be inside a quoted string (after ' " or `)
		`(?:['` + "`" + `"]\s*|[=:]\s*['` + "`" + `"]|[,\[\{]\s*['` + "`" + `"])`,
		// Start main capture group
		`(`,

		// 1) Full URLs with protocol (http, https, ftp, wss, etc.)
		`[a-zA-Z][a-zA-Z0-9+.-]*://[^'` + "`" + `"]+(?:\?[^'` + "`" + `"]*)?(?:#[^'` + "`" + `"]*)?`,
		`|`,

		// 2) Absolute paths starting with / (including template variables)
		`/(?:\$\{[^}]+\}|[a-zA-Z0-9_.-])[^'` + "`" + `"]*`,
		`|`,

		// 3) Relative paths starting with ./ or ../
		`\.\.?/[^'` + "`" + `"]+`,
		`|`,

		// 4) API-like paths (word/word structure) - only when quoted or after assignment
		`[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_${}.-]+)+(?:\?[^'` + "`" + `"]*)?(?:#[^'` + "`" + `"]*)?`,
		`|`,

		// 5) Files with interesting extensions - only when quoted or after assignment
		// \b after extension ensures we don't match obj.access when the full identifier is obj.accessToken (RE2 has no lookahead)
		`[a-zA-Z0-9_-]+\.(?:php|asp|aspx|cfm|pl|jsp|json|js|action|html|htm|bak|do|txt|xml|xls|xlsx|key|env|pem|git|ovpn|log|secret|secrets|access|dat|db|sql|pwd|passwd|gitignore|properties|dtd|conf|cfg|config|configs|apk|cgi|sh|py|java|rb|rs|go|yml|yaml|toml|php4|zip|tar|gz|rar|7z|dochtml|doc|docx|csv|odt|ts|phtml|php5|pdf|vue|svelte|jsx|tsx|scss|sass|less|styl|wasm|dll|exe|bin|iso|dmg|pkg|deb|rpm|msi)\b(?:\?[^'` + "`" + `"]*)?`,
		`|`,

		// 6) Template literal paths with variables
		`\$\{[^}]+\}/[^'` + "`" + `"]*`,
		`|`,

		// 7) Protocol-relative URLs
		`//[a-zA-Z0-9.-]+(?:\.[a-zA-Z]{2,})?(?::[0-9]+)?(?:/[^'` + "`" + `"]*)?`,

		// End capture group
		`)`,
	}, "")

	re, err := regexp.Compile(pattern)
	if err != nil {
		gologger.Fatal().Msgf("Error compiling regex: %s", err)
	}
	return re
}

// excludeMimeTypes holds exact MIME-type strings dropped from results
// (matched case-insensitively against the lowercased finding).
var excludeMimeTypes = map[string]struct{}{
	"n/a":                               {},
	"next/router":                       {},
	"tls/ssl":                           {},
	"plain/text":                        {},
	"text/javascript":                   {},
	"application/x-www-form-urlencoded": {},
	"multipart/form-data":               {},
	"multipart/mixed":                   {},
	"multipart/alternative":             {},
	"text/partytown":                    {},
	"text/x-component":                  {},
	"text/css":                          {},
	"text/plain":                        {},
	"text/html":                         {},
	"text/xml":                          {},
	"text/csv":                          {},
	"text/markdown":                     {},
	"text/babel":                        {},
	"text/tsx":                          {},
	"text/jsx":                          {},
	"text/x-yaml":                       {},
	"text/yaml":                         {},
	"image/jpeg":                        {},
	"image/jpg":                         {},
	"image/png":                         {},
	"image/svg+xml":                     {},
	"image/gif":                         {},
	"image/tiff":                        {},
	"image/webp":                        {},
	"image/bmp":                         {},
	"image/x-icon":                      {},
	"image/vnd.microsoft.icon":          {},
	"image/heic":                        {},
	"image/heif":                        {},
	"audio/mpeg":                        {},
	"audio/wav":                         {},
	"audio/webm":                        {},
	"audio/aac":                         {},
	"audio/ogg":                         {},
	"audio/flac":                        {},
	"video/mp4":                         {},
	"video/mpeg":                        {},
	"video/webm":                        {},
	"video/ogg":                         {},
	"video/mp2t":                        {},
	"video/x-msvideo":                   {},
	"video/quicktime":                   {},
	"font/ttf":                          {},
	"font/woff":                         {},
	"font/woff2":                        {},
	"font/x-woff2":                      {},
	"font/x-woff":                       {},
	"font/otf":                          {},
	"application/font-woff":             {},
	"application/font-woff2":            {},
	"application/octet-stream":          {},
	"binary/octet-stream":               {},
	"application/pdf":                   {},
	"application/xml":                   {},
	"application/rss+xml":               {},
	"application/atom+xml":              {},
	"application/json":                  {},
	"application/ld+json":               {},
	"application/manifest+json":         {},
	"application/x-ndjson":              {},
	"application/graphql":               {},
	"application/x-font-ttf":            {},
	"application/x-font-otf":            {},
	"application/x-sh":                  {},
	"application/x-shellscript":         {},
	"application/x-httpd-php":           {},
	"application/x-perl":                {},
	"application/javascript":            {},
	"application/typescript":            {},
	"application/x-typescript":          {},
	"text/x-handlebars-template":        {},
	"text/x-gfm":                        {},
	"application/zip":                   {},
	"application/gzip":                  {},
	"application/x-gzip":                {},
	"application/x-tar":                 {},
	"application/x-bzip2":               {},
	"application/x-7z-compressed":       {},
	"application/x-rar-compressed":      {},
	"application/vnd.android.package-archive": {},
	"application/msword":                      {},
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document": {},
	"application/vnd.ms-excel": {},
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":         {},
	"application/vnd.ms-powerpoint":                                             {},
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": {},
}

// mediaTypePrefixes are case-insensitive prefixes dropped from results
// (checked against the lowercased finding).
var mediaTypePrefixes = [...]string{
	"application/",
	"text/",
	"video/",
	"image/",
	"audio/",
	"font/",
}

// isMimeTypeString reports whether the lowercased finding is a MIME type
// string rather than a URL or endpoint.
func isMimeTypeString(lower string) bool {
	if _, ok := excludeMimeTypes[lower]; ok {
		return true
	}
	for _, prefix := range mediaTypePrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// looksLikeDateFormatPlaceholder reports strings that are only date mask tokens (M, D, Y)
// separated by slashes or hyphens, e.g. "M/d/yyyy", "YYYY/MM/DD", "DD-M-YYYY".
func looksLikeDateFormatPlaceholder(s string) bool {
	if strings.Contains(s, "/") {
		parts := strings.Split(s, "/")
		return len(parts) >= 2 && segmentsOnlyDateTokens(parts)
	}
	if strings.Contains(s, "-") {
		parts := strings.Split(s, "-")
		return len(parts) >= 2 && segmentsOnlyDateTokens(parts)
	}
	return false
}

func segmentsOnlyDateTokens(parts []string) bool {
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, r := range p {
			switch r {
			case 'M', 'm', 'D', 'd', 'Y', 'y':
				continue
			default:
				return false
			}
		}
	}
	return true
}

// ianaTZAreaPrefixes are tz database top-level areas (first segment of Region/City IDs).
var ianaTZAreaPrefixes = map[string]struct{}{
	"Africa": {}, "America": {}, "Antarctica": {}, "Arctic": {}, "Asia": {},
	"Atlantic": {}, "Australia": {}, "Europe": {}, "Indian": {}, "Pacific": {}, "Etc": {},
}

func looksLikeIANATimeZoneID(s string) bool {
	// Real IANA timezone IDs never carry query strings, fragments, or file extensions.
	if strings.ContainsAny(s, "?#.") {
		return false
	}
	s = strings.TrimPrefix(s, "/")
	parts := strings.Split(s, "/")
	if len(parts) < 2 || len(parts) > 3 {
		return false
	}
	if _, ok := ianaTZAreaPrefixes[parts[0]]; !ok {
		return false
	}
	// Every IANA location segment starts with an uppercase ASCII letter
	// (e.g. Europe/London, America/New_York, America/Argentina/Buenos_Aires,
	// Etc/GMT-0), keeping real routes like /Asia/users or /Europe/login.
	for _, seg := range parts[1:] {
		if seg == "" || seg[0] < 'A' || seg[0] > 'Z' {
			return false
		}
	}
	return true
}

// regExpProtoMembers are RegExp.prototype members accessed with /.member.
var regExpProtoMembers = [...]string{
	"test", "exec", "source", "toString", "valueOf", "flags", "global",
	"ignoreCase", "multiline", "dotAll", "unicode", "sticky", "hasIndices", "compile",
}

// punctOrSpaceBytes are punctuation/whitespace bytes that may follow a
// RegExp.prototype member in a truncated regex fragment (e.g. /.source, or
// /.exec(). Identifier-continuation chars like "-" keep paths such as
// /.test-results.
func punctOrSpaceBytes(c byte) bool {
	switch c {
	case '(', ')', '[', ']', '{', '}', ',', ';', '.', ' ', '\t', '\r', '\n':
		return true
	}
	return false
}

// looksLikeRegExpProtoFragment is true for "/."+RegExp.prototype member at the
// start, when exact or followed by punctuation/whitespace (regex literal that
// lost its body, e.g. /.source, /.exec(, /.test). Keeps paths like /.test-results.
func looksLikeRegExpProtoFragment(s string) bool {
	if len(s) < 3 || s[0] != '/' || s[1] != '.' {
		return false
	}
	rest := s[2:]
	for _, member := range regExpProtoMembers {
		if !strings.HasPrefix(rest, member) {
			continue
		}
		tail := rest[len(member):]
		if tail == "" || punctOrSpaceBytes(tail[0]) {
			return true
		}
	}
	return false
}

// jsRegexFlags is the set of valid JS RegExp flag characters.
func isJSRegexFlag(c byte) bool {
	switch c {
	case 'd', 'g', 'i', 'm', 's', 'u', 'v', 'y':
		return true
	}
	return false
}

// jsRegexTailSeparators are single bytes that commonly follow regex literal
// flags in JS code (including beautifier parens and whitespace).
func isJSRegexTailSeparator(c byte) bool {
	switch c {
	case ',', ';', ')', ']', '}', ':', ' ', '\t', '\r', '\n':
		return true
	}
	return false
}

// knownJSRegexFlagSets are multi-char flag combinations treated as regex tails
// even at end-of-string, where no separator follows. Single-char strings like
// "/i" or "/d" are real-looking paths and are kept.
var knownJSRegexFlagSets = map[string]struct{}{
	"gi": {}, "ig": {}, "gm": {}, "mg": {},
	"gim": {}, "img": {}, "mgi": {}, "mig": {},
	"gims": {}, "gimsu": {}, "gimsuy": {}, "gimsuyd": {},
	"gu": {}, "ug": {}, "iu": {}, "ui": {}, "im": {}, "mi": {},
	"mu": {}, "um": {}, "su": {}, "us": {}, "yu": {}, "uy": {},
	"du": {}, "ud": {}, "gv": {}, "vg": {},
}

// looksLikeJSRegexTail is true for "/"+one_or_more_flag_letters+[sep] at the
// start (regex literal tail, e.g. /g), /gi;, /g.test(). At end-of-string it
// only matches known multi-char flag sets (/gi, /gimsuy), never /graph, /im/send.
func looksLikeJSRegexTail(s string) bool {
	if len(s) < 2 || s[0] != '/' || !isJSRegexFlag(s[1]) {
		return false
	}

	i := 1
	for i < len(s) && isJSRegexFlag(s[i]) {
		i++
	}
	flags := s[1:i]

	// End of string: only drop known multi-flag combos (e.g. /gi, /gimsuy);
	// single flags (/i, /d) and multi-flag prefixes of real paths stay.
	if i == len(s) {
		_, ok := knownJSRegexFlagSets[flags]
		return ok
	}

	rest := s[i:]
	if isJSRegexTailSeparator(rest[0]) {
		return true
	}
	if strings.HasPrefix(rest, "||") || strings.HasPrefix(rest, "&&") {
		return true
	}
	if rest[0] == '.' {
		return startsWithRegExpProtoMember(rest[1:])
	}
	return false
}

// startsWithRegExpProtoMember reports whether s starts with a RegExp.prototype
// member name followed by end-of-string or a non-identifier char (e.g. "test(").
func startsWithRegExpProtoMember(s string) bool {
	for _, member := range regExpProtoMembers {
		if !strings.HasPrefix(s, member) {
			continue
		}
		tail := s[len(member):]
		if tail == "" {
			return true
		}
		if !isIdentifierChar(tail[0]) {
			return true
		}
	}
	return false
}

func isIdentifierChar(c byte) bool {
	return c == '_' || c == '$' ||
		(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}
