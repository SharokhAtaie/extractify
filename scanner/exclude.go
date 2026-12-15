package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Excluder matches findings that should be dropped from URL/endpoint results.
// Patterns are compiled once at construction; Match is safe for concurrent use.
// Pattern syntax (case-insensitive):
//   - "re:<regex>"  -> Go regular expression
//   - "a*b?c"       -> glob (contains * or ?; * crosses path separators)
//   - anything else -> case-insensitive substring
type Excluder struct {
	substrings []string // pre-lowercased
	regexes    []*regexp.Regexp
}

// DefaultEndpointExcludes returns the built-in noise patterns applied to
// URL/endpoint findings unless -no-default-excludes is set.
func DefaultEndpointExcludes() []string {
	return []string{"w3.org"}
}

// NewExcluder compiles patterns into an Excluder. Invalid patterns are skipped
// and returned as errors so callers can warn instead of failing the whole run.
// Returns a nil Excluder (Match always false) when no valid patterns exist.
func NewExcluder(patterns []string) (*Excluder, []error) {
	ex := &Excluder{}
	var errs []error

	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}

		switch {
		case strings.HasPrefix(p, "re:"):
			re, err := regexp.Compile(strings.TrimSpace(p[3:]))
			if err != nil {
				errs = append(errs, fmt.Errorf("invalid exclude regex %q: %w", p, err))
				continue
			}
			ex.regexes = append(ex.regexes, re)
		case strings.ContainsAny(p, "*?"):
			re, err := compileGlob(p)
			if err != nil {
				errs = append(errs, fmt.Errorf("invalid exclude glob %q: %w", p, err))
				continue
			}
			ex.regexes = append(ex.regexes, re)
		default:
			ex.substrings = append(ex.substrings, strings.ToLower(p))
		}
	}

	return ex, errs
}

// compileGlob converts a glob (* and ?) into an anchored case-insensitive
// regex. * matches any run of characters including path separators.
func compileGlob(g string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString(`(?i)^`)
	for _, r := range g {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString(`$`)
	return regexp.Compile(b.String())
}

// Match reports whether s hits any exclude rule. A nil Excluder matches nothing.
func (e *Excluder) Match(s string) bool {
	if e == nil {
		return false
	}

	if len(e.substrings) > 0 {
		lower := asciiLower(s)
		for _, sub := range e.substrings {
			if strings.Contains(lower, sub) {
				return true
			}
		}
	}

	for _, re := range e.regexes {
		if re.MatchString(s) {
			return true
		}
	}

	return false
}

// LoadExcludeFile reads exclude patterns from path: one per line, blank lines
// and "# comment" lines ignored.
func LoadExcludeFile(path string) ([]string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var patterns []string
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		patterns = append(patterns, line)
	}
	return patterns, nil
}

// DefaultSkipDirs are directory names skipped during -f directory walks.
var defaultSkipDirs = map[string]struct{}{
	".git":         {},
	"node_modules": {},
	".svn":         {},
	".hg":          {},
	".idea":        {},
	".vscode":      {},
}

// DefaultSkipDirs returns the directory names skipped by default during
// directory walks.
func DefaultSkipDirs() []string {
	names := make([]string, 0, len(defaultSkipDirs))
	for name := range defaultSkipDirs {
		names = append(names, name)
	}
	return names
}

// ShouldSkipDir reports whether a directory (by base name) should be skipped
// during a walk, checking defaults plus any user-supplied extra names.
func ShouldSkipDir(name string, extra map[string]struct{}) bool {
	if _, ok := defaultSkipDirs[name]; ok {
		return true
	}
	if extra != nil {
		if _, ok := extra[name]; ok {
			return true
		}
	}
	return false
}

// binaryExts lists extensions treated as binary assets during directory walks
// (text formats like .js, .ts, .svg, .json, .wasm are intentionally absent).
var binaryExts = map[string]struct{}{
	".woff": {}, ".woff2": {}, ".ttf": {}, ".otf": {}, ".eot": {},
	".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".webp": {}, ".ico": {},
	".bmp": {}, ".tif": {}, ".tiff": {}, ".avif": {}, ".heic": {}, ".heif": {},
	".mp3": {}, ".mp4": {}, ".wav": {}, ".ogg": {}, ".webm": {}, ".avi": {},
	".mov": {}, ".flac": {}, ".aac": {}, ".m4a": {},
	".zip": {}, ".gz": {}, ".tar": {}, ".7z": {}, ".rar": {}, ".bz2": {},
	".xz": {}, ".tgz": {},
	".pdf": {}, ".exe": {}, ".dll": {}, ".so": {}, ".dylib": {}, ".dmg": {},
	".iso": {}, ".pkg": {}, ".deb": {}, ".rpm": {}, ".class": {}, ".jar": {},
	".pyc": {}, ".o": {}, ".a": {},
}

// IsBinaryExt reports whether path has an extension we treat as a binary asset.
func IsBinaryExt(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	_, ok := binaryExts[ext]
	return ok
}

// binarySniffLen bounds the NUL-byte sniff to the first 8 KB, like git.
const binarySniffLen = 8192

// IsBinaryContent reports whether head contains a NUL byte within the first
// 8 KB, a cheap heuristic for binary files.
func IsBinaryContent(head []byte) bool {
	if len(head) > binarySniffLen {
		head = head[:binarySniffLen]
	}
	for _, b := range head {
		if b == 0x00 {
			return true
		}
	}
	return false
}

// asciiLower lowercases ASCII letters in place, returning the input slice
// without allocation when already lowercase.
func asciiLower(s string) string {
	hasUpper := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}
