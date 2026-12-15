package scanner

import "strings"

// Config configures a Scanner.
type Config struct {
	FilterExtensions   []string
	ExcludePatterns    []string
	UseDefaultExcludes bool
	CustomSecrets      []Secret
	WantSecrets        bool
	WantURLs           bool
	WantEndpoints      bool
}

// ScanOutput holds the findings for one source.
type ScanOutput struct {
	Secrets   []SecretMatched
	URLs      []string
	Endpoints []string
}

// Scanner is an immutable, concurrency-safe extraction engine: all regexes,
// extension lists, and exclude patterns are compiled once in New.
type Scanner struct {
	normalizedExts []string
	excluder       *Excluder
	customCompiled []CompiledSecret
	wantSecrets    bool
	wantURLs       bool
	wantEndpoints  bool
}

// New builds a Scanner, compiling everything once. Non-fatal compile problems
// (invalid exclude patterns or custom secret regexes) are returned as errors
// so callers can warn; an unusable pattern is skipped, not fatal.
func New(cfg Config) (*Scanner, []error) {
	s := &Scanner{
		normalizedExts: NormalizeExtensions(cfg.FilterExtensions),
		wantSecrets:    cfg.WantSecrets,
		wantURLs:       cfg.WantURLs,
		wantEndpoints:  cfg.WantEndpoints,
	}

	var errs []error

	patterns := cfg.ExcludePatterns
	if cfg.UseDefaultExcludes {
		patterns = append(append([]string{}, DefaultEndpointExcludes()...), cfg.ExcludePatterns...)
	}
	s.excluder, errs = NewExcluder(patterns)

	if cfg.WantSecrets && len(cfg.CustomSecrets) > 0 {
		compiled, cerrs := CompileSecrets(cfg.CustomSecrets)
		s.customCompiled = compiled
		errs = append(errs, cerrs...)
	}

	return s, errs
}

// Scan extracts secrets, URLs, and endpoints from body according to the
// configured extract types. Excludes apply to URLs/endpoints only — secrets
// are never hidden by domain excludes.
func (s *Scanner) Scan(source string, body []byte) ScanOutput {
	var out ScanOutput

	if s.wantSecrets {
		out.Secrets = MatchBuiltInAndCustomSecrets(source, string(body), s.customCompiled)
	}

	if s.wantURLs || s.wantEndpoints {
		for _, v := range EndpointsMatchWithOptions(body, s.normalizedExts, s.excluder) {
			if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
				if s.wantURLs {
					out.URLs = append(out.URLs, v)
				}
				continue
			}
			if s.wantEndpoints {
				out.Endpoints = append(out.Endpoints, v)
			}
		}
	}

	return out
}
