package scanner

import (
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
)

// Config configures a Scanner.
type Config struct {
	FilterExtensions   []string
	ExcludePatterns    []string
	UseDefaultExcludes bool
	CustomSecrets      []Secret
	CustomTOML         *config.Config
	CustomTOMLExtends  bool
	MinConfidence      string
	DecodeDepth        int
	MatchContext       string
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
// extension lists, exclude patterns, and the betterleaks secret engine are
// compiled once in New.
type Scanner struct {
	normalizedExts []string
	excluder       *Excluder
	leaks          *leaksScanner
	wantSecrets    bool
	wantURLs       bool
	wantEndpoints  bool
}

// New builds a Scanner, compiling everything once. Non-fatal compile problems
// (invalid exclude patterns or custom secret regexes) are returned as errors
// so callers can warn; an unusable pattern is skipped, not fatal. A fatal
// betterleaks initialization failure is returned as the hard error.
func New(cfg Config) (*Scanner, []error, error) {
	s := &Scanner{
		normalizedExts: NormalizeExtensions(cfg.FilterExtensions),
		wantSecrets:    cfg.WantSecrets,
		wantURLs:       cfg.WantURLs,
		wantEndpoints:  cfg.WantEndpoints,
	}

	var errs []error
	var err error

	patterns := cfg.ExcludePatterns
	if cfg.UseDefaultExcludes {
		patterns = append(append([]string{}, DefaultEndpointExcludes()...), cfg.ExcludePatterns...)
	}
	s.excluder, errs = NewExcluder(patterns)

	if cfg.WantSecrets {
		var lerrs []error
		s.leaks, err, lerrs = newLeaksScanner(cfg.CustomSecrets, LeakOptions{
			MinConfidence:     cfg.MinConfidence,
			DecodeDepth:       cfg.DecodeDepth,
			MatchContext:      cfg.MatchContext,
			CustomTOML:        cfg.CustomTOML,
			CustomTOMLExtends: cfg.CustomTOMLExtends,
		})
		errs = append(errs, lerrs...)
		if err != nil {
			return nil, errs, err
		}
	}

	return s, errs, nil
}

// Scan extracts secrets, URLs, and endpoints from body according to the
// configured extract types. Excludes apply to URLs/endpoints only — secrets
// are never hidden by domain excludes.
func (s *Scanner) Scan(source string, body []byte) ScanOutput {
	var out ScanOutput

	if s.wantSecrets && s.leaks != nil {
		out.Secrets = s.leaks.findSecrets(source, string(body))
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
