package scanner

import (
	"fmt"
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
	WantAST            bool
	EndpointContext    string // "2L,160C" grammar; "" => default, "0" => disabled
}

// ScanOutput holds the findings for one source.
type ScanOutput struct {
	Secrets   []SecretMatched
	URLs      []string
	Endpoints []string
	AST       *ASTAnalysis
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
	wantAST        bool
	epMaxLines     int
	epMaxChars     int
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
		wantAST:        cfg.WantAST,
	}

	var errs []error
	var err error

	if cfg.WantAST {
		ctxSpec := cfg.EndpointContext
		if strings.TrimSpace(ctxSpec) == "" {
			ctxSpec = DefaultEndpointContext
		}
		maxLines, maxChars, cerr := ParseContextWindow(ctxSpec)
		if cerr != nil {
			errs = append(errs, fmt.Errorf("invalid -ep-context %q: %w; falling back to %s", cfg.EndpointContext, cerr, DefaultEndpointContext))
			maxLines, maxChars, _ = ParseContextWindow(DefaultEndpointContext)
		}
		s.epMaxLines, s.epMaxChars = maxLines, maxChars
	}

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
	return s.scan(source, body, nil, "")
}

// ScanWithCrossFile runs the normal scan while enabling the pass-2
// cross-file wrapper/constant resolver for the file identified by fileKey in
// idx. Single-file callers keep using Scan for identical legacy behavior.
func (s *Scanner) ScanWithCrossFile(source string, body []byte, idx *CrossFileIndex, fileKey string) ScanOutput {
	return s.scan(source, body, idx, fileKey)
}

func (s *Scanner) scan(source string, body []byte, cross *CrossFileIndex, fileKey string) ScanOutput {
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

	if s.wantAST {
		out.AST = AnalyzeEndpointsAST(body, ASTOptions{
			FilterExtensions: s.normalizedExts,
			Excluder:         s.excluder,
			MaxLines:         s.epMaxLines,
			MaxChars:         s.epMaxChars,
			CrossFile:        cross,
			FileKey:          fileKey,
		})
	}

	return out
}
