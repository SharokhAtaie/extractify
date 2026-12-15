package scanner

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/scan"
)

// extraRulesTOML holds extractify-specific rules that have no equivalent in
// the default betterleaks ruleset (bare-token formats and the js-miner
// catch-all). See extra_rules.toml for the audit rationale.
//
//go:embed extra_rules.toml
var extraRulesTOML string

// LeakOptions carries the betterleaks knobs exposed on the CLI.
type LeakOptions struct {
	MinConfidence     string
	DecodeDepth       int
	MatchContext      string
	CustomTOML        *config.Config
	CustomTOMLExtends bool
}

// leaksScanner wraps a betterleaks Scanner. It is immutable and
// concurrency-safe: the wrapped scanner snapshots its rules and dispatch
// tables at construction and may be shared by every worker goroutine.
type leaksScanner struct {
	sc *scan.Scanner
}

// newLeaksScanner builds the betterleaks engine from the default ruleset plus
// the embedded extractify extras and any custom patterns (legacy JSON and/or
// native TOML). Invalid custom JSON patterns are reported as per-pattern errors
// and skipped, not fatal, matching the previous CompileSecrets behavior.
func newLeaksScanner(custom []Secret, opts LeakOptions) (*leaksScanner, error, []error) {
	var errs []error

	var cfg *config.Config
	var err error

	if opts.CustomTOML != nil && opts.CustomTOMLExtends {
		// The TOML config already resolved extend.useDefault / extend.path and
		// disabledRules; clone its top-level struct so appending extra rules
		// does not mutate the caller's slice.
		copied := *opts.CustomTOML
		copied.Rules = append([]config.Rule(nil), opts.CustomTOML.Rules...)
		cfg = &copied
	} else {
		cfg, err = config.Default()
		if err != nil {
			return nil, fmt.Errorf("loading betterleaks default rules: %w", err), nil
		}
	}

	if extraCfg, err := config.ParseTOMLString(extraRulesTOML, "extra_rules.toml"); err != nil {
		errs = append(errs, fmt.Errorf("loading embedded extra rules: %w", err))
	} else {
		cfg.Rules = appendRulesUnique(cfg.Rules, extraCfg.Rules)
	}

	cfg.Rules = dropDisabledRules(cfg.Rules)

	if opts.CustomTOML != nil && !opts.CustomTOMLExtends {
		// Standalone custom TOML without [extend]: let user rules override any
		// built-in rule with the same ID and compose global filters.
		cfg.Rules = overlayRules(cfg.Rules, opts.CustomTOML.Rules)
		cfg.FilterExpr = composeGlobalExpr(cfg.FilterExpr, opts.CustomTOML.FilterExpr)
		cfg.PrefilterExpr = composeGlobalExpr(cfg.PrefilterExpr, opts.CustomTOML.PrefilterExpr)
	}

	if len(custom) > 0 {
		rules, cerrs := customRulesFromSecrets(custom)
		errs = append(errs, cerrs...)
		cfg.Rules = appendRulesUnique(cfg.Rules, rules)
	}

	scOpts := []scan.Option{scan.WithPrecompile()}
	if opts.MinConfidence != "" {
		scOpts = append(scOpts, scan.WithMinimumConfidence(opts.MinConfidence))
	}
	if opts.DecodeDepth > 0 {
		scOpts = append(scOpts, scan.WithMaxDecodeDepth(opts.DecodeDepth))
	}
	if opts.MatchContext != "" {
		scOpts = append(scOpts, scan.WithMatchContext(opts.MatchContext))
	}

	sc, err := scan.New(cfg, scOpts...)
	if err != nil {
		return nil, fmt.Errorf("initializing betterleaks scanner: %w", err), errs
	}

	return &leaksScanner{sc: sc}, nil, errs
}

// findSecrets scans body and maps betterleaks findings onto the extractify
// output types. The reported Match is the finding's secret value (capture
// group), falling back to the full regex match when the rule has no value
// group. Hits (and optional context) are cloned from large bodies so the input
// buffer is not pinned in memory by the reported substrings.
func (l *leaksScanner) findSecrets(source, body string) []SecretMatched {
	if body == "" {
		return nil
	}

	findings := l.sc.ScanString(body)
	pinLargeBody := len(body) > largeBodyCloneThreshold

	var secrets []SecretMatched
	for _, f := range findings {
		match := f.Match.Value
		if match == "" {
			match = f.Match.Full
		}
		if match == "" {
			continue
		}
		ctx := strings.TrimRight(f.Match.Context, "\r\n")
		if pinLargeBody {
			match = strings.Clone(match)
			ctx = strings.Clone(ctx)
		}
		secrets = append(secrets, SecretMatched{
			Secret:  Secret{Name: f.RuleID, Description: f.Description},
			URL:     source,
			Match:   match,
			Context: ctx,
		})
	}

	return RemoveDuplicateSecrets(secrets)
}

// disabledRuleIDs lists default rule IDs disabled for extractify's recon use
// case: they match UI text (form labels, i18n strings) far more often than
// real secrets in JavaScript bundles. A custom TOML rule reusing one of these
// IDs re-enables it, since overrides are applied after the drop.
var disabledRuleIDs = map[string]struct{}{
	"generic-password": {},
	"generic-username": {},
}

// dropDisabledRules removes the disabled default rules from the assembled set.
func dropDisabledRules(rules []config.Rule) []config.Rule {
	out := make([]config.Rule, 0, len(rules))
	for _, r := range rules {
		if _, drop := disabledRuleIDs[r.ID]; drop {
			continue
		}
		out = append(out, r)
	}
	return out
}

// appendRulesUnique appends rules from extra whose ID is not already present
// in base, preserving order and preventing duplicate-ID validation errors.
func appendRulesUnique(base, extra []config.Rule) []config.Rule {
	if len(extra) == 0 {
		return base
	}
	seen := make(map[string]struct{}, len(base))
	for _, r := range base {
		seen[r.ID] = struct{}{}
	}
	for _, r := range extra {
		if _, dup := seen[r.ID]; dup {
			continue
		}
		seen[r.ID] = struct{}{}
		base = append(base, r)
	}
	return base
}

// overlayRules merges override onto base: matching IDs are replaced in place,
// and new IDs are appended.
func overlayRules(base, override []config.Rule) []config.Rule {
	if len(override) == 0 {
		return base
	}
	idxByID := make(map[string]int, len(base))
	for i, r := range base {
		idxByID[r.ID] = i
	}
	for _, r := range override {
		if idx, ok := idxByID[r.ID]; ok {
			base[idx] = r
		} else {
			idxByID[r.ID] = len(base)
			base = append(base, r)
		}
	}
	return base
}

// composeGlobalExpr combines two skip-predicate Expr programs with || so either
// can discard a finding or skip a fragment.
func composeGlobalExpr(base, extra string) string {
	base = strings.TrimSpace(base)
	extra = strings.TrimSpace(extra)
	switch {
	case base == "":
		return extra
	case extra == "":
		return base
	default:
		return "(" + base + ") || (" + extra + ")"
	}
}

// customRulesFromSecrets converts extractify's legacy JSON pattern schema
// (Secret) into betterleaks rules. FalsePositives become a per-rule filter
// with the same case-insensitive substring semantics the old engine used;
// Poc is folded into the description. Regexes are pre-validated so an
// unusable pattern is skipped with an error instead of failing scan.New.
func customRulesFromSecrets(secrets []Secret) ([]config.Rule, []error) {
	if len(secrets) == 0 {
		return nil, nil
	}

	usedIDs := make(map[string]bool, len(secrets))
	rules := make([]config.Rule, 0, len(secrets))
	var errs []error

	for _, secret := range secrets {
		if _, err := regexp.Compile(secret.Regex); err != nil {
			errs = append(errs, fmt.Errorf("invalid regex for pattern %q: %w", secret.Name, err))
			continue
		}

		rule := config.Rule{
			ID:          customRuleID(secret.Name, usedIDs),
			Description: customDescription(secret),
			Regex:       secret.Regex,
		}

		if fps := customFilterExpr(secret.FalsePositives); fps != "" {
			rule.FilterExpr = fps
		}

		rules = append(rules, rule)
	}

	return rules, errs
}

// customRuleID slugifies the pattern name under the custom- prefix (keeping it
// clear of default and extra rule IDs) and disambiguates duplicates, since
// betterleaks rejects duplicate rule IDs.
func customRuleID(name string, used map[string]bool) string {
	var b strings.Builder
	b.WriteString("custom-")
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}

	id := strings.Trim(b.String(), "-")
	if id == "custom" || id == "" {
		id = "custom-pattern"
	}
	for base := id; used[id]; {
		id = nextCustomID(base, used)
	}
	used[id] = true
	return id
}

// nextCustomID returns base-2, base-3, ... with the first free suffix.
func nextCustomID(base string, used map[string]bool) string {
	for n := 2; ; n++ {
		id := fmt.Sprintf("%s-%d", base, n)
		if !used[id] {
			return id
		}
	}
}

// customDescription merges the pattern description and PoC, mirroring the
// fields the old engine exposed per pattern.
func customDescription(secret Secret) string {
	desc := strings.TrimSpace(secret.Description)
	if desc == "" {
		desc = strings.TrimSpace(secret.Name)
	}
	if poc := strings.TrimSpace(secret.Poc); poc != "" && poc != "?" {
		if desc != "" {
			desc += ". "
		}
		desc += "PoC: " + poc
	}
	return desc
}

// customFilterExpr turns legacy case-insensitive false-positive substrings
// into a betterleaks filter with identical semantics: a filter returning true
// discards the finding, so the match is dropped when it contains any of them
// (blank entries are ignored, as they would otherwise discard every finding).
func customFilterExpr(falsePositives []string) string {
	fps := make([]string, 0, len(falsePositives))
	for _, fp := range falsePositives {
		fp = strings.ToLower(strings.TrimSpace(fp))
		if fp == "" {
			continue
		}
		fps = append(fps, fmt.Sprintf("%q", fp))
	}
	if len(fps) == 0 {
		return ""
	}
	return fmt.Sprintf("containsAny(lower(finding[\"match\"]), [%s])", strings.Join(fps, ","))
}
