// https://github.com/edoardottt/cariddi

package scanner

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"

	"github.com/projectdiscovery/gologger"
)

// CompiledSecret pairs a Secret with its regex compiled once, pre-lowercased
// false-positive strings, and an optional recall-preserving prefilter so
// per-target scanning needs no recompilation and avoids scanning multi-MB
// bodies with slow case-insensitive NFA patterns whose required literals are absent.
type CompiledSecret struct {
	Secret              Secret
	re                  *regexp.Regexp
	lowerFalsePositives []string
	isJSMiner           bool
	prefilter           *secretPrefilter
}

// CompileSecrets compiles each pattern's regex once, pre-lowercases and trims
// its FalsePositives (ignoring blank entries that would otherwise match
// everything), attaches built-in prefilters, and returns compile errors per
// invalid pattern instead of silently swallowing them.
func CompileSecrets(secrets []Secret) ([]CompiledSecret, []error) {
	return compileSecretsWithPrefilters(secrets, nil)
}

func compileSecretsWithPrefilters(secrets []Secret, prefilters map[string]secretPrefilter) ([]CompiledSecret, []error) {
	compiled := make([]CompiledSecret, 0, len(secrets))
	var errs []error

	for _, secret := range secrets {
		re, err := regexp.Compile(secret.Regex)
		if err != nil {
			errs = append(errs, fmt.Errorf("invalid regex for pattern %q: %w", secret.Name, err))
			continue
		}

		lowerFPs := make([]string, 0, len(secret.FalsePositives))
		for _, fp := range secret.FalsePositives {
			fp = strings.ToLower(strings.TrimSpace(fp))
			if fp == "" {
				// Blank entry in strings.Contains(lowerMatch, "") would match
				// every finding and silently disable the entire pattern.
				continue
			}
			lowerFPs = append(lowerFPs, fp)
		}

		var pf *secretPrefilter
		if prefilters != nil {
			if p, ok := prefilters[secret.Name]; ok {
				cp := p
				pf = &cp
			}
		}

		compiled = append(compiled, CompiledSecret{
			Secret:              secret,
			re:                  re,
			lowerFalsePositives: lowerFPs,
			isJSMiner:           secret.Name == "Secrets From js miner",
			prefilter:           pf,
		})
	}

	return compiled, errs
}

// builtInCompiledSecrets caches the built-in patterns compiled once.
var (
	builtInCompiledSecretsOnce sync.Once
	builtInCompiledSecrets     []CompiledSecret
	builtInCompiledSecretsErrs []error
)

func getBuiltInCompiledSecrets() []CompiledSecret {
	builtInCompiledSecretsOnce.Do(func() {
		builtInCompiledSecrets, builtInCompiledSecretsErrs = compileSecretsWithPrefilters(GetSecretRegexes(), builtInPrefilters)
		for _, err := range builtInCompiledSecretsErrs {
			gologger.Error().Msgf("built-in secret pattern compile error: %v", err)
		}
	})
	return builtInCompiledSecrets
}

// SecretsMatch matches secrets from the provided data using the built-in patterns.
func SecretsMatch(url string, body []byte) []SecretMatched {
	return MatchCompiledSecrets(url, string(body), getBuiltInCompiledSecrets())
}

// SecretsMatchWithCustom matches secrets using both built-in and custom patterns.
func SecretsMatchWithCustom(url string, body []byte, customSecrets []Secret) []SecretMatched {
	compiled, errs := CompileSecrets(customSecrets)
	for _, err := range errs {
		gologger.Warning().Msgf("%v", err)
	}
	return MatchBuiltInAndCustomSecrets(url, string(body), compiled)
}

// MatchCompiledSecrets scans bodyStr with pre-compiled patterns. One body
// conversion happens upstream (string(body) in SecretsMatch); hits are cloned
// from large bodies so the input buffer is not pinned in memory.
func MatchCompiledSecrets(source string, bodyStr string, patterns []CompiledSecret) []SecretMatched {
	var secrets []SecretMatched
	pinLargeBody := len(bodyStr) > largeBodyCloneThreshold

	// Lazily ASCII-lowercased once across all patterns in this scan.
	var lowerBody string
	lowerInit := false

	for _, cs := range patterns {
		var matches [][]string

		if cs.prefilter != nil && len(cs.prefilter.windowAnchors) > 0 {
			spans := cs.prefilter.scanWindows(bodyStr, &lowerBody, &lowerInit)
			if len(spans) == 0 {
				continue
			}
			for _, sp := range spans {
				matches = append(matches, cs.re.FindAllStringSubmatch(bodyStr[sp.lo:sp.hi], -1)...)
			}
		} else {
			if cs.prefilter != nil && !cs.prefilter.matchesBody(bodyStr, &lowerBody, &lowerInit) {
				continue
			}
			matches = cs.re.FindAllStringSubmatch(bodyStr, -1)
		}

		if len(matches) == 0 {
			continue
		}

		for _, match := range matches {
			// Skip empty matches
			if len(match) == 0 || match[0] == "" {
				continue
			}

			// Avoiding false positives (case-insensitive)
			lowerMatch := strings.ToLower(match[0])
			if isFalsePositive(lowerMatch, cs.lowerFalsePositives) {
				continue
			}

			// Drop obvious non-secret values in the js miner pattern
			if cs.isJSMiner && isJSMinerNoiseMatch(match) {
				continue
			}

			matchStr := match[0]
			if pinLargeBody {
				matchStr = strings.Clone(matchStr)
			}
			secrets = append(secrets, SecretMatched{Secret: cs.Secret, URL: source, Match: matchStr})
		}
	}

	return RemoveDuplicateSecrets(secrets)
}

// MatchBuiltInAndCustomSecrets scans bodyStr with the built-in patterns plus
// pre-compiled custom patterns in a single deduplicated pass.
func MatchBuiltInAndCustomSecrets(source string, bodyStr string, custom []CompiledSecret) []SecretMatched {
	builtIn := getBuiltInCompiledSecrets()
	patterns := make([]CompiledSecret, 0, len(builtIn)+len(custom))
	patterns = append(patterns, builtIn...)
	patterns = append(patterns, custom...)
	return MatchCompiledSecrets(source, bodyStr, patterns)
}

func isFalsePositive(lowerMatch string, lowerFalsePositives []string) bool {
	for _, fp := range lowerFalsePositives {
		if strings.Contains(lowerMatch, fp) {
			return true
		}
	}
	return false
}

// LoadCustomSecrets loads custom secrets from a JSON file
func LoadCustomSecrets(filename string) ([]Secret, error) {
	var customSecrets []Secret

	content, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	if err := json.Unmarshal(content, &customSecrets); err != nil {
		return nil, err
	}

	gologger.Verbose().Msgf("Loaded %d custom patterns from %s", len(customSecrets), filename)
	return customSecrets, nil
}
