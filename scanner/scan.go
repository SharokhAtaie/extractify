package scanner

import (
	"encoding/json"
	"os"
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/projectdiscovery/gologger"
)

// LoadCustomSecrets loads custom secrets from a legacy JSON pattern file
// (extractify schema: Name, Description, Regex, FalsePositives, Poc). The
// patterns are converted to betterleaks rules when the scanner is built.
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

// LoadCustomRulesTOML loads a native betterleaks TOML config file and reports
// whether it uses an [extend] section (e.g. extend.useDefault / extend.path).
func LoadCustomRulesTOML(filename string) (*config.Config, bool, error) {
	content, err := os.ReadFile(filename)
	if err != nil {
		return nil, false, err
	}

	cfg, err := config.ParseTOML(content, filename)
	if err != nil {
		return nil, false, err
	}

	extends := hasTOMLExtend(content)
	gologger.Verbose().Msgf("Loaded %d custom TOML rules from %s (extend=%t)", len(cfg.Rules), filename, extends)
	return cfg, extends, nil
}

// hasTOMLExtend reports whether raw TOML content declares an [extend] /
// [[extend]] table or top-level extend.* key (ignoring comments).
func hasTOMLExtend(content []byte) bool {
	for _, line := range strings.Split(string(content), "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			inner := strings.Trim(trimmed, "[]")
			if strings.TrimSpace(inner) == "extend" {
				return true
			}
			continue
		}
		if strings.HasPrefix(trimmed, "extend.") {
			return true
		}
	}
	return false
}
