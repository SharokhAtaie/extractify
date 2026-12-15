package scanner

import (
	"sort"
	"strings"
)

// secretPrefilter accelerates secret matching without sacrificing recall.
// Go's RE2 engine disables literal-prefix prefiltering on (?i) patterns and
// patterns with leading character classes, causing full NFA scans over every
// byte of multi-MB JS bundles.
//
// Two exact, recall-preserving strategies are used:
//  1. Required literal groups (csAnyOf / ciAnyOf): every group must have at
//     least one literal present in the input (checked via SIMD strings.Index).
//  2. Windowed anchor scan (windowAnchors): for large multi-keyword patterns
//     (js miner, Generic Keys), locate literal hits, skip hits lacking a
//     required operator char nearby, merge overlapping windows, and run RE2
//     only on those windows instead of the entire file.
type secretPrefilter struct {
	csAnyOf [][]string
	ciAnyOf [][]string

	windowAnchors     []string
	windowPadLeft     int
	windowPadRight    int
	windowMustHaveAny string
}

func (pf *secretPrefilter) needsLower() bool {
	return len(pf.ciAnyOf) > 0 || len(pf.windowAnchors) > 0
}

// matchesBody reports whether bodyStr (and its lazily computed ASCII-lowercased
// twin) satisfies the file-level required literal groups.
func (pf *secretPrefilter) matchesBody(bodyStr string, lowerBody *string, lowerInit *bool) bool {
	if pf == nil {
		return true
	}
	for _, group := range pf.csAnyOf {
		found := false
		for _, lit := range group {
			if strings.Index(bodyStr, lit) >= 0 {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(pf.ciAnyOf) > 0 {
		lb := getLowerBody(bodyStr, lowerBody, lowerInit)
		for _, group := range pf.ciAnyOf {
			found := false
			for _, lit := range group {
				if strings.Index(lb, lit) >= 0 {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}
	return true
}

// scanWindows locates merged candidate slices for windowed patterns. Returns
// nil if no anchor hit passes the cheap windowMustHaveAny check.
func (pf *secretPrefilter) scanWindows(bodyStr string, lowerBody *string, lowerInit *bool) []span {
	// Cheap whole-file bail if a required operator char (e.g. ':' or '=') is absent
	if pf.windowMustHaveAny != "" && !strings.ContainsAny(bodyStr, pf.windowMustHaveAny) {
		return nil
	}

	lb := getLowerBody(bodyStr, lowerBody, lowerInit)
	n := len(bodyStr)

	var raw []span
	for _, anchor := range pf.windowAnchors {
		if anchor == "" {
			continue
		}
		offset := 0
		for {
			idx := strings.Index(lb[offset:], anchor)
			if idx < 0 {
				break
			}
			pos := offset + idx
			lo := pos - pf.windowPadLeft
			if lo < 0 {
				lo = 0
			}
			hi := pos + len(anchor) + pf.windowPadRight
			if hi > n {
				hi = n
			}
			if pf.windowMustHaveAny == "" || strings.ContainsAny(bodyStr[lo:hi], pf.windowMustHaveAny) {
				raw = append(raw, span{lo: lo, hi: hi})
			}
			offset = pos + len(anchor)
		}
	}

	if len(raw) == 0 {
		return nil
	}
	if len(raw) == 1 {
		return raw
	}
	return mergeSpans(raw)
}

type span struct {
	lo int
	hi int
}

func mergeSpans(spans []span) []span {
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].lo != spans[j].lo {
			return spans[i].lo < spans[j].lo
		}
		return spans[i].hi < spans[j].hi
	})
	merged := make([]span, 0, len(spans))
	cur := spans[0]
	for _, s := range spans[1:] {
		if s.lo <= cur.hi {
			if s.hi > cur.hi {
				cur.hi = s.hi
			}
		} else {
			merged = append(merged, cur)
			cur = s
		}
	}
	merged = append(merged, cur)
	return merged
}

// getLowerBody lazily computes an ASCII-lowercased copy of bodyStr once per
// target. Crucially, ASCII lowercasing preserves exact 1-to-1 byte offsets
// (unlike Unicode strings.ToLower which can change byte length for runes like
// U+0130).
func getLowerBody(bodyStr string, lowerBody *string, lowerInit *bool) string {
	if !*lowerInit {
		*lowerBody = asciiLower(bodyStr)
		*lowerInit = true
	}
	return *lowerBody
}

// jsMinerAnchors lists every keyword alternative from the "Secrets From js
// miner" pattern (lowercased), expanded with _ and - variants for alternatives
// using [_-]?. Compound anchors (api_key, access_token, ...) keep the window
// count low; the bare words "key"/"token" alone would hit hundreds of times
// per bundle.
func jsMinerAnchors() []string {
	anchors := []string{
		"secret", "passwd", "authorization", "bearer",
		"irc_pass", "slack_bot_token", "id_dsa",
	}
	pairs := [][2]string{
		{"secret", "key"}, {"secret", "token"}, {"secret", "secret"},
		{"api", "key"}, {"api", "token"}, {"api", "secret"},
		{"access", "key"}, {"access", "token"}, {"access", "secret"},
		{"auth", "key"}, {"auth", "token"}, {"auth", "secret"},
		{"session", "key"}, {"session", "token"}, {"session", "secret"},
		{"consumer", "key"}, {"consumer", "token"}, {"consumer", "secret"},
		{"public", "key"}, {"public", "token"}, {"public", "secret"},
		{"ssh", "key"},
		{"encrypt", "secret"}, {"encrypt", "key"},
		{"decrypt", "secret"}, {"decrypt", "key"},
		{"github", "key"}, {"github", "token"}, {"github", "secret"},
		{"slack", "token"},
	}
	for _, p := range pairs {
		anchors = append(anchors, p[0]+"_"+p[1], p[0]+"-"+p[1])
	}
	return anchors
}

// builtInPrefilters maps built-in Secret.Name to its exact recall-preserving
// prefilter. Verified against every regex in scanner/secrets.go.
var builtInPrefilters = map[string]secretPrefilter{
	"AWS API Key": {
		csAnyOf: [][]string{{"A3T", "AKIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "ASIA"}},
	},
	"AWS Secret Access Key": {
		ciAnyOf: [][]string{{"aws"}},
	},
	"Amazon MWS Auth Token": {
		ciAnyOf: [][]string{{"amzn.mws."}},
	},
	"AWS Session Token": {
		ciAnyOf: [][]string{{"aws"}},
	},
	"Facebook Secret Key": {
		ciAnyOf: [][]string{{"facebook", "fb"}},
	},
	"Github Personal Access Token": {
		csAnyOf: [][]string{{"ghp_", "github_pat_"}},
	},
	"Github OAuth Access Token": {
		csAnyOf: [][]string{{"gho_"}},
	},
	"Github App Token": {
		csAnyOf: [][]string{{"ghu_", "ghs_"}},
	},
	"Github Refresh Token": {
		csAnyOf: [][]string{{"ghr_"}},
	},
	"Slack": {
		csAnyOf: [][]string{{"xox"}},
	},
	"Heroku API Key": {
		ciAnyOf: [][]string{{"heroku"}, {"key"}},
	},
	"SendGrid API Key": {
		csAnyOf: [][]string{{"SG."}},
	},
	"Slack Webhook": {
		ciAnyOf: [][]string{{"hooks.slack.com"}},
	},
	"Stripe API key": {
		ciAnyOf: [][]string{{"sk_live_", "rk_live_"}},
	},
	"Stripe API Test Key": {
		ciAnyOf: [][]string{{"sk_test_", "rk_test_"}},
	},
	"Dynatrace token": {
		csAnyOf: [][]string{{"dt0"}},
	},
	"Shopify App Secret": {
		csAnyOf: [][]string{{"shpss_"}},
	},
	"Shopify access token": {
		csAnyOf: [][]string{{"shpat_"}},
	},
	"Shopify custom app access token": {
		csAnyOf: [][]string{{"shpca_"}},
	},
	"Shopify private app access token": {
		csAnyOf: [][]string{{"shppa_"}},
	},
	"Discord Webhook URL": {
		ciAnyOf: [][]string{{"/api/webhooks/"}},
	},
	"Google Calendar URI": {
		ciAnyOf: [][]string{{"calendar.google.com"}},
	},
	"Google OAuth Access Key": {
		csAnyOf: [][]string{{"ya29."}},
	},
	"Mapbox Secret Access Token": {
		ciAnyOf: [][]string{{"mapbox"}, {"sk."}},
	},
	"Mapbox Temporary Access Token": {
		ciAnyOf: [][]string{{"mapbox"}, {"tk."}},
	},
	"Microsoft Teams Webhook": {
		ciAnyOf: [][]string{{"outlook.office.com/webhook/"}},
	},
	"Firebase Secret": {
		csAnyOf: [][]string{{"AAAA"}},
	},
	"GitLab Personal Access Token": {
		csAnyOf: [][]string{{"glpat-"}},
	},
	"GitLab Runner Registration Token": {
		csAnyOf: [][]string{{"GR1348941"}},
	},
	"GitLab Pipeline Trigger Token": {
		csAnyOf: [][]string{{"glptt-"}},
	},
	"Linear API Key": {
		csAnyOf: [][]string{{"lin_api_"}},
	},
	"Algolia API Key": {
		ciAnyOf: [][]string{{"algolia", "applicationkey", "application_key"}},
	},
	"Netlify Token V2": {
		csAnyOf: [][]string{{"nfp_"}},
	},
	"CircleCI Token": {
		ciAnyOf: [][]string{{"circle-token="}},
	},
	"GitLab Runner Token": {
		csAnyOf: [][]string{{"glrt-"}},
	},
	"Snyk Token": {
		ciAnyOf: [][]string{{"snyk_token"}},
	},
	"Riot Games API Key": {
		csAnyOf: [][]string{{"RGAPI-"}},
	},
	"JWT Token": {
		csAnyOf: [][]string{{"eyJ"}},
	},
	"Secrets From js miner": {
		windowAnchors:     jsMinerAnchors(),
		windowPadLeft:     64,
		windowPadRight:    96,
		windowMustHaveAny: ":=",
	},
	"NuGet API Key": {
		csAnyOf: [][]string{{"oy2"}},
	},
	"Okta API Token": {
		ciAnyOf: [][]string{{"okta", "ssws"}},
	},
	"OpenAI API Key": {
		csAnyOf: [][]string{{"sk-"}},
	},
	"Postman API Key": {
		csAnyOf: [][]string{{"PMAK-"}},
	},
	"PyPI Upload Token": {
		csAnyOf: [][]string{{"pypi-"}},
	},
	"RubyGems API Key": {
		csAnyOf: [][]string{{"rubygems_"}},
	},
	"Segment Public API Token": {
		csAnyOf: [][]string{{"sgp_"}},
	},
	"StackHawk API Key": {
		csAnyOf: [][]string{{"hawk."}},
	},
	"Twitter Secret Key": {
		csAnyOf: [][]string{{"twitter"}},
	},
	"HuggingFace User Access Token": {
		csAnyOf: [][]string{{"hf_"}},
	},
	"Jenkins Crumb Token": {
		csAnyOf: [][]string{{"Jenkins-Crumb"}},
	},
	"Jenkins Token or Crumb": {
		ciAnyOf: [][]string{{"jenkins"}},
	},
	"Mailgun API Key": {
		ciAnyOf: [][]string{{"key-"}},
	},
	"New Relic License Key": {
		csAnyOf: [][]string{{"nral"}},
	},
	"New Relic API Service Key": {
		csAnyOf: [][]string{{"nrak-"}},
	},
	"New Relic Admin API Key": {
		csAnyOf: [][]string{{"nraa-"}},
	},
	"New Relic Insights Insert Key": {
		csAnyOf: [][]string{{"nrii-"}},
	},
	"New Relic Insights Query Key": {
		csAnyOf: [][]string{{"nriq-"}},
	},
	"New Relic REST API Key": {
		csAnyOf: [][]string{{"nrra-"}},
	},
	"New Relic Pixie API Key": {
		csAnyOf: [][]string{{"px-api-"}},
	},
	"New Relic Pixie Deploy Key": {
		csAnyOf: [][]string{{"px-dep-"}},
	},
	"NPM Access Token (fine-grained)": {
		csAnyOf: [][]string{{"npm_"}},
	},
	"Artifactory API Key": {
		ciAnyOf: [][]string{{"artifactory"}},
	},
	"Azure App Configuration Connection String": {
		csAnyOf: [][]string{{"azconfig.io"}},
	},
	"Dependency-Track API Key": {
		csAnyOf: [][]string{{"odt_"}},
	},
	"DigitalOcean Application Access Token": {
		csAnyOf: [][]string{{"doo_v1_"}},
	},
	"DigitalOcean Personal Access Token": {
		csAnyOf: [][]string{{"dop_v1_"}},
	},
	"DigitalOcean Refresh Token": {
		csAnyOf: [][]string{{"dor_v1_"}},
	},
	"Docker Hub Personal Access Token": {
		csAnyOf: [][]string{{"dckr_pat_"}},
	},
	"Figma Personal Access Token": {
		ciAnyOf: [][]string{{"figma"}},
	},
	"Grafana API Token": {
		csAnyOf: [][]string{{"eyJrIjoi"}},
	},
	"Grafana Cloud API Token": {
		csAnyOf: [][]string{{"glc_eyJrIjoi"}},
	},
	"Generic Keys": {
		windowAnchors:     genericKeyAnchors(),
		windowPadLeft:     8,
		windowPadRight:    128,
		windowMustHaveAny: ":<>=|",
	},
}

// genericKeyAnchors returns every literal keyword alternative from the
// "Generic Keys" pattern in scanner/secrets.go (lowercased).
func genericKeyAnchors() []string {
	return []string{
		"access_key", "access_token", "admin_pass", "admin_user",
		"algolia_admin_key", "x-algolia-api-key", "algolia_api_key",
		"alias_pass", "alicloud_access_key", "ansible_vault_password",
		"aos_key", "api_key_secret", "api_key_sid", "api_secret",
		"apidocs", "apikey", "apisecret", "app_debug", "app_id",
		"app_key", "app_log_level", "app_secret", "appkey", "appkeysecret",
		"application_key", "appsecret", "appspot", "auth_token",
		"authorizationtoken", "authsecret", "aws_access", "aws_bucket",
		"aws_key", "aws_secret", "aws_token", "awssecretkey",
		"b2_app_key", "bashrc", "bintray_apikey", "bintray_gpg_password",
		"bintray_key", "bintraykey", "bluemix_api_key", "bluemix_pass",
		"browserstack_access_key", "bucket_password",
		"bucketeer_aws_access_key_id", "bucketeer_aws_secret_access_key",
		"built_branch_deploy_key", "bx_password", "cache_driver",
		"cache_s3_secret_key", "cattle_access_key", "cattle_secret_key",
		"certificate_password", "ci_deploy_password", "client_secret",
		"client_zpk_secret_key", "clojars_password", "cloud_api_key",
		"cloud_watch_aws_access_key", "cloudant_password",
		"cloudflare_api_key", "cloudflare_auth_key",
		"cloudinary_api_secret", "cloudinary_name", "codecov_token",
		"conn.login", "connectionstring", "consumer_key", "consumer_secret",
		"cypress_record_key", "database_password", "database_schema_test",
		"datadog_api_key", "datadog_app_key", "db_password", "db_server",
		"db_username", "dbpasswd", "dbpassword", "dbuser",
		"deploy_password", "digitalocean_ssh_key_body",
		"digitalocean_ssh_key_ids", "docker_hub_password", "docker_key",
		"docker_pass", "docker_passwd", "docker_password",
		"dockerhub_password", "dockerhubpassword", "dot-files", "dotfiles",
		"droplet_travis_password", "dynamoaccesskeyid",
		"dynamosecretaccesskey", "elastica_host", "elastica_port",
		"elasticsearch_password", "encryption_key", "encryption_password",
		"env.heroku_api_key", "env.sonatype_password", "eureka.awssecretkey",
		"discovery_iam_apikey", "apppassword", "slacktoken",
		"slack_signing_secret", "watson_assistant_api_key", "pythonpassword",
	}
}
