package scanner

// Secret describes a custom secret pattern loaded from extractify's legacy
// JSON format (-p <file>.json).
type Secret struct {
	Name           string
	Description    string
	Regex          string
	FalsePositives []string
	Poc            string
}

// SecretMatched is a single secret finding reported for a source.
type SecretMatched struct {
	Secret  Secret
	URL     string
	Match   string
	Context string
}

// RemoveDuplicateSecrets removes duplicate secrets from the given slice,
// preserving first-seen order.
func RemoveDuplicateSecrets(secrets []SecretMatched) []SecretMatched {
	var uniqueSecrets []SecretMatched
	seen := make(map[string]bool)

	for _, secret := range secrets {
		key := secret.Secret.Name + ":" + secret.Match
		if !seen[key] {
			seen[key] = true
			uniqueSecrets = append(uniqueSecrets, secret)
		}
	}

	return uniqueSecrets
}
