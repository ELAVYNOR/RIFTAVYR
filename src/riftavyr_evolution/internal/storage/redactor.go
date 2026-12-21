package storage

import (
	"encoding/json"
	"regexp"
	"strings"
)

const RedactedPlaceholder = "[REDACTED]"

var (
	// Matches key=value or "key": "value" patterns for sensitive credentials.
	kvSecretPattern = regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|authorization|cookie|set-cookie|private[_-]?key|client[_-]?secret|session[_-]?id)\b(\s*[:=]\s*["']?)([^"'\s,;\]\}]+)(["']?)`)

	// Matches Bearer tokens, OpenAI/Anthropic/GitHub/AWS token formats, and PEM private keys.
	bearerPattern     = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-\._~\+\/]+=*`)
	knownTokenPattern = regexp.MustCompile(`\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b`)
	pemBlockPattern   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)

	sensitiveKeyNames = map[string]bool{
		"password":      true,
		"passwd":        true,
		"secret":        true,
		"api_key":       true,
		"apikey":        true,
		"access_token":  true,
		"auth_token":    true,
		"authorization": true,
		"cookie":        true,
		"set-cookie":    true,
		"private_key":   true,
		"client_secret": true,
		"session_id":    true,
		"token":         true,
	}
)

// SanitizeString scrubs credentials and tokens from text and reports whether redaction occurred.
func SanitizeString(input string) (string, bool) {
	if input == "" {
		return "", false
	}
	out := input
	redacted := false

	if pemBlockPattern.MatchString(out) {
		out = pemBlockPattern.ReplaceAllString(out, RedactedPlaceholder)
		redacted = true
	}
	if bearerPattern.MatchString(out) {
		out = bearerPattern.ReplaceAllString(out, "Bearer "+RedactedPlaceholder)
		redacted = true
	}
	if knownTokenPattern.MatchString(out) {
		out = knownTokenPattern.ReplaceAllString(out, RedactedPlaceholder)
		redacted = true
	}
	if kvSecretPattern.MatchString(out) {
		out = kvSecretPattern.ReplaceAllStringFunc(out, func(match string) string {
			sub := kvSecretPattern.FindStringSubmatch(match)
			if len(sub) >= 5 {
				return sub[1] + sub[2] + RedactedPlaceholder + sub[4]
			}
			return RedactedPlaceholder
		})
		redacted = true
	}
	return out, redacted
}

// SanitizeMap recursively redacts sensitive keys and values inside structured maps.
func SanitizeMap(data map[string]any) (map[string]any, bool) {
	if data == nil {
		return map[string]any{}, false
	}
	cleaned := make(map[string]any, len(data))
	anyRedacted := false

	for k, v := range data {
		lowerKey := strings.ToLower(strings.TrimSpace(k))
		if sensitiveKeyNames[lowerKey] {
			cleaned[k] = RedactedPlaceholder
			anyRedacted = true
			continue
		}
		sanitizedVal, wasRedacted := sanitizeValue(v)
		if wasRedacted {
			anyRedacted = true
		}
		cleaned[k] = sanitizedVal
	}
	return cleaned, anyRedacted
}

func sanitizeValue(v any) (any, bool) {
	switch typed := v.(type) {
	case string:
		return SanitizeString(typed)
	case map[string]any:
		return SanitizeMap(typed)
	case []any:
		out := make([]any, len(typed))
		redacted := false
		for i, item := range typed {
			cleanItem, r := sanitizeValue(item)
			if r {
				redacted = true
			}
			out[i] = cleanItem
		}
		return out, redacted
	default:
		return v, false
	}
}

// MarshalSanitizedJSON sanitizes a map and returns deterministic JSON bytes plus a redaction flag.
func MarshalSanitizedJSON(data map[string]any) (string, bool, error) {
	cleaned, redacted := SanitizeMap(data)
	raw, err := json.Marshal(cleaned)
	if err != nil {
		return "", redacted, err
	}
	return string(raw), redacted, nil
}
