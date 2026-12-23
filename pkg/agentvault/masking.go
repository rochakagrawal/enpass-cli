package agentvault

import (
	"encoding/base64"
	"net/url"
	"sort"
	"strings"
)

// SecretVariants returns the forms of a secret that masking removes from
// command output: exact, base64 (padded/raw/URL-safe), and URL-encoded forms.
// Longer variants come first so a shorter raw secret cannot partially mask a
// longer encoded form.
func SecretVariants(secret string) []string {
	if secret == "" {
		return nil
	}
	raw := []byte(secret)
	seen := map[string]struct{}{}
	add := func(v string) {
		if v != "" {
			seen[v] = struct{}{}
		}
	}
	add(secret)
	add(base64.StdEncoding.EncodeToString(raw))
	add(base64.RawStdEncoding.EncodeToString(raw))
	add(base64.URLEncoding.EncodeToString(raw))
	add(base64.RawURLEncoding.EncodeToString(raw))
	add(percentEncode(secret))
	add(url.QueryEscape(secret))
	add(url.PathEscape(secret))

	variants := make([]string, 0, len(seen))
	for v := range seen {
		variants = append(variants, v)
	}
	sort.Slice(variants, func(i, j int) bool {
		if len(variants[i]) != len(variants[j]) {
			return len(variants[i]) > len(variants[j])
		}
		return variants[i] < variants[j]
	})
	return variants
}

// Mask replaces every known variant of secret in text with "[REDACTED]".
func Mask(text, secret string) string {
	for _, variant := range SecretVariants(secret) {
		text = strings.ReplaceAll(text, variant, "[REDACTED]")
	}
	return text
}

// percentEncode matches Python's urllib.parse.quote(s, safe=""), which the
// approved prototype used: only RFC 3986 unreserved bytes stay literal.
func percentEncode(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0x0f])
	}
	return b.String()
}
