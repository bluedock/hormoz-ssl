package ca

import (
	"crypto/sha256"
	"encoding/json"
	"net"
	"strings"
)

func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// ValidateDomainName performs syntactic validation and returns a normalised name.
// It rejects IP literals, wildcards in the wrong position, and malformed labels.
func ValidateDomainName(name string, allowWildcard, allowIP bool) (string, error) {
	name = strings.TrimSpace(strings.ToLower(name))
	if name == "" {
		return "", errInvalid("domain name is empty")
	}
	if len(name) > 253 {
		return "", errInvalid("domain name exceeds 253 characters")
	}
	if strings.ContainsAny(name, " \t\r\n/\\@:?#") {
		return "", errInvalid("domain name contains illegal characters")
	}
	name = strings.TrimSuffix(name, ".")
	wildcard := false
	if strings.HasPrefix(name, "*.") {
		wildcard = true
		name = name[2:]
		if !allowWildcard {
			return "", errInvalid("wildcard domains are not allowed")
		}
	}
	if net.ParseIP(name) != nil {
		if !allowIP {
			return "", errInvalid("IP address certificates are not allowed")
		}
		return name, nil
	}
	if wildcard {
		name = "*." + name
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return "", errInvalid("domain must have at least two labels")
	}
	for i, l := range labels {
		if l == "" {
			return "", errInvalid("domain contains an empty label")
		}
		if l == "*" {
			if !wildcard || i != 0 {
				return "", errInvalid("wildcard label is only allowed as the leftmost label")
			}
			continue
		}
		if len(l) > 63 {
			return "", errInvalid("domain label exceeds 63 characters")
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return "", errInvalid("domain label starts or ends with a hyphen")
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			case c == '-':
			default:
				// Underscores are legal in some DNS record names (for
				// example _acme-challenge) but never in a certificate
				// dNSName. Public CAs reject them and clients cannot
				// validate them, so they are rejected here.
				return "", errInvalid("domain label contains an illegal character")
			}
		}
	}
	last := labels[len(labels)-1]
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			return name, nil
		}
	}
	return "", errInvalid("domain TLD cannot be numeric")
}

type domainError string

func (e domainError) Error() string { return string(e) }

func errInvalid(msg string) error { return domainError(msg) }

// NormalizeIdentifiers splits user input into a validated list of SANs.
func NormalizeIdentifiers(input []string, allowWildcard, allowIP bool) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, raw := range input {
		name, err := ValidateDomainName(raw, allowWildcard, allowIP)
		if err != nil {
			return nil, err
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return nil, errInvalid("at least one domain name is required")
	}
	if len(out) > 100 {
		return nil, errInvalid("too many domain names in a single certificate")
	}
	return out, nil
}

// MarshalJSON is a tiny helper for the API layer.
func MarshalJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
