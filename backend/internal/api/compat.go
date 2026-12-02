package api

import "github.com/hormoz-ssl/backend/internal/ca"

// caValidate wraps the CA domain validator.
func caValidate(name string) (string, error) {
	return ca.ValidateDomainName(name, true, true)
}
