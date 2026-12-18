package ca

import "testing"

func TestValidateDomainNameIsStrict(t *testing.T) {
	for _, name := range []string{
		"_acme-challenge.example.com",
		"foo_bar.example.com",
		"example..com",
		"-bad.example.com",
		"bad-.example.com",
		"example.123",
		"foo.*.example.com",
		"*.foo.*.example.com",
		"*.*.example.com",
		"a b.example.com",
		"user@example.com",
		"example.com/path",
	} {
		if _, err := ValidateDomainName(name, true, false); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}
}

func TestValidateDomainNameRules(t *testing.T) {
	if got, err := ValidateDomainName("  Example.COM.  ", false, false); err != nil || got != "example.com" {
		t.Fatalf("normalisation failed: %q, %v", got, err)
	}
	if _, err := ValidateDomainName("*.example.com", false, false); err == nil {
		t.Fatal("a wildcard was accepted when the policy forbids it")
	}
	if got, err := ValidateDomainName("*.example.com", true, false); err != nil || got != "*.example.com" {
		t.Fatalf("an allowed wildcard was rejected: %q, %v", got, err)
	}
	if _, err := ValidateDomainName("10.0.0.1", true, false); err == nil {
		t.Fatal("an IP literal was accepted when the policy forbids it")
	}
	if got, err := ValidateDomainName("10.0.0.1", true, true); err != nil || got != "10.0.0.1" {
		t.Fatalf("an allowed IP literal was rejected: %q, %v", got, err)
	}
}
