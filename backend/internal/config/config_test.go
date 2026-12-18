package config

import (
	"encoding/base64"
	"testing"
)

func setValidRequiredEnv(t *testing.T) {
	t.Helper()
	t.Setenv("HORMOZ_DATABASE_URL", "postgres://user:pass@localhost:5432/hormoz?sslmode=disable")
	t.Setenv("HORMOZ_JWT_SECRET", "aB3$dE6^gH9*jK2!mN5@pQ8#sT1%vW4&yZ7")
	t.Setenv("HORMOZ_KEYRING_SECRET", "zY7&wV4%tS1#qP8@nM5!kJ2*hG9^eD6$bA3")
	t.Setenv("HORMOZ_KEYRING_SALT", base64.RawStdEncoding.EncodeToString([]byte("test-salt-123456")))
}

func TestLoadRejectsLowEntropyPreviousJWTSecret(t *testing.T) {
	setValidRequiredEnv(t)
	t.Setenv("HORMOZ_JWT_SECRET_PREVIOUS", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if _, err := Load(); err == nil {
		t.Fatal("expected Load to reject low-entropy HORMOZ_JWT_SECRET_PREVIOUS")
	}
}

func TestLoadRejectsOutOfBoundsArgonParallelism(t *testing.T) {
	setValidRequiredEnv(t)
	t.Setenv("HORMOZ_ARGON_PARALLELISM", "256")
	if _, err := Load(); err == nil {
		t.Fatal("expected Load to reject HORMOZ_ARGON_PARALLELISM=256")
	}
}

func TestLoadAcceptsGeneratedEnv(t *testing.T) {
	setValidRequiredEnv(t)
	if _, err := Load(); err != nil {
		t.Fatalf("the configuration of a generated environment must load: %v", err)
	}
}

func TestLoadAcceptsPaddedAndRawKeyringSalt(t *testing.T) {
	for name, salt := range map[string]string{
		"raw":    base64.RawStdEncoding.EncodeToString(make([]byte, 16)),
		"padded": base64.StdEncoding.EncodeToString(make([]byte, 16)),
	} {
		t.Run(name, func(t *testing.T) {
			setValidRequiredEnv(t)
			t.Setenv("HORMOZ_KEYRING_SALT", salt)
			if _, err := Load(); err != nil {
				t.Fatalf("Load() must accept a %s salt of 16 bytes: %v", name, err)
			}
		})
	}
}

func TestLoadRejectsTemplatePlaceholders(t *testing.T) {
	for _, name := range []string{
		"HORMOZ_JWT_SECRET",
		"HORMOZ_KEYRING_SECRET",
		"HORMOZ_BOOTSTRAP_ADMIN_PASSWORD",
		"HORMOZ_METRICS_TOKEN",
		"HORMOZ_ADMIN_PASSWORD",
		"HORMOZ_SMTP_PASSWORD",
	} {
		t.Run(name, func(t *testing.T) {
			setValidRequiredEnv(t)
			t.Setenv(name, "CHANGE_ME_not_generated")
			if _, err := Load(); err == nil {
				t.Fatalf("Load() must reject the placeholder in %s", name)
			}
		})
	}
}

func TestLoadRejectsMissingKeyringSalt(t *testing.T) {
	setValidRequiredEnv(t)
	t.Setenv("HORMOZ_KEYRING_SALT", "")
	if _, err := Load(); err == nil {
		t.Fatal("Load() must refuse to start without HORMOZ_KEYRING_SALT")
	}
}

func TestLoadRejectsShortKeyringSalt(t *testing.T) {
	setValidRequiredEnv(t)
	t.Setenv("HORMOZ_KEYRING_SALT", base64.StdEncoding.EncodeToString([]byte("tooshort")))
	if _, err := Load(); err == nil {
		t.Fatal("Load() must reject a salt shorter than 16 bytes")
	}
}

func TestLoadRejectsNonBase64KeyringSalt(t *testing.T) {
	setValidRequiredEnv(t)
	t.Setenv("HORMOZ_KEYRING_SALT", "!!! no base64 !!!")
	if _, err := Load(); err == nil {
		t.Fatal("Load() must reject a salt that is not base64")
	}
}
