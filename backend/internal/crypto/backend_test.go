package crypto

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestSoftwareSaltIsRequired(t *testing.T) {
	t.Setenv("HORMOZ_KEYRING_SALT", "")
	if _, err := softwareSalt(); err == nil {
		t.Fatal("the keyring must refuse to start without HORMOZ_KEYRING_SALT")
	}
}

func TestSoftwareSaltAcceptsPaddedAndRawBase64(t *testing.T) {
	for name, salt := range map[string]string{
		"raw":    base64.RawStdEncoding.EncodeToString(make([]byte, 16)),
		"padded": base64.StdEncoding.EncodeToString(make([]byte, 16)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("HORMOZ_KEYRING_SALT", salt)
			got, err := softwareSalt()
			if err != nil {
				t.Fatalf("softwareSalt() must accept a %s salt of 16 bytes: %v", name, err)
			}
			if len(got) != 16 {
				t.Fatalf("the decoded salt is %d bytes, want 16", len(got))
			}
		})
	}
}

func TestSoftwareSaltRejectsShortSalt(t *testing.T) {
	t.Setenv("HORMOZ_KEYRING_SALT", base64.StdEncoding.EncodeToString([]byte("tooshort")))
	if _, err := softwareSalt(); err == nil {
		t.Fatal("softwareSalt() must reject a salt shorter than 16 bytes")
	}
}

func TestSoftwareSaltRejectsNonBase64(t *testing.T) {
	t.Setenv("HORMOZ_KEYRING_SALT", "!!! no base64 !!!")
	if _, err := softwareSalt(); err == nil {
		t.Fatal("softwareSalt() must reject a salt that is not base64")
	}
}

func TestNewSealerRejectsEmptySecret(t *testing.T) {
	t.Setenv("HORMOZ_KEYRING_SALT", base64.RawStdEncoding.EncodeToString([]byte("test-salt-123456")))
	t.Setenv("HORMOZ_CONFIG_DIR", t.TempDir())

	if _, _, err := NewSealer(BackendSoftware, "", PKCS11Config{}); err == nil {
		t.Fatal("expected NewSealer to reject an empty software keyring secret")
	}
}

func TestSoftwareSealerRoundTrip(t *testing.T) {
	t.Setenv("HORMOZ_KEYRING_SALT", base64.RawStdEncoding.EncodeToString([]byte("test-salt-123456")))
	t.Setenv("HORMOZ_CONFIG_DIR", t.TempDir())

	sealer, closeFn, err := NewSealer(BackendSoftware, "a-very-long-test-keyring-secret!", PKCS11Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeFn() }()

	plain := []byte("sensitive-private-key-material")
	wrapped, err := sealer.SealAndWrap(plain)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := sealer.OpenAndUnwrap(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plain) {
		t.Fatalf("got %q, want %q", opened, plain)
	}

	ct, nonce, err := sealer.Encrypt(plain)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := sealer.Decrypt(ct, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatalf("got %q, want %q", dec, plain)
	}
}
