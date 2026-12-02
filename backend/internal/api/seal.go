package api

import (
	"fmt"
	"strings"

	"github.com/hormoz-ssl/backend/internal/crypto"
)

// sealKey encrypts a private key with the platform keyring and returns a
// single self-describing string that can be stored in a JSONB column.
//
// The keyring backend decides where the sealing key lives: the software
// backend derives it from the environment secret, the PKCS#11 backend keeps
// it inside a hardware token.
func sealKey(kr crypto.Sealer, plaintext []byte) (string, error) {
	if kr == nil {
		return "", fmt.Errorf("the keyring is not configured")
	}
	return kr.SealAndWrap(plaintext)
}

// openKey decrypts a value produced by sealKey.
func openKey(kr crypto.Sealer, sealed string) ([]byte, error) {
	if kr == nil {
		return nil, fmt.Errorf("the keyring is not configured")
	}
	if !strings.HasPrefix(sealed, "enc:") {
		return nil, fmt.Errorf("the stored key is not encrypted")
	}
	return kr.OpenAndUnwrap(sealed)
}
