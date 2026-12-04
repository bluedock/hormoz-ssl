//go:build !cgo

package crypto

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// PKCS11Config describes how to reach the token.
type PKCS11Config struct {
	Module     string
	Slot       int
	Label      string
	Pin        string
	SlotID     string
}

// PKCS11Keyring is the unavailable hardware backend in a CGO-free build.
type PKCS11Keyring struct{}

// NewPKCS11Keyring reports that the hardware backend needs CGO.
func NewPKCS11Keyring(cfg PKCS11Config) (*PKCS11Keyring, error) {
	return nil, fmt.Errorf("the PKCS#11 keyring requires CGO_ENABLED=1; rebuild with a C compiler or use HORMOZ_KEYRING_BACKEND=software")
}

// decodeEnvelope decodes the common envelope format.
func decodeEnvelope(sealed string) (map[string]string, error) {
	if !HasPrefix(sealed, "enc:") {
		return nil, errors.New("the stored key is not encrypted")
	}
	raw, err := base64.RawStdEncoding.DecodeString(sealed[len("enc:"):])
	if err != nil {
		return nil, errors.New("malformed sealed key")
	}
	out := map[string]string{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, errors.New("malformed sealed key")
	}
	return out, nil
}

func (k *PKCS11Keyring) Algorithm() (string, error) { return "PKCS11-AES-ECB-CBC", nil }
func (k *PKCS11Keyring) Close() error                 { return nil }
func (k *PKCS11Keyring) Encrypt(plaintext []byte) ([]byte, []byte, error) {
	return nil, nil, fmt.Errorf("the PKCS#11 keyring is unavailable in this build")
}
func (k *PKCS11Keyring) Decrypt(ciphertext, nonce []byte) ([]byte, error) {
	return nil, fmt.Errorf("the PKCS#11 keyring is unavailable in this build")
}
func (k *PKCS11Keyring) SealAndWrap(plaintext []byte) (string, error) {
	return "", fmt.Errorf("the PKCS#11 keyring is unavailable in this build")
}
func (k *PKCS11Keyring) OpenAndUnwrap(sealed string) ([]byte, error) {
	return nil, fmt.Errorf("the PKCS#11 keyring is unavailable in this build")
}
