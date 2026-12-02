// Package crypto provides the small amount of symmetric cryptography the
// platform needs: an AES-256-GCM keyring used to encrypt issued private keys
// at rest. The key is derived from a dedicated secret that never leaves the
// API process.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/argon2"
)

// Keyring encrypts and decrypts issued private keys.
type Keyring struct {
	aead cipher.AEAD
}

// NewKeyring builds a keyring from a base64 (or raw) secret.
func NewKeyring(secret string) (*Keyring, error) {
	if secret == "" {
		return nil, errors.New("the keyring secret is empty")
	}
	key := deriveKeyringKey(secret)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Keyring{aead: aead}, nil
}

// deriveKeyringKey derives an encryption key from the secret using Argon2id.
func deriveKeyringKey(secret string) [32]byte {
	salt := []byte("hormoz-ssl-keyring-salt-v1")
	var key [32]byte
	copy(key[:], argon2.IDKey([]byte(secret), salt, 3, 64*1024, 2, 32))
	return key
}

// NewKeyringFromEnv reads the secret from the environment.
func NewKeyringFromEnv() (*Keyring, error) {
	secret := os.Getenv("HORMOZ_KEYRING_SECRET")
	if secret == "" {
		return nil, errors.New("HORMOZ_KEYRING_SECRET is not set")
	}
	return NewKeyring(secret)
}

// Encrypt seals a private key with a fresh random nonce.
func (k *Keyring) Encrypt(plaintext []byte) (ciphertext, nonce []byte, err error) {
	nonce = make([]byte, k.aead.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	return k.aead.Seal(nil, nonce, plaintext, nil), nonce, nil
}

// Decrypt opens a sealed private key.
func (k *Keyring) Decrypt(ciphertext, nonce []byte) ([]byte, error) {
	return k.aead.Open(nil, nonce, ciphertext, nil)
}

// RandomSecret returns a URL-safe random secret for the keyring.
func RandomSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// SealAndWrap seals the plaintext and returns the compact envelope that the
// platform stores, so the database format is the same for both backends.
func (k *Keyring) SealAndWrap(plaintext []byte) (string, error) {
	ciphertext, nonce, err := k.Encrypt(plaintext)
	if err != nil {
		return "", err
	}
	return encodeEnvelope("AES-256-GCM", nonce, ciphertext)
}

// OpenAndUnwrap opens a value produced by SealAndWrap.
func (k *Keyring) OpenAndUnwrap(sealed string) ([]byte, error) {
	env, err := decodeEnvelope(sealed)
	if err != nil {
		return nil, err
	}
	if env["alg"] != "AES-256-GCM" {
		return nil, fmt.Errorf("unsupported sealing algorithm %q", env["alg"])
	}
	nonce, err := b64Decode(env["nonce"])
	if err != nil {
		return nil, fmt.Errorf("malformed nonce")
	}
	data, err := b64Decode(env["data"])
	if err != nil {
		return nil, fmt.Errorf("malformed payload")
	}
	return k.Decrypt(data, nonce)
}
