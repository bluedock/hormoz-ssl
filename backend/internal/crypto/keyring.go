// Package crypto provides the small amount of symmetric cryptography the
// platform needs: an AES-256-GCM keyring used to encrypt issued private keys
// at rest. The key is derived from a dedicated secret that never leaves the
// API process.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/argon2"
)

// Keyring encrypts and decrypts issued private keys.
// salt is the per-deployment key derivation salt. When nil, a fixed
// legacy salt is used for backward compatibility.
type Keyring struct {
	aead   cipher.AEAD
	salt   []byte
	secret string
}

// NewKeyring builds a keyring from a base64 (or raw) secret and an optional
// per-deployment salt. When salt is nil, the legacy fixed salt is used.
func NewKeyring(secret string, salt []byte) (*Keyring, error) {
	if secret == "" {
		return nil, errors.New("the keyring secret is empty")
	}
	key := deriveKeyringKey(secret, salt)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Keyring{aead: aead, salt: salt, secret: secret}, nil
}

// deriveKeyringKey derives an encryption key from the secret using Argon2id.
// When salt is nil, the legacy fixed salt "hormoz-ssl-keyring-salt-v1" is used
// for backward compatibility with pre-rotation sealed values.
func deriveKeyringKey(secret string, salt []byte) [32]byte {
	if salt == nil {
		salt = []byte("hormoz-ssl-keyring-salt-v1")
	}
	var key [32]byte
	copy(key[:], argon2.IDKey([]byte(secret), salt, 4, 256*1024, 1, 32))
	return key
}

// NewKeyringFromEnv reads the secret and salt from the environment.
// If HORMOZ_KEYRING_SALT is unset, a random 16-byte salt is generated.
// The salt should be persisted (e.g. in .env) so that sealed values remain
// decryptable across restarts.
func NewKeyringFromEnv() (*Keyring, error) {
	secret := os.Getenv("HORMOZ_KEYRING_SECRET")
	if secret == "" {
		return nil, errors.New("HORMOZ_KEYRING_SECRET is not set")
	}
	saltB64 := os.Getenv("HORMOZ_KEYRING_SALT")
	var salt []byte
	if saltB64 != "" {
		var err error
		salt, err = base64.RawStdEncoding.DecodeString(saltB64)
		if err != nil {
			return nil, fmt.Errorf("invalid HORMOZ_KEYRING_SALT: %w", err)
		}
	} else {
		salt = make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return nil, err
		}
	}
	return NewKeyring(secret, salt)
}

// Encrypt seals a private key with a fresh random nonce.
func (k *Keyring) Encrypt(plaintext []byte) (ciphertext, nonce []byte, err error) {
	nonce = make([]byte, k.aead.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	return k.aead.Seal(nil, nonce, plaintext, []byte("hormoz-ssl/keyring/v1")), nonce, nil
}

// Decrypt opens a sealed private key.
func (k *Keyring) Decrypt(ciphertext, nonce []byte) ([]byte, error) {
	return k.aead.Open(nil, nonce, ciphertext, []byte("hormoz-ssl/keyring/v1"))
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
// The envelope includes the key derivation salt for transparency.
func (k *Keyring) SealAndWrap(plaintext []byte) (string, error) {
	ciphertext, nonce, err := k.Encrypt(plaintext)
	if err != nil {
		return "", err
	}
	return encodeEnvelope("AES-256-GCM", nonce, ciphertext, k.salt)
}

// OpenAndUnwrap opens a value produced by SealAndWrap.
// The salt is read from the envelope if present; otherwise the keyring's
// configured salt is used (backward compatibility with legacy values).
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
	// Determine the salt: envelope value takes precedence, then keyring salt,
	// then the legacy fixed salt.
	salt := k.salt
	if s, ok := env["salt"]; ok && s != "" {
		if decoded, err := b64Decode(s); err == nil {
			salt = decoded
		}
	}
	// Re-derive the AEAD with the envelope's salt to support cross-salt
	// decryption of legacy values. The configured secret must be used here:
	// deriving from an empty string made every envelope decryptable by
	// anyone who could read the database.
	key := deriveKeyringKey(k.secret, salt)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, data, []byte("hormoz-ssl/keyring/v1"))
}
