package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Backend selects where the sealing key lives.
type Backend string

const (
	// BackendSoftware derives the key from a secret in the environment.
	BackendSoftware Backend = "software"
	// BackendPKCS11 keeps the key inside a PKCS#11 token.
	BackendPKCS11 Backend = "pkcs11"
)

// Sealer is the interface the platform uses to protect secret material.
//
// Encrypt and Decrypt work on raw bytes and are used for the leaf private
// keys. SealAndWrap and OpenAndUnwrap add the envelope that is stored in
// the database.
type Sealer interface {
	Encrypt(plaintext []byte) (ciphertext, nonce []byte, err error)
	Decrypt(ciphertext, nonce []byte) ([]byte, error)
	SealAndWrap(plaintext []byte) (string, error)
	OpenAndUnwrap(sealed string) ([]byte, error)
	// Algorithm returns the identifier that the backend writes into the
	// envelope, so a value can be matched to the backend that sealed it.
	Algorithm() (string, error)
}

// SoftwareSealer is the software backed keyring.
type SoftwareSealer struct {
	aead cipher.AEAD
	salt []byte
}

// Encrypt seals the plaintext and returns the ciphertext and the nonce.
func (s *SoftwareSealer) Encrypt(plaintext []byte) ([]byte, []byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := randRead(nonce); err != nil {
		return nil, nil, err
	}
	ciphertext := s.aead.Seal(nil, nonce, plaintext, []byte("hormoz-ssl/keyring/v1"))
	return ciphertext, nonce, nil
}

// Decrypt opens a ciphertext produced by Encrypt.
func (s *SoftwareSealer) Decrypt(ciphertext, nonce []byte) ([]byte, error) {
	return s.aead.Open(nil, nonce, ciphertext, []byte("hormoz-ssl/keyring/v1"))
}

// Algorithm returns the identifier of the software backend.
func (s *SoftwareSealer) Algorithm() (string, error) { return "AES-256-GCM", nil }

// SealAndWrap encrypts the plaintext with AES-256-GCM.
func (s *SoftwareSealer) SealAndWrap(plaintext []byte) (string, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := randRead(nonce); err != nil {
		return "", err
	}
	sealed := s.aead.Seal(nil, nonce, plaintext, []byte("hormoz-ssl/keyring/v1"))
	return encodeEnvelope("AES-256-GCM", nonce, sealed, s.salt)
}

// OpenAndUnwrap decrypts a value produced by SealAndWrap.
func (s *SoftwareSealer) OpenAndUnwrap(sealed string) ([]byte, error) {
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
	return s.aead.Open(nil, nonce, data, []byte("hormoz-ssl/keyring/v1"))
}

// NewSealer builds the sealing backend that the configuration selects.
//
// When the hardware backend is selected, the software keyring stays
// available as a fallback, so the values that were sealed before the move
// can still be opened. The fallback is only used for those values.
func NewSealer(backend Backend, secret string, pkcs11 PKCS11Config) (Sealer, func() error, error) {
	switch backend {
	case BackendPKCS11:
		kr, err := NewPKCS11Keyring(pkcs11)
		if err != nil {
			return nil, nil, err
		}
		aead, err := newGCM(secret, nil)
		if err != nil {
			_ = kr.Close()
			return nil, nil, err
		}
		fallback := &SoftwareSealer{aead: aead, salt: nil}
		return &MigratingSealer{Primary: kr, Fallback: fallback}, kr.Close, nil
	case BackendSoftware, "":
		// An empty salt would derive the same AES key on every deployment
		// that shares a secret. Persist a random per-deployment salt.
		salt, err := softwareSalt()
		if err != nil {
			return nil, nil, err
		}
		aead, err := newGCM(secret, salt)
		if err != nil {
			return nil, nil, err
		}
		return &SoftwareSealer{aead: aead, salt: salt}, func() error { return nil }, nil
	default:
		return nil, nil, fmt.Errorf("unknown keyring backend %q", backend)
	}
}

// softwareSalt returns the per-deployment KDF salt. HORMOZ_KEYRING_SALT
// takes precedence; otherwise a random salt is created and persisted in the
// configuration directory so sealed values remain openable after a restart.
func softwareSalt() ([]byte, error) {
	if v := os.Getenv("HORMOZ_KEYRING_SALT"); v != "" {
		decoded, err := base64.RawStdEncoding.DecodeString(v)
		if err != nil {
			return nil, fmt.Errorf("HORMOZ_KEYRING_SALT must be base64: %w", err)
		}
		return decoded, nil
	}
	dir := os.Getenv("HORMOZ_CONFIG_DIR")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(home, ".config", "hormoz-ssl")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "keyring.salt")
	if data, err := os.ReadFile(path); err == nil {
		salt, err := base64.RawStdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err == nil && len(salt) >= 16 {
			return salt, nil
		}
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(base64.RawStdEncoding.EncodeToString(salt)), 0o600); err != nil {
		return nil, fmt.Errorf("could not persist keyring salt: %w", err)
	}
	return salt, nil
}

// BackendFromEnv reads the backend selection from the environment.
func BackendFromEnv() Backend {
	switch os.Getenv("HORMOZ_KEYRING_BACKEND") {
	case string(BackendPKCS11):
		return BackendPKCS11
	default:
		return BackendSoftware
	}
}

// PKCS11FromEnv reads the token configuration from the environment.
func PKCS11FromEnv() PKCS11Config {
	slot, _ := strconv.Atoi(os.Getenv("HORMOZ_PKCS11_SLOT"))
	return PKCS11Config{
		Module: os.Getenv("HORMOZ_PKCS11_MODULE"),
		Slot:   slot,
		Label:  os.Getenv("HORMOZ_PKCS11_KEY_LABEL"),
		Pin:    os.Getenv("HORMOZ_PKCS11_PIN"),
		SlotID: os.Getenv("HORMOZ_PKCS11_SLOT_ID"),
	}
}

// deriveKey stretches a passphrase into a key using Argon2id, used by the software backend.
// When salt is nil, the legacy fixed salt "hormoz-ssl-keyring-salt-v1" is used
// for backward compatibility with pre-rotation sealed values.
func deriveKey(secret string, salt []byte) []byte {
	if salt == nil {
		salt = []byte("hormoz-ssl-keyring-salt-v1")
	}
	return argon2.IDKey([]byte(secret), salt, 4, 256*1024, 1, 32)
}

// newGCM builds the AEAD of the software backend with the given salt.
func newGCM(secret string, salt []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(deriveKey(secret, salt))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// MigratingSealer opens values that were sealed by an older backend and
// seals new values with the current one.
//
// A deployment that moves from the software keyring to a hardware token
// keeps the values that were sealed before the move. Those values carry the
// algorithm they were sealed with, so the fallback key opens them and the
// hardware token is used for everything new.
type MigratingSealer struct {
	// Primary seals and opens the values that the current backend produced.
	Primary Sealer
	// Fallback opens the values of the previous backend.
	Fallback Sealer
}

// Algorithm returns the identifier of the primary backend.
func (m *MigratingSealer) Algorithm() (string, error) { return m.Primary.Algorithm() }

// SealAndWrap seals the plaintext with the primary backend.
func (m *MigratingSealer) SealAndWrap(plaintext []byte) (string, error) {
	return m.Primary.SealAndWrap(plaintext)
}

// OpenAndUnwrap opens a value with the backend that sealed it.
func (m *MigratingSealer) OpenAndUnwrap(sealed string) ([]byte, error) {
	env, err := decodeEnvelope(sealed)
	if err != nil {
		return nil, err
	}
	primaryAlg, err := m.Primary.Algorithm()
	if err == nil && env["alg"] == primaryAlg {
		return m.Primary.OpenAndUnwrap(sealed)
	}
	if m.Fallback == nil {
		return m.Primary.OpenAndUnwrap(sealed)
	}
	return m.Fallback.OpenAndUnwrap(sealed)
}

// Encrypt seals the plaintext with the primary backend.
func (m *MigratingSealer) Encrypt(plaintext []byte) ([]byte, []byte, error) {
	return m.Primary.Encrypt(plaintext)
}

// Decrypt opens a ciphertext with the primary backend.
func (m *MigratingSealer) Decrypt(ciphertext, nonce []byte) ([]byte, error) {
	return m.Primary.Decrypt(ciphertext, nonce)
}
