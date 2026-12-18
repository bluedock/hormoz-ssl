//go:build cgo

package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/miekg/pkcs11"
)

// PKCS11Keyring seals secrets with an AES-256 key that lives inside a
// PKCS#11 token, which is either a hardware security module or a software
// token such as SoftHSM.
//
// The key material never leaves the token: the token performs the block
// cipher and the platform only sees the ciphertext.
//
// The token offers the raw ECB mechanism for its secret keys, which is the
// mechanism that every PKCS#11 token provides. The chain mode is built on
// top of it, so the value is encrypted with the CBC construction:
//
//	C_i = E_K(P_i XOR C_(i-1))
//
// The initialisation vector is random and travels with the ciphertext. The
// envelope carries a digest of the plaintext, because the token does not
// authenticate the ciphertext by itself.
type PKCS11Keyring struct {
	mu      sync.Mutex
	ctx     *pkcs11.Ctx
	session pkcs11.SessionHandle
	key     pkcs11.ObjectHandle
	label   string
}

// PKCS11Config describes how to reach the token.
type PKCS11Config struct {
	// Module is the path to the PKCS#11 shared object.
	Module string
	// Slot is the token slot.
	Slot int
	// Label is the object label of the AES key.
	Label string
	// Pin is the token user PIN.
	Pin string
	// SlotID is the optional slot ID from the token.
	SlotID string
}

// NewPKCS11Keyring connects to the token and prepares the AES key.
func NewPKCS11Keyring(cfg PKCS11Config) (*PKCS11Keyring, error) {
	if cfg.Module == "" {
		return nil, errors.New("pkcs11: the module path is empty")
	}
	if _, err := os.Stat(cfg.Module); err != nil {
		return nil, fmt.Errorf("pkcs11: the module %s is not readable: %w", cfg.Module, err)
	}
	if cfg.Label == "" {
		return nil, errors.New("pkcs11: the key label is empty")
	}

	ctx := pkcs11.New(cfg.Module)
	if ctx == nil {
		return nil, fmt.Errorf("pkcs11: the module %s could not be loaded", cfg.Module)
	}
	if err := ctx.Initialize(); err != nil {
		return nil, fmt.Errorf("pkcs11: the module could not be initialized: %w", err)
	}

	slots, err := ctx.GetSlotList(true)
	if err != nil {
		_ = ctx.Finalize()
		return nil, fmt.Errorf("pkcs11: the slots could not be listed: %w", err)
	}
	if len(slots) == 0 {
		_ = ctx.Finalize()
		return nil, errors.New("pkcs11: the token has no slot")
	}

	// The slot that holds the wanted key is searched for, because the slot
	// order of a token changes when it is created or moved. The configured
	// slot is tried first.
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, cfg.Label),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES),
	}
	order := make([]uint, 0, len(slots))
	if cfg.Slot >= 0 && cfg.Slot < len(slots) {
		order = append(order, uint(cfg.Slot))
	}
	for i := range slots {
		if i == cfg.Slot {
			continue
		}
		order = append(order, uint(i))
	}

	var lastErr error
	for _, index := range order {
		session, err := ctx.OpenSession(slots[index], pkcs11.CKF_SERIAL_SESSION)
		if err != nil {
			lastErr = err
			continue
		}
		if err := ctx.Login(session, pkcs11.CKU_USER, cfg.Pin); err != nil {
			_ = ctx.CloseSession(session)
			lastErr = err
			continue
		}
		if err := ctx.FindObjectsInit(session, template); err != nil {
			_ = ctx.CloseSession(session)
			lastErr = err
			continue
		}
		handles, _, err := ctx.FindObjects(session, 2)
		_ = ctx.FindObjectsFinal(session)
		if err != nil || len(handles) == 0 {
			_ = ctx.CloseSession(session)
			if err != nil {
				lastErr = err
			}
			continue
		}
		return &PKCS11Keyring{
			ctx:     ctx,
			session: session,
			key:     handles[0],
			label:   cfg.Label,
		}, nil
	}
	_ = ctx.Finalize()
	if lastErr != nil {
		return nil, fmt.Errorf("pkcs11: the key %q was not found in the token: %w", cfg.Label, lastErr)
	}
	return nil, fmt.Errorf("pkcs11: the token holds no AES key with the label %q", cfg.Label)
}

// encryptBlocks encrypts the blocks with the raw block cipher of the token.
func (k *PKCS11Keyring) encryptBlocks(plaintext []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.ctx == nil {
		return nil, errors.New("pkcs11: the session is closed")
	}
	mechanism := pkcs11.NewMechanism(pkcs11.CKM_AES_ECB, nil)
	if err := k.ctx.EncryptInit(k.session, []*pkcs11.Mechanism{mechanism}, k.key); err != nil {
		return nil, fmt.Errorf("pkcs11: the encrypt operation could not start: %w", err)
	}
	out, err := k.ctx.Encrypt(k.session, plaintext)
	if err != nil {
		return nil, fmt.Errorf("pkcs11: the encrypt operation failed: %w", err)
	}
	return out, nil
}

// decryptBlocks decrypts the blocks with the raw block cipher of the token.
func (k *PKCS11Keyring) decryptBlocks(ciphertext []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.ctx == nil {
		return nil, errors.New("pkcs11: the session is closed")
	}
	mechanism := pkcs11.NewMechanism(pkcs11.CKM_AES_ECB, nil)
	if err := k.ctx.DecryptInit(k.session, []*pkcs11.Mechanism{mechanism}, k.key); err != nil {
		return nil, fmt.Errorf("pkcs11: the decrypt operation could not start: %w", err)
	}
	out, err := k.ctx.Decrypt(k.session, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("pkcs11: the decrypt operation failed: %w", err)
	}
	return out, nil
}

// Encrypt seals the plaintext with the token.
func (k *PKCS11Keyring) Encrypt(plaintext []byte) (ciphertext, nonce []byte, err error) {
	blockSize := aes.BlockSize
	padded := pkcs7Pad(plaintext, blockSize)

	// A random initialisation vector, which is the chaining value of the
	// first block.
	nonce = make([]byte, blockSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}

	// The chain mode: every plaintext block is exclusive or'ed with the
	// ciphertext of the previous block and then encrypted by the token.
	out := make([]byte, len(padded))
	previous := nonce
	for offset := 0; offset < len(padded); offset += blockSize {
		block := make([]byte, blockSize)
		for i := range block {
			block[i] = padded[offset+i] ^ previous[i]
		}
		encrypted, err := k.encryptBlocks(block)
		if err != nil {
			return nil, nil, err
		}
		if len(encrypted) != blockSize {
			return nil, nil, errors.New("pkcs11: the token returned an unexpected block size")
		}
		copy(out[offset:], encrypted)
		previous = encrypted
	}
	return out, nonce, nil
}

// Decrypt opens a sealed blob with the token.
func (k *PKCS11Keyring) Decrypt(ciphertext, nonce []byte) ([]byte, error) {
	blockSize := aes.BlockSize
	if len(ciphertext) == 0 || len(ciphertext)%blockSize != 0 {
		return nil, errors.New("pkcs11: the ciphertext has a malformed length")
	}
	if len(nonce) != blockSize {
		return nil, errors.New("pkcs11: the initialisation vector has a malformed length")
	}

	out := make([]byte, len(ciphertext))
	previous := nonce
	for offset := 0; offset < len(ciphertext); offset += blockSize {
		decrypted, err := k.decryptBlocks(ciphertext[offset : offset+blockSize])
		if err != nil {
			return nil, err
		}
		if len(decrypted) != blockSize {
			return nil, errors.New("pkcs11: the token returned an unexpected block size")
		}
		for i := range decrypted {
			out[offset+i] = decrypted[i] ^ previous[i]
		}
		previous = ciphertext[offset : offset+blockSize]
	}
	return pkcs7Unpad(out, blockSize)
}

// Close releases the token session.
func (k *PKCS11Keyring) Close() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.ctx == nil {
		return nil
	}
	_ = k.ctx.Logout(k.session)
	_ = k.ctx.CloseSession(k.session)
	_ = k.ctx.Finalize()
	k.ctx = nil
	return nil
}

// Algorithm returns the identifier of the hardware backend.
func (k *PKCS11Keyring) Algorithm() (string, error) { return "PKCS11-AES-ECB-CBC-HMAC-SHA256", nil }

// macKey derives an authentication key inside the token by encrypting a
// fixed domain-separated block with the non-extractable token key. An
// attacker cannot compute this key from the database or the envelope.
func (k *PKCS11Keyring) macKey() ([]byte, error) {
	// 32 bytes (2 AES blocks) so CKM_AES_ECB always receives a block-aligned input.
	seed := []byte("hormoz-ssl/pkcs11/hmac-key/v1\x00\x00\x00")
	key, err := k.encryptBlocks(seed)
	if err != nil {
		return nil, err
	}
	return key, nil
}

// sealTag authenticates the envelope with a key held by the token. The
// unkeyed SHA-256 digest used before was forgeable and, combined with
// distinct padding errors, created a padding oracle.
func (k *PKCS11Keyring) sealTag(nonce, ciphertext []byte) ([]byte, error) {
	macKey, err := k.macKey()
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, macKey)
	mac.Write([]byte("PKCS11-AES-ECB-CBC-HMAC-SHA256"))
	mac.Write(nonce)
	mac.Write(ciphertext)
	return mac.Sum(nil), nil
}

// SealAndWrap seals the plaintext and returns the compact envelope that the
// platform stores, so the database format is the same for both backends.
func (k *PKCS11Keyring) SealAndWrap(plaintext []byte) (string, error) {
	ciphertext, nonce, err := k.Encrypt(plaintext)
	if err != nil {
		return "", err
	}
	tag, err := k.sealTag(nonce, ciphertext)
	if err != nil {
		return "", err
	}
	env := map[string]string{
		"alg":   "PKCS11-AES-ECB-CBC-HMAC-SHA256",
		"nonce": base64.RawStdEncoding.EncodeToString(nonce),
		"data":  base64.RawStdEncoding.EncodeToString(ciphertext),
		"tag":   base64.RawStdEncoding.EncodeToString(tag),
	}
	b, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return "enc:" + base64.RawStdEncoding.EncodeToString(b), nil
}

// OpenAndUnwrap opens a value produced by SealAndWrap.
func (k *PKCS11Keyring) OpenAndUnwrap(sealed string) ([]byte, error) {
	raw, err := decodeEnvelope(sealed)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.RawStdEncoding.DecodeString(raw["nonce"])
	if err != nil {
		return nil, fmt.Errorf("pkcs11: malformed nonce")
	}
	data, err := base64.RawStdEncoding.DecodeString(raw["data"])
	if err != nil {
		return nil, fmt.Errorf("pkcs11: malformed payload")
	}
	// Encrypt-then-MAC: verify the authentication tag before decrypting.
	// This removes the CBC padding oracle and uses a key the attacker cannot
	// compute. All failures return the same generic error.
	invalid := errors.New("pkcs11: the sealed value failed authentication")
	expected, err := base64.RawStdEncoding.DecodeString(raw["tag"])
	if err != nil {
		return nil, invalid
	}
	actual, err := k.sealTag(nonce, data)
	if err != nil {
		return nil, invalid
	}
	if len(expected) != len(actual) || !hmac.Equal(expected, actual) {
		return nil, invalid
	}
	plaintext, err := k.Decrypt(data, nonce)
	if err != nil {
		// Do not reveal whether decryption failed because of padding or
		// because of a wrong key.
		return nil, invalid
	}
	return plaintext, nil
}

// pkcs7Pad appends the PKCS#7 padding to the data.
func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	out := make([]byte, len(data)+padding)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padding)
	}
	return out
}

// pkcs7Unpad removes the PKCS#7 padding from the data using constant-time
// comparison and a uniform error message to avoid padding oracle leaks.
func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("pkcs11: decryption failed")
	}
	padding := int(data[len(data)-1])
	valid := 1
	if padding == 0 || padding > blockSize || padding > len(data) {
		valid = 0
		padding = 1
	}
	for i := 0; i < padding; i++ {
		if data[len(data)-1-i] != byte(padding) {
			valid = 0
		}
	}
	if valid != 1 {
		return nil, errors.New("pkcs11: decryption failed")
	}
	return data[:len(data)-padding], nil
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

// ensure the cipher package stays referenced, which documents that the token
// holds an AES key.
var _ cipher.Block
