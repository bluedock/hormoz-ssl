package api

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"

	"github.com/hormoz-ssl/backend/internal/store"
)

// storeLeafKey encrypts an issued private key and stores it so that the
// platform can renew the certificate and revoke it with the certificate key.
//
// The plaintext key is never written to a log, never returned by an endpoint
// and only lives in memory for the duration of the request.
func (s *Server) storeLeafKey(ctx context.Context, certificateID int, key crypto.Signer) {
	if s.keyring == nil || key == nil {
		return
	}
	der, err := x509.MarshalECPrivateKey(key.(*ecdsa.PrivateKey))
	if err != nil {
		slog.Error("could not encode the issued key", "error", err)
		return
	}
	// The key is sealed into the common envelope, so the algorithm that
	// sealed it travels with the value. The nonce column stays for the
	// values that were sealed before the envelope format was introduced.
	sealed, err := s.keyring.SealAndWrap(der)
	if err != nil {
		slog.Error("could not encrypt the issued key", "error", err)
		return
	}
	if err := s.store.SaveIssuedKey(ctx, certificateID, "ECDSA-P256", []byte(sealed), []byte{}); err != nil {
		slog.Error("could not store the issued key", "error", err)
	}
}

// loadLeafKey decrypts the stored private key of a certificate.
func (s *Server) loadLeafKey(ctx context.Context, certificateID int) (crypto.Signer, error) {
	if s.keyring == nil {
		return nil, fmt.Errorf("no keyring is configured")
	}
	rec, err := s.store.GetIssuedKey(ctx, certificateID)
	if err != nil {
		return nil, err
	}
	var der []byte
	if len(rec.EncryptedKey) > 4 && string(rec.EncryptedKey[:4]) == "enc:" {
		der, err = s.keyring.OpenAndUnwrap(string(rec.EncryptedKey))
	} else {
		// The value was sealed before the envelope format was introduced and
		// carries its nonce in the separate column.
		der, err = s.keyring.Decrypt(rec.EncryptedKey, rec.Nonce)
	}
	if err != nil {
		return nil, fmt.Errorf("could not decrypt the issued key: %w", err)
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("could not parse the issued key: %w", err)
	}
	return key, nil
}

// keyFromPEM parses an unencrypted EC private key from PEM.
func keyFromPEM(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("not a PEM private key")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	if key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("unsupported curve %s", key.Curve.Params().Name)
	}
	_ = big.NewInt(0)
	return key, nil
}

// ensure the store package is referenced in this file
var _ = store.ErrNotFound
