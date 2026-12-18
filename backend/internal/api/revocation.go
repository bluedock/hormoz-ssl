package api

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/hormoz-ssl/backend/internal/crl"
)

// LoadRevocationIssuer loads the CA material that signs the CRL and the OCSP
// responses.
//
// The Intermediate CA key is encrypted; the passphrase comes from the
// environment. The material lives in the CA container, so this is a
// convenience for a single-container deployment. In a split deployment the
// revocation services belong next to the CA instead.
func (s *Server) LoadRevocationIssuer() error {
	certPath := s.cfg.OCSPIssuerCert
	keyPath := s.cfg.OCSPIssuerKey
	if certPath == "" || keyPath == "" {
		return fmt.Errorf("the revocation issuer material is not configured")
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	issuer, err := parseCertificatePEM(certPEM)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	key, err := parsePrivateKey(keyPEM, s.cfg.OCSPIssuerKeyPass)
	if err != nil {
		return err
	}
	s.crlIssuer = issuer
	s.crlKey = key
	s.crlServer = crl.NewServer(s.crlGenerator(), s.cfg.CRLRefresh)
	return nil
}

// parsePrivateKey decodes an encrypted or plain PKCS#8 PEM private key.
func parsePrivateKey(data []byte, passphrase string) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("not a PEM private key")
	}
	if x509.IsEncryptedPEMBlock(block) {
		//nolint:staticcheck // the CA key is PKCS#8 encrypted, not the legacy format
		der, err := x509.DecryptPEMBlock(block, []byte(passphrase))
		if err != nil {
			return nil, fmt.Errorf("could not decrypt the private key: %w", err)
		}
		block = &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("the CA key is not an ECDSA key")
	}
	if signer.Curve != elliptic.P256() && signer.Curve != elliptic.P384() {
		return nil, fmt.Errorf("unsupported CA curve %s", signer.Curve.Params().Name)
	}
	return signer, nil
}

// ocspIssuer loads the CA material used to sign the OCSP responses.
func (s *Server) ocspIssuer() (*x509.Certificate, crypto.Signer, error) {
	if s.crlIssuer != nil && s.crlKey != nil {
		return s.crlIssuer, s.crlKey, nil
	}
	certPath := s.cfg.OCSPIssuerCert
	keyPath := s.cfg.OCSPIssuerKey
	if certPath == "" || keyPath == "" {
		return nil, nil, fmt.Errorf("the OCSP issuer material is not configured")
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}
	issuer, err := parseCertificatePEM(certPEM)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	key, err := parsePrivateKey(keyPEM, s.cfg.OCSPIssuerKeyPass)
	if err != nil {
		return nil, nil, err
	}
	return issuer, key, nil
}
