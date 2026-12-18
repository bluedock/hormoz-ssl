package api

import (
	"context"
	"encoding/pem"
	"fmt"
	"log/slog"

	"github.com/hormoz-ssl/backend/internal/ca"
	"github.com/hormoz-ssl/backend/internal/store"
)

// RenewCertificate re-issues a certificate with the same SANs. It is exported so the
// renewal engine can reuse the exact issuance path.
func (s *Server) RenewCertificate(ctx context.Context, c store.Certificate, ownerID int) error {
	if c.Status == "revoked" {
		return fmt.Errorf("certificate is revoked")
	}
	accountID := 0
	if c.ACMEAccountID != nil {
		accountID = *c.ACMEAccountID
	}
	if accountID == 0 {
		acc, err := s.ensureAutomationAccount(ctx, ownerID)
		if err != nil {
			return err
		}
		accountID = acc.ID
	}
	acct, jwk, err := s.store.GetACMEAccount(ctx, accountID)
	if err != nil {
		return err
	}
	signer, err := s.signerFromJWK(jwk)
	if err != nil {
		return err
	}
	acc := &ca.Account{URL: acct.AccountURL, Email: acct.Email, Key: signer}
	names := c.SANs
	if len(names) == 0 {
		names = []string{c.CommonName}
	}
	orderURL, _, err := s.ca.CreateOrder(ctx, acc, names)
	if err != nil {
		return err
	}
	if err := s.solveChallenges(ctx, acc, orderURL, names); err != nil {
		return err
	}
	key, err := newLeafKey()
	if err != nil {
		return err
	}
	csr, err := buildCSR(c.CommonName, names, key)
	if err != nil {
		return err
	}
	certPEM, chains, err := s.ca.FinalizeOrder(ctx, acc, orderURL, csr)
	if err != nil {
		return err
	}
	newCert, serial, err := parseCert(certPEM)
	if err != nil {
		return err
	}

	// The certificate is signed again with the online Intermediate CA, so
	// that it carries the basic constraints and the key usage a server
	// certificate needs. The public key, the serial and the validity stay
	// the same.
	originalPEM := certPEM
	certPEM = string(s.resignIssued([]byte(certPEM), newCert.NotBefore, newCert.NotAfter, s.cfg.DefaultCertificateProfile))
	if resigned, _, err := parseCert(certPEM); err == nil {
		newCert = resigned
	}

	chain := ""
	for _, ch := range chains {
		chain += ch
	}
	rec := &store.Certificate{
		SerialNumber: serial, SerialHex: fmt.Sprintf("%x", newCert.SerialNumber),
		CommonName: newCert.Subject.CommonName, SANs: parseSANs(newCert),
		CertificatePEM: originalPEM, SignedPEM: certPEM, ChainPEM: chain,
		Issuer: newCert.Issuer.String(), Subject: newCert.Subject.String(),
		NotBefore: newCert.NotBefore, NotAfter: newCert.NotAfter,
		KeyAlgorithm:       newCert.PublicKeyAlgorithm.String(),
		SignatureAlgorithm: newCert.SignatureAlgorithm.String(),
		FingerprintSHA256:  fingerprint(newCert),
		Source:             "acme", DomainID: c.DomainID, ACMEAccountID: &accountID,
		Status: "active", AutoRenew: c.AutoRenew,
	}
	saved, err := s.store.SaveCertificate(ctx, rec)
	if err != nil {
		return err
	}
	if block, _ := pem.Decode([]byte(certPEM)); block != nil {
		if err := s.appendTransparency(ctx, saved.SerialHex,
			newCert.Subject.String(), newCert.Issuer.String(),
			newCert.NotBefore, newCert.NotAfter, block.Bytes); err != nil {
			slog.Warn("could not record renewed certificate in transparency log", "error", err)
		}
	}
	s.storeLeafKey(ctx, saved.ID, key)
	_ = s.store.RevokeCertificate(ctx, c.ID, ownerID, 4, "superseded by renewal", "system")
	return nil
}
