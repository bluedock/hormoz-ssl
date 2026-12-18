package api

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/hormoz-ssl/backend/internal/ca"
	"github.com/hormoz-ssl/backend/internal/store"
)

type issueRequest struct {
	Domains      []string `json:"domains"`
	CommonName   string   `json:"common_name"`
	AccountID    int      `json:"acme_account_id"`
	DurationDays int      `json:"duration_days"`
	AutoRenew    *bool    `json:"auto_renew"`
	Source       string   `json:"source"`
	// Profile says what the certificate is for, and it decides the key
	// usage and the extended key usage that the certificate carries.
	Profile string `json:"profile"`
}

func (s *Server) handleIssueCertificate(w http.ResponseWriter, r *http.Request) {
	var req issueRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	p := s.principal(r)

	// The profile of the certificate. It decides the extensions that the
	// certificate carries, and the platform falls back to the one that
	// the operator configured.
	profileName := req.Profile
	if profileName == "" {
		profileName = s.cfg.DefaultCertificateProfile
	}
	profile, err := ca.ProfileByName(profileName)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_profile", err.Error())
		return
	}

	names := req.Domains
	if req.CommonName != "" {
		names = append([]string{req.CommonName}, names...)
	}
	idents, err := ca.NormalizeIdentifiers(names, s.cfg.AllowWildcards, s.cfg.AllowIPAddresses)
	if err != nil {
		s.auditEvent(r, p, "certificate.issue", "certificate", "", "denied",
			map[string]any{"error": err.Error()})
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	cn := idents[0]

	accountID := req.AccountID
	if accountID <= 0 {
		// Use (or create) the default automation account.
		acc, err := s.ensureAutomationAccount(r.Context(), p.UserID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "acme_error", err.Error())
			return
		}
		accountID = acc.ID
	}

	acct, jwk, err := s.store.GetACMEAccount(r.Context(), accountID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_account", "ACME account not found")
		return
	}
	if !p.HasPermission("*") && (acct.OwnerID == nil || *acct.OwnerID != p.UserID) {
		writeError(w, http.StatusForbidden, "forbidden", "you do not own that ACME account")
		return
	}
	// An account is a private signing credential. A caller may only use
	// accounts they own; otherwise one user could borrow the admin's
	// account and attribute issuance to it.
	if !p.HasPermission("*") && (acct.OwnerID == nil || *acct.OwnerID != p.UserID) {
		writeError(w, http.StatusForbidden, "forbidden", "the ACME account belongs to another user")
		return
	}
	signer, err := s.signerFromJWK(jwk)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not restore the ACME account key")
		return
	}

	acc := &ca.Account{URL: acct.AccountURL, Email: acct.Email, Key: signer}

	// Create the order.
	orderURL, authzs, err := s.ca.CreateOrder(r.Context(), acc, idents)
	if err != nil {
		s.auditEvent(r, p, "certificate.issue", "certificate", "", "failure",
			map[string]any{"error": err.Error()})
		writeError(w, http.StatusBadGateway, "acme_error", "could not create the ACME order: "+err.Error())
		return
	}

	order, _ := s.store.SaveOrder(r.Context(), orderURL, &accountID, "pending", idents)
	for _, a := range authzs {
		exp := a.Expires
		_ = s.store.SaveAuthorization(r.Context(), a.URI, &order.ID, a.Identifier.Value, a.Status, a.Wildcard, &exp)
	}

	// The validation of the name. The dns-01 challenge is the only one that
	// works for a wildcard and for a server that the authority cannot
	// reach on the port 80, so the domain chooses the type of the
	// challenge.
	if err := s.solveChallenges(r.Context(), acc, orderURL, idents); err != nil {
		_, _ = s.store.SaveOrder(r.Context(), orderURL, &accountID, "invalid", idents)
		s.auditEvent(r, p, "certificate.issue", "certificate", "", "failure",
			map[string]any{"error": err.Error(), "domains": idents})
		writeError(w, http.StatusBadGateway, "validation_failed", err.Error())
		return
	}

	// Finalize.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not generate a leaf key")
		return
	}
	csr, err := ca.BuildCSR(cn, idents, key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not build the CSR")
		return
	}
	certPEM, chains, err := s.ca.FinalizeOrder(r.Context(), acc, orderURL, csr)
	if err != nil {
		_, _ = s.store.SaveOrder(r.Context(), orderURL, &accountID, "invalid", idents)
		s.auditEvent(r, p, "certificate.issue", "certificate", "", "failure",
			map[string]any{"error": err.Error()})
		writeError(w, http.StatusBadGateway, "finalize_failed", err.Error())
		return
	}
	_, _ = s.store.SaveOrder(r.Context(), orderURL, &accountID, "valid", idents)

	cert, serial, err := ca.ParseCertificate(certPEM)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "the issued certificate could not be parsed")
		return
	}

	// The certificate is signed again with the online Intermediate CA, so
	// that it carries the basic constraints and the key usage a server
	// certificate needs. The public key, the serial and the validity stay
	// the same.
	originalPEM := certPEM
	certPEM = string(s.resignIssued([]byte(certPEM), cert.NotBefore, cert.NotAfter, profile.Name))
	if resigned, _, err := ca.ParseCertificate(certPEM); err == nil {
		cert = resigned
	}

	chain := ""
	if len(chains) > 0 {
		var sb strings.Builder
		for _, ch := range chains {
			sb.WriteString(ch)
			if !strings.HasSuffix(ch, "\n") {
				sb.WriteString("\n")
			}
		}
		chain = sb.String()
	}

	domainID := s.findDomainID(r.Context(), idents)
	rec := &store.Certificate{
		SerialNumber:       serial,
		SerialHex:          fmt.Sprintf("%x", cert.SerialNumber),
		CommonName:         cert.Subject.CommonName,
		SANs:               ca.ParseSANs(cert),
		CertificatePEM:     originalPEM,
		SignedPEM:          certPEM,
		ChainPEM:           chain,
		Issuer:             cert.Issuer.String(),
		Subject:            cert.Subject.String(),
		NotBefore:          cert.NotBefore,
		NotAfter:           cert.NotAfter,
		KeyAlgorithm:       cert.PublicKeyAlgorithm.String(),
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		FingerprintSHA256:  ca.FingerprintSHA256(cert),
		Source:             "acme",
		DomainID:           domainID,
		ACMEAccountID:      &accountID,
		ACMEOrderID:        &order.ID,
		Status:             "active",
		AutoRenew:          true,
	}
	if req.AutoRenew != nil {
		rec.AutoRenew = *req.AutoRenew
	}
	saved, err := s.store.SaveCertificate(r.Context(), rec)
	if err != nil {
		slog.Error("could not persist the certificate", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "could not persist the certificate")
		return
	}
	// The certificate goes into the transparency log, so that the
	// operator and the customer can see that no certificate was issued
	// outside of the platform.
	if block, _ := pem.Decode([]byte(certPEM)); block != nil {
		if err := s.appendTransparency(r.Context(), saved.SerialHex,
			cert.Subject.String(), cert.Issuer.String(),
			cert.NotBefore, cert.NotAfter, block.Bytes); err != nil {
			slog.Warn("could not write the certificate into the transparency log", "error", err)
		}
	}

	// The private key is stored encrypted so the platform can renew and revoke
	// with the certificate key. It is never returned by any endpoint.
	s.storeLeafKey(r.Context(), saved.ID, key)
	s.store.TouchACMEAccount(r.Context(), accountID)
	s.auditEvent(r, p, "certificate.issue", "certificate", fmt.Sprint(saved.ID), "success",
		map[string]any{"domains": idents, "serial": serial, "not_after": saved.NotAfter})

	writeJSON(w, http.StatusCreated, map[string]any{
		"certificate": saved,
		"chain":       chain,
		"order_url":   orderURL,
		"profile":     profile.Name,
	})
}

func (s *Server) findDomainID(ctx context.Context, idents []string) *int {
	for _, id := range idents {
		if d, err := s.store.GetDomain(ctx, id); err == nil {
			id := d.ID
			return &id
		}
	}
	return nil
}

func (s *Server) handleListCertificates(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := clampInt(q.Get("limit"), 50, 1, 500)
	offset := clampInt(q.Get("offset"), 0, 0, 1_000_000)
	list, total, err := s.store.ListCertificates(r.Context(), q.Get("status"), q.Get("domain"), q.Get("q"), limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list certificates")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list, "total": total, "limit": limit, "offset": offset})
}

func (s *Server) handleGetCertificate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid certificate id")
		return
	}
	c, err := s.store.GetCertificate(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "certificate not found")
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleCertificateChain(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid certificate id")
		return
	}
	c, err := s.store.GetCertificate(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "certificate not found")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	_, _ = w.Write([]byte(c.CertificatePEM + c.ChainPEM))
}

func (s *Server) handleDownloadCertificate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid certificate id")
		return
	}
	c, err := s.store.GetCertificate(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "certificate not found")
		return
	}
	s.auditEvent(r, s.principal(r), "certificate.download", "certificate", fmt.Sprint(c.ID), "success", nil)
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", c.CommonName+".pem"))
	_, _ = w.Write([]byte(c.CertificatePEM + c.ChainPEM))
}

type revokeRequest struct {
	Reason     int    `json:"reason"`
	ReasonText string `json:"reason_text"`
}

func (s *Server) handleRevokeCertificate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid certificate id")
		return
	}
	var req revokeRequest
	if r.ContentLength > 0 {
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
			return
		}
	}
	if req.Reason < 0 || req.Reason > 10 {
		req.Reason = 1
	}
	p := s.principal(r)

	c, err := s.store.GetCertificate(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "certificate not found")
		return
	}
	if c.Status == "revoked" {
		writeError(w, http.StatusConflict, "already_revoked", "certificate is already revoked")
		return
	}

	// Revoke through the ACME CA.
	//
	// RFC 8555 section 7.6 prefers the certificate private key as the proof of
	// revocation. The platform keeps the issued key encrypted at rest so it can
	// be used here; the key never leaves the API process and is never exposed
	// by any endpoint. When the certificate key is unavailable the ACME account
	// key is used, which the CA only accepts while the issuing authorization
	// is still valid.
	caRevoked := true
	var acct *store.ACMEAccount
	var accountKey crypto.Signer
	if c.ACMEAccountID != nil {
		if a, jwk, err := s.store.GetACMEAccount(r.Context(), *c.ACMEAccountID); err == nil {
			acct = a
			if signer, err := s.signerFromJWK(jwk); err == nil {
				accountKey = signer
			}
		}
	}

	// The CA only accepts the certificate it issued for a revocation, because
	// it compares the raw bytes. The certificate that the platform signed
	// again is the one that is served, so the original is read here.
	originalPEM, err := s.store.GetOriginalCertificatePEM(r.Context(), int64(id))
	if err != nil || originalPEM == "" {
		originalPEM = c.CertificatePEM
	}
	block, _ := pem.Decode([]byte(originalPEM))
	if block != nil {
		if leafKey, err := s.loadLeafKey(r.Context(), c.ID); err == nil {
			if err := s.ca.RevokeCertificateWithKey(r.Context(), nil, leafKey, block.Bytes, req.Reason); err == nil {
				caRevoked = true
			} else {
				slog.Warn("certificate-key revocation failed, trying the account key", "error", err)
				caRevoked = false
			}
		} else {
			slog.Warn("no stored certificate key, trying the account key", "error", err)
			caRevoked = false
		}
		if !caRevoked && acct != nil && accountKey != nil {
			acc := &ca.Account{URL: acct.AccountURL, Email: acct.Email, Key: accountKey}
			if err := s.ca.RevokeCertificate(r.Context(), acc, block.Bytes, req.Reason); err != nil {
				slog.Warn("the CA rejected the revocation; recorded locally only", "error", err)
				caRevoked = false
			} else {
				caRevoked = true
			}
		}
	}

	if err := s.store.RevokeCertificate(r.Context(), id, p.UserID, req.Reason, req.ReasonText, "api"); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not record the revocation")
		return
	}
	status := "success"
	if !caRevoked {
		status = "failure"
	}
	s.auditEvent(r, p, "certificate.revoke", "certificate", fmt.Sprint(c.ID), status,
		map[string]any{"reason": req.Reason, "reason_text": req.ReasonText, "serial": c.SerialNumber,
			"revoked_in_ca": caRevoked})
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "revoked", "serial_number": c.SerialNumber, "revoked_in_ca": caRevoked})
}

func (s *Server) handleRenewCertificate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid certificate id")
		return
	}
	c, err := s.store.GetCertificate(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "certificate not found")
		return
	}
	if c.Status == "revoked" {
		writeError(w, http.StatusConflict, "revoked", "a revoked certificate cannot be renewed")
		return
	}
	p := s.principal(r)

	accountID := 0
	if c.ACMEAccountID != nil {
		accountID = *c.ACMEAccountID
	}
	if accountID == 0 {
		acc, err := s.ensureAutomationAccount(r.Context(), p.UserID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "acme_error", err.Error())
			return
		}
		accountID = acc.ID
	}
	acct, jwk, err := s.store.GetACMEAccount(r.Context(), accountID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_account", "ACME account not found")
		return
	}
	if !p.HasPermission("*") && (acct.OwnerID == nil || *acct.OwnerID != p.UserID) {
		writeError(w, http.StatusForbidden, "forbidden", "you do not own that ACME account")
		return
	}
	signer, err := s.signerFromJWK(jwk)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not restore the ACME account key")
		return
	}
	acc := &ca.Account{URL: acct.AccountURL, Email: acct.Email, Key: signer}

	names := c.SANs
	if len(names) == 0 {
		names = []string{c.CommonName}
	}
	orderURL, _, err := s.ca.CreateOrder(r.Context(), acc, names)
	if err != nil {
		writeError(w, http.StatusBadGateway, "acme_error", err.Error())
		return
	}
	order, _ := s.store.SaveOrder(r.Context(), orderURL, &accountID, "pending", names)
	if err := s.solveChallenges(r.Context(), acc, orderURL, names); err != nil {
		writeError(w, http.StatusBadGateway, "validation_failed", err.Error())
		return
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not generate a leaf key")
		return
	}
	csr, err := ca.BuildCSR(c.CommonName, names, key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not build the CSR")
		return
	}
	certPEM, chains, err := s.ca.FinalizeOrder(r.Context(), acc, orderURL, csr)
	if err != nil {
		writeError(w, http.StatusBadGateway, "finalize_failed", err.Error())
		return
	}
	newCert, serial, err := ca.ParseCertificate(certPEM)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "the issued certificate could not be parsed")
		return
	}

	// The certificate is signed again with the online Intermediate CA, so
	// that it carries the basic constraints and the key usage a server
	// certificate needs. The public key, the serial and the validity stay
	// the same.
	originalPEM := certPEM
	certPEM = string(s.resignIssued([]byte(certPEM), newCert.NotBefore, newCert.NotAfter, s.cfg.DefaultCertificateProfile))
	if resigned, _, err := ca.ParseCertificate(certPEM); err == nil {
		newCert = resigned
	}

	chain := ""
	for _, ch := range chains {
		chain += ch
	}
	rec := &store.Certificate{
		SerialNumber:       serial,
		SerialHex:          fmt.Sprintf("%x", newCert.SerialNumber),
		CommonName:         newCert.Subject.CommonName,
		SANs:               ca.ParseSANs(newCert),
		CertificatePEM:     originalPEM,
		SignedPEM:          certPEM,
		ChainPEM:           chain,
		Issuer:             newCert.Issuer.String(),
		Subject:            newCert.Subject.String(),
		NotBefore:          newCert.NotBefore,
		NotAfter:           newCert.NotAfter,
		KeyAlgorithm:       newCert.PublicKeyAlgorithm.String(),
		SignatureAlgorithm: newCert.SignatureAlgorithm.String(),
		FingerprintSHA256:  ca.FingerprintSHA256(newCert),
		Source:             "acme",
		DomainID:           c.DomainID,
		ACMEAccountID:      &accountID,
		Status:             "active",
		AutoRenew:          c.AutoRenew,
	}
	if order != nil {
		rec.ACMEOrderID = &order.ID
	}
	saved, err := s.store.SaveCertificate(r.Context(), rec)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not persist the renewed certificate")
		return
	}
	if block, _ := pem.Decode([]byte(certPEM)); block != nil {
		if err := s.appendTransparency(r.Context(), saved.SerialHex,
			newCert.Subject.String(), newCert.Issuer.String(),
			newCert.NotBefore, newCert.NotAfter, block.Bytes); err != nil {
			slog.Warn("could not record renewed certificate in transparency log", "error", err)
		}
	}
	s.storeLeafKey(r.Context(), saved.ID, key)
	_ = s.store.RevokeCertificate(r.Context(), c.ID, p.UserID, 4, "superseded by renewal", "system")
	s.auditEvent(r, p, "certificate.renew", "certificate", fmt.Sprint(saved.ID), "success",
		map[string]any{"old_serial": c.SerialNumber, "new_serial": serial})
	writeJSON(w, http.StatusOK, map[string]any{"certificate": saved, "order_url": orderURL})
}

func clampInt(raw string, def, min, max int) int {
	if raw == "" {
		return def
	}
	n := 0
	for _, c := range raw {
		if c < '0' || c > '9' {
			return def
		}
		n = n*10 + int(c-'0')
		if n > max {
			return max
		}
	}
	if n < min {
		return min
	}
	return n
}
