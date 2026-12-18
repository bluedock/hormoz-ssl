package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/crypto/ocsp"
)

// The OCSP responder follows RFC 6960.
//
// The encoding is handled by golang.org/x/crypto/ocsp, which is part of the
// x/crypto module the project already depends on. It gets the implicit tags,
// the CHOICE of the certificate status and the explicit tags of the
// revocation time exactly right.

// handleOCSP answers an OCSP request.
//
// The responder reports "good" for a certificate the platform knows and that
// is not revoked, and "revoked" with the reason for one that is. The
// response is signed by the online Intermediate CA.
func (s *Server) handleOCSP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8192))
	if err != nil || len(body) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "the OCSP request body is empty or unreadable")
		return
	}
	der, err := s.buildOCSPResponse(r.Context(), body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(der)
}

// buildOCSPResponse builds and signs an OCSP response.
func (s *Server) buildOCSPResponse(ctx context.Context, requestDER []byte) ([]byte, error) {
	req, err := ocsp.ParseRequest(requestDER)
	if err != nil {
		return nil, fmt.Errorf("the OCSP request could not be parsed")
	}
	if req == nil || req.SerialNumber == nil {
		return nil, fmt.Errorf("the OCSP request has no serial number")
	}
	serialHex := fmt.Sprintf("%x", req.SerialNumber)

	cert, err := s.store.GetCertificateBySerial(ctx, serialHex)
	if err != nil {
		return nil, fmt.Errorf("the certificate is unknown to this authority")
	}

	issuer, key, err := s.ocspIssuer()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	template := ocsp.Response{
		IssuerHash:   req.HashAlgorithm,
		SerialNumber: req.SerialNumber,
		ThisUpdate:   now,
		NextUpdate:   now.Add(24 * time.Hour),
	}

	switch cert.Status {
	case "revoked":
		template.Status = ocsp.Revoked
		revokedAt := now
		if cert.RevokedAt != nil {
			revokedAt = *cert.RevokedAt
		}
		template.RevokedAt = revokedAt
		template.RevocationReason = ocsp.KeyCompromise
		if code, ok := revocationReasonCode(cert.RevocationReason); ok {
			template.RevocationReason = code
		}
	case "expired":
		template.Status = ocsp.Unknown
	default:
		template.Status = ocsp.Good
	}

	der, err := ocsp.CreateResponse(issuer, issuer, template, key)
	if err != nil {
		return nil, fmt.Errorf("the OCSP response could not be signed")
	}
	return der, nil
}

// revocationReasonCode maps the reason that the platform stores to the CRL
// reason codes of RFC 5280.
func revocationReasonCode(reason string) (int, bool) {
	switch reason {
	case "key_compromise":
		return ocsp.KeyCompromise, true
	case "ca_compromise":
		return ocsp.CACompromise, true
	case "affiliation_changed":
		return ocsp.AffiliationChanged, true
	case "superseded":
		return ocsp.Superseded, true
	case "cessation_of_operation":
		return ocsp.CessationOfOperation, true
	case "certificate_hold":
		return ocsp.CertificateHold, true
	case "privilege_withdrawn":
		return ocsp.PrivilegeWithdrawn, true
	case "unspecified":
		return ocsp.Unspecified, true
	default:
		return 0, false
	}
}
