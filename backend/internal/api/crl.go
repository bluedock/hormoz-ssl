package api

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/hormoz-ssl/backend/internal/crl"
)

// handleCRL serves the certificate revocation list.
func (s *Server) handleCRL(w http.ResponseWriter, r *http.Request) {
	if s.crlServer == nil {
		writeError(w, http.StatusServiceUnavailable, "crl_unavailable", "CRL service is not enabled")
		return
	}
	der, next, err := s.crlServer.CRL(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "crl_unavailable", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", fmt.Sprintf("max-age=%d", int(time.Until(next).Seconds())))
	w.Header().Set("X-Next-Update", next.UTC().Format(http.TimeFormat))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(der)
}

// crlGenerator builds the CRL from the revoked certificates in the database.
func (s *Server) crlGenerator() crl.Generator {
	return &databaseCRLGenerator{
		store:  s.store,
		issuer: s.crlIssuer,
		key:    s.crlKey,
	}
}

// handleCRLPem serves the CRL in PEM, which is what most clients expect.
func (s *Server) handleCRLPem(w http.ResponseWriter, r *http.Request) {
	if s.crlServer == nil {
		writeError(w, http.StatusServiceUnavailable, "crl_unavailable", "CRL service is not enabled")
		return
	}
	der, next, err := s.crlServer.CRL(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "crl_unavailable", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", fmt.Sprintf("max-age=%d", int(time.Until(next).Seconds())))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(crl.EncodePEM(der))
}

// serialFromDER extracts the serial number from a DER certificate.
func serialFromDER(der []byte) (string, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(cert.SerialNumber.Bytes()), nil
}

// parseCertificatePEM decodes the first certificate of a PEM bundle.
func parseCertificatePEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("not a PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// pemBundleContains reports whether the PEM bundle holds the given serial.
func pemBundleContains(bundle string, serial string) bool {
	for {
		block, rest := pem.Decode([]byte(bundle))
		if block == nil {
			return false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err == nil && hex.EncodeToString(cert.SerialNumber.Bytes()) == serial {
			return true
		}
		bundle = string(rest)
	}
}

// trimPEM removes the headers from a PEM bundle, keeping the bodies.
func trimPEM(bundle string) string {
	var out strings.Builder
	rest := []byte(bundle)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		out.Write(pem.EncodeToMemory(block))
	}
	return out.String()
}
