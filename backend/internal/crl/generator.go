package crl

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"
)

// StepGenerator asks a step-ca instance for the revoked certificates through
// its administrative API and signs the CRL with the given issuer.
type StepGenerator struct {
	// URL is the base URL of the administrative API, for example
	// https://step-ca:9000.
	URL string
	// Token is the bearer token for the administrative API.
	Token string
	// HTTP is the client used for the request.
	HTTP *http.Client
	// IssuerCert and IssuerKey sign the CRL.
	IssuerCert *x509.Certificate
	IssuerKey  crypto.Signer
}

// Generate builds and signs a CRL that lists every revoked certificate.
func (g *StepGenerator) Generate(ctx context.Context) ([]byte, time.Time, error) {
	if g.IssuerCert == nil || g.IssuerKey == nil {
		return nil, time.Time{}, fmt.Errorf("the CRL issuer material is not configured")
	}
	serials, err := g.revokedSerials(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	now := time.Now().UTC()
	next := now.Add(24 * time.Hour)
	crl, err := BuildRevocationList(g.IssuerCert, g.IssuerKey, now, next, serials)
	if err != nil {
		return nil, time.Time{}, err
	}
	return crl, next, nil
}

// BuildRevocationList creates and signs a CRL.
func BuildRevocationList(
	issuer *x509.Certificate,
	key crypto.Signer,
	now, next time.Time,
	entries []x509.RevocationListEntry,
) ([]byte, error) {
	template := &x509.RevocationList{
		// A constant CRL number makes it impossible for relying parties to
		// tell a newer list from a cached one. A monotonic value based on
		// the issuance time fixes that without extra state.
		Number:                    big.NewInt(now.UnixNano()),
		ThisUpdate:                now,
		NextUpdate:                next,
		RevokedCertificateEntries: entries,
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, issuer, key)
	if err != nil {
		return nil, fmt.Errorf("could not create the CRL: %w", err)
	}
	return der, nil
}

// revokedSerials asks the administrative API for the revoked certificates.
func (g *StepGenerator) revokedSerials(ctx context.Context) ([]x509.RevocationListEntry, error) {
	if g.Token == "" {
		// Returning an empty revocation list here would silently publish a
		// validly signed CRL that claims nothing is revoked.
		return nil, fmt.Errorf("the CA administrative token is not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		g.URL+"/1.0/revoked-certificates", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+g.Token)
	resp, err := g.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("the CA returned %d: %s", resp.StatusCode, string(body))
	}
	var payload struct {
		RevokedCertificates []struct {
			SerialNumber string `json:"serialNumber"`
			RevokedAt    string `json:"revokedAt"`
		} `json:"revokedCertificates"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	entries := make([]x509.RevocationListEntry, 0, len(payload.RevokedCertificates))
	for _, rc := range payload.RevokedCertificates {
		serial, err := parseSerial(rc.SerialNumber)
		if err != nil {
			continue
		}
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   serial,
			RevocationTime: parseTime(rc.RevokedAt),
		})
	}
	return entries, nil
}

func parseTime(ts string) time.Time {
	if ts == "" {
		return time.Now().UTC()
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return time.Now().UTC()
	}
	return t.UTC()
}
