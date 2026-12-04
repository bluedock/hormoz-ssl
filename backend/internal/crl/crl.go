// Package crl builds and serves certificate revocation lists.
//
// A CRL is signed by the online Intermediate CA, so the private key never
// leaves the CA container. This package asks the CA to sign a CRL through
// the step-ca administrative API and caches the result.
package crl

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Generator produces a signed CRL for the given CA identity.
type Generator interface {
	Generate(ctx context.Context) (der []byte, nextUpdate time.Time, err error)
}

// Server serves the CRL over HTTP.
type Server struct {
	gen      Generator
	cacheTTL time.Duration

	mu       sync.RWMutex
	cached   []byte
	fetched  time.Time
	nextUpd  time.Time
}

// NewServer builds a CRL server with the given cache lifetime.
func NewServer(gen Generator, cacheTTL time.Duration) *Server {
	if cacheTTL <= 0 {
		cacheTTL = 5 * time.Minute
	}
	return &Server{gen: gen, cacheTTL: cacheTTL}
}

// ServeHTTP answers a CRL request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	der, next, err := s.CRL(r.Context())
	if err != nil {
		http.Error(w, "the CRL is not available", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	age := int(time.Until(next).Seconds())
	if age < 0 {
		age = 0
	}
	w.Header().Set("Cache-Control", fmt.Sprintf("max-age=%d", age))
	w.Header().Set("Last-Modified", s.fetchedAt().UTC().Format(http.TimeFormat))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(der)
}

// CRL returns the current revocation list.
func (s *Server) CRL(ctx context.Context) ([]byte, time.Time, error) {
	s.mu.RLock()
	fresh := time.Since(s.fetched) < s.cacheTTL && len(s.cached) > 0
	der, next := s.cached, s.nextUpd
	s.mu.RUnlock()
	if fresh {
		return der, next, nil
	}

	der, next, err := s.gen.Generate(ctx)
	if err != nil {
		// Serve the stale list rather than nothing: a stale CRL is far more
		// useful to a relying party than a connection error.
		s.mu.RLock()
		defer s.mu.RUnlock()
		if len(s.cached) > 0 {
			return s.cached, s.nextUpd, nil
		}
		return nil, time.Time{}, err
	}

	s.mu.Lock()
	s.cached = der
	s.fetched = time.Now()
	s.nextUpd = next
	s.mu.Unlock()
	return der, next, nil
}

func (s *Server) fetchedAt() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.fetched
}

// ParsePEM decodes a PEM encoded CRL.
func ParsePEM(data []byte) (*x509.RevocationList, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("not a PEM encoded CRL")
	}
	return x509.ParseRevocationList(block.Bytes)
}

// EncodePEM encodes a CRL as PEM.
func EncodePEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

// IssuerName returns the issuer of a CRL.
func IssuerName(crl *x509.RevocationList) string {
	return strings.TrimSpace(crl.Issuer.String())
}
