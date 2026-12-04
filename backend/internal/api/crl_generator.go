package api

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"math/big"
	"time"

	"github.com/hormoz-ssl/backend/internal/store"
)

// databaseCRLGenerator builds a CRL from the revoked certificates that the
// platform knows, and signs it with the online Intermediate CA.
type databaseCRLGenerator struct {
	store  *store.Store
	issuer *x509.Certificate
	key    crypto.Signer
}

// Generate builds and signs the CRL.
func (g *databaseCRLGenerator) Generate(ctx context.Context) ([]byte, time.Time, error) {
	if g.issuer == nil || g.key == nil {
		return nil, time.Time{}, fmt.Errorf("the CRL issuer material is not configured")
	}
	revoked, err := g.store.ListRevokedSerials(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, r := range revoked {
		serial, ok := new(big.Int).SetString(r.SerialNumber, 16)
		if !ok {
			continue
		}
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   serial,
			RevocationTime: r.RevokedAt,
		})
	}
	now := time.Now().UTC()
	next := now.Add(24 * time.Hour)
	template := &x509.RevocationList{
		// A monotonically increasing number lets clients detect a newer
		// CRL instead of serving a cached one forever.
		Number:                    big.NewInt(now.UnixNano()),
		ThisUpdate:                now,
		NextUpdate:                next,
		RevokedCertificateEntries: entries,
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, g.issuer, g.key)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("could not create the CRL: %w", err)
	}
	return der, next, nil
}
