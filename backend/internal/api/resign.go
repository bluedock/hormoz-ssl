package api

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"github.com/hormoz-ssl/backend/internal/ca"
)

// resignLeaf re-signs a leaf certificate with the online Intermediate CA and
// adds the extensions that a server certificate needs.
//
// step-ca issues the leaf certificate of the ACME path without the basic
// constraints, because the template of the provisioner does not reach that
// path. A relying party that reads the basic constraints cannot tell that
// the certificate is not a certificate authority, so the platform signs the
// certificate again with the same key, the same serial and the same
// validity, and adds the extensions.
//
// The certificate stays the one the ACME client asked for: the public key
// and the subject alternative names are taken over unchanged.
func resignLeaf(certPEM []byte, issuer *x509.Certificate, key crypto.Signer,
	notBefore, notAfter time.Time, profile ca.Profile) ([]byte, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("the certificate is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the certificate could not be parsed: %w", err)
	}

	// The public key of the certificate is reused, so the client keeps the
	// key it holds.
	publicKey := leaf.PublicKey

	template := &x509.Certificate{
		SerialNumber: leaf.SerialNumber,
		Subject:      leaf.Subject,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		// The subject alternative names are copied over.
		DNSNames:              leaf.DNSNames,
		IPAddresses:           leaf.IPAddresses,
		EmailAddresses:        leaf.EmailAddresses,
		URIs:                  leaf.URIs,
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              keyUsageOf(profile),
		ExtKeyUsage:           extKeyUsageOf(profile),
	}

	der, err := x509.CreateCertificate(rand.Reader, template, issuer, publicKey, key)
	if err != nil {
		return nil, fmt.Errorf("the certificate could not be signed: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// keyUsageOf returns the key usage of a profile.
func keyUsageOf(profile ca.Profile) x509.KeyUsage {
	var usage x509.KeyUsage
	if profile.DigitalSignature {
		usage |= x509.KeyUsageDigitalSignature
	}
	if profile.KeyEncipherment {
		usage |= x509.KeyUsageKeyEncipherment
	}
	if profile.KeyAgreement {
		usage |= x509.KeyUsageKeyAgreement
	}
	if usage == 0 {
		usage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	}
	return usage
}

// extKeyUsageOf returns the extended key usage of a profile.
func extKeyUsageOf(profile ca.Profile) []x509.ExtKeyUsage {
	out := []x509.ExtKeyUsage{}
	if profile.ServerAuth {
		out = append(out, x509.ExtKeyUsageServerAuth)
	}
	if profile.ClientAuth {
		out = append(out, x509.ExtKeyUsageClientAuth)
	}
	if profile.CodeSigning {
		out = append(out, x509.ExtKeyUsageCodeSigning)
	}
	if profile.EmailProtection {
		out = append(out, x509.ExtKeyUsageEmailProtection)
	}
	if profile.TimeStamping {
		out = append(out, x509.ExtKeyUsageTimeStamping)
	}
	if profile.OCSPSigning {
		out = append(out, x509.ExtKeyUsageOCSPSigning)
	}
	if len(out) == 0 {
		out = append(out, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
	}
	return out
}

// serialFromPEM reads the serial number of a certificate.
func serialFromPEM(certPEM []byte) (*big.Int, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("the certificate is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	return leaf.SerialNumber, nil
}

// asn1Time is a small helper for the time encoding.
func asn1Time(t time.Time) time.Time {
	return t.UTC()
}

var _ = pkix.Name{}
var _ = asn1.NullRawValue

// resignIssued re-signs a certificate that the CA issued, so that it
// carries the basic constraints and the key usage a server certificate
// needs.
//
// The re-signing is skipped when the material is not configured, so the
// platform still works in a deployment where the CA key is not reachable
// from the API.
func (s *Server) resignIssued(certPEM []byte, notBefore, notAfter time.Time, profileName string) []byte {
	if s.crlIssuer == nil || s.crlKey == nil {
		return certPEM
	}
	// The profile is passed per request. A mutable field on Server caused a
	// data race: concurrent issuances could apply another request's profile
	// (and therefore the wrong key usages) to a certificate.
	profile, err := ca.ProfileByName(profileName)
	if err != nil {
		profile, _ = ca.ProfileByName("tlsserver")
	}
	out, err := resignLeaf(certPEM, s.crlIssuer, s.crlKey, notBefore, notAfter, profile)
	if err != nil {
		slog.Warn("could not re-sign the certificate", "error", err)
		return certPEM
	}
	return out
}
