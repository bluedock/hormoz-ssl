package api

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"

	"github.com/hormoz-ssl/backend/internal/ca"
)

func newLeafKey() (crypto.Signer, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func buildCSR(cn string, sans []string, key crypto.Signer) ([]byte, error) {
	tpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn, Organization: []string{"Hormoz SSL"}},
		DNSNames: sans,
	}
	return x509.CreateCertificateRequest(rand.Reader, tpl, key)
}

func parseCert(pemData string) (*x509.Certificate, string, error) {
	return ca.ParseCertificate(pemData)
}

func parseSANs(cert *x509.Certificate) []string {
	return ca.ParseSANs(cert)
}

func fingerprint(cert *x509.Certificate) string {
	return ca.FingerprintSHA256(cert)
}

var _ = fmt.Sprintf
