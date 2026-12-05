package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// selfSigned returns a certificate and its fingerprint, for the tests of
// the pinning.
func selfSigned(t *testing.T) (*x509.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "step-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Raw)
	return cert, hex.EncodeToString(sum[:])
}

func TestTLSConfigRefusesUnusableTrustFiles(t *testing.T) {
	dir := t.TempDir()

	// A trust file that does not exist must be an error, not a silent
	// fallback to the public trust store.
	if _, err := TLSConfig(Options{TrustFiles: []string{filepath.Join(dir, "missing.pem")}}); err == nil {
		t.Fatal("a missing trust file was accepted")
	}

	// A file that holds no certificate must be an error too.
	broken := filepath.Join(dir, "broken.pem")
	if err := os.WriteFile(broken, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := TLSConfig(Options{TrustFiles: []string{broken}}); err == nil {
		t.Fatal("a trust file without a certificate was accepted")
	}

	// Without trust files the system store is used, which is the case of a
	// deployment with a publicly trusted authority.
	cfg, err := TLSConfig(Options{})
	if err != nil {
		t.Fatalf("an empty trust configuration was refused: %v", err)
	}
	if cfg.RootCAs != nil {
		t.Fatal("the system trust store was replaced without a trust file")
	}
}

func TestTLSConfigPinsTheCertificateOfTheAuthority(t *testing.T) {
	dir := t.TempDir()
	cert, fingerprint := selfSigned(t)

	pemPath := filepath.Join(dir, "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(pemPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// The fingerprint of openssl has colons; the parser accepts both forms.
	cfg, err := TLSConfig(Options{TrustFiles: []string{pemPath}, Fingerprint: fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.VerifyConnection == nil {
		t.Fatal("the fingerprint was not applied")
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}); err != nil {
		t.Fatalf("the pinned certificate was refused: %v", err)
	}

	other, _ := selfSigned(t)
	if err := cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{other}}); err == nil {
		t.Fatal("a certificate that does not match the pin was accepted")
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Fatal("a connection without a certificate was accepted")
	}

	if _, err := TLSConfig(Options{Fingerprint: "not-hex"}); err == nil {
		t.Fatal("a malformed fingerprint was accepted")
	}
}
