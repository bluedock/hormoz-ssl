package api

import (
	"crypto"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"io"
)

func randReader() io.Reader { return rand.Reader }

// hashResponse returns the digest that is signed for an OCSP response.
func hashResponse(tbsDER []byte) ([]byte, error) {
	h := sha256.Sum256(tbsDER)
	return h[:], nil
}

// sha256Sum returns the SHA-256 digest of the data.
func sha256Sum(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}

// issuerHashes computes the name and key hashes of an issuer certificate,
// which the OCSP request identifies the certificate with.
func issuerHashes(issuer *x509.Certificate) (nameHash, keyHash []byte, err error) {
	nameSum := sha1.Sum(issuer.RawSubject)
	keySum := sha1.Sum(issuer.RawSubjectPublicKeyInfo)
	return nameSum[:], keySum[:], nil
}

// ensure the asn1 import is used.
var _ = asn1.ObjectIdentifier{}
var _ = crypto.SHA256
var _ = fmt.Sprintf
