package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
)

// The key of the provisioner of the ssh.
//
// The command makes the key of the provisioner and writes it in the two
// forms that the authority and the platform need:
//
//   - the public part, as a JWK, goes into the config of the authority,
//     and the authority holds the private part of it in an envelope that
//     its own password opens;
//   - the private part goes into a file that only the agent reads, and
//     the agent signs the tokens of the certificates with it.
//
// The two never meet, and the private part never leaves the machine of
// the authority.
func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: hz-ssh-keygen <the jwk file> <the key file>")
		os.Exit(2)
	}
	jwkFile, keyFile := os.Args[1], os.Args[2]

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not make the key:", err)
		os.Exit(1)
	}

	// The public part, as a JWK.
	jwk := map[string]any{
		"crv": "P-256",
		"kty": "EC",
		"x":   base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 32))),
		"y":   base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 32))),
	}
	content, err := json.Marshal(jwk)
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not write the public part:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(jwkFile, content, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "could not write the public part:", err)
		os.Exit(1)
	}

	// The private part, in the PEM form.
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not write the private part:", err)
		os.Exit(1)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(keyFile, block, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "could not write the private part:", err)
		os.Exit(1)
	}

	fmt.Println("the key of the provisioner was made")
	fmt.Println("the public part:", jwkFile)
	fmt.Println("the private part:", keyFile)
}
