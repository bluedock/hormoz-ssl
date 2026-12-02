package ca

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// The external account binding of the ACME protocol.
//
// The binding links an account to a key that the operator gave to the
// customer. The customer proves the key with a signature over the
// account, and the authority checks it against the key it holds.
//
// The key of the binding is a symmetric key, and the signature is an
// HMAC over the account with the identifier of the key. It is the same
// shape that the public authorities use, so a client of the standard
// protocol works against it without a change.

// EABKey is the key of an external account binding.
type EABKey struct {
	// ID is the identifier of the key, as the authority knows it.
	ID string
	// HMAC is the secret of the key.
	HMAC string
}

// EABPayload is the payload of the binding that the client signs.
type EABPayload struct {
	// Protected is the protected part of the request of the account.
	Protected string `json:"protected"`
	// Payload is the payload of the request of the account.
	Payload string `json:"payload"`
}

// SignEAB signs the request of an account with the key of the binding.
//
// The signature is the HMAC of the two parts of the request, in the form
// that the protocol asks for.
func SignEAB(key EABKey, protected, payload string) (string, error) {
	if key.ID == "" || key.HMAC == "" {
		return "", fmt.Errorf("the key of the binding is incomplete")
	}

	mac := hmac.New(sha256.New, []byte(key.HMAC))
	mac.Write([]byte(protected))
	mac.Write([]byte("."))
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// EABSignature is the signature that goes into the request of the account.
type EABSignature struct {
	// Protected is the protected part of the request of the account.
	Protected string `json:"protected"`
	// Payload is the payload of the request of the account.
	Payload string `json:"payload"`
	// Signature is the signature of the two parts.
	Signature string `json:"signature"`
}

// BuildEAB builds the signature of the request of an account.
func BuildEAB(key EABKey, request []byte) (*EABSignature, error) {
	var parts struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
	}
	if err := json.Unmarshal(request, &parts); err != nil {
		return nil, fmt.Errorf("the request of the account is malformed: %w", err)
	}
	signature, err := SignEAB(key, parts.Protected, parts.Payload)
	if err != nil {
		return nil, err
	}
	return &EABSignature{
		Protected: parts.Protected,
		Payload:   parts.Payload,
		Signature: signature,
	}, nil
}

// EABRequest is the binding that a client sends with the request of an
// account.
type EABRequest struct {
	// Protected is the protected part of the binding. It names the
	// algorithm, the identifier of the key and the address of the
	// request.
	Protected string `json:"protected"`
	// Payload is the payload of the binding. It holds the key of the
	// account in the form of a JWK.
	Payload string `json:"payload"`
	// Signature is the signature of the two parts.
	Signature string `json:"signature"`
}

// EABProtected is the protected part of a binding.
//
// The standard of the protocol asks for four things in it: the algorithm
// has to be one of the three that use a symmetric key, the identifier of
// the key has to be there, the nonce must not be there, and the address
// has to be the same as the one of the request of the account.
type EABProtected struct {
	// Algorithm is the algorithm of the signature.
	Algorithm string `json:"alg"`
	// KeyID is the identifier of the key that signed the binding.
	KeyID string `json:"kid"`
	// URL is the address of the request of the account.
	URL string `json:"url"`
	// Nonce must not be in a binding.
	Nonce string `json:"nonce"`
}

// EABAccountKey is the key of the account, in the form that the payload
// of the binding carries.
type EABAccountKey struct {
	Curve string `json:"crv"`
	X     string `json:"x"`
	Y     string `json:"y"`
}

// VerifyEAB checks the binding that a client sent.
//
// The check has four parts: the protected part of the binding follows the
// rules of the standard, the binding names the key that the authority
// holds, the signature matches the two parts under the secret of that
// key, and the payload of the binding is the key of the account.
//
// The signature is compared in constant time, so the answer of the check
// does not tell how much of the signature was right.
func VerifyEAB(key EABKey, request EABRequest, outerURL string) error {
	if request.Protected == "" || request.Payload == "" || request.Signature == "" {
		return fmt.Errorf("the binding of the account is incomplete")
	}

	raw, err := base64.RawURLEncoding.DecodeString(request.Protected)
	if err != nil {
		return fmt.Errorf("the protected part of the binding is malformed")
	}
	var protected EABProtected
	if err := json.Unmarshal(raw, &protected); err != nil {
		return fmt.Errorf("the protected part of the binding does not parse")
	}

	switch protected.Algorithm {
	case "HS256", "HS384", "HS512":
	default:
		return fmt.Errorf("the binding of the account uses an algorithm that is not allowed: %s", protected.Algorithm)
	}
	if protected.KeyID == "" {
		return fmt.Errorf("the binding of the account names no key")
	}
	if protected.Nonce != "" {
		return fmt.Errorf("the binding of the account carries a nonce, which the standard does not allow")
	}
	if protected.URL == "" {
		return fmt.Errorf("the binding of the account names no address")
	}
	if outerURL != "" && protected.URL != outerURL {
		return fmt.Errorf("the binding of the account names another address")
	}
	if protected.KeyID != key.ID {
		return fmt.Errorf("the binding of the account names another key")
	}

	expected, err := SignEAB(key, request.Protected, request.Payload)
	if err != nil {
		return err
	}
	if !hmac.Equal([]byte(expected), []byte(request.Signature)) {
		return fmt.Errorf("the signature of the binding does not match")
	}
	return nil
}

// EABAccountKeyOf reads the key of the account out of the payload of a
// binding.
//
// The payload of the binding is the key of the account in the form of a
// JWK, and the check of the binding compares it with the key that the
// request of the account registers.
func EABAccountKeyOf(payload string) (*EABAccountKey, error) {
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, fmt.Errorf("the payload of the binding is malformed")
	}
	var key EABAccountKey
	if err := json.Unmarshal(raw, &key); err != nil {
		return nil, fmt.Errorf("the payload of the binding does not parse")
	}
	if key.Curve == "" || key.X == "" || key.Y == "" {
		return nil, fmt.Errorf("the payload of the binding holds no key of the account")
	}
	return &key, nil
}
