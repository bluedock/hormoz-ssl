package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
)

func randRead(p []byte) (int, error) { return io.ReadFull(rand.Reader, p) }

func b64Decode(s string) ([]byte, error) { return base64.RawStdEncoding.DecodeString(s) }

// encodeEnvelope builds the common envelope format.
func encodeEnvelope(alg string, nonce, data []byte) (string, error) {
	env := map[string]string{
		"alg":   alg,
		"nonce": base64.RawStdEncoding.EncodeToString(nonce),
		"data":  base64.RawStdEncoding.EncodeToString(data),
	}
	b, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return "enc:" + base64.RawStdEncoding.EncodeToString(b), nil
}

// HasPrefix is a small helper for the callers that check the format.
func HasPrefix(s, prefix string) bool { return strings.HasPrefix(s, prefix) }
