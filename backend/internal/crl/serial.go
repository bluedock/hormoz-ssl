package crl

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
)

// parseSerial converts the hexadecimal serial that the platform stores into
// the big integer that a CRL entry needs.
func parseSerial(s string) (*big.Int, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "0x")
	if s == "" {
		return nil, fmt.Errorf("empty serial")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("malformed serial")
	}
	return new(big.Int).SetBytes(b), nil
}
