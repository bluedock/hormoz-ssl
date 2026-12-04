package api

import (
	"encoding/json"
	"fmt"
	"strings"
)

// sealDNSNotes encrypts the credential inside the notes of a domain before
// the notes are written to the database.
//
// Only JSON notes that carry a token field are treated as DNS settings;
// free-form notes (for example the instructions of a manual challenge) are
// stored unchanged. A token that is already sealed is left alone so a client
// cannot overwrite a good value with its own ciphertext.
func (s *Server) sealDNSNotes(notes string) (string, error) {
	if strings.TrimSpace(notes) == "" {
		return "", nil
	}

	var settings map[string]json.RawMessage
	if err := json.Unmarshal([]byte(notes), &settings); err != nil || settings == nil {
		return notes, nil
	}
	raw, ok := settings["token"]
	if !ok {
		return notes, nil
	}
	var token string
	if err := json.Unmarshal(raw, &token); err != nil || token == "" {
		return notes, nil
	}
	if strings.HasPrefix(token, "enc:") {
		return notes, nil
	}

	sealed, err := sealKey(s.keyring, []byte(token))
	if err != nil {
		return "", fmt.Errorf("could not protect the DNS provider credential")
	}
	encoded, err := json.Marshal(sealed)
	if err != nil {
		return "", fmt.Errorf("could not encode the DNS settings")
	}
	settings["token"] = encoded
	out, err := json.Marshal(settings)
	if err != nil {
		return "", fmt.Errorf("could not encode the DNS settings")
	}
	return string(out), nil
}
