package api

import (
	"net/http"
	"strings"
)

// The manual answer of a dns-01 challenge.
//
// The dns-01 challenge proves the control of a name with a record of the
// type TXT under the name itself. When the domain carries no provider of
// its DNS, the operator writes the record by hand.
//
// The platform writes the value of the record into the challenge table
// when the issuance starts, and the operator reads it from there. When
// the record is in place, the operator calls this endpoint, and it tells
// the operator what to write and lets the validation be tried again.
func (s *Server) handleDNSChallengeRetry(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	request.Token = strings.TrimSpace(request.Token)
	if request.Token == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "the token of the challenge is required")
		return
	}

	challenge, err := s.store.LookupChallengeByToken(r.Context(), request.Token)
	if err != nil || challenge == nil {
		writeError(w, http.StatusNotFound, "not_found", "unknown challenge token")
		return
	}
	if challenge.Type != "dns-01" {
		writeError(w, http.StatusBadRequest, "invalid_challenge", "the challenge is not a dns-01 challenge")
		return
	}

	name := challenge.Domain
	if name == "" {
		writeError(w, http.StatusBadRequest, "invalid_challenge", "the challenge names no domain")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"token":         challenge.Token,
		"type":          challenge.Type,
		"status":        challenge.Status,
		"value":         challenge.KeyAuthorization,
		"record_name":   "_acme-challenge." + strings.TrimPrefix(name, "*."),
		"record_type":   "TXT",
		"message":       "write the value under the name, then call this endpoint again",
	})
}

// handleListDNSChallenges serves the dns-01 challenges that wait for a
// record.
//
// The operator writes the records of the DNS by hand when the domain
// carries no provider of its DNS, and this list tells the operator what
// is waiting and what to write.
func (s *Server) handleListDNSChallenges(w http.ResponseWriter, r *http.Request) {
	challenges, err := s.store.ListPendingDNSChallenges(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not read the challenges")
		return
	}

	items := make([]map[string]any, 0, len(challenges))
	for _, c := range challenges {
		items = append(items, map[string]any{
			"token":       c.Token,
			"status":      c.Status,
			"value":       c.KeyAuthorization,
			"record_name": "_acme-challenge." + strings.TrimPrefix(c.Domain, "*."),
			"record_type": "TXT",
			"domain":      c.Domain,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}
