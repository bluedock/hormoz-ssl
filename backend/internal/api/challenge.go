package api

import (
	"net/http"
	"strings"
)

// handleACMEChallenge serves the HTTP-01 key authorization for a challenge
// token that this platform issued.
//
// The token is looked up in the database, so only challenges created through
// this API can be answered. The value is the RFC 8555 key authorization:
// "<token>.<base64url(SHA256(JWK thumbprint))>".
func (s *Server) handleACMEChallenge(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if token == "" || len(token) > 255 {
		writeError(w, http.StatusNotFound, "not_found", "unknown challenge token")
		return
	}
	rec, err := s.store.LookupChallengeByToken(r.Context(), token)
	if err != nil || rec == nil || rec.KeyAuthorization == "" {
		writeError(w, http.StatusNotFound, "not_found", "unknown challenge token")
		return
	}
	body := rec.KeyAuthorization
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

// challengeToken extracts the token from an ACME challenge path.
func challengeToken(path string) string {
	const prefix = "/.well-known/acme-challenge/"
	if !strings.HasPrefix(path, prefix) {
		return ""
	}
	return strings.TrimPrefix(path, prefix)
}
