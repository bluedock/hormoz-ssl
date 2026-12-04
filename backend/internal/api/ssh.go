package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/hormoz-ssl/backend/internal/ca"
	"github.com/hormoz-ssl/backend/internal/sshagent"
)

// The certificates of the ssh.
//
// A certificate of the ssh says who a person is and which machines they
// may enter, without a password and without a key that sits on the
// machine of the person. The authority signs it, and the machine of the
// service trusts the certificate of the authority.
//
// The platform asks the agent of the ssh for the certificate. The agent
// holds the private key of the provisioner that signs the certificates,
// so the key never reaches the platform and never reaches the authority.

// errNoSSHAgent is the error that the platform gives when the agent of
// the ssh is not configured.
var errNoSSHAgent = errors.New("the agent of the ssh is not configured")

type sshIssueRequest struct {
	// Principal is the user that the certificate is for.
	Principal string `json:"principal"`
	// ValidHours is the number of the hours that the certificate is
	// valid. The default is 8 hours, which is the usual length of a
	// working day.
	ValidHours int `json:"valid_hours"`
	// Comment is a text that describes the certificate.
	Comment string `json:"comment"`
}

// validSSHPrincipal accepts a conservative set of Unix account names.
func validSSHPrincipal(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i, c := range name {
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if i == 0 && c >= '0' && c <= '9' {
			ok = false
		}
		if !ok {
			return false
		}
	}
	return true
}

// handleIssueSSHCertificate issues a certificate of the ssh for a user.
//
// The answer carries the certificate, the private key of the user and the
// certificate of the authority, so the client can put them in place. The
// private key is made by the platform and it is shown once, the same way
// the key of a certificate of the tls is.
func (s *Server) handleIssueSSHCertificate(w http.ResponseWriter, r *http.Request) {
	var req sshIssueRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	p := s.principal(r)
	if req.Principal == "" {
		req.Principal = p.Username
	}
	// SSH principals are an impersonation primitive. A caller may only
	// request a certificate for itself; granting others requires the
	// wildcard permission (admin).
	if req.Principal != p.Username && !p.HasPermission("*") {
		writeError(w, http.StatusForbidden, "forbidden", "a certificate can only be issued for your own principal")
		return
	}
	if !validSSHPrincipal(req.Principal) {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid principal")
		return
	}
	if req.ValidHours <= 0 {
		req.ValidHours = 8
	}
	if req.ValidHours > 24 {
		writeError(w, http.StatusBadRequest, "invalid_request", "the certificate cannot be valid for more than a day")
		return
	}
	if s.sshAgent == nil {
		writeError(w, http.StatusServiceUnavailable, "ssh_unavailable", errNoSSHAgent.Error())
		return
	}

	// The key of the user is made here, and it never leaves the machine
	// of the user, because the answer carries it once.
	publicKey, privateKey, err := ca.GenerateSSHKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not make the key of the user")
		return
	}

	now := time.Now().UTC()
	validAfter := now
	validBefore := now.Add(time.Duration(req.ValidHours) * time.Hour)

	answer, err := s.sshAgent.Sign(r.Context(), sshagent.SignRequest{
		Principal:   req.Principal,
		PublicKey:   publicKey,
		ValidAfter:  validAfter.Unix(),
		ValidBefore: validBefore.Unix(),
	})
	if err != nil {
		s.auditEvent(r, s.principal(r), "ssh.issue", "ssh", req.Principal, "failure",
			map[string]any{"error": err.Error()})
		writeError(w, http.StatusBadGateway, "acme_error", "could not sign the certificate of the ssh: "+err.Error())
		return
	}

	s.auditEvent(r, s.principal(r), "ssh.issue", "ssh", req.Principal, "success",
		map[string]any{"principal": req.Principal, "valid_hours": req.ValidHours})

	writeJSON(w, http.StatusCreated, map[string]any{
		"certificate":    answer.Certificate,
		"private_key":    privateKey,
		"ca_certificate": answer.CAKey,
		"principal":      req.Principal,
		"valid_after":    validAfter.Format(time.RFC3339),
		"valid_before":   validBefore.Format(time.RFC3339),
		"comment":        req.Comment,
	})
}

// handleSSHCAKey serves the certificate of the authority for the ssh.
//
// The machine that trusts the certificates of the users needs the
// certificate of the authority, and the client puts it into the known
// hosts of the machine.
func (s *Server) handleSSHCAKey(w http.ResponseWriter, r *http.Request) {
	if s.sshAgent == nil {
		writeError(w, http.StatusServiceUnavailable, "ssh_unavailable", errNoSSHAgent.Error())
		return
	}
	key, err := s.sshAgent.CAKey(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "acme_error", "could not read the certificate of the authority: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"certificate": key,
	})
}

// sshAgentHealth reports whether the agent of the ssh answers.
func (s *Server) sshAgentHealth(ctx context.Context) error {
	if s.sshAgent == nil {
		return errNoSSHAgent
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.sshAgent.URL+"/health", nil)
	if err != nil {
		return err
	}
	resp, err := s.sshAgent.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("the agent of the ssh is not ready")
	}
	return nil
}
