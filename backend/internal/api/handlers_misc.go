package api

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/hormoz-ssl/backend/internal/auth"
	"github.com/hormoz-ssl/backend/internal/ca"
	"github.com/hormoz-ssl/backend/internal/store"
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"status": "ok", "time": time.Now().UTC()}
	ctx := r.Context()
	if err := s.store.DB.PingContext(ctx); err != nil {
		out["database"] = "down"
		out["status"] = "degraded"
	} else {
		out["database"] = "up"
	}
	if dir, err := s.ca.Health(ctx); err != nil {
		out["acme"] = "down"
		out["acme_error"] = err.Error()
		out["status"] = "degraded"
	} else {
		out["acme"] = "up"
		out["acme_directory"] = dir["directory"]
	}
	code := http.StatusOK
	if out["status"] != "ok" {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, out)
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DB.PingContext(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "not_ready", "database is not reachable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready"})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	st, err := s.store.Stats(r.Context(), 30)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not compute the overview")
		return
	}
	caHealth, _ := s.ca.Health(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"stats":        st,
		"ca_health":    caHealth,
		"generated_at": time.Now().UTC(),
	})
}

// ---- domains ----

type domainRequest struct {
	Name            string `json:"name"`
	Verification    string `json:"verification"`
	DNSProvider     string `json:"dns_provider"`
	AutoRenew       *bool  `json:"auto_renew"`
	RenewBeforeDays *int   `json:"renew_before_days"`
	Notes           string `json:"notes"`
}

func (s *Server) handleListDomains(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListDomains(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list domains")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleCreateDomain(w http.ResponseWriter, r *http.Request) {
	var req domainRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	name, err := s.validateDomain(req.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	if req.Verification == "" {
		req.Verification = "http01"
	}
	if !validVerification(req.Verification) {
		writeError(w, http.StatusBadRequest, "invalid_verification",
			"verification must be one of http01, dns01, tls-alpn01, manual")
		return
	}
	renew := 30
	if req.RenewBeforeDays != nil {
		renew = *req.RenewBeforeDays
	}
	auto := true
	if req.AutoRenew != nil {
		auto = *req.AutoRenew
	}
	notes, err := s.sealDNSNotes(req.Notes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	d, err := s.store.CreateDomain(r.Context(), name, req.Verification, req.DNSProvider, auto, renew, notes)
	if err != nil {
		if store.IsDuplicateKey(err) {
			writeError(w, http.StatusConflict, "domain_exists", "the domain is already registered")
			return
		}
		slog.Error("could not create the domain", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "could not create the domain")
		return
	}
	s.auditEvent(r, s.principal(r), "domain.create", "domain", fmt.Sprint(d.ID), "success", map[string]any{"name": name})
	writeJSON(w, http.StatusCreated, d)
}

func (s *Server) handleGetDomain(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid domain id")
		return
	}
	list, err := s.store.ListDomains(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not load domains")
		return
	}
	for i := range list {
		if list[i].ID == id {
			writeJSON(w, http.StatusOK, list[i])
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "domain not found")
}

func (s *Server) handleUpdateDomain(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid domain id")
		return
	}
	var req domainRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	if req.Verification != "" && !validVerification(req.Verification) {
		writeError(w, http.StatusBadRequest, "invalid_verification",
			"verification must be one of http01, dns01, tls-alpn01, manual")
		return
	}
	notes, err := s.sealDNSNotes(req.Notes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if err := s.store.UpdateDomain(r.Context(), id, req.Status(), req.Verification, req.DNSProvider,
		req.AutoRenew, req.RenewBeforeDays, notes); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not update the domain")
		return
	}
	s.auditEvent(r, s.principal(r), "domain.update", "domain", fmt.Sprint(id), "success", nil)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid domain id")
		return
	}
	if err := s.store.DeleteDomain(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not delete the domain")
		return
	}
	s.auditEvent(r, s.principal(r), "domain.delete", "domain", fmt.Sprint(id), "success", nil)
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

// Status helper for PATCH payloads.
func (d domainRequest) Status() string { return "" }

// ---- acme accounts ----

type acmeAccountRequest struct {
	Email string `json:"email"`
}

func (s *Server) handleListACMEAccounts(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListACMEAccounts(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list ACME accounts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleCreateACMEAccount(w http.ResponseWriter, r *http.Request) {
	var req acmeAccountRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	req.Email = strings.TrimSpace(req.Email)
	if req.Email == "" || !strings.Contains(req.Email, "@") {
		writeError(w, http.StatusBadRequest, "invalid_email", "a valid email address is required")
		return
	}
	p := s.principal(r)
	acc, err := s.createACMEAccountInternal(r.Context(), req.Email, p.UserID)
	if err != nil {
		s.auditEvent(r, p, "acme.account_create", "acme_account", "", "failure", map[string]any{"error": err.Error()})
		writeError(w, http.StatusBadGateway, "acme_error", err.Error())
		return
	}
	s.auditEvent(r, p, "acme.account_create", "acme_account", fmt.Sprint(acc.ID), "success",
		map[string]any{"email": req.Email})
	writeJSON(w, http.StatusCreated, acc)
}

func (s *Server) handleACMEDirectory(w http.ResponseWriter, r *http.Request) {
	dir, err := s.ca.Health(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "acme_unreachable", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dir)
}

func (s *Server) handleListOrders(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListOrders(r.Context(), 100)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list orders")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

// ---- users ----

type userRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
	Role     string `json:"role"`
	Status   string `json:"status"`
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list users")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req userRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Role == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "username and role are required")
		return
	}
	policy := auth.PasswordPolicyFromConfig(s.cfg.MinPasswordLength, s.cfg.RequireUppercase, s.cfg.RequireLowercase, s.cfg.RequireNumbers, s.cfg.RequireSymbols, req.Username, req.Email)
	hash, err := auth.HashPasswordFromConfig(req.Password, policy, s.cfg.ArgonMemory, s.cfg.ArgonIterations, s.cfg.ArgonParallelism)
	if err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	p := s.principal(r)
	u, err := s.store.CreateUser(r.Context(), req.Username, req.Email, hash, req.Role)
	if err != nil {
		if store.IsDuplicateKey(err) {
			writeError(w, http.StatusConflict, "user_exists", "the username is already taken")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "could not create the user")
		return
	}
	s.auditEvent(r, p, "user.create", "user", fmt.Sprint(u.ID), "success",
		map[string]any{"username": u.Username, "role": u.Role})
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid user id")
		return
	}
	var req userRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	// Load the target by the ID from the path before updating. The old code
	// looked up req.Username from the JSON body, which is usually empty and
	// could revoke an unrelated user's sessions.
	oldUser, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	hash := ""
	if req.Password != "" {
		policy := auth.PasswordPolicyFromConfig(s.cfg.MinPasswordLength, s.cfg.RequireUppercase, s.cfg.RequireLowercase, s.cfg.RequireNumbers, s.cfg.RequireSymbols, oldUser.Username, oldUser.Email)
		h, err := auth.HashPasswordFromConfig(req.Password, policy, s.cfg.ArgonMemory, s.cfg.ArgonIterations, s.cfg.ArgonParallelism)
		if err != nil {
			writeError(w, http.StatusBadRequest, "weak_password", err.Error())
			return
		}
		hash = h
	}
	if err := s.store.UpdateUser(r.Context(), id, req.Email, req.Status, req.Role, hash); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not update the user")
		return
	}
	// Revoke all sessions if the role changed (session fixation protection:
	// a downgraded user must not retain an elevated session).
	if req.Role != "" && oldUser.Role != req.Role {
		if err := s.store.RevokeAllUserSessions(r.Context(), id); err != nil {
			slog.Warn("failed to revoke sessions after role change", "user_id", id, "error", err)
		}
		s.auditEvent(r, s.principal(r), "user.session_revoked", "user", fmt.Sprint(id), "revoked", map[string]any{"old_role": oldUser.Role, "new_role": req.Role})
	}
	s.auditEvent(r, s.principal(r), "user.update", "user", fmt.Sprint(id), "success", nil)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid user id")
		return
	}
	if p := s.principal(r); p.UserID == id {
		writeError(w, http.StatusConflict, "self_delete", "you cannot delete your own account")
		return
	}
	if err := s.store.DeleteUser(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not delete the user")
		return
	}
	s.auditEvent(r, s.principal(r), "user.delete", "user", fmt.Sprint(id), "success", nil)
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

// ---- api keys ----

type apiKeyRequest struct {
	Name    string   `json:"name"`
	Scopes  []string `json:"scopes"`
	Expires *string  `json:"expires_at"`
}

func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	p := s.principal(r)
	keys, err := s.store.ListAPIKeys(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list API keys")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": keys})
}

func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	var req apiKeyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "a key name is required")
		return
	}
	p := s.principal(r)
	plain, phcString, prefix, err := auth.GenerateAPIKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not generate the key")
		return
	}
	// An API key may never carry more authority than the principal that
	// created it. Without this check, a narrow-but-write-capable account
	// could mint a long-lived "*" key.
	allowed := map[string]bool{}
	for _, scope := range p.Scopes {
		allowed[scope] = true
	}
	scopes := make([]string, 0, len(req.Scopes))
	for _, scope := range req.Scopes {
		if allowed[scope] || allowed["*"] {
			scopes = append(scopes, scope)
		}
	}
	if len(scopes) == 0 {
		if allowed["certificates.read"] || allowed["*"] {
			scopes = []string{"certificates.read"}
		} else {
			writeError(w, http.StatusForbidden, "forbidden", "no requested scope is available to this principal")
			return
		}
	}
	var expires *time.Time
	if req.Expires != nil && *req.Expires != "" {
		t, err := time.Parse(time.RFC3339, *req.Expires)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_expires", "expires_at must be a valid RFC3339 timestamp")
			return
		}
		expires = &t
	}
	if err := s.store.StoreAPIKey(r.Context(), p.UserID, req.Name, phcString, prefix, scopes, expires); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not store the API key")
		return
	}
	s.auditEvent(r, p, "apikey.create", "api_key", prefix, "success", map[string]any{"name": req.Name, "scopes": scopes})
	writeJSON(w, http.StatusCreated, map[string]any{
		"key": plain, "prefix": prefix, "scopes": scopes,
		"warning": "store this key now, it is not shown again",
	})
}

func (s *Server) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid key id")
		return
	}
	p := s.principal(r)
	if err := s.store.RevokeAPIKey(r.Context(), id, p.UserID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not revoke the key")
		return
	}
	s.auditEvent(r, p, "apikey.revoke", "api_key", fmt.Sprint(id), "success", nil)
	writeJSON(w, http.StatusOK, map[string]any{"status": "revoked"})
}

// ---- audit / settings / renewal ----

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := clampInt(q.Get("limit"), 100, 1, 1000)
	offset := clampInt(q.Get("offset"), 0, 0, 1_000_000)
	events, err := s.audit.List(r.Context(), limit, offset, q.Get("action"), q.Get("resource"))
	if err != nil {
		slog.Error("could not list audit events", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list audit events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": events})
}

func (s *Server) handleListSettings(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list settings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleSetSetting(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if key == "" || len(key) > 128 {
		writeError(w, http.StatusBadRequest, "invalid_key", "invalid setting key")
		return
	}
	var value map[string]any
	if err := decodeJSON(r, &value); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	p := s.principal(r)
	if err := s.store.SetSetting(r.Context(), key, value, &p.UserID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not store the setting")
		return
	}
	s.auditEvent(r, p, "settings.update", "setting", key, "success", value)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handleRenewalDue(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.DueForRenewal(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not list due renewals")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list, "count": len(list)})
}

func (s *Server) handleRunRenewal(w http.ResponseWriter, r *http.Request) {
	p := s.principal(r)
	if s.renewal == nil {
		writeError(w, http.StatusServiceUnavailable, "renewal_disabled", "the renewal engine is not running")
		return
	}
	res, err := s.renewal.Run(r.Context(), p.UserID)
	if err != nil {
		s.auditEvent(r, p, "renewal.run", "renewal", "", "failure", map[string]any{"error": err.Error()})
		writeError(w, http.StatusInternalServerError, "renewal_failed", err.Error())
		return
	}
	s.auditEvent(r, p, "renewal.run", "renewal", "", "success", map[string]any{"renewed": res.Renewed})
	writeJSON(w, http.StatusOK, res)
}

// validVerification reports whether the validation method is supported.
func validVerification(v string) bool {
	switch v {
	case "http01", "dns01", "tls-alpn01", "manual", "unverified":
		return true
	}
	return false
}

// validateDomain applies the same CA rules as certificate issuance: a
// wildcard or an IP literal is accepted only when the policy allows it.
func (s *Server) validateDomain(name string) (string, error) {
	return ca.ValidateDomainName(name, s.cfg.AllowWildcards, s.cfg.AllowIPAddresses)
}

// handleRootCA serves the certificate of the Root CA.
//
// The Root CA is public material. A client that trusts it has to fetch it
// from somewhere, and the authority is the place where it comes from. The
// endpoint needs no token, because the certificate is not a secret.
//
// The endpoint also serves the fingerprint, so a client can check the
// certificate against the value that the operator published.
func (s *Server) handleRootCA(w http.ResponseWriter, r *http.Request) {
	certPEM, err := s.rootCACertificate()
	if err != nil {
		slog.Error("could not read the certificate of the root ca", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "could not read the certificate of the root ca")
		return
	}

	switch r.URL.Path {
	case "/api/v1/ca/root.pem":
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write([]byte(certPEM))
	case "/api/v1/ca/root.der":
		block, _ := pem.Decode([]byte(certPEM))
		if block == nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "the certificate of the root ca does not parse")
			return
		}
		w.Header().Set("Content-Type", "application/pkix-cert")
		_, _ = w.Write(block.Bytes)
	case "/api/v1/ca/bundle.pem":
		bundle, err := s.caBundle()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "could not read the bundle of the authority")
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write([]byte(bundle))
	default:
		writeError(w, http.StatusNotFound, "not_found", "not found")
	}
}

// handleRootCAfingerprint serves the fingerprint of the Root CA.
func (s *Server) handleRootCAfingerprint(w http.ResponseWriter, r *http.Request) {
	certPEM, err := s.rootCACertificate()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not read the certificate of the root ca")
		return
	}
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "the certificate of the root ca does not parse")
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not parse the certificate of the root ca")
		return
	}
	sum := sha256.Sum256(cert.Raw)
	writeJSON(w, http.StatusOK, map[string]any{
		"sha256":        hex.EncodeToString(sum[:]),
		"sha256_colons": strings.ToUpper(hex.EncodeToString(sum[:])),
		"subject":       cert.Subject.String(),
		"not_after":     cert.NotAfter.Format(time.RFC3339),
	})
}

// rootCACertificate reads the certificate of the Root CA from the public
// material of the authority.
func (s *Server) rootCACertificate() (string, error) {
	path := s.cfg.PublicCAPath
	if path == "" {
		path = "/etc/hormoz/ca/root_ca.crt"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// caBundle reads the bundle of the authority, which holds the Root CA and
// the Intermediate CA.
func (s *Server) caBundle() (string, error) {
	path := s.cfg.PublicCABundlePath
	if path == "" {
		path = "/etc/hormoz/ca/bundle.pem"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// handleListProfiles serves the certificate profiles of the authority.
//
// A profile says what a certificate is for, and it decides the key usage
// and the extended key usage that the certificate carries.
func (s *Server) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	items := []map[string]any{}
	for _, p := range ca.Profiles() {
		items = append(items, map[string]any{
			"name":               p.Name,
			"description":        p.Description,
			"key_usage":          p.KeyUsage(),
			"extended_key_usage": p.ExtendedKeyUsage(),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":   items,
		"total":   len(items),
		"default": s.cfg.DefaultCertificateProfile,
	})
}
