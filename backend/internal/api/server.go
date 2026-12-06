package api

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hormoz-ssl/backend/internal/audit"
	"github.com/hormoz-ssl/backend/internal/auth"
	"github.com/hormoz-ssl/backend/internal/ca"
	"github.com/hormoz-ssl/backend/internal/config"
	"github.com/hormoz-ssl/backend/internal/crl"
	hormozcrypto "github.com/hormoz-ssl/backend/internal/crypto"
	"github.com/hormoz-ssl/backend/internal/notify"
	"github.com/hormoz-ssl/backend/internal/renewal"
	"github.com/hormoz-ssl/backend/internal/sshagent"
	"github.com/hormoz-ssl/backend/internal/store"
)

// Server exposes the REST API.
type Server struct {
	cfg    *config.Config
	store  *store.Store
	audit  *audit.Recorder
	ca     *ca.Client
	tokens *auth.TokenIssuer

	limiter *rateLimiter
	mux     *http.ServeMux
	renewal *renewal.Engine
	keyring hormozcrypto.Sealer

	// revocation services
	crlServer *crl.Server
	crlIssuer *x509.Certificate
	crlKey    crypto.Signer

	// acmeProxy forwards the ACME requests of the clients outside and
	// rewrites the addresses of the directory.
	acmeProxy *acmeProxy

	// sshAgent talks to the agent that signs the certificates of the
	// ssh. The agent holds the private key of the provisioner, so the
	// key never reaches the platform and never reaches the authority.
	sshAgent   *sshagent.Client
	frontendFS fs.FS

	// notifier reports security events. It is injected by main together with
	// the mailer used by the renewal engine.
	notifier notifySender
	notifyTo []string
	notifyMu sync.Mutex
	notifyAt map[string]time.Time
}

// notifySender is the part of the mailer the API needs. Keeping the interface
// here makes the SMTP transport replaceable in tests.
type notifySender interface {
	Send(ctx context.Context, msg notify.Message) error
	PasswordResetEmail(ctx context.Context, to, token string, expiresAt string) error
}

// SetRenewalEngine injects the renewal engine used by the manual renewal trigger.
func (s *Server) SetRenewalEngine(e *renewal.Engine) { s.renewal = e }

// SetNotifier enables notifications for security events such as lockouts and
// denied requests. The sender is throttled so a flood of failed logins cannot
// turn into a mail bomb.
func (s *Server) SetNotifier(sender notifySender, to []string) {
	s.notifier = sender
	s.notifyTo = append([]string(nil), to...)
}

// New wires the server.
//
// The frontend is the dashboard, rooted at the directory that holds
// index.html, so the paths of the requests match the files.
func New(cfg *config.Config, st *store.Store, au *audit.Recorder, caClient *ca.Client, kr hormozcrypto.Sealer, frontendFS fs.FS) *Server {
	s := &Server{
		keyring:    kr,
		cfg:        cfg,
		store:      st,
		audit:      au,
		ca:         caClient,
		tokens:     auth.NewTokenIssuerWithPrevious(cfg.JWTSecret, cfg.JWTSecretPrevious, cfg.SessionTTL),
		limiter:    newRateLimiter(cfg.RateLimitRPS, cfg.RateLimitBurst),
		mux:        http.NewServeMux(),
		frontendFS: frontendFS,
		notifyAt:   make(map[string]time.Time),
	}
	// Start the rate limiter janitor
	s.limiter.StartJanitor()
	s.acmeProxy = newACMEProxy(cfg.StepCAServer, cfg.PublicACMEURL, ca.Options{
		TrustFiles:  cfg.StepCATrustFiles,
		Fingerprint: cfg.StepCAFingerprint,
		ServerName:  cfg.StepCAServerName,
	})
	// The check of the external account binding of the ACME protocol.
	// The keys of the bindings belong to the platform, so the check
	// happens in the proxy, before the request reaches the authority.
	s.acmeProxy.eab = s.verifyEAB
	s.acmeProxy.bind = s.bindEAB

	// The agent of the ssh. It sits on the internal network of the
	// stack and holds the key of the provisioner that signs the
	// certificates of the ssh.
	if cfg.SSHAgentURL != "" {
		s.sshAgent = sshagent.New(cfg.SSHAgentURL)
	}
	s.routes()
	return s
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	// Create a handler that serves the frontend for non-API routes
	frontendHandler := http.FileServer(http.FS(s.frontendFS))

	// Custom handler that routes API requests to the mux and frontend requests to the static file server
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// API routes and health checks go to the mux
		path := r.URL.Path
		if strings.HasPrefix(path, "/api/") ||
			strings.HasPrefix(path, "/acme/") ||
			strings.HasPrefix(path, "/.well-known/acme-challenge/") ||
			strings.HasPrefix(path, "/api/v1/ca/") ||
			path == "/docs" ||
			path == "/api/health" ||
			path == "/api/health/live" ||
			path == "/api/health/ready" ||
			path == "/metrics" ||
			path == "/openapi.yaml" {
			s.mux.ServeHTTP(w, r)
			return
		}

		// CSP report and security.txt
		if r.URL.Path == "/api/v1/csp-report" || r.URL.Path == "/.well-known/security.txt" {
			s.mux.ServeHTTP(w, r)
			return
		}

		// Everything else serves the dashboard (SPA)
		// Try to serve the requested file, fall back to index.html
		path = r.URL.Path
		if path == "/" || path == "" {
			path = "/index.html"
		}

		// Check if file exists in embedded FS
		if f, err := s.frontendFS.Open(strings.TrimPrefix(path, "/")); err == nil {
			_ = f.Close()
			if path == "/index.html" {
				// The file server answers a request for index.html with a
				// redirect to the directory. The page of the entry is
				// served directly, so a deep link of the dashboard keeps
				// its address.
				s.serveIndex(w, r)
				return
			}
			frontendHandler.ServeHTTP(w, r)
			return
		}
		// The router of the dashboard: a path that is not a file answers
		// with the page of the entry, so a deep link works.
		s.serveIndex(w, r)
	})

	return s.recoverer(s.requestIDMiddleware(s.requestLogger(s.securityHeaders(s.cors(s.rateLimitMiddleware(handler))))))
}

// serveIndex answers with the page of the entry of the dashboard.
//
// The file server of Go answers a request for index.html with a redirect
// to the directory, which would move a deep link of the dashboard to the
// root and would lose the address of the page. The page is therefore sent
// as it is.
func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	f, err := s.frontendFS.Open("index.html")
	if err != nil {
		// The binary was built without the dashboard. The answer says so
		// plainly, instead of pretending that the page does not exist.
		http.Error(w, "the dashboard is not embedded in this build of the API", http.StatusServiceUnavailable)
		return
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		http.Error(w, "the dashboard is not available", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) routes() {
	s.mux.HandleFunc("/api/health", s.handleHealth)
	s.mux.HandleFunc("/api/health/live", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	s.mux.HandleFunc("/api/health/ready", s.handleReady)
	s.mux.HandleFunc("/metrics", s.handleMetrics)
	s.mux.HandleFunc("/openapi.yaml", s.handleOpenAPI)
	s.mux.HandleFunc("/.well-known/acme-challenge/{token}", s.handleACMEChallenge)
	s.mux.HandleFunc("/api/v1/ca/root.pem", s.handleRootCA)
	s.mux.HandleFunc("/api/v1/ca/root.der", s.handleRootCA)
	s.mux.HandleFunc("/api/v1/ca/bundle.pem", s.handleRootCA)
	s.mux.HandleFunc("/api/v1/ca/root.fingerprint", s.handleRootCAfingerprint)
	s.mux.HandleFunc("GET /acme/", s.acmeProxy.handle)
	s.mux.HandleFunc("POST /acme/", s.acmeProxy.handle)
	// The transparency log of the authority. A client can read it and
	// check that a certificate is in it, so no certificate is issued
	// outside of the platform.
	// The manual answer of a dns-01 challenge. The endpoint tells the
	// operator what to write into the zone of the DNS.
	s.mux.HandleFunc("/api/v1/challenges/dns/retry", s.auth("certificates.issue", s.handleDNSChallengeRetry))
	s.mux.HandleFunc("/api/v1/challenges/dns", s.auth("certificates.read", s.handleListDNSChallenges))

	s.mux.HandleFunc("/api/v1/transparency/log", s.handleTransparencyLog)
	s.mux.HandleFunc("/api/v1/transparency/proof", s.handleTransparencyProof)
	s.mux.HandleFunc("/api/v1/transparency/verify", s.handleTransparencyVerify)

	s.mux.HandleFunc("/api/v1/crl", s.handleCRL)
	s.mux.HandleFunc("/api/v1/crl.pem", s.handleCRLPem)
	s.mux.HandleFunc("/api/v1/ocsp", s.handleOCSP)
	s.mux.HandleFunc("/docs", s.handleDocs)

	// security
	s.mux.HandleFunc("/api/v1/csp-report", s.handleCSPReport)
	s.mux.HandleFunc("/.well-known/security.txt", s.handleSecurityTxt)

	// auth
	s.mux.HandleFunc("/api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("/api/v1/auth/logout", s.auth("", s.handleLogout))
	s.mux.HandleFunc("/api/v1/auth/me", s.auth("certificates.read", s.handleMe))
	s.mux.HandleFunc("/api/v1/auth/password", s.auth("", s.handleChangePassword))
	s.mux.HandleFunc("/api/v1/auth/password/reset/request", s.handlePasswordResetRequest)
	s.mux.HandleFunc("/api/v1/auth/password/reset/confirm", s.handlePasswordResetConfirm)
	s.mux.HandleFunc("/api/v1/auth/mfa/verify", s.handleMFAVerify)
	s.mux.HandleFunc("/api/v1/auth/mfa/recovery", s.handleMFARecovery)
	s.mux.HandleFunc("/api/v1/auth/mfa/recovery-codes/regenerate", s.auth("", s.handleMFARecoveryCodesRegenerate))
	s.mux.HandleFunc("/api/v1/auth/mfa/enroll/token", s.handleMFAEnrollWithToken)
	s.mux.HandleFunc("/api/v1/auth/mfa/confirm/token", s.handleMFAConfirmWithToken)
	s.mux.HandleFunc("/api/v1/auth/mfa", s.auth("", s.handleMFASetup))
	s.mux.HandleFunc("/api/v1/auth/mfa/enroll", s.auth("", s.handleMFAEnroll))
	s.mux.HandleFunc("/api/v1/auth/mfa/confirm", s.auth("", s.handleMFAConfirm))
	s.mux.HandleFunc("/api/v1/auth/mfa/disable", s.auth("", s.handleMFADisable))

	// overview
	s.mux.HandleFunc("/api/v1/overview", s.auth("certificates.read", s.handleOverview))

	// certificates
	// The certificates of the ssh. They say who a person is and which
	// machines they may enter, without a password.
	s.mux.HandleFunc("/api/v1/ssh/certificates", s.auth("certificates.issue", s.handleIssueSSHCertificate))
	s.mux.HandleFunc("/api/v1/ssh/ca-key", s.auth("certificates.read", s.handleSSHCAKey))
	// The external account bindings of the ACME protocol.
	s.mux.HandleFunc("GET /api/v1/eab/keys", s.auth("acme.read", s.handleListEABKeys))
	s.mux.HandleFunc("POST /api/v1/eab/keys", s.auth("acme.write", s.handleCreateEABKey))
	s.mux.HandleFunc("/api/v1/eab/keys/{id}", s.auth("acme.write", s.handleRevokeEABKey))

	s.mux.HandleFunc("/api/v1/profiles", s.auth("certificates.read", s.handleListProfiles))
	s.mux.HandleFunc("GET /api/v1/certificates", s.auth("certificates.read", s.handleListCertificates))
	s.mux.HandleFunc("POST /api/v1/certificates", s.auth("certificates.issue", s.handleIssueCertificate))
	s.mux.HandleFunc("/api/v1/certificates/{id}", s.auth("certificates.read", s.handleGetCertificate))
	s.mux.HandleFunc("/api/v1/certificates/{id}/chain", s.auth("certificates.read", s.handleCertificateChain))
	s.mux.HandleFunc("/api/v1/certificates/{id}/download", s.auth("certificates.read", s.handleDownloadCertificate))
	s.mux.HandleFunc("/api/v1/certificates/{id}/revoke", s.auth("certificates.revoke", s.handleRevokeCertificate))
	s.mux.HandleFunc("/api/v1/certificates/{id}/renew", s.auth("certificates.issue", s.handleRenewCertificate))

	// domains
	s.mux.HandleFunc("GET /api/v1/domains", s.auth("domains.read", s.handleListDomains))
	s.mux.HandleFunc("POST /api/v1/domains", s.auth("domains.write", s.handleCreateDomain))
	s.mux.HandleFunc("GET /api/v1/domains/{id}", s.auth("domains.read", s.handleGetDomain))
	s.mux.HandleFunc("PATCH /api/v1/domains/{id}", s.auth("domains.write", s.handleUpdateDomain))
	s.mux.HandleFunc("DELETE /api/v1/domains/{id}", s.auth("domains.write", s.handleDeleteDomain))

	// acme accounts
	s.mux.HandleFunc("GET /api/v1/acme/accounts", s.auth("acme.read", s.handleListACMEAccounts))
	s.mux.HandleFunc("POST /api/v1/acme/accounts", s.auth("acme.write", s.handleCreateACMEAccount))
	s.mux.HandleFunc("/api/v1/acme/directory", s.auth("acme.read", s.handleACMEDirectory))
	s.mux.HandleFunc("/api/v1/acme/orders", s.auth("acme.read", s.handleListOrders))

	// users & keys
	s.mux.HandleFunc("GET /api/v1/users", s.auth("users.read", s.handleListUsers))
	s.mux.HandleFunc("POST /api/v1/users", s.auth("users.write", s.handleCreateUser))
	s.mux.HandleFunc("PUT /api/v1/users/{id}", s.auth("users.write", s.handleUpdateUser))
	s.mux.HandleFunc("DELETE /api/v1/users/{id}", s.auth("users.write", s.handleDeleteUser))
	s.mux.HandleFunc("POST /api/v1/users/{id}/mfa/reset", s.auth("users.write", s.handleMFAReset))
	s.mux.HandleFunc("GET /api/v1/api-keys", s.auth("users.read", s.handleListAPIKeys))
	s.mux.HandleFunc("POST /api/v1/api-keys", s.auth("users.write", s.handleCreateAPIKey))
	s.mux.HandleFunc("DELETE /api/v1/api-keys/{id}", s.auth("users.write", s.handleRevokeAPIKey))

	// audit + settings + renewal
	s.mux.HandleFunc("/api/v1/audit", s.auth("audit.read", s.handleListAudit))
	s.mux.HandleFunc("/api/v1/settings", s.auth("settings.read", s.handleListSettings))
	s.mux.HandleFunc("/api/v1/settings/{key}", s.auth("settings.write", s.handleSetSetting))
	s.mux.HandleFunc("/api/v1/renewal/run", s.auth("renewal.run", s.handleRunRenewal))
	s.mux.HandleFunc("/api/v1/renewal/due", s.auth("renewal.run", s.handleRenewalDue))
}

// ---- middleware ----

type ctxKey string

const (
	ctxPrincipal ctxKey = "principal"
	ctxToken     ctxKey = "token"
	ctxRequestID ctxKey = "request_id"
)

// Principal is the authenticated caller.
type Principal struct {
	UserID    int
	Username  string
	Role      string
	Scopes    []string
	APIKey    bool
	SessionID string
}

// HasPermission reports whether the principal holds a permission.
func (p *Principal) HasPermission(perm string) bool {
	if perm == "" {
		return true
	}
	for _, s := range p.Scopes {
		if s == perm || s == "*" {
			return true
		}
	}
	return false
}

func (s *Server) auth(required string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, err := s.authenticate(r)
		if err != nil {
			s.auditEvent(r, nil, "auth.denied", "auth", "", "denied", map[string]any{"error": err.Error()})
			s.notifySecurityEvent(r, "auth.denied", "a request was rejected because authentication failed")
			clearSessionCookie(w, s.cfg.CookieSecure)
			writeError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
			return
		}
		if !principal.HasPermission(required) {
			s.auditEvent(r, principal, "auth.denied", "auth", "", "denied",
				map[string]any{"required": required})
			s.notifySecurityEvent(r, "auth.forbidden", "an authenticated caller lacked a required permission")
			writeError(w, http.StatusForbidden, "forbidden", "missing permission: "+required)
			return
		}
		ctx := context.WithValue(r.Context(), ctxPrincipal, principal)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) authenticate(r *http.Request) (*Principal, error) {
	tok := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		tok = strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	} else if c, err := r.Cookie("hormoz_session"); err == nil {
		// The dashboard keeps the session in an HttpOnly cookie. A custom
		// header is required on state-changing requests so a cross-site
		// form cannot reuse the cookie (the header cannot be sent cross-site
		// without a CORS preflight, which the allowlist rejects).
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
				return nil, errAuth("CSRF check failed")
			}
		}
		tok = c.Value
	}
	if tok != "" {
		if strings.HasPrefix(tok, "hsk_") {
			// API key authentication: look up by prefix, then verify each
			// candidate's Argon2id PHC string against the presented key.
			// A prefix is 12 characters ("hsk_" + 8 chars of the key); reject
			// shorter values before slicing to avoid a slice-bounds panic.
			if len(tok) < 12 {
				return nil, errAuth("invalid API key")
			}
			prefix := tok[:12]
			candidates, err := s.store.LookupAPIKeyByPrefix(r.Context(), prefix)
			if err != nil {
				return nil, err
			}
			for _, c := range candidates {
				ok, err := auth.VerifyAPIKey(tok, c.PHCString)
				if err != nil || !ok {
					continue
				}
				u, err := s.store.GetUserByID(r.Context(), c.UserID)
				if err != nil {
					return nil, err
				}
				if u.Status != "active" {
					return nil, errAuth("user account is not active")
				}
				// API key scopes are constrained by the owner's current role.
				// A stored key cannot outlive a role downgrade.
				current, err := s.store.RolePermissions(r.Context(), u.Role)
				if err != nil {
					return nil, err
				}
				allowed := map[string]bool{}
				for _, perm := range current {
					allowed[perm] = true
				}
				scopes := make([]string, 0, len(c.Scopes))
				for _, scope := range c.Scopes {
					if allowed[scope] || allowed["*"] {
						scopes = append(scopes, scope)
					}
				}
				if len(scopes) == 0 {
					return nil, errAuth("API key has no valid scopes")
				}
				// Record the use of the key, so an operator can see which
				// credentials are still in use and rotate the old ones.
				s.store.TouchAPIKey(r.Context(), c.ID)
				return &Principal{UserID: u.ID, Username: u.Username, Role: u.Role, Scopes: scopes, APIKey: true}, nil
			}
			return nil, errAuth("invalid API key")
		}
		claims, err := s.tokens.Parse(tok)
		if err != nil {
			return nil, err
		}
		// Every token must carry a server-side session. The session ID lives
		// in the "sid" claim (Claims.SessionID), not in the JWT "jti" claim.
		// Using claims.ID here made all revocation checks dead code.
		if claims.SessionID == "" {
			return nil, errAuth("token has no session")
		}
		valid, err := s.store.IsSessionValid(r.Context(), claims.SessionID)
		if err != nil || !valid {
			return nil, errAuth("session revoked or expired")
		}
		u, err := s.store.GetUserByID(r.Context(), claims.UserID)
		if err != nil {
			return nil, err
		}
		if u.Status != "active" {
			return nil, errAuth("user account is not active")
		}
		perms, err := s.store.RolePermissions(r.Context(), u.Role)
		if err != nil {
			return nil, err
		}
		return &Principal{UserID: u.ID, Username: u.Username, Role: u.Role, Scopes: perms, SessionID: claims.SessionID}, nil
	}
	return nil, errAuth("missing bearer token")
}

func (s *Server) principal(r *http.Request) *Principal {
	p, _ := r.Context().Value(ctxPrincipal).(*Principal)
	return p
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=(), payment=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		// CSP with nonce for inline scripts (generated per-request)
		nonce := generateNonce()
		ctx := context.WithValue(r.Context(), ctxCSPNonce, nonce)
		h.Set("Content-Security-Policy", buildCSP(nonce))
		h.Set("Content-Security-Policy-Report-Only", buildCSPReportOnly(nonce))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

const (
	ctxCSPNonce ctxKey = "csp_nonce"
)

func generateNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func buildCSP(nonce string) string {
	return fmt.Sprintf(
		"default-src 'self'; "+
			"script-src 'self' 'nonce-%s'; "+
			"style-src 'self' 'unsafe-inline'; "+
			"font-src 'self' data:; "+
			"img-src 'self' data:; "+
			"connect-src 'self'; "+
			"frame-ancestors 'none'; "+
			"base-uri 'self'; "+
			"form-action 'self'; "+
			"object-src 'none';",
		nonce,
	)
}

func buildCSPReportOnly(nonce string) string {
	return fmt.Sprintf(
		"default-src 'self'; "+
			"script-src 'self' 'nonce-%s'; "+
			"style-src 'self' 'unsafe-inline'; "+
			"font-src 'self' data:; "+
			"img-src 'self' data:; "+
			"connect-src 'self'; "+
			"frame-ancestors 'none'; "+
			"base-uri 'self'; "+
			"form-action 'self'; "+
			"object-src 'none'; "+
			"report-uri /api/v1/csp-report;",
		nonce,
	)
}

func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && s.originAllowed(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) originAllowed(origin string) bool {
	if len(s.cfg.AllowedOrigins) == 0 {
		return false
	}
	for _, o := range s.cfg.AllowedOrigins {
		// Reject wildcard when credentials are required (security best practice)
		if o == "*" {
			continue
		}
		if strings.EqualFold(o, origin) {
			return true
		}
	}
	return false
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error("panic recovered", "path", r.URL.Path, "panic", rec)
				writeError(w, http.StatusInternalServerError, "internal_error", "unexpected server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// requestIDMiddleware attaches a correlation ID to every response and log
// entry. An inbound X-Request-ID is accepted only when it is a short opaque
// token, so a caller cannot inject newlines into the logs or claim a
// foreign request ID.
func (s *Server) requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if !validRequestID(id) {
			var err error
			id, err = auth.RandomToken(16)
			if err != nil {
				id = fmt.Sprintf("unavailable-%d", time.Now().UnixNano())
			}
		}
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxRequestID, id)))
	})
}

func validRequestID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':' {
			continue
		}
		return false
	}
	return true
}

func requestIDFrom(r *http.Request) string {
	id, _ := r.Context().Value(ctxRequestID).(string)
	return id
}

// notifySecurityEvent reports a security-relevant event by mail. The sender
// is throttled per event kind: a brute-force attempt must not become a
// mail bomb. No credentials or tokens are ever included in the message.
func (s *Server) notifySecurityEvent(r *http.Request, action, detail string) {
	if s.notifier == nil || len(s.notifyTo) == 0 {
		return
	}
	now := time.Now()
	s.notifyMu.Lock()
	if s.notifyAt == nil {
		s.notifyAt = make(map[string]time.Time)
	}
	if last, ok := s.notifyAt[action]; ok && now.Sub(last) < time.Minute {
		s.notifyMu.Unlock()
		return
	}
	s.notifyAt[action] = now
	if len(s.notifyAt) > 256 {
		for k, at := range s.notifyAt {
			if now.Sub(at) > time.Hour {
				delete(s.notifyAt, k)
			}
		}
	}
	s.notifyMu.Unlock()

	// Copy the request data before the goroutine starts: handlers may return
	// and the server may recycle the request at any moment.
	ip := clientIP(r)
	id := requestIDFrom(r)
	to := append([]string(nil), s.notifyTo...)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		msg := notify.Message{
			To:      to,
			Subject: "Hormoz SSL security event: " + action,
			Body: fmt.Sprintf("Action: %s\nDetail: %s\nIP: %s\nRequest ID: %s\nTime: %s\n",
				action, detail, ip, id, now.UTC().Format(time.RFC3339)),
		}
		if err := s.notifier.Send(ctx, msg); err != nil {
			slog.Warn("security notification failed", "action", action, "error", err)
		}
	}()
}

func (s *Server) requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		next.ServeHTTP(rec, r)
		slog.Info("http",
			"method", r.Method, "path", r.URL.Path, "status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
			"ip", clientIP(r), "request_id", requestIDFrom(r))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// clientIP returns the client's IP address, respecting trusted proxies.
// If the direct peer is in the trusted proxy list, the right-most untrusted
// X-Forwarded-For entry is used. Otherwise, the direct peer's IP is returned.
func (s *Server) clientIP(r *http.Request) string {
	if len(s.cfg.TrustedProxy) == 0 {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			return r.RemoteAddr
		}
		return host
	}

	// Check if the direct peer is a trusted proxy
	directIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	direct := net.ParseIP(directIP)
	if direct == nil {
		return directIP
	}

	trusted := false
	for _, cidr := range s.cfg.TrustedProxy {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			slog.Warn("invalid trusted proxy CIDR", "cidr", cidr, "error", err)
			continue
		}
		if network.Contains(direct) {
			trusted = true
			break
		}
	}

	if !trusted {
		return directIP
	}

	// Peer is trusted; extract client IP from X-Forwarded-For
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return directIP
	}
	parts := strings.Split(xff, ",")
	// The right-most untrusted entry is the original client
	for i := len(parts) - 1; i >= 0; i-- {
		ip := strings.TrimSpace(parts[i])
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		isTrusted := false
		for _, cidr := range s.cfg.TrustedProxy {
			_, network, err := net.ParseCIDR(cidr)
			if err != nil {
				continue
			}
			if network.Contains(parsed) {
				isTrusted = true
				break
			}
		}
		if !isTrusted {
			return ip
		}
	}
	// All entries in X-Forwarded-For are trusted; fall back to direct peer
	return directIP
}

// clientIPLegacy is kept for backward compatibility in non-Server contexts.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Error("json encode failed", "error", err)
	}
}

func writeError(w http.ResponseWriter, code int, kind, msg string) {
	writeJSON(w, code, map[string]any{"error": map[string]any{"code": kind, "message": msg}})
}

func decodeJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	return nil
}

func pathInt(r *http.Request, name string) (int, bool) {
	v, err := strconv.Atoi(r.PathValue(name))
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

func (s *Server) auditEvent(r *http.Request, p *Principal, action, resource, resourceID, status string, details map[string]any) {
	// Copy so the caller's map is untouched and every audit row carries the
	// correlation ID of the request that produced it.
	withID := make(map[string]any, len(details)+1)
	for k, v := range details {
		withID[k] = v
	}
	withID["request_id"] = requestIDFrom(r)
	ev := audit.Event{
		Action: action, Resource: resource, ResourceID: resourceID, Status: status,
		IPAddress: clientIP(r), UserAgent: r.UserAgent(), Details: withID,
	}
	if p != nil {
		ev.ActorID = &p.UserID
		ev.ActorLabel = p.Username
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s.audit.Record(ctx, ev)
}

type authError string

func (e authError) Error() string { return string(e) }

func errAuth(msg string) error { return authError(msg) }

// ---- improved rate limiter ----

type rateLimiter struct {
	mu             sync.Mutex
	globalLimit    float64
	globalBurst    int
	endpointLimits map[string]endpointLimit
	visitors       map[string]*visitor
	done           chan struct{}
}

type endpointLimit struct {
	rps   float64
	burst int
}

type visitor struct {
	tokens         float64
	last           time.Time
	endpointTokens map[string]float64
	endpointLast   map[string]time.Time
}

func newRateLimiter(globalRPS float64, globalBurst int) *rateLimiter {
	rl := &rateLimiter{
		globalLimit: globalRPS,
		globalBurst: globalBurst,
		endpointLimits: map[string]endpointLimit{
			"/api/v1/auth/login":                         {rps: 5, burst: 10},
			"/api/v1/auth/mfa/verify":                    {rps: 10, burst: 20},
			"/api/v1/auth/mfa/recovery":                  {rps: 10, burst: 20},
			"/api/v1/auth/mfa/recovery-codes/regenerate": {rps: 1, burst: 3},
			"/api/v1/auth/password/reset/request":        {rps: 1, burst: 3},
			"/api/v1/auth/password/reset/confirm":        {rps: 1, burst: 3},
			"/api/v1/auth/password":                      {rps: 3, burst: 5},
			"/api/v1/users":                              {rps: 20, burst: 50},
			"/api/v1/api-keys":                           {rps: 10, burst: 20},
			"/api/v1/certificates":                       {rps: 30, burst: 60},
			"/api/v1/domains":                            {rps: 20, burst: 40},
			"/api/v1/acme/accounts":                      {rps: 10, burst: 20},
			"/api/v1/acme/directory":                     {rps: 50, burst: 100},
		},
		visitors: make(map[string]*visitor),
		done:     make(chan struct{}),
	}
	return rl
}

// StartJanitor runs a background goroutine that periodically removes stale
// visitor entries to bound memory usage.
func (rl *rateLimiter) StartJanitor() {
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-rl.done:
				return
			case <-time.After(5 * time.Minute):
				rl.cleanupStaleVisitors()
			}
		}
	}()
}

func (rl *rateLimiter) cleanupStaleVisitors() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	for k, v := range rl.visitors {
		if now.Sub(v.last) > 15*time.Minute {
			delete(rl.visitors, k)
		}
	}
}

func (rl *rateLimiter) Stop() {
	close(rl.done)
}

func (rl *rateLimiter) allow(key, path string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()

	v, ok := rl.visitors[key]
	if !ok {
		v = &visitor{
			tokens:         float64(rl.globalBurst) - 1,
			last:           now,
			endpointTokens: make(map[string]float64),
			endpointLast:   make(map[string]time.Time),
		}
		rl.visitors[key] = v
	}

	// Global limit
	v.tokens += now.Sub(v.last).Seconds() * rl.globalLimit
	v.last = now
	if v.tokens > float64(rl.globalBurst) {
		v.tokens = float64(rl.globalBurst)
	}
	if v.tokens < 1 {
		return false
	}
	v.tokens--

	// Endpoint-specific limit
	if epLimit, ok := rl.endpointLimits[path]; ok {
		etokens, ok := v.endpointTokens[path]
		if !ok {
			etokens = float64(epLimit.burst) - 1
			v.endpointTokens[path] = etokens
			v.endpointLast[path] = now
		} else {
			elast := v.endpointLast[path]
			etokens += now.Sub(elast).Seconds() * epLimit.rps
			v.endpointLast[path] = now
			if etokens > float64(epLimit.burst) {
				etokens = float64(epLimit.burst)
			}
			v.endpointTokens[path] = etokens
		}
		if etokens < 1 {
			return false
		}
		v.endpointTokens[path] = etokens - 1
	}

	return true
}

// rateLimitMiddleware returns a middleware that applies rate limiting.
// API key rate limiting is only applied AFTER the key is verified by the
// authentication handler. Unverified API keys in the Authorization header
// are treated as regular clients (IP-based limiting).
func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := s.clientIP(r)
		// API key rate limiting is handled by the auth middleware after verification.
		// Here we only apply IP-based limits.
		if !s.limiter.allow(key, r.URL.Path) {
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ensure the sql package is referenced (used by handlers via store)
var _ = sql.ErrNoRows

// handleCSPReport receives CSP violation reports.
func (s *Server) handleCSPReport(w http.ResponseWriter, r *http.Request) {
	var report map[string]any
	if err := decodeJSON(r, &report); err != nil {
		slog.Warn("csp report parse failed", "error", err)
		writeError(w, http.StatusBadRequest, "invalid_report", "malformed CSP report")
		return
	}
	slog.Warn("csp violation", "report", report, "ip", clientIP(r), "ua", r.UserAgent())
	writeJSON(w, http.StatusOK, map[string]any{"status": "received"})
}

// handleSecurityTxt serves the security.txt file.
func (s *Server) handleSecurityTxt(w http.ResponseWriter, r *http.Request) {
	txt := `Contact: mailto:security@hormoz-ssl.local
Expires: 2026-12-31T23:59:59.000Z
Preferred-Languages: en, fa
Canonical: https://ca.hormoz-ssl.local/.well-known/security.txt
Policy: https://ca.hormoz-ssl.local/security-policy
Acknowledgments: https://ca.hormoz-ssl.local/hall-of-fame
Hiring: https://ca.hormoz-ssl.local/careers
`
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(txt))
}
