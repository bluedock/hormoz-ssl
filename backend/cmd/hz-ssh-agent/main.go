package main

// Command hz-ssh-agent signs the certificates of the ssh.
//
// The agent holds the private key of the provisioner that signs the
// certificates of the ssh. The key never reaches the authority and never
// reaches the platform: the authority only holds the public part of it,
// and the platform talks to the agent over the internal network.
//
// The flow follows the authority of the upstream project:
//
//  1. the agent makes a one-time token, signed with the key of the
//     provisioner, that names the principal and the validity;
//  2. the agent sends the token and the public key of the user to the
//     endpoint /1.0/ssh/sign of the authority;
//  3. the authority checks the token against the public key it holds and
//     returns the signed certificate.
import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/ssh"
)

func main() {
	addr := flag.String("addr", ":9100", "the address the agent listens on")
	caURL := flag.String("ca-url", "https://step-ca:9000", "the address of the authority")
	provisioner := flag.String("provisioner", "ssh-sign", "the provisioner that signs the certificates")
	keyFile := flag.String("key-file", "/home/ssh-sign/provisioner_key.pem", "the private key of the provisioner")
	jwkFile := flag.String("jwk-file", "/home/ssh-sign/provisioner_jwk.json", "the public part of the provisioner")
	audience := flag.String("audience", "", "the audience of the token (default: the address of the authority)")
	flag.Parse()

	key, err := readECPrivateKey(*keyFile)
	if err != nil {
		slog.Error("could not read the key of the provisioner", "error", err)
		os.Exit(1)
	}
	kid, err := readKeyID(*jwkFile)
	if err != nil {
		slog.Error("could not read the public part of the provisioner", "error", err)
		os.Exit(1)
	}
	aud := *audience
	if aud == "" {
		aud = strings.TrimRight(*caURL, "/") + "/1.0/ssh/sign"
	}

	agent := &agent{
		caURL:       strings.TrimRight(*caURL, "/"),
		provisioner: *provisioner,
		audience:    aud,
		kid:         kid,
		key:         key,
		token:       os.Getenv("HORMOZ_SSH_AGENT_TOKEN"),
		client:      &http.Client{Timeout: 60 * time.Second},
	}
	if agent.token == "" {
		slog.Warn("HORMOZ_SSH_AGENT_TOKEN is not set; /sign and /ca-key are unauthenticated")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", agent.handleHealth)
	mux.HandleFunc("/sign", agent.requireAuth(agent.handleSign))
	mux.HandleFunc("/ca-key", agent.requireAuth(agent.handleCAKey))

	slog.Info("the agent of the ssh started", "address", *addr, "provisioner", *provisioner, "kid", kid)
	server := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := server.ListenAndServe(); err != nil {
		slog.Error("the agent of the ssh stopped", "error", err)
		os.Exit(1)
	}
}

type agent struct {
	caURL       string
	provisioner string
	audience    string
	kid         string
	key         *ecdsa.PrivateKey
	token       string
	client      *http.Client
}

func (a *agent) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.token != "" {
			authHeader := r.Header.Get("Authorization")
			const prefix = "Bearer "
			if !strings.HasPrefix(authHeader, prefix) ||
				subtle.ConstantTimeCompare([]byte(authHeader[len(prefix):]), []byte(a.token)) != 1 {
				writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid agent token")
				return
			}
		}
		next(w, r)
	}
}

func (a *agent) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// signRequest is the request that the platform takes.
type signRequest struct {
	// Principal is the user that the certificate is for.
	Principal string `json:"principal"`
	// PublicKey is the public key of the user, in the form that the ssh
	// puts it in: the type, the key and an optional comment.
	PublicKey string `json:"public_key"`
	// ValidAfter and ValidBefore are the moments of the validity, in the
	// seconds since the epoch.
	ValidAfter  int64 `json:"valid_after"`
	ValidBefore int64 `json:"valid_before"`
}

// signResponse is the answer of the agent.
type signResponse struct {
	// Certificate is the signed certificate in the form that the ssh
	// reads: the type, the key and an optional comment.
	Certificate string `json:"certificate"`
	// CAKey is the public key of the authority that signed it.
	CAKey string `json:"ca_key"`
}

func (a *agent) handleSign(w http.ResponseWriter, r *http.Request) {
	var req signRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	if req.Principal == "" || req.PublicKey == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "the principal and the public key are required")
		return
	}
	if req.ValidAfter == 0 {
		req.ValidAfter = time.Now().UTC().Unix()
	}
	if req.ValidBefore == 0 {
		req.ValidBefore = req.ValidAfter + 8*3600
	}

	cert, err := a.sign(r.Context(), req)
	if err != nil {
		slog.Error("the authority did not sign the certificate", "error", err)
		writeError(w, http.StatusBadGateway, "acme_error", err.Error())
		return
	}

	caKey, err := a.caUserKey(r.Context())
	if err != nil {
		slog.Warn("could not read the public key of the authority", "error", err)
	}

	writeJSON(w, http.StatusCreated, signResponse{Certificate: cert, CAKey: caKey})
}

// sign asks the authority to sign the certificate of the user.
func (a *agent) sign(ctx context.Context, req signRequest) (string, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey))
	if err != nil {
		return "", fmt.Errorf("the public key of the user is malformed: %w", err)
	}

	validAfter := time.Unix(req.ValidAfter, 0).UTC()
	validBefore := time.Unix(req.ValidBefore, 0).UTC()
	afterText := validAfter.Format(time.RFC3339)
	beforeText := validBefore.Format(time.RFC3339)

	token, err := a.mintToken(req.Principal, afterText, beforeText)
	if err != nil {
		return "", err
	}

	// The authority takes the public key as the bytes of the ssh, and the
	// one-time token in the body of the request.
	body, err := json.Marshal(map[string]any{
		"publicKey":   base64.StdEncoding.EncodeToString(pub.Marshal()),
		"ott":         token,
		"certType":    "user",
		"keyID":       req.Principal,
		"principals":  []string{req.Principal},
		"validAfter":  afterText,
		"validBefore": beforeText,
	})
	if err != nil {
		return "", err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		a.caURL+"/1.0/ssh/sign", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := a.client.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("could not reach the authority: %w", err)
	}
	defer resp.Body.Close()

	content := new(bytes.Buffer)
	if _, err := content.ReadFrom(resp.Body); err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body := content.String()
		if len(body) > 200 {
			body = body[:200]
		}
		return "", fmt.Errorf("the authority answered %d: %s", resp.StatusCode, body)
	}

	var answer struct {
		Certificate string `json:"crt"`
	}
	if err := json.Unmarshal(content.Bytes(), &answer); err != nil {
		return "", fmt.Errorf("the answer of the authority is malformed: %w", err)
	}
	if answer.Certificate == "" {
		return "", fmt.Errorf("the authority returned no certificate")
	}

	raw, err := base64.StdEncoding.DecodeString(answer.Certificate)
	if err != nil {
		return "", fmt.Errorf("the certificate of the authority is malformed: %w", err)
	}
	parsed, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return "", fmt.Errorf("could not read the certificate of the authority: %w", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(parsed))), nil
}

// mintToken makes the one-time token that the authority takes.
//
// The token names the provisioner in the issuer, carries the key of the
// provisioner in the header, and holds the settings of the certificate
// under the claim "step".
func (a *agent) mintToken(principal, validAfter, validBefore string) (string, error) {
	now := time.Now().UTC()
	claims := jwt.MapClaims{
		"iss": a.provisioner,
		"sub": principal,
		"aud": []string{a.audience},
		"exp": now.Add(5 * time.Minute).Unix(),
		"nbf": now.Add(-time.Minute).Unix(),
		"iat": now.Unix(),
		"jti": randomID(),
		"step": map[string]any{
			"ssh": map[string]any{
				"certType":    "user",
				"keyID":       principal,
				"principals":  []string{principal},
				"validAfter":  validAfter,
				"validBefore": validBefore,
			},
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = a.kid
	return token.SignedString(a.key)
}

// handleCAKey serves the public key of the authority that signs the
// certificates of the users.
//
// The machine that trusts the certificates of the users needs the key of
// the authority, and the client puts it into the known hosts of the
// machine.
func (a *agent) handleCAKey(w http.ResponseWriter, r *http.Request) {
	key, err := a.caUserKey(r.Context())
	if err != nil {
		slog.Error("could not read the public key of the authority", "error", err)
		writeError(w, http.StatusBadGateway, "acme_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ca_key": key})
}

// caUserKey reads the public key of the authority that signs the
// certificates of the users.
func (a *agent) caUserKey(ctx context.Context) (string, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, a.caURL+"/ssh/roots", nil)
	if err != nil {
		return "", err
	}
	resp, err := a.client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	content := new(bytes.Buffer)
	if _, err := content.ReadFrom(resp.Body); err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("the authority answered %d", resp.StatusCode)
	}

	var answer struct {
		UserKeys []string `json:"userKey"`
	}
	if err := json.Unmarshal(content.Bytes(), &answer); err != nil {
		return "", err
	}
	if len(answer.UserKeys) == 0 {
		return "", fmt.Errorf("the authority holds no key for the users")
	}
	raw, err := base64.StdEncoding.DecodeString(answer.UserKeys[0])
	if err != nil {
		return "", err
	}
	pub, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), nil
}

func randomID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

// readECPrivateKey reads the private key of the provisioner.
func readECPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("the key of the provisioner does not parse")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the key of the provisioner does not parse: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("the key of the provisioner is not a key of the curve of NIST P-256")
	}
	return key, nil
}

// readKeyID reads the identifier of the key of the provisioner.
func readKeyID(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var jwk struct {
		KeyID string `json:"kid"`
	}
	if err := json.Unmarshal(data, &jwk); err != nil {
		return "", fmt.Errorf("the public part of the provisioner does not parse: %w", err)
	}
	if jwk.KeyID == "" {
		return "", fmt.Errorf("the public part of the provisioner carries no identifier")
	}
	return jwk.KeyID, nil
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{"code": code, "message": message},
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
