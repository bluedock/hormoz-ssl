package ca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// Client talks to the step-ca ACME server (RFC 8555).
type Client struct {
	DirectoryURL string
	Provisioner  string
	HTTP         *http.Client
	AdminPass    string
	// AdminURL is the address of the administration of the authority. It
	// is not published, so the platform reaches it through the internal
	// network of the stack.
	AdminURL string
}

// DirectoryPath is the RFC 8555 directory path of the ACME provisioner.
func (c *Client) DirectoryPath() string {
	return "/acme/" + c.Provisioner + "/directory"
}

// Options carries the settings of the connection to the authority.
type Options struct {
	// TrustFiles are PEM files with the certificate authorities that sign
	// the serving certificate of the authority (the Intermediate CA and/or
	// the Root CA of the platform).
	TrustFiles []string
	// Fingerprint is the SHA-256 fingerprint of the serving certificate of
	// the authority, in hex, with or without colons. When it is set, the
	// connection is refused unless the authority presents exactly that
	// certificate, which pins the identity of the authority.
	Fingerprint string
	// ServerName is the name the certificate of the authority carries. It
	// is needed when the authority is reached through an alias.
	ServerName string
}

// TLSConfig builds the TLS configuration of the connection to the authority.
//
// The configuration never falls back to the system trust store when trust
// files are configured: a missing or broken trust file is an error, because
// falling back would let any publicly trusted certificate impersonate the
// authority.
func TLSConfig(opts Options) (*tls.Config, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.ServerName != "" {
		tlsCfg.ServerName = opts.ServerName
	}

	var files []string
	for _, f := range opts.TrustFiles {
		if strings.TrimSpace(f) != "" {
			files = append(files, f)
		}
	}
	if len(files) > 0 {
		pool := x509.NewCertPool()
		for _, f := range files {
			pemData, err := os.ReadFile(f)
			if err != nil {
				return nil, fmt.Errorf("could not read the trust file %s: %w", filepath.Base(f), err)
			}
			if !pool.AppendCertsFromPEM(pemData) {
				return nil, fmt.Errorf("the trust file %s holds no certificate", filepath.Base(f))
			}
		}
		tlsCfg.RootCAs = pool
	}

	if pin := normalizeFingerprint(opts.Fingerprint); pin != "" {
		want, err := hex.DecodeString(pin)
		if err != nil || len(want) != sha256.Size {
			return nil, fmt.Errorf("the fingerprint of the authority must be 32 bytes of hex")
		}
		// VerifyConnection runs after the normal chain verification, so the
		// pin adds an identity check without weakening the TLS verification.
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("the authority presented no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return fmt.Errorf("the certificate of the authority does not match the pinned fingerprint")
			}
			return nil
		}
	}
	return tlsCfg, nil
}

// normalizeFingerprint removes the separators of a fingerprint and uppercases
// it, so the value can be given in the format of openssl.
func normalizeFingerprint(fp string) string {
	fp = strings.TrimSpace(fp)
	fp = strings.ReplaceAll(fp, ":", "")
	fp = strings.ReplaceAll(fp, " ", "")
	return strings.ToUpper(fp)
}

// New builds a client with a bounded HTTP timeout.
//
// The TLS configuration is built by TLSConfig, which refuses to run when the
// trust files of the authority cannot be loaded.
func New(directoryURL, provisioner, adminPass string, opts Options) (*Client, error) {
	tlsCfg, err := TLSConfig(opts)
	if err != nil {
		return nil, err
	}
	return &Client{
		DirectoryURL: strings.TrimRight(directoryURL, "/"),
		Provisioner:  provisioner,
		AdminPass:    adminPass,
		AdminURL:     strings.TrimRight(directoryURL, "/") + "/admin",
		HTTP: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:     tlsCfg,
				TLSHandshakeTimeout: 10 * time.Second,
				IdleConnTimeout:     60 * time.Second,
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return fmt.Errorf("too many redirects")
				}
				return nil
			},
		},
	}, nil
}

// acmeClient builds an x/crypto/acme client bound to the directory URL.
func (c *Client) acmeClient(key crypto.Signer, kid string) *acme.Client {
	return &acme.Client{
		Key:          key,
		HTTPClient:   c.HTTP,
		DirectoryURL: c.DirectoryURL + c.DirectoryPath(),
		KID:          acme.KeyID(kid),
	}
}

// Health probes the ACME directory.
func (c *Client) Health(ctx context.Context) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.DirectoryURL+c.DirectoryPath(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("acme directory unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("acme directory returned %d", resp.StatusCode)
	}
	var dir map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&dir); err != nil {
		return nil, err
	}
	return map[string]any{
		"directory":   c.DirectoryURL + c.DirectoryPath(),
		"newNonce":    dir["newNonce"],
		"newAccount":  dir["newAccount"],
		"newOrder":    dir["newOrder"],
		"revokeCert":  dir["revokeCert"],
		"keyChange":   dir["keyChange"],
		"meta":        dir["meta"],
		"healthy":     true,
		"checked_at":  time.Now().UTC(),
		"provisioner": c.Provisioner,
	}, nil
}

// Account is a registered ACME account bound to its private key.
type Account struct {
	URL   string
	Email string
	Key   crypto.Signer
}

// RegisterAccount creates a new ACME account (ToS accepted).
func (c *Client) RegisterAccount(ctx context.Context, email string) (*Account, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	ac := c.acmeClient(key, "")
	acct, err := ac.Register(ctx, &acme.Account{Contact: []string{"mailto:" + email}}, acme.AcceptTOS)
	if err != nil {
		return nil, fmt.Errorf("register account: %w", err)
	}
	return &Account{URL: acct.URI, Email: email, Key: key}, nil
}

// OrderResult is the outcome of an ACME order.
type OrderResult struct {
	AccountURL   string
	OrderURL     string
	Certificate  string
	Chain        []string
	CommonName   string
	SANs         []string
	NotBefore    time.Time
	NotAfter     time.Time
	SerialNumber string
}

// CreateOrder registers an order and returns its authorizations.
func (c *Client) CreateOrder(ctx context.Context, acc *Account, identifiers []string) (string, []acme.Authorization, error) {
	ac := c.acmeClient(acc.Key, acc.URL)
	var ids []acme.AuthzID
	for _, name := range identifiers {
		ids = append(ids, acme.AuthzID{Type: "dns", Value: name})
	}
	order, err := ac.AuthorizeOrder(ctx, ids)
	if err != nil {
		return "", nil, fmt.Errorf("authorize order: %w", err)
	}
	authzs := make([]acme.Authorization, 0, len(order.AuthzURLs))
	for _, u := range order.AuthzURLs {
		a, err := ac.GetAuthorization(ctx, u)
		if err != nil {
			return "", nil, fmt.Errorf("get authorization: %w", err)
		}
		authzs = append(authzs, *a)
	}
	return order.URI, authzs, nil
}

// GetOrder fetches the current state of an order.
func (c *Client) GetOrder(ctx context.Context, acc *Account, orderURL string) (*acme.Order, error) {
	ac := c.acmeClient(acc.Key, acc.URL)
	return ac.GetOrder(ctx, orderURL)
}

// GetAuthorization fetches one authorization.
func (c *Client) GetAuthorization(ctx context.Context, acc *Account, authzURL string) (*acme.Authorization, error) {
	ac := c.acmeClient(acc.Key, acc.URL)
	return ac.GetAuthorization(ctx, authzURL)
}

// AcceptChallenge tells the CA that the challenge is ready to be validated.
func (c *Client) AcceptChallenge(ctx context.Context, acc *Account, chal *acme.Challenge) error {
	ac := c.acmeClient(acc.Key, acc.URL)
	_, err := ac.Accept(ctx, chal)
	return err
}

// WaitAuthorization blocks until the authorization reaches a terminal state.
func (c *Client) WaitAuthorization(ctx context.Context, acc *Account, authzURL string) (*acme.Authorization, error) {
	ac := c.acmeClient(acc.Key, acc.URL)
	return ac.WaitAuthorization(ctx, authzURL)
}

// HTTP01Response computes the HTTP-01 key authorization for a token.
func (c *Client) HTTP01Response(ctx context.Context, acc *Account, token string) (string, error) {
	ac := c.acmeClient(acc.Key, acc.URL)
	return ac.HTTP01ChallengeResponse(token)
}

// DNS01Record computes the DNS-01 TXT record value for a token.
func (c *Client) DNS01Record(ctx context.Context, acc *Account, token string) (string, error) {
	ac := c.acmeClient(acc.Key, acc.URL)
	return ac.DNS01ChallengeRecord(token)
}

// FinalizeOrder finalizes an order and downloads the certificate chain (PEM).
func (c *Client) FinalizeOrder(ctx context.Context, acc *Account, orderURL string, csrDER []byte) (string, []string, error) {
	ac := c.acmeClient(acc.Key, acc.URL)
	order, err := ac.GetOrder(ctx, orderURL)
	if err != nil {
		return "", nil, fmt.Errorf("get order: %w", err)
	}
	if order.Status == acme.StatusInvalid {
		return "", nil, fmt.Errorf("order invalid: %v", order.Error)
	}
	der, _, err := ac.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return "", nil, fmt.Errorf("create order cert: %w", err)
	}
	if len(der) == 0 {
		return "", nil, fmt.Errorf("the CA returned an empty certificate chain")
	}
	var leaf string
	chain := []string{}
	for i, d := range der {
		p := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d}))
		if i == 0 {
			leaf = p
		} else {
			chain = append(chain, p)
		}
	}
	return leaf, chain, nil
}

// RevokeCertificate revokes a certificate through ACME.
//
// RFC 8555 section 7.6 allows the request to be signed either with the
// certificate private key or with the account key that issued it. The platform
// never stores leaf private keys, so the account key is used. step-ca accepts
// this only while the issuing authorization is still valid; otherwise the
// caller gets the CA error and can retry later.
func (c *Client) RevokeCertificate(ctx context.Context, acc *Account, certDER []byte, reason int) error {
	ac := c.acmeClient(acc.Key, acc.URL)
	return ac.RevokeCert(ctx, acc.Key, certDER, acme.CRLReasonCode(reason))
}

// RevokeCertificateWithKey revokes a certificate using the certificate private
// key, which is the strongest form of revocation proof.
func (c *Client) RevokeCertificateWithKey(ctx context.Context, acc *Account, certKey crypto.Signer, certDER []byte, reason int) error {
	ac := c.acmeClient(certKey, "")
	return ac.RevokeCert(ctx, certKey, certDER, acme.CRLReasonCode(reason))
}

// RevokeCertificateWithAccountKey revokes a certificate using the ACME account
// key that issued it.
func (c *Client) RevokeCertificateWithAccountKey(ctx context.Context, acc *Account, certDER []byte, reason int) error {
	if acc == nil {
		return fmt.Errorf("no ACME account is available for the revocation")
	}
	ac := c.acmeClient(acc.Key, acc.URL)
	return ac.RevokeCert(ctx, acc.Key, certDER, acme.CRLReasonCode(reason))
}

// BuildCSR creates a CSR for the given names.
func BuildCSR(commonName string, sans []string, key crypto.Signer) ([]byte, error) {
	tpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: commonName, Organization: []string{"Hormoz SSL"}},
		DNSNames: sans,
	}
	return x509.CreateCertificateRequest(rand.Reader, tpl, key)
}

// ParseCertificate decodes a PEM certificate.
func ParseCertificate(pemData string) (*x509.Certificate, string, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, "", fmt.Errorf("not a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, "", err
	}
	return cert, fmt.Sprintf("%x", cert.SerialNumber), nil
}

// FingerprintSHA256 returns the colon-separated SHA-256 fingerprint.
func FingerprintSHA256(cert *x509.Certificate) string {
	sum := sha256Sum(cert.Raw)
	parts := make([]string, 0, len(sum))
	for _, b := range sum {
		parts = append(parts, fmt.Sprintf("%02X", b))
	}
	return strings.Join(parts, ":")
}

// PublicKeyJWK returns the public JWK of an ECDSA key.
func PublicKeyJWK(pub crypto.PublicKey) (map[string]any, error) {
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unsupported key type %T", pub)
	}
	return map[string]any{
		"crv": "P-256",
		"kty": "EC",
		"x":   base64.RawURLEncoding.EncodeToString(padTo32(k.X.Bytes())),
		"y":   base64.RawURLEncoding.EncodeToString(padTo32(k.Y.Bytes())),
	}, nil
}

func padTo32(b []byte) []byte {
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

// ParseSANs extracts the DNS names and IPs from a certificate.
func ParseSANs(cert *x509.Certificate) []string {
	out := []string{cert.Subject.CommonName}
	for _, d := range cert.DNSNames {
		if d != cert.Subject.CommonName {
			out = append(out, d)
		}
	}
	for _, ip := range cert.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

// IsPrivateIP reports whether an IP literal is in a private/reserved range.
func IsPrivateIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

// SafeURL validates that a URL uses https (or http for explicit local ACME).
func SafeURL(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
		return nil, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("URL has no host")
	}
	return u, nil
}
