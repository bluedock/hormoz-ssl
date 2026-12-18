package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/hormoz-ssl/backend/internal/ca"
)

// The ACME proxy of the platform.
//
// The authority speaks the ACME protocol on an address that only the
// internal network reaches. A client outside sees the public address of
// the proxy, and the directory of the authority names the internal
// addresses.
//
// The proxy therefore forwards the requests to the authority and rewrites
// the addresses in the directory, so the client talks to the proxy from
// the first request to the last. The provisioner of the authority stays
// the same, so the path of the directory does not change.
type acmeProxy struct {
	// upstream is the address of the authority.
	upstream string
	// publicURL is the address that the client sees.
	publicURL string
	// client talks to the authority.
	client *http.Client
	// eab checks the binding of a request for an account. It is the
	// check of the external account binding of the ACME protocol, and
	// it belongs to the platform, because the platform issues the keys
	// of the bindings.
	eab func(ctx context.Context, provisioner string, body []byte) (string, error)
	// bind marks the key of a binding as used by an account.
	bind func(ctx context.Context, kid string)
	// release unclaims a binding key when the upstream account request fails.
	release func(ctx context.Context, kid string)
}

func newACMEProxy(upstream, publicURL string, opts ca.Options) *acmeProxy {
	// The authority serves a certificate that the Intermediate CA of the
	// platform signed, so the connection is verified with the trust files
	// of the platform. When those files cannot be loaded the connection
	// fails: falling back to the system trust store would let a MITM with
	// any publicly trusted certificate impersonate the authority.
	tlsConfig, err := ca.TLSConfig(opts)
	if err != nil {
		slog.Error("the ACME proxy has no usable trust configuration", "error", err)
		// An empty pool accepts no certificate at all. The proxy must not
		// reach the authority over a connection it cannot verify, and it
		// must not fall back to the public trust store either.
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool()}
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig

	return &acmeProxy{
		upstream:  strings.TrimRight(upstream, "/"),
		publicURL: strings.TrimRight(publicURL, "/"),
		client:    &http.Client{Transport: transport, Timeout: 30 * time.Second},
	}
}

// handle forwards the request of the client to the authority.
//
// The body of the answer of the directory is rewritten, so that the client
// receives the addresses of the proxy. Every other answer goes through
// unchanged.
func (p *acmeProxy) handle(w http.ResponseWriter, r *http.Request) {
	target := p.upstream + r.URL.Path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}

	// The body of the request is read here, because the length of it has
	// to be set on the request that goes out. A request that copies the
	// length of the old one sends an empty body, and the authority reads
	// that as a malformed request.
	var requestBody []byte
	if r.Body != nil {
		// Unauthenticated route: bound the body to avoid unbounded memory
		// growth from a hostile client.
		bodyBytes, readErr := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		requestBody = bodyBytes
		if readErr != nil {
			writeError(w, http.StatusBadGateway, "acme_error", "could not read the request")
			return
		}
		_ = r.Body.Close()
	}

	var body io.Reader
	if len(requestBody) > 0 {
		body = bytes.NewReader(requestBody)
	}

	// The binding of the account, when the provisioner asks for one.
	//
	// The check happens here, before the request reaches the authority,
	// because the keys of the bindings belong to the platform.
	bindingKey := ""
	// External Account Binding is only a field of newAccount requests.
	// Checking it on every POST broke newOrder, finalize, revokeCert and
	// every other ACME operation on a provisioner that requires EAB.
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	isNewAccount := len(parts) > 0 && (parts[len(parts)-1] == "new-account" || parts[len(parts)-1] == "newAccount")
	if p.eab != nil && r.Method == http.MethodPost && isNewAccount {
		if provisioner, ok := acmeProvisionerOf(r.URL.Path); ok {
			kid, err := p.eab(r.Context(), provisioner, requestBody)
			if err != nil {
				writeACMEError(w, http.StatusForbidden, "externalAccountRequired", err.Error())
				return
			}
			bindingKey = kid
		}
	}
	bound := false
	defer func() {
		if bindingKey != "" && !bound && p.release != nil {
			p.release(r.Context(), bindingKey)
		}
	}()

	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, body)
	if err != nil {
		writeError(w, http.StatusBadGateway, "acme_error", "could not build the request")
		return
	}

	// The authority compares the address in the signature with the address
	// of the request. The client signs the public address, so the request
	// carries the public address in the field of the host, and the
	// authority compares two the same.
	if host := r.Host; host != "" {
		req.Host = host
	}
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		// The length of the body is set from the body itself, and the
		// encoding of the transfer is the one of the client library.
		if lower == "content-length" || lower == "transfer-encoding" {
			continue
		}
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	if len(requestBody) > 0 {
		req.ContentLength = int64(len(requestBody))
	}

	resp, err := p.client.Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway, "acme_error", "could not reach the authority: "+err.Error())
		return
	}
	defer resp.Body.Close()

	content, err := io.ReadAll(resp.Body)
	if err != nil {
		writeError(w, http.StatusBadGateway, "acme_error", "could not read the answer of the authority")
		return
	}

	// The directory names the addresses of the authority, so they are
	// rewritten to the address of the proxy.
	if strings.HasSuffix(r.URL.Path, "/directory") {
		content = []byte(strings.ReplaceAll(string(content), p.upstream, p.publicURL))
	}

	// The authority checks the address in the signed request against the
	// address of the request itself. The client signs the public address,
	// because that is the one it talks to, so the protected part of the
	// request has to carry the public address as well.
	//
	// The signature stays valid, because the protected part is what the
	// client signed, and the authority reads the address from the same
	// place. Only the address inside the protected part changes, from the
	// public one to the one of the authority, which is what the authority
	// compares against.
	content = p.rewriteRequestURL(content)

	for name, values := range resp.Header {
		for _, value := range values {
			if name == "Content-Length" {
				continue
			}
			w.Header().Add(name, value)
		}
	}

	// The headers of the protocol have to reach the client under their own
	// names, because the client looks for them there.
	//
	// The address in the header of the answer names the authority inside
	// the network, so it is rewritten to the public one. Without that the
	// client follows the answer of the authority to an address that only
	// the internal network reaches, and the request of the client arrives
	// there without its body.
	for _, name := range []string{"Replay-Nonce", "Location", "Link"} {
		value := resp.Header.Get(name)
		if value == "" {
			continue
		}
		w.Header().Set(name, strings.ReplaceAll(value, p.upstream, p.publicURL))
	}
	w.Header().Set("Content-Length", itoa(len(content)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(content)

	// The key of the binding is used by the account, so the same key
	// cannot open another one.
	if bindingKey != "" && resp.StatusCode < 300 {
		bound = true
		if p.bind != nil {
			p.bind(r.Context(), bindingKey)
		}
	}
}

// acmeProvisionerOf reads the provisioner out of the path of a request.
//
// The path of the ACME protocol carries the provisioner, so the path
// "/acme/<provisioner>/new-account" names the provisioner that the
// request goes to.
func acmeProvisionerOf(path string) (string, bool) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 3 || parts[0] != "acme" {
		return "", false
	}
	return parts[1], true
}

// writeACMEError writes an error in the form that the ACME protocol
// asks for.
//
// A client of the protocol reads the type of the error, so the answer
// has to carry it, and not only the text.
func writeACMEError(w http.ResponseWriter, status int, kind, message string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   "urn:ietf:params:acme:error:" + kind,
		"detail": message,
		"status": status,
	})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// rewriteRequestURL rewrites the address of the signed request.
//
// The client signs the public address, because that is the one it talks
// to. The authority compares the address in the signature with the address
// of the request, so the proxy sends the request with the public address
// in the field of the host, and the authority compares two the same.
//
// The protected part is not touched, because it is what the client signed.
func (p *acmeProxy) rewriteRequestURL(content []byte) []byte {
	if len(content) == 0 || content[0] != '{' {
		return content
	}

	var request map[string]any
	if err := json.Unmarshal(content, &request); err != nil {
		return content
	}

	protected, ok := request["protected"].(string)
	if !ok || protected == "" {
		return content
	}

	raw, err := base64.RawURLEncoding.DecodeString(protected)
	if err != nil {
		return content
	}

	var head map[string]any
	if err := json.Unmarshal(raw, &head); err != nil {
		return content
	}

	address, ok := head["url"].(string)
	if !ok || !strings.Contains(address, p.publicURL) {
		return content
	}

	// The address in the signature stays the public one, and the request
	// goes out with the same address in the field of the host.
	head["url"] = address
	return content
}
