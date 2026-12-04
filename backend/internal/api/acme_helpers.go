package api

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/hormoz-ssl/backend/internal/ca"
	"github.com/hormoz-ssl/backend/internal/store"
	"golang.org/x/crypto/acme"
)

// signerFromJWK rebuilds the ECDSA account key from a stored JWK.
func (s *Server) signerFromJWK(jwk map[string]any) (crypto.Signer, error) {
	crv, _ := jwk["crv"].(string)
	xB64, _ := jwk["x"].(string)
	yB64, _ := jwk["y"].(string)
	dSealed, _ := jwk["d"].(string)
	if crv != "P-256" || xB64 == "" || yB64 == "" {
		return nil, fmt.Errorf("unsupported JWK")
	}
	x, err := base64.RawURLEncoding.DecodeString(xB64)
	if err != nil {
		return nil, fmt.Errorf("malformed JWK x coordinate")
	}
	y, err := base64.RawURLEncoding.DecodeString(yB64)
	if err != nil {
		return nil, fmt.Errorf("malformed JWK y coordinate")
	}
	if dSealed == "" {
		return nil, fmt.Errorf("the stored ACME key has no private component")
	}
	d, err := openKey(s.keyring, dSealed)
	if err != nil {
		return nil, fmt.Errorf("could not open the stored ACME key: %w", err)
	}
	key := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(x),
			Y:     new(big.Int).SetBytes(y),
		},
		D: new(big.Int).SetBytes(d),
	}
	return key, nil
}

// ensureAutomationAccount returns the default ACME account, creating it if needed.
func (s *Server) ensureAutomationAccount(ctx context.Context, ownerID int) (*store.ACMEAccount, error) {
	accts, err := s.store.ListACMEAccounts(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range accts {
		if a.CAID == s.cfg.StepCAName && a.Status == "valid" {
			out := a
			return &out, nil
		}
	}
	return s.createACMEAccountInternal(ctx, "automation@hormoz-ssl.local", ownerID)
}

// createACMEAccountInternal registers a new ACME account against the CA.
func (s *Server) createACMEAccountInternal(ctx context.Context, email string, ownerID int) (*store.ACMEAccount, error) {
	acc, err := s.ca.RegisterAccount(ctx, email)
	if err != nil {
		return nil, err
	}
	jwk, err := ca.PublicKeyJWK(acc.Key.Public())
	if err != nil {
		return nil, err
	}
	priv, ok := acc.Key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("unexpected account key type")
	}
	// The private scalar is sealed before it reaches the database.
	sealed, err := sealKey(s.keyring, padTo32(priv.D.Bytes()))
	if err != nil {
		return nil, fmt.Errorf("could not seal the account key: %w", err)
	}
	jwk["d"] = sealed
	return s.store.CreateACMEAccount(ctx, email, acc.URL, s.cfg.StepCAName, jwk, &ownerID)
}

func padTo32(b []byte) []byte {
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

// solveHTTP01 validates the HTTP-01 challenges for the given identifiers.
func (s *Server) solveHTTP01(ctx context.Context, acc *ca.Account, orderURL string, idents []string) error {
	deadline := time.Now().Add(120 * time.Second)
	for time.Now().Before(deadline) {
		order, err := s.ca.GetOrder(ctx, acc, orderURL)
		if err != nil {
			return fmt.Errorf("could not read the ACME order: %w", err)
		}
		switch order.Status {
		case acme.StatusReady, acme.StatusProcessing, acme.StatusValid:
			return nil
		case acme.StatusInvalid:
			return fmt.Errorf("the ACME order became invalid")
		}
		for _, authzURL := range order.AuthzURLs {
			authz, err := s.ca.GetAuthorization(ctx, acc, authzURL)
			if err != nil {
				return fmt.Errorf("could not read the authorization: %w", err)
			}
			if authz.Status == acme.StatusValid {
				continue
			}
			if authz.Status == acme.StatusInvalid {
				return fmt.Errorf("authorization for %s is invalid", authz.Identifier.Value)
			}
			var chal *acme.Challenge
			for i := range authz.Challenges {
				if authz.Challenges[i].Type == "http-01" {
					chal = authz.Challenges[i]
					break
				}
			}
			if chal == nil {
				return fmt.Errorf("no http-01 challenge offered for %s", authz.Identifier.Value)
			}
			keyAuth, err := s.ca.HTTP01Response(ctx, acc, chal.Token)
			if err != nil {
				return fmt.Errorf("could not build the http-01 key authorization: %w", err)
			}
			_ = s.store.SaveChallenge(ctx, chal.URI, s.authzID(ctx, authzURL),
				"http-01", "pending", chal.Token, keyAuth)
			if err := s.ca.AcceptChallenge(ctx, acc, chal); err != nil {
				return fmt.Errorf("could not accept the http-01 challenge: %w", err)
			}
			if _, err := s.ca.WaitAuthorization(ctx, acc, authzURL); err != nil {
				return fmt.Errorf("http-01 validation failed for %s: %w", authz.Identifier.Value, err)
			}
			_ = s.store.SaveChallenge(ctx, chal.URI, nil, "http-01", "valid", chal.Token, keyAuth)
			// The authorization is now valid; the CA needs that state to accept a
			// later revocation of the issued certificate.
			_ = s.store.MarkAuthorizationValid(ctx, authzURL)
		}
		time.Sleep(2 * time.Second)
	}
	return fmt.Errorf("timed out waiting for the http-01 validation")
}

// ResolveHost resolves a domain without returning loopback/link-local addresses
// (SSRF / DNS-rebinding protection for the challenge flow).
func ResolveHost(host string) ([]net.IP, error) {
	if net.ParseIP(host) != nil {
		return nil, fmt.Errorf("host must be a domain name")
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	out := []net.IP{}
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("host %q has no usable addresses", host)
	}
	return out, nil
}

// jwkJSON is a helper for tests.
func jwkJSON(v any) string {
	b, _ := json.Marshal(v)
	return strings.TrimSpace(string(b))
}

// solveDNS01 answers the dns-01 challenge of the authority.
//
// The dns-01 challenge proves the control of a name with a record of the
// type TXT under the name itself. It is the only challenge that works
// for a wildcard, and it is the only one that works for a server that the
// authority cannot reach on the port 80.
//
// The platform answers the challenge in two ways:
//
//   - automatically, when the domain carries the provider of its DNS and
//     the credentials of that provider, so the record is written and
//     removed around the validation;
//   - by hand, when the domain carries no provider. The value that has to
//     be written is stored, so the operator can write it and the
//     validation can be retried afterwards.
func (s *Server) solveDNS01(ctx context.Context, acc *ca.Account, orderURL string, idents []string) error {
	// The wait is short, because the record of the DNS is written by
	// hand when the domain carries no provider of its DNS. The value of
	// the record stays in the challenge table, and the operator asks for
	// the validation again when the record is in place.
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		order, err := s.ca.GetOrder(ctx, acc, orderURL)
		if err != nil {
			return fmt.Errorf("could not read the ACME order: %w", err)
		}
		switch order.Status {
		case acme.StatusReady, acme.StatusProcessing, acme.StatusValid:
			return nil
		case acme.StatusInvalid:
			return fmt.Errorf("the ACME order became invalid")
		}

		for _, authzURL := range order.AuthzURLs {
			authz, err := s.ca.GetAuthorization(ctx, acc, authzURL)
			if err != nil {
				return fmt.Errorf("could not read the authorization: %w", err)
			}
			if authz.Status == acme.StatusValid {
				continue
			}
			if authz.Status == acme.StatusInvalid {
				return fmt.Errorf("authorization for %s is invalid", authz.Identifier.Value)
			}

			var chal *acme.Challenge
			for i := range authz.Challenges {
				if authz.Challenges[i].Type == "dns-01" {
					chal = authz.Challenges[i]
					break
				}
			}
			if chal == nil {
				return fmt.Errorf("no dns-01 challenge offered for %s", authz.Identifier.Value)
			}

			// The value of the record and the name it goes under.
			value, err := s.ca.DNS01Record(ctx, acc, chal.Token)
			if err != nil {
				return fmt.Errorf("could not build the dns-01 record: %w", err)
			}
			name := "_acme-challenge." + strings.TrimPrefix(authz.Identifier.Value, "*.")
			_ = s.store.SaveChallenge(ctx, chal.URI, s.authzID(ctx, authzURL),
				"dns-01", "pending", chal.Token, value)

			// The record is written when the domain carries a provider of
			// its DNS, and it is removed again after the validation.
			provider, err := s.dnsProviderFor(ctx, authz.Identifier.Value)
			if err == nil && provider != nil {
				if err := provider.SetTXT(ctx, name, value); err != nil {
					return fmt.Errorf("could not write the dns record %s: %w", name, err)
				}
				defer provider.RemoveTXT(ctx, name, value)
			} else {
				// The record has to be written by hand. The value is in
				// the challenge table, so the operator can read it and the
				// validation can be retried.
				// The key authorization is a bearer secret for this
				// challenge. It is available through the authenticated API;
				// do not put it into general-purpose logs.
				slog.Debug("the dns-01 challenge waits for the record to be written",
					"name", name, "domain", authz.Identifier.Value)
			}

			if err := s.ca.AcceptChallenge(ctx, acc, chal); err != nil {
				return fmt.Errorf("could not accept the dns-01 challenge: %w", err)
			}
			if _, err := s.ca.WaitAuthorization(ctx, acc, authzURL); err != nil {
				// The record of the DNS may not be in place yet. The value
				// of it is in the challenge table, so the operator writes
				// it and asks for the validation again.
				return fmt.Errorf(
					"the dns-01 validation of %s did not finish: %w; write the record %s with the value %s and ask again",
					authz.Identifier.Value, err, name, value)
			}
			_ = s.store.SaveChallenge(ctx, chal.URI, nil, "dns-01", "valid", chal.Token, value)
			_ = s.store.MarkAuthorizationValid(ctx, authzURL)
		}
		time.Sleep(3 * time.Second)
	}
	return fmt.Errorf("timed out waiting for the dns-01 validation")
}

// dnsProviderFor returns the provider of the DNS of a name, when the
// domain carries one and its credentials are there.
func (s *Server) dnsProviderFor(ctx context.Context, name string) (dnsProvider, error) {
	d, err := s.store.GetDomain(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("the domain is not registered")
	}
	if d.DNSProvider == "" {
		return nil, fmt.Errorf("the domain carries no provider of its DNS")
	}
	return s.newDNSProvider(ctx, d)
}

// solveChallenges answers the challenges of the authority.
//
// The type of the challenge comes from the domain that the name belongs
// to. A domain that asks for the dns-01 challenge uses it, because it is
// the only one that works for a wildcard and for a server that the
// authority cannot reach on the port 80. Every other domain uses the
// http-01 challenge.
//
// A name that belongs to no domain uses the http-01 challenge, which is
// the one that needs nothing but a server that answers on the port 80.
func (s *Server) solveChallenges(ctx context.Context, acc *ca.Account, orderURL string, idents []string) error {
	for _, ident := range idents {
		if !s.usesDNS01(ctx, ident) {
			continue
		}
		return s.solveDNS01(ctx, acc, orderURL, idents)
	}
	return s.solveHTTP01(ctx, acc, orderURL, idents)
}

// usesDNS01 tells whether a name is validated with the dns-01 challenge.
//
// A wildcard always needs the dns-01 challenge, because the http-01
// challenge cannot prove the control of a name that has no server. A
// domain that asks for it uses it as well.
func (s *Server) usesDNS01(ctx context.Context, ident string) bool {
	if strings.HasPrefix(ident, "*.") {
		return true
	}
	d, err := s.store.GetDomain(ctx, ident)
	if err != nil {
		return false
	}
	return d.Verification == "dns01"
}

// authzID returns the identifier of the authorization inside the
// database, so a challenge can be linked to the name it belongs to.
//
// Without the link, the operator cannot tell which name a challenge that
// waits for a record belongs to.
func (s *Server) authzID(ctx context.Context, authzURL string) *int {
	id, err := s.store.AuthorizationIDByURL(ctx, authzURL)
	if err != nil || id == 0 {
		return nil
	}
	return &id
}
