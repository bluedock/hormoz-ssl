package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/hormoz-ssl/backend/internal/ca"
	"github.com/hormoz-ssl/backend/internal/store"
)

// The external account bindings of the ACME protocol.
//
// A binding links an account of the ACME protocol to a customer of the
// authority. The customer proves the link with a signature over the
// account, made with a key that the operator gave to the customer, and
// the platform checks the signature before the request reaches the
// authority.
//
// The keys are issued by the platform and not by the authority, because
// the authority of the open source project cannot create them in a
// deployment of its own. The platform is the operator of the authority,
// so the binding belongs to it.
//
// The secret of a key is sealed with the keyring of the platform, the
// same way the other secrets are, so it never sits in the database in
// the clear.

// eabProvisioner is the provisioner of the authority that the platform
// binds to its own customers.
//
// The requests of the other provisioners go through without a binding.
const eabProvisioner = "acme-eab"

// handleListEABKeys serves the bindings of the platform.
//
// The secret never comes out. It is shown once, when the key is made.
func (s *Server) handleListEABKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.store.ListEABKeys(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not read the bindings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": keys, "total": len(keys)})
}

// handleCreateEABKey makes a new binding.
//
// The answer carries the secret of the key, and it is the only time the
// secret is shown. The operator gives it to the customer, who uses it
// with the ACME client.
func (s *Server) handleCreateEABKey(w http.ResponseWriter, r *http.Request) {
	var request struct {
		// Name is the name of the customer that the key is for.
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	request.Name = strings.TrimSpace(request.Name)
	if request.Name == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "the name of the binding is required")
		return
	}

	// The secret is 32 bytes of randomness, in the base64 form that the
	// standard of the protocol asks for.
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not make the secret of the binding")
		return
	}
	encoded := base64.RawURLEncoding.EncodeToString(secret)

	// The secret is sealed before it goes into the database.
	sealed, err := sealKey(s.keyring, []byte(encoded))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not seal the secret of the binding")
		return
	}

	kid, err := randomIdentifier("eab")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not make the identifier of the binding")
		return
	}

	p := s.principal(r)
	key := store.EABKey{
		KID:         kid,
		Name:        request.Name,
		Secret:      sealed,
		Provisioner: eabProvisioner,
	}
	if err := s.store.CreateEABKey(r.Context(), &key, &p.UserID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not store the binding")
		return
	}

	s.auditEvent(r, p, "eab.create", "eab_key", key.KID, "success",
		map[string]any{"name": key.Name})

	writeJSON(w, http.StatusCreated, map[string]any{
		"id":          key.ID,
		"kid":         key.KID,
		"name":        key.Name,
		"secret":      encoded,
		"provisioner": key.Provisioner,
		"created_at":  key.CreatedAt,
	})
}

// handleRevokeEABKey revokes a binding.
//
// A revoked key never passes the check of a signature again.
func (s *Server) handleRevokeEABKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "the identifier of the binding is required")
		return
	}
	var number int64
	if _, err := fmt.Sscanf(id, "%d", &number); err != nil || number <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "the identifier of the binding is malformed")
		return
	}

	p := s.principal(r)
	if err := s.store.RevokeEABKey(r.Context(), number); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not revoke the binding")
		return
	}
	s.auditEvent(r, p, "eab.revoke", "eab_key", id, "success", nil)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// verifyEAB checks the binding of a request for an account.
//
// The check has three parts: the request carries a binding, the binding
// names a key that the platform issued and that key was not revoked or
// used already, and the signature of the binding matches the account
// under the secret of that key.
//
// The answer carries the identifier of the key, so the caller can bind
// the key to the account when the request succeeds.
func (s *Server) verifyEAB(ctx context.Context, provisioner string, body []byte) (string, error) {
	if provisioner != eabProvisioner {
		return "", nil
	}

	var outer struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
	}
	if err := json.Unmarshal(body, &outer); err != nil {
		return "", fmt.Errorf("the request of the account is malformed")
	}

	payloadRaw, err := base64.RawURLEncoding.DecodeString(outer.Payload)
	if err != nil {
		return "", fmt.Errorf("the payload of the request of the account is malformed")
	}
	var payload struct {
		Binding *ca.EABRequest `json:"externalAccountBinding"`
	}
	if err := json.Unmarshal(payloadRaw, &payload); err != nil {
		return "", fmt.Errorf("the payload of the request of the account does not parse")
	}
	if payload.Binding == nil {
		return "", fmt.Errorf("the request of the account carries no external account binding")
	}

	// The protected part of the binding names the key and the algorithm.
	protectedRaw, err := base64.RawURLEncoding.DecodeString(payload.Binding.Protected)
	if err != nil {
		return "", fmt.Errorf("the protected part of the binding is malformed")
	}
	var protected ca.EABProtected
	if err := json.Unmarshal(protectedRaw, &protected); err != nil {
		return "", fmt.Errorf("the protected part of the binding does not parse")
	}
	if protected.KeyID == "" {
		return "", fmt.Errorf("the binding names no key")
	}

	key, err := s.store.EABKeyByKID(ctx, protected.KeyID)
	if err != nil || key == nil {
		return "", fmt.Errorf("the binding names a key that the platform does not know")
	}
	if key.RevokedAt != nil {
		return "", fmt.Errorf("the key of the binding was revoked")
	}
	// Claim the key atomically. A plain read of BoundAt followed by a write
	// allowed two concurrent registrations to use the same EAB secret.
	claimed, err := s.store.ClaimEABKey(ctx, key.KID)
	if err != nil {
		return "", fmt.Errorf("could not claim the key of the binding")
	}
	if !claimed {
		return "", fmt.Errorf("the key of the binding was already used by another account")
	}
	ok := false
	defer func() {
		if !ok {
			if rbErr := s.store.ReleaseEABKey(ctx, key.KID); rbErr != nil {
				slog.Warn("could not release an unused EAB key", "error", rbErr)
			}
		}
	}()

	// The secret is opened with the keyring of the platform.
	secret, err := openKey(s.keyring, key.Secret)
	if err != nil {
		return "", fmt.Errorf("could not open the secret of the binding")
	}

	// The address of the request is in the protected part of the request,
	// and the binding has to name the same one.
	outerURL := ""
	if headRaw, err := base64.RawURLEncoding.DecodeString(outer.Protected); err == nil {
		var head struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(headRaw, &head) == nil {
			outerURL = head.URL
		}
	}

	if err := ca.VerifyEAB(ca.EABKey{ID: key.KID, HMAC: string(secret)}, *payload.Binding, outerURL); err != nil {
		return "", err
	}

	// The payload of the binding is the key of the account, and it has to
	// be the key that the request asks to register.
	if err := matchAccountKey(outer.Protected, payload.Binding.Payload); err != nil {
		return "", err
	}

	ok = true
	return key.KID, nil
}

// matchAccountKey checks that the binding was made for the key that the
// request registers.
//
// The payload of the binding holds the key of the account in the form of
// a JWK, and the protected part of the request holds the same key. The
// two have to be the same, or the binding would approve another account.
func matchAccountKey(outerProtected, bindingPayload string) error {
	outerRaw, err := base64.RawURLEncoding.DecodeString(outerProtected)
	if err != nil {
		return fmt.Errorf("the protected part of the request of the account is malformed")
	}
	var outerHead struct {
		JWK map[string]any `json:"jwk"`
	}
	if err := json.Unmarshal(outerRaw, &outerHead); err != nil {
		return fmt.Errorf("the protected part of the request of the account does not parse")
	}

	bindingKey, err := ca.EABAccountKeyOf(bindingPayload)
	if err != nil {
		return err
	}

	outerKey := &ca.EABAccountKey{
		Curve: stringField(outerHead.JWK, "crv"),
		X:     stringField(outerHead.JWK, "x"),
		Y:     stringField(outerHead.JWK, "y"),
	}
	if outerKey.Curve == "" || outerKey.X == "" || outerKey.Y == "" {
		return fmt.Errorf("the request of the account registers no key")
	}
	if outerKey.Curve != bindingKey.Curve || outerKey.X != bindingKey.X || outerKey.Y != bindingKey.Y {
		return fmt.Errorf("the binding was made for another key of the account")
	}
	return nil
}

// bindEAB marks the key of a binding as used by an account.
//
// A key belongs to one account. The call happens after the authority
// took the request, so a key is only used when an account was really
// made.
func (s *Server) bindEAB(ctx context.Context, kid string) {
	if kid == "" {
		return
	}
	if err := s.store.BindEABKey(ctx, kid); err != nil {
		slog.Warn("could not bind the key of the binding to the account", "kid", kid, "error", err)
	}
}

func (s *Server) releaseEAB(ctx context.Context, kid string) {
	if kid == "" {
		return
	}
	if err := s.store.ReleaseEABKey(ctx, kid); err != nil {
		slog.Warn("could not release an unused EAB key", "kid", kid, "error", err)
	}
}

// randomIdentifier makes an identifier of the platform.
func randomIdentifier(prefix string) (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + "-" + base64.RawURLEncoding.EncodeToString(buf), nil
}

// stringField reads a text field out of an object that came from a
// document of JSON.
func stringField(object map[string]any, name string) string {
	value, _ := object[name].(string)
	return value
}
