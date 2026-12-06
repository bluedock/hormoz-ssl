package api

import (
	"net/http"
	"strings"
)

// openAPIYAML is the served OpenAPI 3.1 description of the management API.
const openAPIYAML = `openapi: 3.1.0
info:
  title: Hormoz SSL Management API
  version: "1.0.0"
  description: |
    REST API for the Hormoz SSL private certificate authority platform.
    All examples use a private test CA; Hormoz SSL is not a publicly trusted CA.
    Never impersonate another certificate authority.
  license:
    name: Proprietary
servers:
  - url: https://ca.hormoz-ssl.local
    description: Production (behind Caddy)
  - url: http://localhost:8080
    description: Local development
security:
  - bearerAuth: []
tags:
  - name: auth
  - name: certificates
  - name: domains
  - name: acme
  - name: users
  - name: audit
  - name: system
  - name: ssh
  - name: eab
paths:
  /api/health:
    get:
      tags: [system]
      security: []
      summary: Liveness and dependency health
      responses:
        "200":
          description: healthy
        "503":
          description: degraded
  /api/v1/auth/login:
    post:
      tags: [auth]
      security: []
      summary: Authenticate and obtain a session token
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [username, password]
              properties:
                username: {type: string}
                password: {type: string, format: password}
      responses:
        "200": {description: authenticated}
        "401": {description: invalid credentials}
        "429": {description: account locked or rate limited}
  /api/v1/auth/mfa/verify:
    post:
      tags: [auth]
      security: []
      summary: Complete a login with the code of the authenticator app
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [challenge, code]
              properties:
                challenge: {type: string}
                code: {type: string}
      responses:
        "200": {description: authenticated}
        "401": {description: the challenge or the code is not valid}
        "403": {description: the account is locked or disabled}
  /api/v1/auth/mfa/recovery:
    post:
      tags: [auth]
      security: []
      summary: Complete a login with a recovery code
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [challenge, code]
              properties:
                challenge: {type: string}
                code: {type: string}
      responses:
        "200": {description: authenticated}
        "401": {description: the challenge or the recovery code is not valid}
        "403": {description: the account is locked or disabled}
  /api/v1/users/{id}/mfa/reset:
    post:
      tags: [users]
      summary: Turn the second factor of a user off
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
      responses:
        "200": {description: the second factor was turned off}
        "403": {description: the permission is missing}
        "404": {description: the user does not exist}
  /api/v1/certificates:
    get:
      tags: [certificates]
      summary: List issued certificates
      parameters:
        - {name: status, in: query, schema: {type: string, enum: [active, expired, revoked]}}
        - {name: domain, in: query, schema: {type: string}}
        - {name: q, in: query, schema: {type: string}}
        - {name: limit, in: query, schema: {type: integer, default: 50}}
        - {name: offset, in: query, schema: {type: integer, default: 0}}
      responses:
        "200": {description: certificate list}
    post:
      tags: [certificates]
      summary: Issue a certificate through ACME (HTTP-01)
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [domains]
              properties:
                domains:
                  type: array
                  items: {type: string}
                common_name: {type: string}
                acme_account_id: {type: integer}
                auto_renew: {type: boolean}
      responses:
        "201": {description: issued}
        "400": {description: invalid domain}
        "502": {description: ACME failure}
  /api/v1/certificates/{id}:
    get:
      tags: [certificates]
      summary: Certificate details
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
      responses:
        "200": {description: certificate}
        "404": {description: not found}
  /api/v1/certificates/{id}/chain:
    get:
      tags: [certificates]
      summary: Download the PEM chain
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
      responses:
        "200":
          description: PEM
          content:
            application/x-pem-file: {}
  /api/v1/certificates/{id}/revoke:
    post:
      tags: [certificates]
      summary: Revoke a certificate
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                reason: {type: integer, description: RFC 5280 CRL reason code}
                reason_text: {type: string}
      responses:
        "200": {description: revoked}
        "409": {description: already revoked}
  /api/v1/certificates/{id}/renew:
    post:
      tags: [certificates]
      summary: Renew a certificate
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
      responses:
        "200": {description: renewed}
  /api/v1/domains:
    get:
      tags: [domains]
      summary: List managed domains
      responses:
        "200": {description: domain list}
    post:
      tags: [domains]
      summary: Register a domain
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [name]
              properties:
                name: {type: string}
                verification: {type: string, enum: [http01, dns01, tls-alpn01, manual]}
                dns_provider: {type: string}
                auto_renew: {type: boolean}
                renew_before_days: {type: integer}
                notes: {type: string}
      responses:
        "201": {description: created}
  /api/v1/domains/{id}:
    get:
      tags: [domains]
      summary: Domain details
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
      responses:
        "200": {description: domain}
    patch:
      tags: [domains]
      summary: Update a domain
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
      responses:
        "200": {description: updated}
    delete:
      tags: [domains]
      summary: Delete a domain
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
      responses:
        "200": {description: deleted}
  /api/v1/acme/accounts:
    get:
      tags: [acme]
      summary: List ACME accounts
      responses:
        "200": {description: account list}
    post:
      tags: [acme]
      summary: Register an ACME account
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [email]
              properties:
                email: {type: string, format: email}
      responses:
        "201": {description: registered}
  /api/v1/acme/directory:
    get:
      tags: [acme]
      summary: ACME directory of the backing CA
      responses:
        "200": {description: directory}
  /api/v1/users:
    get:
      tags: [users]
      summary: List users
      responses:
        "200": {description: user list}
    post:
      tags: [users]
      summary: Create a user
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [username, password, role]
              properties:
                username: {type: string}
                email: {type: string}
                password: {type: string, format: password}
                role: {type: string, enum: [admin, operator, auditor, viewer]}
      responses:
        "201": {description: created}
  /api/v1/api-keys:
    get:
      tags: [users]
      summary: List your API keys
      responses:
        "200": {description: key list}
    post:
      tags: [users]
      summary: Create an API key
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [name]
              properties:
                name: {type: string}
                scopes: {type: array, items: {type: string}}
      responses:
        "201": {description: key created (shown once)}
  /api/v1/audit:
    get:
      tags: [audit]
      summary: Read the audit log
      parameters:
        - {name: action, in: query, schema: {type: string}}
        - {name: resource, in: query, schema: {type: string}}
        - {name: limit, in: query, schema: {type: integer, default: 100}}
        - {name: offset, in: query, schema: {type: integer, default: 0}}
      responses:
        "200": {description: audit events}
  /api/v1/renewal/run:
    post:
      tags: [system]
      summary: Trigger a renewal run
      responses:
        "200": {description: renewal result}
  /api/v1/settings:
    get:
      tags: [system]
      summary: List system settings
      responses:
        "200": {description: settings}
  /api/v1/ssh/certificates:
    post:
      tags: [ssh]
      summary: Issue a certificate of the ssh
      description: |
        Issues a certificate of the ssh for a principal. The certificate is
        signed by the same authority that signs the certificates of the tls.
        The private key of the user is made here and it is shown once.
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [principal]
              properties:
                principal: {type: string, description: the user the certificate is for}
                valid_hours: {type: integer, minimum: 1, maximum: 24}
                comment: {type: string}
      responses:
        "201":
          description: the certificate, the private key of the user and the certificate of the authority
        "403":
          description: forbidden
  /api/v1/ssh/ca-key:
    get:
      tags: [ssh]
      summary: The public key of the authority that signs the certificates of the ssh
      responses:
        "200":
          description: the key
  /api/v1/eab/keys:
    get:
      tags: [eab]
      summary: The external account bindings of the ACME protocol
      responses:
        "200":
          description: the bindings, without their secret
    post:
      tags: [eab]
      summary: Make an external account binding
      description: |
        Makes a binding of the ACME protocol. The secret of the key comes
        out once, and it is sealed with the keyring before it reaches the
        database.
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [name]
              properties:
                name: {type: string, description: the name of the customer}
      responses:
        "201":
          description: the binding, with its secret
        "403":
          description: forbidden
  /api/v1/eab/keys/{id}:
    delete:
      tags: [eab]
      summary: Revoke an external account binding
      parameters:
        - name: id
          in: path
          required: true
          schema: {type: integer}
      responses:
        "200":
          description: the binding was revoked

components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
`

func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(openAPIYAML))
}

func (s *Server) handleDocs(w http.ResponseWriter, r *http.Request) {
	page := `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Hormoz SSL API</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
 body{background:#0b1020;color:#e6edf7;font:15px/1.6 system-ui,-apple-system,Segoe UI,sans-serif;margin:0;padding:2.5rem}
 main{max-width:900px;margin:0 auto}
 h1{color:#7dd3fc} code,pre{background:#131b33;border-radius:8px}
 pre{padding:1rem;overflow:auto;border:1px solid #243252}
 a{color:#7dd3fc}
</style></head><body><main>
<h1>Hormoz SSL Management API</h1>
<p>Hormoz SSL is an independent private certificate authority. It is <strong>not</strong> publicly trusted and does not impersonate any other CA.</p>
<p>OpenAPI description: <a href="/openapi.yaml">/openapi.yaml</a></p>
<pre>curl -X POST https://ca.hormoz-ssl.local/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"..."}'

curl https://ca.hormoz-ssl.local/api/v1/certificates \
  -H "Authorization: Bearer $TOKEN"</pre>
</main></body></html>`
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(page))
}

// openAPIPath reports whether a request path is the OpenAPI document.
func openAPIPath(path string) bool {
	return strings.HasSuffix(path, "/openapi.yaml")
}
