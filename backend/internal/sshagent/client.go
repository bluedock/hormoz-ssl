// Package sshagent talks to the agent that signs the certificates of the
// ssh.
//
// The agent sits next to the authority and holds the private key of the
// provisioner that signs the certificates. The key never leaves that
// container, so the platform only sends the public key of the user and
// receives the signed certificate.
package sshagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// Client talks to the agent of the ssh.
type Client struct {
	// URL is the address of the agent. It sits on the internal network of
	// the stack and is never published.
	URL   string
	Token string
	HTTP  *http.Client
}

// New builds a client with a bounded timeout.
func New(url string) *Client {
	return &Client{
		URL:   strings.TrimRight(url, "/"),
		Token: os.Getenv("HORMOZ_SSH_AGENT_TOKEN"),
		HTTP: &http.Client{
			Timeout: 60 * time.Second,
		},
	}
}

// SignRequest is the request that the agent takes.
type SignRequest struct {
	// Principal is the user that the certificate is for.
	Principal string `json:"principal"`
	// PublicKey is the public key of the user in the form that the ssh
	// puts it in.
	PublicKey string `json:"public_key"`
	// ValidAfter and ValidBefore are the moments of the validity, in the
	// seconds since the epoch.
	ValidAfter  int64 `json:"valid_after"`
	ValidBefore int64 `json:"valid_before"`
}

// SignResponse is the answer of the agent.
type SignResponse struct {
	// Certificate is the signed certificate in the form that the ssh
	// reads.
	Certificate string `json:"certificate"`
	// CAKey is the public key of the authority that signed it.
	CAKey string `json:"ca_key"`
}

// Sign asks the agent for a certificate of the ssh.
func (c *Client) Sign(ctx context.Context, req SignRequest) (*SignResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL+"/sign", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.Token)
	}

	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("could not reach the agent of the ssh: %w", err)
	}
	defer resp.Body.Close()

	content := new(bytes.Buffer)
	if _, err := content.ReadFrom(resp.Body); err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body := content.String()
		if len(body) > 200 {
			body = body[:200]
		}
		return nil, fmt.Errorf("the agent of the ssh answered %d: %s", resp.StatusCode, body)
	}

	var answer SignResponse
	if err := json.Unmarshal(content.Bytes(), &answer); err != nil {
		return nil, fmt.Errorf("the answer of the agent of the ssh is malformed: %w", err)
	}
	if answer.Certificate == "" {
		return nil, fmt.Errorf("the agent of the ssh returned no certificate")
	}
	return &answer, nil
}

// CAKey reads the public key of the authority that signs the certificates
// of the users.
func (c *Client) CAKey(ctx context.Context) (string, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL+"/ca-key", nil)
	if err != nil {
		return "", err
	}
	if c.Token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("could not reach the agent of the ssh: %w", err)
	}
	defer resp.Body.Close()

	content := new(bytes.Buffer)
	if _, err := content.ReadFrom(resp.Body); err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("the agent of the ssh answered %d", resp.StatusCode)
	}

	var answer struct {
		CAKey string `json:"ca_key"`
	}
	if err := json.Unmarshal(content.Bytes(), &answer); err != nil {
		return "", fmt.Errorf("the answer of the agent of the ssh is malformed: %w", err)
	}
	return answer.CAKey, nil
}
