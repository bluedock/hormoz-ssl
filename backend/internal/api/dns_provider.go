package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hormoz-ssl/backend/internal/store"
)

// dnsProvider writes and removes the records of a DNS zone.
//
// The provider of a domain comes from the configuration of the platform,
// so the credentials of the customer never leave the server of the
// authority, and they are sealed with the keyring like every other
// secret.
type dnsProvider interface {
	// SetTXT writes the record under the name.
	SetTXT(ctx context.Context, name, value string) error
	// RemoveTXT removes the record again.
	RemoveTXT(ctx context.Context, name, value string) error
}

// newDNSProvider builds the provider of the DNS of a domain.
//
// The credentials of the provider are sealed in the notes of the domain,
// in the form of a JSON object, so a domain carries its own settings:
//
//	{"provider":"cloudflare","token":"<the token of the api>","zone":"example.com"}
//
// The token of the provider is sealed with the keyring of the platform,
// the same way the other secrets are.
func (s *Server) newDNSProvider(ctx context.Context, d *store.Domain) (dnsProvider, error) {
	if d.Notes == "" {
		return nil, fmt.Errorf("the domain carries no settings for its DNS")
	}

	var settings struct {
		Provider string `json:"provider"`
		Token    string `json:"token"`
		Zone     string `json:"zone"`
	}
	if err := json.Unmarshal([]byte(d.Notes), &settings); err != nil {
		return nil, fmt.Errorf("the settings of the DNS are malformed: %w", err)
	}
	if settings.Provider == "" {
		return nil, fmt.Errorf("the domain carries no provider of its DNS")
	}
	if settings.Token == "" {
		return nil, fmt.Errorf("the domain carries no token of its DNS provider")
	}

	if !strings.HasPrefix(settings.Token, "enc:") {
		// A domain created before credentials were sealed holds a plaintext
		// token. Use it for this challenge, then write it back sealed so the
		// cleartext does not survive the next read.
		slog.Warn("sealing a legacy plaintext DNS credential", "domain_id", d.ID)
		plaintextToken := settings.Token
		sealed, err := sealKey(s.keyring, []byte(plaintextToken))
		if err != nil {
			return nil, fmt.Errorf("could not seal the token of the DNS provider: %w", err)
		}
		settings.Token = sealed
		if notes, err := json.Marshal(settings); err == nil {
			if err := s.store.UpdateDomainNotes(ctx, d.ID, string(notes)); err != nil {
				slog.Warn("could not store the sealed DNS credential", "domain_id", d.ID, "error", err)
			}
		}
		return s.buildDNSProvider(settings.Provider, plaintextToken, settings.Zone)
	}
	token, err := openKey(s.keyring, settings.Token)
	if err != nil {
		return nil, fmt.Errorf("could not open the token of the DNS provider: %w", err)
	}
	return s.buildDNSProvider(settings.Provider, string(token), settings.Zone)
}

// buildDNSProvider builds the provider of the DNS of the named kind.
func (s *Server) buildDNSProvider(kind, token, zone string) (dnsProvider, error) {
	switch strings.ToLower(kind) {
	case "cloudflare", "cf":
		return &cloudflareProvider{token: token, zone: zone, client: &http.Client{Timeout: 30 * time.Second}}, nil
	case "digitalocean", "do":
		return &digitalOceanProvider{token: token, zone: zone, client: &http.Client{Timeout: 30 * time.Second}}, nil
	case "route53", "aws":
		return nil, fmt.Errorf("the provider route53 needs the signing of the aws sdk, which the platform does not carry")
	default:
		return nil, fmt.Errorf("unknown provider of the DNS: %s", kind)
	}
}

// --- Cloudflare ------------------------------------------------------------

// cloudflareProvider writes the records of a zone through the api of
// Cloudflare.
type cloudflareProvider struct {
	token  string
	zone   string
	client *http.Client
}

func (p *cloudflareProvider) apiURL(path string) string {
	return "https://api.cloudflare.com/client/v4" + path
}

func (p *cloudflareProvider) zoneID(ctx context.Context) (string, error) {
	zone := p.zone
	if zone == "" {
		return "", fmt.Errorf("the zone of the DNS is not known")
	}
	body, err := p.do(ctx, "GET", p.apiURL("/zones?name="+url.QueryEscape(zone)), nil)
	if err != nil {
		return "", err
	}
	var answer struct {
		Success bool `json:"success"`
		Result  []struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return "", fmt.Errorf("the answer of the api of the DNS is malformed: %w", err)
	}
	if !answer.Success || len(answer.Result) == 0 {
		return "", fmt.Errorf("the zone %s was not found", zone)
	}
	return answer.Result[0].ID, nil
}

func (p *cloudflareProvider) do(ctx context.Context, method, address string, payload []byte) ([]byte, error) {
	var reader *bytes.Reader
	if payload != nil {
		reader = bytes.NewReader(payload)
	} else {
		reader = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, address, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the api of the DNS did not answer: %w", err)
	}
	defer resp.Body.Close()

	body := new(bytes.Buffer)
	if _, err := body.ReadFrom(resp.Body); err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := body.String()
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, fmt.Errorf("the api of the DNS answered %d: %s", resp.StatusCode, msg)
	}
	return body.Bytes(), nil
}

func (p *cloudflareProvider) SetTXT(ctx context.Context, name, value string) error {
	zoneID, err := p.zoneID(ctx)
	if err != nil {
		return err
	}
	payload := map[string]any{
		"type":     "TXT",
		"name":     name,
		"content":  value,
		"ttl":      60,
		"priority": 10,
	}
	body, err := p.do(ctx, "POST", p.apiURL("/zones/"+zoneID+"/dns_records"), mustJSON(payload))
	if err != nil {
		return err
	}
	var answer struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(body, &answer); err == nil && !answer.Success {
		return fmt.Errorf("the api of the DNS refused the record")
	}
	return nil
}

func (p *cloudflareProvider) RemoveTXT(ctx context.Context, name, value string) error {
	zoneID, err := p.zoneID(ctx)
	if err != nil {
		return err
	}
	body, err := p.do(ctx, "GET", p.apiURL("/zones/"+zoneID+"/dns_records?type=TXT&name="+url.QueryEscape(name)), nil)
	if err != nil {
		return err
	}
	var answer struct {
		Result []struct {
			ID      string `json:"id"`
			Content string `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return fmt.Errorf("the answer of the api of the DNS is malformed: %w", err)
	}
	for _, record := range answer.Result {
		if record.Content == value {
			if _, err := p.do(ctx, "DELETE", p.apiURL("/zones/"+zoneID+"/dns_records/"+record.ID), nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// --- DigitalOcean ---------------------------------------------------------

// digitalOceanProvider writes the records of a zone through the api of
// DigitalOcean.
type digitalOceanProvider struct {
	token  string
	zone   string
	client *http.Client
}

func (p *digitalOceanProvider) do(ctx context.Context, method, address string, payload []byte) ([]byte, error) {
	var reader *bytes.Reader
	if payload != nil {
		reader = bytes.NewReader(payload)
	} else {
		reader = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, address, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the api of the DNS did not answer: %w", err)
	}
	defer resp.Body.Close()

	body := new(bytes.Buffer)
	if _, err := body.ReadFrom(resp.Body); err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := body.String()
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, fmt.Errorf("the api of the DNS answered %d: %s", resp.StatusCode, msg)
	}
	return body.Bytes(), nil
}

func (p *digitalOceanProvider) domains(ctx context.Context) ([]struct {
	Name string `json:"name"`
}, error) {
	var out []struct {
		Name string `json:"name"`
	}
	body, err := p.do(ctx, "GET", "https://api.digitalocean.com/v2/domains", nil)
	if err != nil {
		return nil, err
	}
	var answer struct {
		Domains []struct {
			Name string `json:"name"`
		} `json:"domains"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return nil, fmt.Errorf("the answer of the api of the DNS is malformed: %w", err)
	}
	out = append(out, answer.Domains...)
	return out, nil
}

func (p *digitalOceanProvider) SetTXT(ctx context.Context, name, value string) error {
	zone := p.zone
	if zone == "" {
		return fmt.Errorf("the zone of the DNS is not known")
	}
	payload := map[string]any{
		"type":     "TXT",
		"name":     name,
		"data":     value,
		"ttl":      60,
		"priority": 10,
	}
	_, err := p.do(ctx, "POST",
		"https://api.digitalocean.com/v2/domains/"+url.PathEscape(zone)+"/records", mustJSON(payload))
	return err
}

func (p *digitalOceanProvider) RemoveTXT(ctx context.Context, name, value string) error {
	zone := p.zone
	if zone == "" {
		return fmt.Errorf("the zone of the DNS is not known")
	}
	body, err := p.do(ctx, "GET",
		"https://api.digitalocean.com/v2/domains/"+url.PathEscape(zone)+"/records?type=TXT&name="+url.QueryEscape(name), nil)
	if err != nil {
		return err
	}
	var answer struct {
		Records []struct {
			ID   int    `json:"id"`
			Data string `json:"data"`
		} `json:"domain_records"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return fmt.Errorf("the answer of the api of the DNS is malformed: %w", err)
	}
	for _, record := range answer.Records {
		if record.Data == value {
			_, err := p.do(ctx, "DELETE",
				fmt.Sprintf("https://api.digitalocean.com/v2/domains/%s/records/%d",
					url.PathEscape(zone), record.ID), nil)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// mustJSON builds the body of a request.
func mustJSON(value any) []byte {
	body, err := json.Marshal(value)
	if err != nil {
		return []byte("{}")
	}
	return body
}
