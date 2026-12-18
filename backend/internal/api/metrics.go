package api

import (
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// handleMetrics exposes Prometheus metrics for the platform.
//
// The exposition is deliberately dependency-free: the counters are read from
// PostgreSQL at scrape time. That keeps the API image small and avoids a
// second, diverging source of truth.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	// Prometheus scrapes the API over the internal network. The public
	// proxy never forwards /metrics, and a configured token adds a second
	// gate for deployments that expose the API beyond that network.
	if !s.metricsAllowed(r) {
		http.Error(w, "metrics access denied", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

	ctx := r.Context()
	stats, err := s.store.Stats(ctx, 30)
	if err != nil {
		http.Error(w, "metrics unavailable", http.StatusServiceUnavailable)
		return
	}

	up := 1
	if dir, err := s.ca.Health(ctx); err != nil {
		up = 0
	} else if healthy, ok := dir["healthy"].(bool); !ok || !healthy {
		up = 0
	}

	fmt.Fprintf(w, "# HELP hormoz_certificates_total Certificates known to the platform, by status.\n")
	fmt.Fprintf(w, "# TYPE hormoz_certificates_total gauge\n")
	fmt.Fprintf(w, "hormoz_certificates_total{status=\"active\"} %d\n", stats.ActiveCertificates)
	fmt.Fprintf(w, "hormoz_certificates_total{status=\"expired\"} %d\n", stats.ExpiredCertificates)
	fmt.Fprintf(w, "hormoz_certificates_total{status=\"revoked\"} %d\n", stats.RevokedCertificates)
	fmt.Fprintf(w, "hormoz_certificates_total{status=\"total\"} %d\n", stats.TotalCertificates)

	fmt.Fprintf(w, "# HELP hormoz_certificates_expiring_soon Certificates inside the renewal window.\n")
	fmt.Fprintf(w, "# TYPE hormoz_certificates_expiring_soon gauge\n")
	fmt.Fprintf(w, "hormoz_certificates_expiring_soon %d\n", stats.ExpiringSoon)

	fmt.Fprintf(w, "# HELP hormoz_domains_total Domains registered with the platform.\n")
	fmt.Fprintf(w, "# TYPE hormoz_domains_total gauge\n")
	fmt.Fprintf(w, "hormoz_domains_total{status=\"active\"} %d\n", stats.ActiveDomains)
	fmt.Fprintf(w, "hormoz_domains_total{status=\"total\"} %d\n", stats.TotalDomains)

	fmt.Fprintf(w, "# HELP hormoz_acme_accounts_total ACME accounts registered with the platform.\n")
	fmt.Fprintf(w, "# TYPE hormoz_acme_accounts_total gauge\n")
	fmt.Fprintf(w, "hormoz_acme_accounts_total %d\n", stats.ACMEAccounts)

	fmt.Fprintf(w, "# HELP hormoz_users_total Platform users.\n")
	fmt.Fprintf(w, "# TYPE hormoz_users_total gauge\n")
	fmt.Fprintf(w, "hormoz_users_total %d\n", stats.Users)

	fmt.Fprintf(w, "# HELP hormoz_revocations_30d Revocations in the last 30 days.\n")
	fmt.Fprintf(w, "# TYPE hormoz_revocations_30d gauge\n")
	fmt.Fprintf(w, "hormoz_revocations_30d %d\n", stats.Revocations30d)

	fmt.Fprintf(w, "# HELP hormoz_ca_up Whether the backing certificate authority is reachable.\n")
	fmt.Fprintf(w, "# TYPE hormoz_ca_up gauge\n")
	fmt.Fprintf(w, "hormoz_ca_up %d\n", up)

	fmt.Fprintf(w, "# HELP hormoz_up Whether the API is serving requests.\n")
	fmt.Fprintf(w, "# TYPE hormoz_up gauge\n")
	fmt.Fprintf(w, "hormoz_up %d\n", 1)

	fmt.Fprintf(w, "# HELP hormoz_build_info Build information.\n")
	fmt.Fprintf(w, "# TYPE hormoz_build_info gauge\n")
	fmt.Fprintf(w, "hormoz_build_info{version=%q,built=%q} 1\n", buildVersion, buildTime)
}

// metricsAllowed checks the bearer token when one is configured; otherwise
// only loopback and RFC1918/ULA peers may scrape. The check uses the direct
// peer address, not X-Forwarded-For, so a public proxy cannot be tricked
// into granting access with a spoofed header.
func (s *Server) metricsAllowed(r *http.Request) bool {
	if s.cfg.MetricsToken != "" {
		header := r.Header.Get("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			return false
		}
		presented := strings.TrimPrefix(header, "Bearer ")
		return subtle.ConstantTimeCompare([]byte(presented), []byte(s.cfg.MetricsToken)) == 1
	}
	ip := net.ParseIP(s.clientIP(r))
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate())
}

var (
	buildVersion = "dev"
	buildTime    = "unknown"
)

// SetBuildInfo records the version information exposed through /metrics.
func SetBuildInfo(version, built string) {
	if version != "" {
		buildVersion = version
	}
	if built != "" {
		buildTime = built
	}
}

// formatExpiry renders a timestamp for the alert rules.
func formatExpiry(t time.Time) string {
	return strconv.FormatInt(t.Unix(), 10)
}
