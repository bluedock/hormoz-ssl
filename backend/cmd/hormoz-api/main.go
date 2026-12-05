package main

// Hormoz SSL - A modern, secure, private Certificate Authority platform
// Copyright (C) 2024 Hormoz SSL Contributors
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

import (
	"context"
	"embed"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hormoz-ssl/backend/internal/api"
	"github.com/hormoz-ssl/backend/internal/audit"
	"github.com/hormoz-ssl/backend/internal/auth"
	"github.com/hormoz-ssl/backend/internal/ca"
	"github.com/hormoz-ssl/backend/internal/config"
	hormozcrypto "github.com/hormoz-ssl/backend/internal/crypto"
	"github.com/hormoz-ssl/backend/internal/notify"
	"github.com/hormoz-ssl/backend/internal/renewal"
	"github.com/hormoz-ssl/backend/internal/store"
)

//go:embed dist/*
var frontendFS embed.FS

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.SetPrefix("[hormoz-ssl] ")

	log.Println("starting Hormoz SSL")

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("configuration error: %v", err)
	}

	st, err := store.Open(cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("database error: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		log.Fatalf("migration error: %v", err)
	}
	log.Println("database ready")

	au := audit.New(st.DB)
	trustFiles := append([]string{cfg.StepCARootCAFile}, cfg.StepCATrustFiles...)
	caOpts := ca.Options{
		TrustFiles:  trustFiles,
		Fingerprint: cfg.StepCAFingerprint,
		ServerName:  cfg.StepCAServerName,
	}
	caClient, err := ca.New(cfg.StepCAServer, cfg.StepCAName, cfg.AdminPassword, caOpts)
	if err != nil {
		// The platform must not talk to an authority it cannot verify.
		log.Fatalf("certificate authority error: %v", err)
	}

	// Bootstrap the first administrator when configured and no users exist yet.
	if cfg.BootstrapAdminPass != "" {
		if err := bootstrapAdmin(st, cfg); err != nil {
			log.Printf("admin bootstrap failed: %v", err)
		}
	}

	// The sealing backend decides where the key material lives: either the
	// software keyring, which derives the key from the environment secret,
	// or a PKCS#11 token, which keeps the key inside the hardware.
	sealer, closer, err := hormozcrypto.NewSealer(
		hormozcrypto.BackendFromEnv(), cfg.KeyringSecret, hormozcrypto.PKCS11FromEnv())
	if err != nil {
		log.Fatalf("keyring error: %v", err)
	}
	defer func() { _ = closer() }()
	log.Printf("keyring ready: backend=%s", hormozcrypto.BackendFromEnv())

	srv := api.New(cfg, st, au, caClient, sealer, frontendFS)

	// The revocation services sign with the online Intermediate CA.
	if cfg.CRLEnabled || cfg.OCSPEnabled {
		if err := srv.LoadRevocationIssuer(); err != nil {
			log.Printf("the revocation services are disabled: %v", err)
		} else {
			log.Printf("the revocation services are enabled: crl=%v ocsp=%v", cfg.CRLEnabled, cfg.OCSPEnabled)
		}
	}

	engine := renewal.New(st, au, func(ctx context.Context, c store.Certificate, ownerID int) error {
		return srv.RenewCertificate(ctx, c, ownerID)
	}, cfg.RenewalInterval)

	// The warnings about the certificates that end soon. When the operator
	// has not configured a server of mail, the messages go to the log of
	// the service, so nothing is lost.
	mailer := notify.New(notify.Config{
		Host:     cfg.SMTPHost,
		Port:     cfg.SMTPPort,
		Username: cfg.SMTPUsername,
		Password: cfg.SMTPPassword,
		From:     cfg.SMTPFrom,
		StartTLS: cfg.SMTPStartTLS,
	})
	engine.SetNotifier(mailer, cfg.NotifyTo)
	// The API reports lockouts and denied requests through the same channel.
	srv.SetNotifier(mailer, cfg.NotifyTo)
	if cfg.SMTPHost != "" && cfg.SMTPFrom != "" {
		log.Printf("the warnings about the certificates go out by mail: server=%s", cfg.SMTPHost)
	} else {
		log.Println("no server of mail is configured, the warnings go to the log of the service")
	}
	srv.SetRenewalEngine(engine)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if cfg.RenewalEnabled {
		go engine.Start(ctx)
		log.Printf("renewal engine started: interval=%v", cfg.RenewalInterval)
	}

	httpSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	go func() {
		log.Printf("http listening: addr=%s", cfg.HTTPAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server failed: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("shutting down")
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutCancel()
	_ = httpSrv.Shutdown(shutCtx)
}

// bootstrapAdmin creates the initial administrator if the user table is empty.
func bootstrapAdmin(st *store.Store, cfg *config.Config) error {
	ctx := context.Background()
	users, err := st.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) > 0 {
		return nil
	}
	hash, err := auth.HashPasswordDefault(cfg.BootstrapAdminPass)
	if err != nil {
		return err
	}
	u, err := st.CreateUser(ctx, cfg.BootstrapAdminUser, cfg.BootstrapAdminEmail, hash, "admin")
	if err != nil {
		return err
	}
	log.Printf("bootstrap administrator created: username=%s", u.Username)
	return nil
}
