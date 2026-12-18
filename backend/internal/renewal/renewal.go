package renewal

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/hormoz-ssl/backend/internal/audit"
	"github.com/hormoz-ssl/backend/internal/notify"
	"github.com/hormoz-ssl/backend/internal/store"
)

// Result summarises one renewal run.
type Result struct {
	Checked   int       `json:"checked"`
	Renewed   int       `json:"renewed"`
	Failed    int       `json:"failed"`
	Details   []string  `json:"details"`
	StartedAt time.Time `json:"started_at"`
}

// Engine renews certificates that enter their renewal window.
type Engine struct {
	store *store.Store
	audit *audit.Recorder
	renew func(ctx context.Context, cert store.Certificate, ownerID int) error
	every time.Duration
	// perCertificate bounds the time that one certificate may take, so a
	// domain that cannot be validated does not hold up the whole run.
	perCertificate time.Duration
	// run bounds the time of the whole run.
	run time.Duration
	// notifySender sends the warning about a certificate that ends soon.
	notifySender *notify.Sender
	// notifyTo is the address that the warnings go to.
	notifyTo []string
}

// SetNotifier sets the sender of the warnings.
//
// The address of the owner of a certificate comes from the notes of the
// domain, in the form "notify=owner@example.com", so every certificate
// can have its own address.
func (e *Engine) SetNotifier(sender *notify.Sender, to []string) {
	e.notifySender = sender
	e.notifyTo = to
}

// New builds the engine.
func New(st *store.Store, au *audit.Recorder, renew func(context.Context, store.Certificate, int) error, every time.Duration) *Engine {
	return &Engine{
		store: st, audit: au, renew: renew, every: every,
		perCertificate: 90 * time.Second,
		run:            10 * time.Minute,
	}
}

// Run renews every certificate that is due.
func (e *Engine) Run(ctx context.Context, ownerID int) (*Result, error) {
	if e.run > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, e.run)
		defer cancel()
	}
	res := &Result{StartedAt: time.Now().UTC()}
	due, err := e.store.DueForRenewal(ctx)
	if err != nil {
		return nil, err
	}
	res.Checked = len(due)
	for _, c := range due {
		certCtx := ctx
		var cancelCert context.CancelFunc
		if e.perCertificate > 0 {
			certCtx, cancelCert = context.WithTimeout(ctx, e.perCertificate)
		}
		err := e.renew(certCtx, c, ownerID)
		if cancelCert != nil {
			cancelCert()
		}
		if err != nil {
			res.Failed++
			res.Details = append(res.Details, c.CommonName+": "+err.Error())
			slog.Warn("renewal failed", "certificate", c.CommonName, "error", err)
			e.warn(ctx, c, false, err)
			continue
		}
		res.Renewed++
		res.Details = append(res.Details, c.CommonName+": renewed")
		e.warn(ctx, c, true, nil)
	}
	return res, nil
}

// Start runs the engine on a ticker until ctx is cancelled.
func (e *Engine) Start(ctx context.Context) {
	t := time.NewTicker(e.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// The certificates whose validity has ended are marked first, so
			// the inventory agrees with the dates.
			if marked, err := e.store.MarkExpiredCertificates(ctx); err != nil {
				slog.Error("could not mark the expired certificates", "error", err)
			} else if marked > 0 {
				slog.Info("the expired certificates were marked", "count", marked)
			}

			res, err := e.Run(ctx, 0)
			if err != nil {
				slog.Error("renewal run failed", "error", err)
				continue
			}
			if res.Renewed > 0 || res.Failed > 0 {
				slog.Info("renewal run", "checked", res.Checked, "renewed", res.Renewed, "failed", res.Failed)
			}
		}
	}
}

// warn sends the warning about a certificate.
//
// The address of the owner comes from the notes of the domain, in the
// form "notify=owner@example.com". When the domain carries no address,
// the warning goes to the addresses that the operator configured.
func (e *Engine) warn(ctx context.Context, c store.Certificate, renewed bool, cause error) {
	if e.notifySender == nil {
		return
	}

	daysLeft := int(time.Until(c.NotAfter).Hours() / 24)
	warning := notify.ExpiryWarning{
		CommonName: c.CommonName,
		DaysLeft:   daysLeft,
		NotAfter:   c.NotAfter,
		Renewed:    renewed,
	}
	if cause != nil {
		warning.DaysLeft = daysLeft
	}

	to := e.notifyTo
	if notes := e.domainNotes(ctx, c); notes != "" {
		if address := notifyAddress(notes); address != "" {
			to = []string{address}
		}
	}
	if len(to) == 0 {
		return
	}

	msg := notify.Message{To: to, Subject: warning.Subject(), Body: warning.Body()}
	if cause != nil {
		msg.Body += "\nThe reason: " + cause.Error() + "\n"
	}
	if err := e.notifySender.Send(ctx, msg); err != nil {
		slog.Warn("could not send the warning about the certificate", "certificate", c.CommonName, "error", err)
	}
}

// domainNotes returns the notes of the domain that a certificate belongs
// to. The notes carry the address of the owner of the certificate.
func (e *Engine) domainNotes(ctx context.Context, c store.Certificate) string {
	if c.DomainID == nil {
		return ""
	}
	d, err := e.store.GetDomainByID(ctx, *c.DomainID)
	if err != nil {
		return ""
	}
	return d.Notes
}

// notifyAddress reads the address of the owner out of the notes of a
// domain.
func notifyAddress(notes string) string {
	for _, part := range strings.Split(notes, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "notify=") {
			return strings.TrimSpace(strings.TrimPrefix(part, "notify="))
		}
	}
	return ""
}
