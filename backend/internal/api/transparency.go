package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hormoz-ssl/backend/internal/store"
)

// The transparency log of the authority.
//
// A public authority writes every certificate into a log that anybody can
// read, so the certificates of the authority are visible to the world and
// a certificate that was issued by mistake cannot be hidden.
//
// The authority of the platform is private, so its log is not public. The
// log is still useful: it gives the operator and the customer a record
// that no certificate was issued outside of the platform, and a proof that
// a certificate is in the log, which a relying party can check.
//
// The log is a hash chain. Every entry holds the hash of the entry before
// it, so a certificate that was taken out of the log changes every hash
// after it, and the chain does not verify any more.

// handleTransparencyLog serves the entries of the log.
//
// The whole log goes out as one object, with the entries in the order they
// were written, and the hash of the last entry, so a client can check
// the chain in one pass.
func (s *Server) handleTransparencyLog(w http.ResponseWriter, r *http.Request) {
	entries, err := s.store.ListTransparencyEntries(r.Context(), 1000)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not read the log")
		return
	}

	head := ""
	if len(entries) > 0 {
		head = entries[len(entries)-1].EntryHash
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries":      entries,
		"size":         len(entries),
		"head":         head,
		"algorithm":    "sha256",
		"chain":        "hash chain, every entry holds the hash of the one before it",
		"generated_at": time.Now().UTC(),
	})
}

// handleTransparencyProof serves the proof that a certificate is in the
// log.
//
// The proof carries the entry of the certificate and the entries that
// follow it, up to the head of the log, so a client can check the chain
// from the certificate to the head without reading the whole log.
func (s *Server) handleTransparencyProof(w http.ResponseWriter, r *http.Request) {
	serial := r.URL.Query().Get("serial")
	if serial == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "the serial is required")
		return
	}
	serial = normalizeSerial(serial)

	entry, err := s.store.GetTransparencyEntry(r.Context(), serial)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "the certificate is not in the log")
		return
	}

	entries, err := s.store.ListTransparencyEntries(r.Context(), 1000)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not read the log")
		return
	}

	// The entries that follow the certificate, up to the head.
	after := []store.TransparencyEntry{}
	found := false
	for _, e := range entries {
		if found {
			after = append(after, e)
		}
		if e.Serial == serial {
			found = true
		}
	}

	head := ""
	if len(entries) > 0 {
		head = entries[len(entries)-1].EntryHash
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"entry":      entry,
		"after":      after,
		"head":       head,
		"algorithm":  "sha256",
		"verified":   verifyChain(entries),
		"issued_at":  entry.Timestamp,
	})
}

// normalizeSerial brings a serial into the form that the database holds.
//
// The client sends the serial in the full width, and the database holds it
// without the leading zero, so the two have to be brought together before
// they are compared.
func normalizeSerial(serial string) string {
	return strings.TrimLeft(strings.ToLower(strings.TrimPrefix(serial, "0x")), "0")
}

// appendTransparency writes a certificate into the log.
//
// The entry holds the hash of the entry before it, so the log is a chain
// that a removal would break.
func (s *Server) appendTransparency(ctx context.Context, serial, subject, issuer string,
	notBefore, notAfter time.Time, leafDER []byte) error {
	entries, err := s.store.ListTransparencyEntries(ctx, 1000)
	if err != nil {
		return err
	}

	previous := ""
	if len(entries) > 0 {
		previous = entries[len(entries)-1].EntryHash
	}

	leafHash := sha256.Sum256(leafDER)
	entry := store.TransparencyEntry{
		Serial:       serial,
		Subject:      subject,
		Issuer:       issuer,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		LeafHash:     base64.RawURLEncoding.EncodeToString(leafHash[:]),
		PreviousHash: previous,
		Timestamp:    time.Now().UTC().Truncate(time.Microsecond),
	}

	// The hash of the entry covers everything in it, so a change of any
	// field changes the hash.
	canonical := canonicalTransparency(entry)
	entryHash := sha256.Sum256([]byte(canonical))
	entry.EntryHash = base64.RawURLEncoding.EncodeToString(entryHash[:])

	return s.store.AppendTransparencyEntry(ctx, &entry)
}

// canonicalTransparency builds the text that the hash of an entry covers.
//
// The text is built from a fixed list of fields, and the dates go in as
// the text of the standard. The driver of the database gives the dates
// back in its own shape, and a hash that depends on that shape would not
// survive a read of the entry.
func canonicalTransparency(e store.TransparencyEntry) string {
	return strings.Join([]string{
		e.Serial,
		e.Subject,
		e.Issuer,
		e.NotBefore.UTC().Format(time.RFC3339Nano),
		e.NotAfter.UTC().Format(time.RFC3339Nano),
		e.LeafHash,
		e.PreviousHash,
		e.Timestamp.UTC().Format(time.RFC3339Nano),
	}, "\n")
}

// verifyChain checks the chain of the log.
//
// Every entry has to hold the hash of the entry before it, and the hash of
// every entry has to match its content.
func verifyChain(entries []store.TransparencyEntry) bool {
	previous := ""
	for _, e := range entries {
		if e.PreviousHash != previous {
			return false
		}
		hash := sha256.Sum256([]byte(canonicalTransparency(e)))
		if base64.RawURLEncoding.EncodeToString(hash[:]) != e.EntryHash {
			return false
		}
		previous = e.EntryHash
	}
	return true
}

// handleTransparencyVerify serves the check of a proof that a client
// sends.
func (s *Server) handleTransparencyVerify(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Serial string `json:"serial"`
		Hash   string `json:"entry_hash"`
	}
	if err := decodeJSON(r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}
	if request.Serial == "" || request.Hash == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "the serial and the hash are required")
		return
	}

	entry, err := s.store.GetTransparencyEntry(r.Context(), normalizeSerial(request.Serial))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "the certificate is not in the log")
		return
	}
	if entry.EntryHash != request.Hash {
		writeError(w, http.StatusBadRequest, "invalid_proof", "the hash does not match the entry")
		return
	}

	entries, err := s.store.ListTransparencyEntries(r.Context(), 1000)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "could not read the log")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"serial":    entry.Serial,
		"in_log":    true,
		"chain_ok":  verifyChain(entries),
		"timestamp": entry.Timestamp,
	})
}

// the number of the entries of the log, for the metrics.
func (s *Server) transparencySize(ctx context.Context) int {
	entries, err := s.store.ListTransparencyEntries(ctx, 1000)
	if err != nil {
		return 0
	}
	return len(entries)
}

var _ = strconv.Itoa
var _ = fmt.Sprintf
var _ = store.Certificate{}
