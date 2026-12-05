package api

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/hormoz-ssl/backend/internal/config"
)

// The dashboard is served from the files that the binary embeds. The paths
// of the requests must match the names of the files, and a path of the
// router of the dashboard must answer with the page of the entry.
func TestTheEmbeddedDashboardIsServed(t *testing.T) {
	files := fstest.MapFS{
		"index.html":        {Data: []byte("<!doctype html><title>hormoz</title>")},
		"assets/app-123.js": {Data: []byte("console.log(1)")},
		"favicon.svg":       {Data: []byte("<svg></svg>")},
	}
	s := &Server{
		cfg:        &config.Config{},
		limiter:    newRateLimiter(1000, 10000),
		frontendFS: files,
	}

	for _, tc := range []struct {
		path string
		want string
	}{
		{path: "/", want: "<!doctype html>"},
		{path: "/index.html", want: "<!doctype html>"},
		{path: "/assets/app-123.js", want: "console.log(1)"},
		{path: "/certificates/42", want: "<!doctype html>"},
		{path: "/favicon.svg", want: "<svg>"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status %d, want 200", tc.path, rec.Code)
			continue
		}
		if got := rec.Body.String(); !strings.Contains(got, tc.want) {
			t.Errorf("%s: the answer is %q, want it to hold %q", tc.path, got, tc.want)
		}
	}
}

// The type of the files of the dashboard must be an ordinary file system,
// so the directory of the embed can be rooted at its own files.
func TestTheDashboardIsRootedAtItsFiles(t *testing.T) {
	// The pattern of the embed keeps the name of the directory, so the
	// caller roots the files at it. A file system that is rooted wrongly
	// answers every page with a 404.
	files := fstest.MapFS{
		"dist/index.html": {Data: []byte("<!doctype html>")},
	}
	rooted, err := fs.Sub(files, "dist")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rooted.Open("index.html"); err != nil {
		t.Fatalf("the dashboard cannot be read from the root: %v", err)
	}
}

// A binary that was built without the dashboard still serves the API, but
// the pages of the dashboard must say plainly that the dashboard is
// missing, instead of answering with a confusing 404.
func TestTheDashboardWithoutFilesAnswersClearly(t *testing.T) {
	s := &Server{
		cfg:        &config.Config{},
		limiter:    newRateLimiter(1000, 10000),
		frontendFS: fstest.MapFS{},
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "not embedded") {
		t.Errorf("the answer is %q, want it to say that the dashboard is not embedded", rec.Body.String())
	}
}
