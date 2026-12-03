package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func serve(t *testing.T, relay string) (*http.ServeMux, string) {
	t.Helper()
	t.Setenv("RELAY_URL", relay)
	url, origin, err := relayFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	files, err := loadSite(url)
	if err != nil {
		t.Fatal(err)
	}
	return newMux(files, origin), origin
}

func get(mux *http.ServeMux, method, path string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestServesPageWithSecurityHeaders(t *testing.T) {
	mux, origin := serve(t, "https://relay.example.com/")
	r := get(mux, "GET", "/", nil)
	if r.Code != 200 || !strings.Contains(r.Body.String(), "<title>") {
		t.Fatalf("index: %d", r.Code)
	}
	csp := r.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "connect-src 'self' "+origin) || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP: %q", csp)
	}
	for _, h := range []string{"Strict-Transport-Security", "X-Content-Type-Options", "Referrer-Policy"} {
		if r.Header().Get(h) == "" {
			t.Errorf("missing %s", h)
		}
	}
	if !strings.HasPrefix(r.Header().Get("Content-Type"), "text/html") {
		t.Errorf("content type %q", r.Header().Get("Content-Type"))
	}
}

func TestConfigPointsAtTheRelay(t *testing.T) {
	mux, _ := serve(t, "https://relay.example.com/")
	body := get(mux, "GET", "/config.js", nil).Body.String()
	if !strings.Contains(body, `export const RELAY_URL = "https://relay.example.com";`) {
		t.Fatalf("config.js not rewritten:\n%s", body)
	}
}

func TestEveryPageAssetIsServed(t *testing.T) {
	mux, _ := serve(t, "")
	for _, p := range []string{"/styles.css", "/app.js", "/session.js", "/transport.js", "/crypto.js", "/timers.js", "/words.js"} {
		if r := get(mux, "GET", p, nil); r.Code != 200 {
			t.Errorf("%s: %d", p, r.Code)
		}
	}
}

func TestCachingAndErrors(t *testing.T) {
	mux, _ := serve(t, "")
	etag := get(mux, "GET", "/app.js", nil).Header().Get("ETag")
	if r := get(mux, "GET", "/app.js", map[string]string{"If-None-Match": etag}); r.Code != http.StatusNotModified {
		t.Errorf("revalidation: %d", r.Code)
	}
	if r := get(mux, "GET", "/missing.js", nil); r.Code != 404 {
		t.Errorf("missing file: %d", r.Code)
	}
	if r := get(mux, "POST", "/", nil); r.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", r.Code)
	}
	if r := get(mux, "GET", "/healthz", nil); r.Code != 200 {
		t.Errorf("healthz: %d", r.Code)
	}
}

func TestRejectsBadRelayURL(t *testing.T) {
	for _, bad := range []string{"ftp://x", "https://", "https://u:p@relay.example.com", "https://r.example.com/?q=1"} {
		t.Setenv("RELAY_URL", bad)
		if _, _, err := relayFromEnv(); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
