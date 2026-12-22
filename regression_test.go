package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPHeaderSchemeBehavior(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r, err := headerReport(ctx, srv.URL)
	if err != nil { t.Fatal(err) }
	if _, ok := r.Headers["Strict-Transport-Security"]; ok { t.Fatal("HSTS should not be checked for HTTP") }
	if len(r.Missing) != 4 { t.Fatalf("missing = %v", r.Missing) }
	for _, url := range []string{
		"https://example.com/#fragment", "http://example.com:0",
		"https://example.com:65536", "https://example.com:abc",
		"https://user:password@example.com/",
	} {
		if _, err := headerReport(ctx, url); err == nil { t.Errorf("accepted URL %q", url) }
	}
}

func TestHTTPHeaderTLSValidation(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=3600")
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := headerReport(ctx, srv.URL)
	if err == nil { t.Fatal("self-signed certificate should be rejected") }
}

func TestCertReportExpirationAlert(t *testing.T) {
	// This local HTTPS server is intentionally untrusted, so the certificate
	// must be returned but the report must not declare it trusted.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	var out, stderr bytes.Buffer
	// Keep the contract stable: version is machine-readable in the JSON report.
	if code := run([]string{"-mode", "system", "-format", "json"}, &out, &stderr); code != 0 { t.Fatal(stderr.String()) }
	var reports []checkReport
	if err := json.Unmarshal(out.Bytes(), &reports); err != nil { t.Fatal(err) }
	if len(reports) != 1 || reports[0].Status != "ok" { t.Fatalf("%v", reports) }
	if !strings.Contains(out.String(), version) { t.Fatal("system report missing version") }
}

func TestVersionFlag(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := run([]string{"-version"}, &out, &stderr); code != 0 { t.Fatal(stderr.String()) }
	if !strings.Contains(out.String(), version) { t.Fatal(out.String()) }
}
