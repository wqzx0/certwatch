package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestHostList(t *testing.T) {
	hosts, err := hostList("example.com, 127.0.0.1, ::1, EXAMPLE.COM")
	if err != nil || len(hosts) != 3 { t.Fatalf("hosts = %v, err = %v", hosts, err) }
	for _, input := range []string{"", "https://example.com", "example.com:443", "10.0.0.0/24", "hello world", ".invalid", "a..b"} {
		if _, err := hostList(input); err == nil { t.Errorf("accepted %q", input) }
	}
}

func TestCertificateStatus(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		before, after time.Time
		want string
	}{
		{"valid", now.Add(-time.Hour), now.Add(90*24*time.Hour), "ok"},
		{"expiring", now.Add(-time.Hour), now.Add(5*24*time.Hour), "expiring"},
		{"expired", now.Add(-48*time.Hour), now.Add(-time.Hour), "expired"},
		{"not_yet_valid", now.Add(time.Hour), now.Add(90*24*time.Hour), "not_yet_valid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
				NotBefore: tc.before, NotAfter: tc.after, Raw: []byte("synthetic")}
			got := inspectCertificate(cert, now, 30)
			if got.Status != tc.want || len(got.SHA256) != 64 { t.Fatalf("details = %+v", got) }
		})
	}
}

func TestLocalTLSAndPEM(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("TLS inspection must not send HTTP requests")
	}))
	defer server.Close()
	host, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil { t.Fatal(err) }
	port, err := strconv.Atoi(portText)
	if err != nil { t.Fatal(err) }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	report, err := certReport(ctx, host, port, 30)
	if err != nil { t.Fatal(err) }
	if report.Verification != "failed" || report.Status == "ok" || len(report.Certificates) == 0 {
		t.Fatalf("self-signed certificate must not be trusted: %+v", report)
	}
	p := filepath.Join(t.TempDir(), "certificate.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(p, data, 0600); err != nil { t.Fatal(err) }
	local, err := pemReport(p, 30)
	if err != nil || local.Verification != "not_verified" || len(local.Certificates) != 1 {
		t.Fatalf("local = %+v, err = %v", local, err)
	}
}

func TestFileAndCLI(t *testing.T) {
	p := filepath.Join(t.TempDir(), "test.txt")
	if err := os.WriteFile(p, []byte("abc"), 0600); err != nil { t.Fatal(err) }
	file, err := fileReport(p)
	if err != nil || file.Size != 3 || file.SHA256 != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" || len(file.SHA512) != 128 { t.Fatalf("%+v %v", file, err) }
	var out, stderr bytes.Buffer
	if code := run([]string{"-mode", "file", "-file", p, "-format", "json"}, &out, &stderr); code != 0 { t.Fatalf("exit %d: %s", code, stderr.String()) }
	var reports []checkReport
	if err := json.Unmarshal(out.Bytes(), &reports); err != nil || len(reports) != 1 || reports[0].Status != "ok" { t.Fatalf("%s %v", out.String(), err) }
	if code := run([]string{"-port", "0"}, &out, &stderr); code != 2 { t.Fatalf("invalid port: %d", code) }
}

func TestHeadersNoRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" { t.Error("redirect followed unexpectedly") }
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	report, err := headerReport(ctx, server.URL)
	if err != nil || report.StatusCode != 302 || report.Headers["X-Content-Type-Options"] != "nosniff" || len(report.Missing) != 4 { t.Fatalf("%+v %v", report, err) }
}
