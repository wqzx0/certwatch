package main

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"
)

const version = "2.1.0"

type checkReport struct {
	Mode string `json:"mode"`
	Target string `json:"target,omitempty"`
	Status string `json:"status"`
	Details any `json:"details,omitempty"`
	Error string `json:"error,omitempty"`
}

type fileDetails struct {
	Size int64 `json:"bytes"`
	SHA256 string `json:"sha256"`
	SHA512 string `json:"sha512"`
}

type headerDetails struct {
	StatusCode int `json:"status_code"`
	Headers map[string]string `json:"headers"`
	Missing []string `json:"missing"`
}

// These headers apply only to HTTPS responses; HSTS is not meaningful on HTTP.
var securityHeaders = []string{
	"Content-Security-Policy",
	"Strict-Transport-Security",
	"X-Frame-Options",
	"X-Content-Type-Options",
	"Referrer-Policy",
	"Permissions-Policy",
}

func fileReport(path string) (fileDetails, error) {
	var result fileDetails
	info, err := os.Stat(path)
	if err != nil { return result, err }
	if !info.Mode().IsRegular() { return result, errors.New("expected a regular file") }
	file, err := os.Open(path)
	if err != nil { return result, err }
	defer file.Close()
	info, err = file.Stat()
	if err != nil { return result, err }
	if !info.Mode().IsRegular() { return result, errors.New("expected a regular file") }
	a, b := sha256.New(), sha512.New()
	result.Size, err = io.Copy(io.MultiWriter(a, b), file)
	if err != nil { return result, err }
	result.SHA256 = hex.EncodeToString(a.Sum(nil))
	result.SHA512 = hex.EncodeToString(b.Sum(nil))
	return result, nil
}

func dnsReport(ctx context.Context, host string) ([]string, error) {
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil { return nil, err }
	result := make([]string, 0, len(ips))
	for _, ip := range ips { result = append(result, ip.IP.String()) }
	return result, nil
}

func headerReport(ctx context.Context, target string) (headerDetails, error) {
	result := headerDetails{Headers: map[string]string{}, Missing: []string{}}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || u.User != nil ||
		(u.Scheme != "https" && u.Scheme != "http") || u.Fragment != "" {
		return result, errors.New("expected an HTTP(S) URL without credentials or fragment")
	}
	if u.Port() != "" {
		port := u.Port()
		if len(port) > 5 || port[0] == '0' && len(port) > 1 {
			return result, errors.New("invalid URL port")
		}
		for _, c := range port { if c < '0' || c > '9' { return result, errors.New("invalid URL port") } }
		n := 0
		for _, c := range port { n = n*10 + int(c-'0') }
		if n < 1 || n > 65535 { return result, errors.New("invalid URL port") }
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil { return result, err }
	// Never follow a redirect to another endpoint. Don't consume the body.
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil { return result, err }
	defer response.Body.Close()
	result.StatusCode = response.StatusCode
	for _, key := range securityHeaders {
		if u.Scheme == "http" && key == "Strict-Transport-Security" { continue }
		value := response.Header.Get(key)
		if value == "" { result.Missing = append(result.Missing, key) }
		result.Headers[key] = value
	}
	return result, nil
}

func systemReport() map[string]any {
	return map[string]any{"project": "Certwatch", "version": version, "os": runtime.GOOS,
		"arch": runtime.GOARCH, "cpus": runtime.NumCPU(), "go": runtime.Version()}
}

func validHost(host string) bool {
	if host == "" || len(host) > 253 { return false }
	if net.ParseIP(host) != nil { return true }
	host = strings.TrimSuffix(host, ".")
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' { return false }
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') { return false }
		}
	}
	return true
}

func hostList(input string) ([]string, error) {
	parts := strings.Split(input, ",")
	if len(parts) > 50 { return nil, errors.New("maximum 50 explicitly listed hosts") }
	seen := map[string]bool{}
	result := []string{}
	for _, part := range parts {
		host := strings.TrimSpace(part)
		if !validHost(host) { return nil, fmt.Errorf("invalid hostname or IP address: %q", host) }
		key := strings.ToLower(host)
		if !seen[key] { result = append(result, host); seen[key] = true }
	}
	return result, nil
}

// Marshal strings before rendering to prevent control characters in remote content
// from being interpreted as terminal commands.
func printReports(w io.Writer, reports []checkReport, format string) error {
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(reports)
	}
	for i, r := range reports {
		if i > 0 { fmt.Fprintln(w) }
		fmt.Fprintf(w, "%s  [%s]  %q\n", strings.ToUpper(r.Mode), strings.ToUpper(r.Status), r.Target)
		if r.Error != "" { fmt.Fprintf(w, "  Error: %q\n", r.Error) }
		switch d := r.Details.(type) {
		case certificatesReport:
			if d.Endpoint != "" {
				fmt.Fprintf(w, "  Endpoint: %q | %s | %s\n", d.Endpoint, d.TLSVersion, d.CipherSuite)
			}
			fmt.Fprintf(w, "  Verification: %s\n", d.Verification)
			if d.VerificationError != "" { fmt.Fprintf(w, "  Verification error: %q\n", d.VerificationError) }
			for n, c := range d.Certificates {
				fmt.Fprintf(w, "  Certificate %d [%s]\n", n+1, strings.ToUpper(c.Status))
				fmt.Fprintf(w, "    Subject: %q\n    Issuer: %q\n    Serial: %s\n", c.Subject, c.Issuer, c.Serial)
				fmt.Fprintf(w, "    Valid from: %s\n    Valid until: %s\n    Days remaining: %d\n", c.NotBefore.Format(time.RFC3339), c.NotAfter.Format(time.RFC3339), c.DaysRemaining)
				fmt.Fprintf(w, "    DNS names: %q\n    IP addresses: %q\n    Signature: %s\n    Public key: %s\n    SHA-256: %s\n", c.DNSNames, c.IPAddresses, c.SignatureAlgorithm, c.PublicKeyAlgorithm, c.SHA256)
			}
		case fileDetails:
			if r.Error == "" { fmt.Fprintf(w, "  Size: %d bytes\n  SHA-256: %s\n  SHA-512: %s\n", d.Size, d.SHA256, d.SHA512) }
		case []string:
			for _, ip := range d { fmt.Fprintf(w, "  %q\n", ip) }
		case headerDetails:
			if r.Error == "" {
				fmt.Fprintf(w, "  HTTP status: %d\n", d.StatusCode)
				for _, key := range securityHeaders {
					value, checked := d.Headers[key]
					if !checked { continue }
					if value == "" { fmt.Fprintf(w, "  %s: missing\n", key) } else { fmt.Fprintf(w, "  %s: %q\n", key, value) }
				}
			}
		default:
			if r.Details != nil {
				data, err := json.MarshalIndent(r.Details, "  ", "  ")
				if err != nil { return err }
				fmt.Fprintf(w, "  %s\n", data)
			}
		}
	}
	return nil
}

func run(args []string, out, errOut io.Writer) int {
	flags := flag.NewFlagSet("certwatch", flag.ContinueOnError)
	flags.SetOutput(errOut)
	mode := flags.String("mode", "system", "system, file, dns, cert, headers, pem")
	path := flags.String("file", "", "local file path")
	host := flags.String("host", "example.com", "hostname or IP (cert: comma-separated, max 50)")
	target := flags.String("url", "https://example.com", "HTTP(S) URL")
	port := flags.Int("port", 443, "TLS endpoint port")
	timeout := flags.Duration("timeout", 6*time.Second, "network timeout per endpoint")
	warnDays := flags.Int("warn-days", 30, "expiration warning threshold in days")
	format := flags.String("format", "text", "text or json")
	showVersion := flags.Bool("version", false, "show version")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) { return 0 }
		return 2
	}
	if *showVersion { fmt.Fprintln(out, "Certwatch", version); return 0 }
	if flags.NArg() != 0 || *port < 1 || *port > 65535 || *timeout <= 0 || *timeout > time.Minute || *warnDays < 0 || *warnDays > 3650 || (*format != "text" && *format != "json") {
		fmt.Fprintln(errOut, "Invalid options; use -help for usage.")
		return 2
	}
	reports := []checkReport{}
	add := func(mode, target, status string, details any, err error) {
		r := checkReport{Mode: mode, Target: target, Status: status, Details: details}
		if err != nil { r.Status = "error"; r.Error = err.Error() }
		reports = append(reports, r)
	}
	switch *mode {
	case "cert":
		hosts, err := hostList(*host)
		if err != nil { fmt.Fprintln(errOut, err); return 2 }
		for _, h := range hosts {
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			result, err := certReport(ctx, h, *port, *warnDays)
			cancel()
			if err != nil { add(*mode, h, "error", nil, err) } else { add(*mode, h, result.Status, result, nil) }
		}
	case "pem":
		if *path == "" { fmt.Fprintln(errOut, "-file is required"); return 2 }
		result, err := pemReport(*path, *warnDays)
		if err != nil { add(*mode, *path, "error", nil, err) } else { add(*mode, *path, result.Status, result, nil) }
	case "file":
		if *path == "" { fmt.Fprintln(errOut, "-file is required"); return 2 }
		result, err := fileReport(*path)
		add(*mode, *path, "ok", result, err)
	case "dns":
		if !validHost(*host) { fmt.Fprintln(errOut, "Invalid hostname or IP address"); return 2 }
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		result, err := dnsReport(ctx, *host)
		cancel()
		add(*mode, *host, "ok", result, err)
	case "headers":
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		result, err := headerReport(ctx, *target)
		cancel()
		add(*mode, *target, "ok", result, err)
	case "system":
		add(*mode, "", "ok", systemReport(), nil)
	default:
		fmt.Fprintln(errOut, "Unknown mode; use -help")
		return 2
	}
	if err := printReports(out, reports, *format); err != nil { fmt.Fprintln(errOut, err); return 1 }
	for _, r := range reports {
		if r.Status != "ok" && r.Status != "not_verified" { return 1 }
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
