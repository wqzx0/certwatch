package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"time"
)

type certificateDetails struct {
	Subject string `json:"subject"`
	Issuer string `json:"issuer"`
	Serial string `json:"serial"`
	NotBefore time.Time `json:"not_before"`
	NotAfter time.Time `json:"not_after"`
	DaysRemaining int `json:"days_remaining"`
	Status string `json:"status"`
	DNSNames []string `json:"dns_names,omitempty"`
	IPAddresses []string `json:"ip_addresses,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm"`
	PublicKeyAlgorithm string `json:"public_key_algorithm"`
	SHA256 string `json:"sha256_fingerprint"`
}

type certificatesReport struct {
	Status string `json:"status"`
	Endpoint string `json:"endpoint,omitempty"`
	TLSVersion string `json:"tls_version,omitempty"`
	CipherSuite string `json:"cipher_suite,omitempty"`
	Verification string `json:"verification"`
	VerificationError string `json:"verification_error,omitempty"`
	Certificates []certificateDetails `json:"certificates"`
}

func inspectCertificate(cert *x509.Certificate, now time.Time, warnDays int) certificateDetails {
	remaining := cert.NotAfter.Sub(now)
	status := "ok"
	if now.Before(cert.NotBefore) { status = "not_yet_valid" } else if !now.Before(cert.NotAfter) { status = "expired" } else if remaining <= time.Duration(warnDays)*24*time.Hour { status = "expiring" }
	fingerprint := sha256.Sum256(cert.Raw)
	result := certificateDetails{Subject: cert.Subject.String(), Issuer: cert.Issuer.String(),
		Serial: cert.SerialNumber.String(), NotBefore: cert.NotBefore.UTC(), NotAfter: cert.NotAfter.UTC(),
		DaysRemaining: int(math.Floor(remaining.Hours()/24)), Status: status,
		DNSNames: cert.DNSNames, SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: cert.PublicKeyAlgorithm.String(), SHA256: hex.EncodeToString(fingerprint[:])}
	for _, ip := range cert.IPAddresses { result.IPAddresses = append(result.IPAddresses, ip.String()) }
	return result
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS12: return "TLS 1.2"
	case tls.VersionTLS13: return "TLS 1.3"
	default: return fmt.Sprintf("0x%04x", v)
	}
}

// A certificate-only inspection needs to collect even expired or untrusted
// certificates. No application data is exchanged. Verify the leaf against
// the system trust store, hostname, presented intermediates and current time
// explicitly; an unsuccessful verification is never reported as trusted.
func certReport(ctx context.Context, host string, port, warnDays int) (certificatesReport, error) {
	endpoint := net.JoinHostPort(host, strconv.Itoa(port))
	result := certificatesReport{Endpoint: endpoint, Verification: "failed"}
	dialer := tls.Dialer{Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}}
	conn, err := dialer.DialContext(ctx, "tcp", endpoint)
	if err != nil { return result, err }
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	if len(state.PeerCertificates) == 0 { return result, errors.New("no peer certificate") }
	now := time.Now()
	result.TLSVersion = tlsVersionName(state.Version)
	result.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	for _, cert := range state.PeerCertificates {
		result.Certificates = append(result.Certificates, inspectCertificate(cert, now, warnDays))
	}
	leaf := state.PeerCertificates[0]
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] { intermediates.AddCert(cert) }
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: intermediates, CurrentTime: now})
	result.Status = result.Certificates[0].Status
	if err != nil {
		result.VerificationError = err.Error()
		if result.Status == "ok" || result.Status == "expiring" { result.Status = "invalid" }
	} else { result.Verification = "verified" }
	return result, nil
}

func pemReport(path string, warnDays int) (certificatesReport, error) {
	result := certificatesReport{Verification: "not_verified", Status: "not_verified"}
	info, err := os.Stat(path)
	if err != nil { return result, err }
	if !info.Mode().IsRegular() { return result, errors.New("expected a regular PEM file") }
	f, err := os.Open(path)
	if err != nil { return result, err }
	defer f.Close()
	const maxPEM = 4 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxPEM+1))
	if err != nil { return result, err }
	if len(data) > maxPEM { return result, errors.New("PEM file exceeds 4 MiB") }
	now := time.Now()
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil { break }
		data = rest
		if block.Type != "CERTIFICATE" { continue }
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil { return result, err }
		details := inspectCertificate(cert, now, warnDays)
		result.Certificates = append(result.Certificates, details)
		switch details.Status {
		case "expired", "not_yet_valid":
			result.Status = details.Status
		case "expiring":
			if result.Status == "not_verified" { result.Status = "expiring" }
		}
	}
	if len(result.Certificates) == 0 { return result, errors.New("no PEM certificates found") }
	return result, nil
}
