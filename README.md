# Certwatch

![Go](https://img.shields.io/badge/Go-1.27.5%2B-555555) ![CLI](https://img.shields.io/badge/Type-CLI-555555) ![Version](https://img.shields.io/badge/Version-2.0.0-555555)

A dependency-free Go toolkit for inspecting TLS certificates and performing authorized defensive checks. Developed by [wqzx0](https://github.com/wqzx0).

## Features

- TLS certificate validity, expiry countdown, trust verification, SANs, fingerprints, and presented chain
- TLS version and cipher suite, configurable port and timeout
- Expiration alerts and sequential checks for explicitly listed hosts (maximum 50)
- Offline PEM certificate inspection (validity only, not trust)
- DNS lookups, HTTP security headers, SHA-256/SHA-512 file hashes, and system information
- Text and JSON reports with meaningful exit codes

## Quick start

Requires Go 1.27.5 or newer.

```bash
git clone https://github.com/wqzx0/certwatch.git
cd certwatch
go run . -mode cert -host example.com
```

## Usage

```bash
go run . -mode cert -host example.com -port 443 -warn-days 30
go run . -mode cert -host example.com,example.org -format json
go run . -mode pem -file certificate.pem
go run . -mode dns -host example.com
go run . -mode headers -url https://example.com
go run . -mode file -file ./main.go
go run . -mode system
go run . -version
go run . -help
```

Network checks use a configurable per-endpoint timeout (default 6s, maximum 60s). JSON output is an array of reports. Exit codes: **0** for completed checks without alerts, **1** for errors or certificate alerts, **2** for invalid arguments. PEM mode does not establish trust. Missing HTTP headers are informational.

## Verification and scope

TLS inspection retrieves the presented certificates without sending application data, then verifies the leaf against the system trust store, hostname, current time, and presented intermediates. Invalid or untrusted certificates are clearly flagged; expired certificates can still be inspected when the handshake succeeds. Revocation is not checked. HTTP checks use standard HTTPS validation and do not follow redirects.

Use only on authorized endpoints and local files. This is an educational utility, not a comprehensive security audit.

## Development

```bash
go test ./...
go vet ./...
go build ./...
```

Tests use local fixtures and loopback servers rather than live websites.

[MIT License](LICENSE)
