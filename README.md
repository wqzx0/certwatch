# Certwatch

![Go](https://img.shields.io/badge/Go-1.22%2B-555555) ![CLI](https://img.shields.io/badge/Type-CLI-555555)

A lightweight Go utility for inspecting TLS certificates and performing basic defensive security checks. Built for educational use by [wqzx0](https://github.com/wqzx0).

## Features

- TLS certificate subject, issuer and expiration date
- DNS hostname resolution
- HTTP security header inspection
- SHA-256 file hashing and system information
- No third-party dependencies

## Getting started

Requires Go 1.22 or newer.

```bash
git clone https://github.com/wqzx0/certwatch.git
cd certwatch
go run . -mode cert -host example.com
```

## Usage

```bash
# DNS lookup
go run . -mode dns -host example.com

# HTTP security headers
go run . -mode headers -url https://example.com

# File hash
go run . -mode file -file ./main.go

# System info
go run . -mode system
```

Use `go run . -help` for available options.

## Disclaimer

For educational and authorized defensive use only. TLS checks connect to port 443 and report certificates that pass the standard TLS handshake; connection or validation failures are reported as errors.
