# Certwatch

![Go](https://img.shields.io/badge/Go-1.27.5%2B-555555) ![CLI](https://img.shields.io/badge/Type-CLI-555555) ![Version](https://img.shields.io/badge/Version-2.1.0-555555)

Certwatch is a small, dependency-free Go CLI for TLS certificate inspection and authorized defensive diagnostics. By [WQZX (wqzx0)](https://github.com/wqzx0).

## Features

- Check certificate expiration, presented chain, SHA-256 fingerprints, SANs, TLS version and cipher suite
- Verify TLS certificate trust and hostname using the system trust store
- Inspect up to 50 explicitly listed hosts, with configurable timeouts and warning thresholds
- Parse local PEM certificate bundles (offline; no trust assessment)
- Resolve DNS, inspect HTTP security headers, hash local files (SHA-256/SHA-512) and view system information
- Emit human-readable or JSON reports with predictable exit codes
- Automated unit and loopback-based integration tests

## Install

Requires **Go 1.27.5+**. There are no third-party modules.

```bash
git clone https://github.com/wqzx0/certwatch.git
cd certwatch
go build -o certwatch .
```

## Examples

```bash
./certwatch -mode cert -host example.com -warn-days 30
./certwatch -mode cert -host example.com,example.org -format json
./certwatch -mode cert -host example.com -port 8443 -timeout 10s
./certwatch -mode pem -file certificate.pem
./certwatch -mode dns -host example.com
./certwatch -mode headers -url https://example.com
./certwatch -mode file -file ./main.go
./certwatch -mode system
./certwatch -version
./certwatch -help
```

On Windows, run `certwatch.exe`; or use `go run .` instead of a built binary.

**Exit codes:** 0 = success or informational-only PEM status; 1 = certificate alert or runtime error; 2 = invalid arguments. TLS inspection uses at least TLS 1.2 and makes a handshake without sending application data. It attempts trust validation even for expired/untrusted chains, so they can be inspected. Revocation is **not** checked.

HTTP checks do not follow redirects and validate HTTPS certificates normally. Missing security headers are informational only; HSTS is assessed only on HTTPS endpoints. The default timeout is 6 seconds per endpoint (maximum 60 seconds). PEM files are limited to 4 MiB.

Use Certwatch only against endpoints you own or are authorized to check. It is an educational utility, **not** a comprehensive security audit.

## Development

```bash
go test ./...
go vet ./...
go build ./...
```

All automated network tests use loopback servers instead of third-party endpoints.

MIT licensed. See [LICENSE](LICENSE).
