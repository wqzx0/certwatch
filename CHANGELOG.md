# Changelog

## 2.1.0 - 2026-12-22

- Improved HTTP security-header checks: HSTS is only evaluated on HTTPS endpoints.
- Reject URLs containing fragments or invalid explicitly supplied ports.
- Added regression coverage for certificate expiry alerts, hostname validation, and HTTP behavior.
- Updated documentation and release metadata.
- Retained dependency-free Go 1.27.5 baseline.

## 2.0.0

- Certificate inspection, trust verification, PEM inspection and utility modes.
- Added structured reports, bounded timeouts and offline tests.
