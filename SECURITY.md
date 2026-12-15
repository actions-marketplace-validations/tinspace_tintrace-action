# Security Policy

TinTrace builds zero-storage black-box recording, tamper-evident verification, structural diffing, and sandbox-only replay tooling for MCP, A2A v1.0, and x402 v2. We welcome coordinated vulnerability reports from security researchers and users.

## Supported Versions

| Component | Version | Security Fixes |
| --- | --- | --- |
| Browser Viewer & Stateless API (`tintrace.dev`) | `0.1.1` | Active |
| TinTrace CLI & GitHub Action (`tinspace/tintrace-action`) | `0.1.1` | Active |
| TypeScript SDKs (`@tinspace/tintrace-hono`, `@tinspace/tintrace-proxy`, `@tinspace/tintrace-tap`, `@tinspace/suite-auth`) | `0.1.1` | Active |

## Reporting a Vulnerability

Please report security vulnerabilities **privately** via email or review our Trust Center policy:

- Security Email: `security@tinspace.dev`
- General / Enterprise Support: `support@tinspace.dev` (`https://tintrace.dev/support`)
- Trust Center: `https://tintrace.dev/security`
- Public GitHub Action & SDK Issue Tracker: `https://github.com/tinspace/tintrace-action/issues` (do **not** file security vulnerabilities publicly)

Our RFC 9116 disclosure metadata is published at:

- `https://tintrace.dev/.well-known/security.txt`

When reporting an issue, please include:

1. A minimal proof-of-concept request, cassette, or reproduction snippet (with any real secrets redacted).
2. The target endpoint, CLI subcommand, or SDK function and `X-Request-Id` response header (if observed in production).
3. Please do not conduct denial-of-service testing, automated high-rate scanning, or SSRF testing against third-party hosts.

**Safe Harbour:** TinTrace supports coordinated vulnerability disclosure and will not pursue legal action for good-faith, non-destructive research that follows these guidelines.

Reports are handled on a **best-effort** basis (all services and support are provided as-is, best-effort, no SLA unless agreed in a written Business/Enterprise contract).
