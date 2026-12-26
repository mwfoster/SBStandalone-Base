# Security

## Update channel

Remote catalogs are executable-content metadata: an entry can replace the URL and checksum of the root-run Standalone Base daemons.

The catalog synchronizer (`native/sbwebserver/src/catalog_sync.c`) fetches `master/config.json` from GitHub. That catalog is **not signed**, and sbproxy does **not** verify TLS certificates. Synchronization is therefore **opt-in** ("Automatically check GitHub for applet updates", `catalog_sync_enabled=1`) and off by default.

Production use requires a detached signature over the exact catalog bytes, checked against an embedded public key, with no unsigned fallback, plus SHA-256 package digests. Both are planned.

## HTTPS proxy

sbproxy disables upstream certificate and hostname validation to support the legacy TLS stack. Encryption without authentication does not establish server identity. sbproxy binds to loopback only and must not carry passwords, OAuth tokens, cookies or other authenticated traffic.

On the legacy `/https/` path, redirect hops may not reach:
- loopback, link-local or multicast addresses;
- private addresses, when the origin was public;
- the device's own 3483, 8765 and 9000 ports.

Integrity-relevant fetches use the public-only policy (`X-SB-Public-Fetch`).

## Local services

sbbase listens on loopback only and does not authenticate local clients. Every co-resident process is trusted (all run as root on SqueezeOS). Services must therefore not provide a loopback pivot.

## Web interface

The web interface (`sbwebserver`) is reachable on the LAN:
- Every state-changing route requires a PIN-paired browser session or the loopback capability.
- Host and Origin are validated.
- The web terminal is a root-capable PTY. It is disabled by default and available only over HTTPS, with pairing, a one-shot nonce and the real Linux password.

Protocol buffers, request bodies and catalog sizes are bounded. Logs must not contain secrets; path segments that look like signed CDN tokens are redacted.
