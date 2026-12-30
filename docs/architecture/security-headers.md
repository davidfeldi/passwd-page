# HTTP privacy and deployment policy

## Sensitive responses

The server applies security headers around the full router. API responses, share pages and metrics carry `Cache-Control: no-store`, including validation failures and throttled requests. A generated `X-Request-ID` is returned on handled requests. Application request logs include that ID, the registered route template, status and duration. They omit request and response bodies, raw paths, queries, Authorization headers, forwarded headers and client addresses. Creation responses and cancellation headers contain private bearer tokens. Configure the same omissions in any upstream access log or tracing system.

The server sets HSTS, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and disables DNS prefetch, camera, microphone and geolocation. The content security policy is maintained in `internal/server/csp.go`. The browser app uses the same origin as its API. No CORS permission is granted.

## Browser assets

The static shell uses system fonts and bundled JetBrains Mono. It requests no remote fonts, analytics or scripts. At startup, the server reads the embedded home, share and fallback pages and computes SHA-256 hashes of each page's inline SvelteKit bootstrap and any JSON-LD block. The script policy permits those exact blocks and same-origin assets. Inline styles remain available for layout. Verify the embedded build with the browser suite whenever the static adapter changes. Proxies must preserve the inline script bytes.

## Proxy trust

By default, rate limits use the direct connection peer. To deploy behind a proxy, restrict backend ingress to the proxy and configure `PASSWD_TRUSTED_PROXIES` with a comma-separated list of its IP addresses or CIDR ranges. For example, a local reverse proxy on a dedicated host may use `PASSWD_TRUSTED_PROXIES=127.0.0.1,::1`. Trust only controlled proxy hops. Configure the public-facing proxy to replace incoming forwarded addresses with the observed network peer.

The server walks the `X-Forwarded-For` list from right to left and stops at the first untrusted address. A malformed trusted segment or a chain with no identifiable client falls back to the socket peer. Invalid configuration disables all forwarded address trust and emits a warning without the configured addresses.

## Budgets and metrics

The server tracks independent rolling one-minute windows per address for 10 creates, 60 retrievals and 10 cancellation attempts across protocol versions. Throttling returns HTTP 429, a structured `rate_limited` error and `Retry-After` in seconds. The `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset` headers describe the relevant budget. Inactive entries are reclaimed on subsequent traffic. Restarting the process resets these in-memory limits. Static content and liveness checks do not consume these budgets.

`GET /metrics` returns 404 unless `METRICS_TOKEN` is configured. Provide it over HTTPS in `Authorization: Bearer <token>`. Query tokens are ignored. If migrating from query authentication, rotate the token and update the collector. Keep this endpoint behind trusted ingress as well.
