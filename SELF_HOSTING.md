# Self-Hosting passwd.page

Use Docker Compose or a bare-metal systemd service. Run a single server with persistent local SQLite storage. Only expose the application over HTTPS outside local development.

---

## A. Docker Compose (60-second path)

### Prerequisites

- Docker Engine 20.10+
- Docker Compose v2 (`docker compose ...`, not the legacy `docker-compose`)

### Run

```sh
git clone https://github.com/davidfeldi/passwd-page
cd passwd-page
docker compose up -d
```

Check write readiness before sharing.

```sh
curl --fail http://127.0.0.1:8080/ready
# → {"ok":true}
```

Then open <http://127.0.0.1:8080>. The host publishes port 8080 only on IPv4 loopback. Leave the server bound to all interfaces **within the container** so Docker can reach it. Keep untrusted containers off its private network.

To set the [server environment](#configuration-reference), use a private Compose project `.env` file or export the chosen variables before running `docker compose up -d`. Recreate the container after changes. Protect secrets from source control and avoid sharing resolved Compose output.

### Persistence

The named volume `passwd-data` is mounted at `/var/lib/passwd-page` inside the
container and holds `data.db` (SQLite + WAL). It survives `docker compose
down` and container rebuilds. Removing the volume (including with `down -v`) permanently discards unread links.

The standalone example below uses a **separate** volume. Compose normally prefixes its volume name with the project name. When moving an existing installation, identify the existing volume first and explicitly reuse it. Never run two instances against one volume.

```sh
docker build -t passwd-page:local .
docker run --rm -p 127.0.0.1:8080:8080 -v passwd-data:/var/lib/passwd-page passwd-page:local
```

Run **one replica** against a persistent local disk. Use a private data directory
(mode 0700) for the database, WAL and shared memory. The previous standalone
image used `/app/passwd.db`. Stop writes, shut it down cleanly and migrate
that database and any sidecars to the new path before replacing the container.
Compose already used the new path. Keep using the current data volume when rolling back an application build. Check that the selected build can read all active link formats.
Never restore an old snapshot as a routine rollback. It can make single-use
shares available again. Avoid retaining snapshots beyond the sharing lifetime.

The free Render blueprint is a demo. Restarts, spin-downs and redeployments
can discard unread shares. Use a persistent disk at `/var/lib/passwd-page`
on a disk-capable service or the Compose deployment for durable sharing.

To verify container replacement using synthetic records, run `sh deploy/check-restart.sh passwd-page:local` after building the image. The check creates separate temporary volumes for the database and sender receipts. It checks unread, consumed and revoked shares and uses a saved receipt after replacement.

### Upgrade

```sh
git pull && docker compose build --no-cache && docker compose up -d
```

### TLS

The container speaks plain HTTP on `:8080`. Terminate TLS with a reverse
proxy (Caddy, nginx, Traefik). See the proxy examples and [trusted peer guidance](#proxy-trust) below.

---

## B. Bare-metal systemd

### Prerequisites

- Linux (systemd)
- Go 1.26 with the latest patch release
- Node.js 22 LTS
- GCC and libc headers (CGO is required for `mattn/go-sqlite3`)

### Build

```sh
cd frontend && npm ci && npm run build && cd ..
go build -o passwd-server ./cmd/passwd-server
sudo install -m 0755 passwd-server /usr/local/bin/passwd-server
```

### Create system user and data directory

```sh
sudo useradd --system --user-group --home-dir /var/lib/passwd-page --shell /usr/sbin/nologin passwd
sudo mkdir -p /var/lib/passwd-page
sudo chown passwd:passwd /var/lib/passwd-page
sudo chmod 0700 /var/lib/passwd-page
```

### Install the unit

```sh
sudo cp deploy/passwd-page.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now passwd-page
sudo systemctl status passwd-page
```

The supplied service binds to `127.0.0.1:8080`. It uses a private umask, a dedicated data directory and systemd filesystem restrictions. To configure environment variables, use `sudo systemctl edit passwd-page` to add a drop-in. This example assumes a local proxy on a dedicated host.

```ini
[Service]
Environment=PASSWD_TRUSTED_PROXIES=127.0.0.1
```

For credentials, reference a root-owned file with mode 0600 using `EnvironmentFile=`. Restart the service after changing its environment and confirm that `/ready` succeeds.

### Logs

```sh
journalctl -u passwd-page -f
```

### Proxy trust

- With no trusted proxy configured, all forwarded headers are ignored. Rate limits use the immediate network peer. Requests behind one proxy can then share one budget.
- For a systemd service with a proxy on the same machine, trust `127.0.0.1` only when other local processes are trusted. Configure the public edge to replace inbound `X-Forwarded-For` with the observed peer. Allow only the proxy to reach the backend.
- A container usually sees a bridge gateway or a proxy container as the peer. Host loopback and container loopback are separate. Check the actual network topology. Trust the specific controlled proxy address only when no untrusted traffic can reach the service through that address. Avoid trusting an entire shared container subnet. If unsure, leave the list empty.
- For multiple controlled hops, list the trusted addresses or CIDRs. The server walks the chain from the nearest hop to the first untrusted address. Invalid configuration disables forwarding trust. See [HTTP policy](docs/architecture/security-headers.md).
- Keep request paths, query strings, IP addresses, authorization headers and bodies out of proxy logs and traces. Disable upstream caching and automatic retries for share requests. Allow the complete 2 MiB API body.

### Reverse proxy

**Caddy** (`/etc/caddy/Caddyfile`) — handles ACME automatically:

```caddy
passwd.example.com {
    encode gzip
    reverse_proxy 127.0.0.1:8080
}
```

**nginx** (`/etc/nginx/sites-available/passwd-page`) — pair with certbot:

```nginx
server {
    listen 443 ssl http2;
    server_name passwd.example.com;

    ssl_certificate     /etc/letsencrypt/live/passwd.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/passwd.example.com/privkey.pem;

    access_log off;
    client_max_body_size 2m;
    location / {
        proxy_cache off;
        proxy_next_upstream off;
        proxy_pass         http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header   Host              $host;
        proxy_set_header   X-Real-IP         $remote_addr;
        proxy_set_header   X-Forwarded-For   $remote_addr;
        proxy_set_header   X-Forwarded-Proto $scheme;
    }
}
```

### Upgrade

Inspect the unit and overrides locally with `sudo systemctl cat passwd-page`.
The previous unit listened on every interface. Updating the executable alone
keeps that binding. Preserve the existing database path, service account,
proxy and required drop-ins. Keep a private copy of the old unit and binary.

These commands assume the stock service. For a custom install, merge the
new `-bind 127.0.0.1` and `UMask=0077` settings into the effective service,
including any `ExecStart` override, and check that the proxy can reach it.

```sh
make passwd-server
sudo systemctl stop passwd-page
sudo install -m 0755 passwd-server /usr/local/bin/passwd-server
sudo install -m 0644 deploy/passwd-page.service /etc/systemd/system/passwd-page.service
sudo chmod 0700 /var/lib/passwd-page
sudo systemctl daemon-reload
sudo systemctl start passwd-page
sudo systemctl show passwd-page -p UMask -p ExecStart
sudo ss -ltnp 'sport = :8080'
sudo stat -c '%a %U:%G %n' /var/lib/passwd-page /var/lib/passwd-page/data.db
curl --fail http://127.0.0.1:8080/ready
```

Expect loopback only, umask 0077, a 0700 directory and a 0600 database owned
by the service account. Confirm proxy access and read a synthetic reusable
link created before the upgrade. On rollback preserve the live database,
private umask and network restrictions. Older binaries may require removing
the new bind flag and restricting ingress outside the service. Keep compatible
readers and the revocation endpoint available until outstanding links expire.

---

## Operations

| Endpoint | Expected behavior |
| --- | --- |
| `GET /health` | Liveness only. HTTP 200 means the HTTP process responds. |
| `GET /ready` | Compose checks this endpoint. HTTP 200 means SQLite passed a write probe and the configured disk reserve check. HTTP 503 means storage needs attention. |
| `GET /api/capabilities` | Returns `{"protectedCreation":false}` by default. Reports the configured feature gate independently of storage readiness. |
| `GET /metrics` | HTTP 404 until configured. Send `Authorization: Bearer <token>` over HTTPS. Query credentials are ignored. Keep metrics private. |

If readiness fails, check available capacity, mount state and permissions before restarting. Existing retrieval and cleanup may still work. Both one-time deletion and reusable view counts require SQLite writes. Keep those routes reachable when possible. Monitor disk headroom independently of the admission threshold.

## Configuration reference

| Setting | Default | Effect |
| --- | --- | --- |
| `-bind` | All interfaces | Bind to loopback for a local systemd proxy. Compose restricts publication at the host. |
| `-port` | `PORT` or 8080 | An explicit flag takes precedence. Compose expects container port 8080. |
| `-db` | `passwd.db` in the working directory | Both supplied deployment paths specify `/var/lib/passwd-page/data.db`. |
| `PASSWD_TRUSTED_PROXIES` | Empty | Comma-separated IP addresses or CIDRs. See [proxy trust](#proxy-trust). |
| `PASSWD_MIN_FREE_BYTES` | 16777216 on Linux and macOS | Disk reserve. Zero disables the free-space check. Other platforms default to zero and reject writes if configured with a nonzero reserve. |
| `PASSWD_UPLOAD_BYTES_PER_MINUTE` | 67108864 | Combined upload budget per process in fixed one-minute windows. Zero disables this budget. |
| `PASSWD_DISABLE_V3_WRITES` | `false` | Set `true` to pause both ordinary v3 and protected creation. Legacy creation and existing readers remain available. |
| `PASSWD_PROTECTED_CREATION` | `false` | Opt-in protected browser creation. Requires v3 writes enabled. Keep off pending independent review. |
| `METRICS_TOKEN` | Empty | A nonempty bearer token enables aggregate metrics. |

Use unsigned decimal integers for byte settings. Invalid values log a warning and use the default. The server limits each client to 10 creations and 60 retrievals per rolling minute across all formats. These request counts remain in effect when the aggregate byte budget is disabled.

To pause protected creation, unset `PASSWD_PROTECTED_CREATION` and restart or recreate the service. Keep the protected reader deployed throughout the lifetime of issued links. Clients must never retry a failed protected creation as an ordinary share. See the [API contract](docs/architecture/api-spec.md) and [storage policy](docs/architecture/storage-schema.md).
