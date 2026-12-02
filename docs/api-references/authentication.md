# Authentication

Vigolium uses a file-based user system with Bearer token authentication. Each user has a unique access code that serves as their API token.

## Users and Roles

Users are defined in a JSON file (default: `~/.vigolium/users.json`). On first run, the file is auto-created from the embedded template with randomly generated access codes (prefixed `vgl_`).

Three roles control API access:

| Role | Description |
|------|-------------|
| `admin` | Full access — can delete resources, update config, manage projects |
| `operator` | Can run scans, ingest traffic, and execute agent operations |
| `viewer` | Read-only access to records, findings, stats, and scan history |

Default users created on bootstrap:

| Name | Role |
|------|------|
| `vigolium-admin` | admin |
| `vigolium-operator` | operator |
| `vigolium-analyst` | viewer |
| `vigolium-auditor` | viewer |

## Login

Exchange a username and access code for user info and a Bearer token.

### `POST /api/auth/login`

This endpoint is publicly accessible (no authentication required).

**Request body:**

```json
{
  "username": "vigolium-admin",
  "access_code": "vgl_abc123..."
}
```

**Success response (200):**

```json
{
  "token": "vgl_abc123...",
  "user": {
    "uuid": "d4f5e6a7-...",
    "name": "vigolium-admin",
    "email": "",
    "role": "admin"
  }
}
```

**Error responses:**

| Status | Condition | Body |
|--------|-----------|------|
| 400 | Missing or malformed request body | `{"error": "username and access_code are required", "code": 400}` |
| 401 | Invalid username or access code | `{"error": "invalid username or access code", "code": 401}` |

## Current User Info

Retrieve the authenticated user's identity and role.

### `GET /api/user/info`

Requires a valid Bearer token.

**Success response (200):**

```json
{
  "uuid": "d4f5e6a7-...",
  "name": "vigolium-admin",
  "email": "",
  "role": "admin"
}
```

**Error responses:**

| Status | Condition | Body |
|--------|-----------|------|
| 401 | Missing or invalid token | `{"error": "invalid Bearer token", "code": 401}` |

## Using the Token

Include the token as a Bearer token in the `Authorization` header for all subsequent API requests:

```bash
curl -H "Authorization: Bearer vgl_abc123..." http://localhost:9002/api/info
```

## Disabling Authentication

Pass `-A` / `--no-auth` to `vigolium server` to disable authentication for
that process. There is no persistent `server.no_auth` config key. This mode is
not recommended for production use.

`--no-auth` is refused (exit 2) when the API would listen on a non-loopback
address (`--host 0.0.0.0`, or `$VIGOLIUM_SERVER_HOST`, which the Docker images
set), the same rule the ingest proxy follows. Pass
`--allow-unauthenticated-bind` to expose an unauthenticated API on purpose.

A no-auth server refuses browser requests that come from another website. A
request counts as a browser request when it carries an `Origin` or
`Sec-Fetch-Site` header; one to `/api/` whose `Origin` is another site, or
that has no `Origin` and says `Sec-Fetch-Site: cross-site`, gets a 403. The
server's own dashboard, other loopback origins such as
`http://localhost:5173`, browser extensions and origins listed in
`server.cors_allowed_origins` are accepted. Clients that send neither header
(curl, scripts, proxy plugins) are unaffected by this origin check, so it is
not authentication.

When the server listens on a loopback address (the default `127.0.0.1`, or
`--host localhost` / `::1`), every request, browser or not, must carry a
`Host` header whose name is a loopback name (`localhost`, `127.0.0.0/8`,
`::1`), a name listed in `server.allowed_hosts`, or the host of an explicit
`server.cors_allowed_origins` entry. Anything else gets a 403 naming
`server.allowed_hosts`. This is the DNS-rebinding defence: a page that pointed
its own hostname at 127.0.0.1 is same-origin to the browser, and a plain-http
same-origin GET carries neither `Origin` nor `Sec-Fetch-Site`, so only the
`Host` gives it away. The check runs in every auth mode; with an API key it is
defence in depth. A server bound to a non-loopback address does not check
`Host`. If you reach a loopback-bound server through a reverse proxy or a
local DNS name, list that name:

```yaml
server:
  allowed_hosts: [vigolium.lan]
```
