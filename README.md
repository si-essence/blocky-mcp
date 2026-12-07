# blocky-mcp

MCP connector for a self-hosted [Blocky](https://github.com/0xERR0R/blocky) DNS proxy and ad-blocker. It speaks stdio, and stateless Streamable HTTP on localhost.

Blocky is Apache-2.0 software from 0xERR0R/blocky. This connector pins release tag `v0.38.0` (4 Dec 2026). That tag is lightweight: the tag object and the commit are the same sha, `b8176d2cfef0a3b8db4404c1a98432c66c3b1ba1` (`fix(sudn): answer service.arpa locally per RFC 9665 (#2445)`). This connector is MIT. It does not copy Blocky source. It is not affiliated with 0xERR0R.

`spec/api-inventory.json` is a hand-written inventory of every path and method in `docs/api/openapi.yaml` at that commit (7 operations), plus routes registered in Go that the spec does not list. It records version 0.38.0, that commit, Apache-2.0, sha256 of the OpenAPI file and the route sources, and `routeTreeSha256`. `scripts/gen-operations.mjs` maps every inventory route onto a tool action or an exclusion and writes `src/operations.ts` and `blocky.routes.json`. A route that is neither mapped nor excluded fails generation. Do not edit `src/operations.ts` by hand. `npm run ci` runs the generator with `--check`.

## Auth

Blocky 0.38.0 has no built-in authentication. The HTTP API is open on the listener in `ports.http`.

This client can send one optional reverse-proxy header:

- `Authorization: Bearer <token>` from `BLOCKY_BEARER_TOKEN` or `BLOCKY_BEARER_TOKEN_FILE`
- `Authorization: Basic <base64>` from `BLOCKY_BASIC_USER` and `BLOCKY_BASIC_PASSWORD`, or the `*_FILE` pair

Prefer the `*_FILE` forms (mode 0600). When a file and an inline value are both set, the file is what is sent and the unused inline value is still redacted. Bearer and basic together are rejected. Leaving every auth variable empty is valid: no `Authorization` header is sent.

The bearer, the basic user, the basic password, the `user:password` pair, and the base64 form are redacted request-scoped. Redaction covers the exact string, the percent-encoded form, the JSON-escaped form, and URL userinfo. `BLOCKY_URL` itself rejects userinfo, query strings, and fragments.

## Setup

```bash
npm install
npm run ci
npm start
npm run start:http
```

`npm start` speaks stdio. `npm run start:http` serves Streamable HTTP at `http://127.0.0.1:3000/mcp` and `GET /health`. HTTP mode has no authentication of its own. Keep it on localhost.

```json
{
  "mcpServers": {
    "blocky": {
      "command": "node",
      "args": ["dist/index.js"],
      "env": {
        "BLOCKY_URL": "http://127.0.0.1:4000",
        "BLOCKY_BEARER_TOKEN_FILE": "/path/to/bearer",
        "BLOCKY_ALLOW_WRITES": "false"
      }
    }
  }
}
```

Do not append `/api` to `BLOCKY_URL`. The client adds `/api/...`. A reverse-proxy prefix such as `http://127.0.0.1:4000/blocky` is kept.

```bash
docker build -t blocky-mcp .
docker run -p 127.0.0.1:8080:8080 \
  -e PORT=8080 \
  -e BLOCKY_URL=http://127.0.0.1:4000 \
  -e BLOCKY_BEARER_TOKEN_FILE=/run/secrets/bearer \
  blocky-mcp
```

Do not put secrets in the image. The image is the connector only. It does not run Blocky.

```bash
npm run gen:operations
node scripts/gen-operations.mjs --check
node scripts/gen-operations.mjs --source-root /path/to/blocky --check
```

`--source-root` checks the pinned file hashes. It does not rewrite the inventory and it does not copy those files into this package.

`scripts/live-check.mjs` talks to the built server over stdio. Set `BLOCKY_URL` to a loopback origin. The script prints pass or fail lines only, and it redacts the bearer. It does not run inside `npm run ci`. See `LIVE-CHECK.md`.

## Config

| Variable                     | Meaning                                                                                                                                                                                                                 |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `BLOCKY_URL`                 | Required. `http` or `https` origin, or that origin plus a reverse-proxy prefix. No userinfo, query, or hash. A path that is or ends with `/api`, `/dns-query`, `/metrics`, `/docs`, `/debug`, or `/static` is rejected. |
| `BLOCKY_BEARER_TOKEN`        | Optional proxy bearer. Minimum 8 characters.                                                                                                                                                                            |
| `BLOCKY_BEARER_TOKEN_FILE`   | Optional. Preferred over the inline bearer.                                                                                                                                                                             |
| `BLOCKY_BASIC_USER`          | Optional. Required together with the password when using basic. Minimum 8 characters.                                                                                                                                   |
| `BLOCKY_BASIC_USER_FILE`     | Optional. Preferred over the inline user.                                                                                                                                                                               |
| `BLOCKY_BASIC_PASSWORD`      | Optional basic password. Minimum 8 characters.                                                                                                                                                                          |
| `BLOCKY_BASIC_PASSWORD_FILE` | Optional. Preferred over the inline password.                                                                                                                                                                           |
| `BLOCKY_ALLOW_WRITES`        | Must be the literal `true` before a confirmed write is sent. `TRUE`, `1`, and empty are dry-runs.                                                                                                                       |
| `BLOCKY_PER_MINUTE`          | Local request budget. Default 30. Cache hits do not spend it. Live-check sets 600.                                                                                                                                      |
| `BLOCKY_TIMEOUT_MS`          | Upstream timeout. Default 20000.                                                                                                                                                                                        |
| `BLOCKY_CACHE_TTL_SEC`       | Read cache TTL. Default 60. Writes clear the cache. The DNS query POST does not.                                                                                                                                        |
| `BLOCKY_CONTACT`             | Contact token in the User-Agent. Must not contain a credential.                                                                                                                                                         |
| `MCP_TRANSPORT`              | `stdio` or `http`. `--http` overrides.                                                                                                                                                                                  |
| `PORT`                       | HTTP port. Default 3000.                                                                                                                                                                                                |

Invalid values are reported by field name and issue code. The rejected value is not included.

Calls go to paths from the operations registry. `Accept` is `application/json`. Redirects are refused. There are no automatic retries, including HTTP 429 and 503.

## Tools

Five action-field tools. `action` selects the operation. Unknown fields and fields that do not belong to that action are rejected before any HTTP call. The string `"true"` is not a boolean and is rejected. A `*` marks a write. A `!` marks a destructive write.

| Tool              | Actions                          |
| ----------------- | -------------------------------- |
| `blocky_blocking` | `status`, `enable`_, `disable`_! |
| `blocky_query`    | `query`                          |
| `blocky_lists`    | `refresh`*                       |
| `blocky_cache`    | `flush`*                         |
| `blocky_stats`    | `get`                            |

7 actions. 4 writes. 1 destructive (`disable`). `blocky_query` and `blocky_stats` are read-only and have no `confirm` field. `query` is a POST and still a read: it does not change blocking, lists, or the cache.

`status` returns `enabled`, and when set, `disabledGroups` and `autoEnableInSec`.

`disable` calls `GET /api/blocking/disable`. `duration` is a Go duration (`300s`, `5m`, `1h`, `5m30s`, units `ns`, `us`, `µs`, `ms`, `s`, `m`, `h`). Omit it to leave blocking off until `enable`. `groups` is a comma-separated list of group names. Omit it to disable every group. An unknown group is HTTP 400 with a plain-text body.

`query` calls `POST /api/query` with `{ "query", "type" }`. `type` is one of `A`, `AAAA`, `CNAME`, `MX`, `NS`, `PTR`, `SOA`, `SRV`, `TXT`, `HTTPS`, `SVCB`, `CAA`, and the other names in `DNS_TYPES`. A type Blocky does not know is HTTP 400 (`unknown query type`). `responseType` `BLOCKED` is a denylist hit. Answers stay unobfuscated when `log.privacy` is on.

`refresh` reloads every list. A download or parse failure is HTTP 500 with a plain-text body.

`flush` clears the DNS response cache.

`get` reads `GET /api/stats`. Timestamps are UTC. When `statistics.enable` is false, Blocky returns HTTP 503 and the plain text `statistics are disabled`. The tool surfaces that text. It does not scrape Prometheus.

## Safety

Every state change (`enable`, `disable`, `refresh`, `flush`) needs `confirm: true` and `BLOCKY_ALLOW_WRITES=true`. Otherwise the tool returns a dry-run preview and sends nothing.

```json
{
  "executed": false,
  "dry_run": true,
  "blocked": false,
  "method": "GET",
  "path": "api/blocking/disable",
  "summary": "Disable blocking. ...",
  "warnings": ["... Requires confirm true and BLOCKY_ALLOW_WRITES=true. ..."]
}
```

`blocked` is true when `confirm` is true and `BLOCKY_ALLOW_WRITES` is not the exact string `true`. A confirmed write returns `executed: true` and `result`. Empty HTTP 200 bodies become `{ "ok": true, "status": 200 }`.

HTTP 400 and 422 are input errors. 401 is unauthorized. 403 is forbidden. 404 is not found. 429 is rate limit and is not retried. 503 is upstream unavailable and includes the plain-text body (the statistics-disabled case). Other 5xx responses are upstream errors and are not retried. Blocky 0.38.0 itself documents 400 on disable and query, 500 on list refresh, and 503 on stats. 401, 403, 404, 422, and 429 are mapped for a reverse proxy or a future body. The live check records which of those the real process returned.

## Examples

Read status:

```json
{ "action": "status" }
```

Dry-run a five-minute disable of the `ads` group (nothing is sent):

```json
{ "action": "disable", "duration": "5m", "groups": "ads" }
```

Disable for real, then turn blocking back on:

```json
{ "action": "disable", "duration": "5m", "groups": "ads", "confirm": true }
```

```json
{ "action": "enable", "confirm": true }
```

Ask Blocky whether a name is blocked:

```json
{ "action": "query", "query": "blocked.example", "type": "A" }
```

## Coverage

Pinned OpenAPI (`docs/api/openapi.yaml`, 7 operations). All seven are tools.

| Method and path             | Tool action                 |
| --------------------------- | --------------------------- |
| `GET /api/blocking/status`  | `blocky_blocking` `status`  |
| `GET /api/blocking/enable`  | `blocky_blocking` `enable`  |
| `GET /api/blocking/disable` | `blocky_blocking` `disable` |
| `POST /api/query`           | `blocky_query` `query`      |
| `POST /api/lists/refresh`   | `blocky_lists` `refresh`    |
| `POST /api/cache/flush`     | `blocky_cache` `flush`      |
| `GET /api/stats`            | `blocky_stats` `get`        |

Registered in `server/server_endpoints.go`, `metrics/metrics.go`, or chi's profiler, and absent from the spec. All excluded.

| Route                                                                 | Why it is not a tool                                                                                                                        |
| --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET` and `POST` `/dns-query`, `/dns-query/`, `/dns-query/{clientID}` | DNS-over-HTTPS binary (`application/dns-message`). The path is `ports.dohPath`, default `/dns-query`. Use `blocky_query` for a JSON lookup. |
| `GET /docs/openapi.yaml`, `GET /docs/config.schema.json`              | Embedded docs.                                                                                                                              |
| `ANY /static/*`, `ANY /robots.txt`, `GET /`                           | Static files and the HTML index. chi `Handle` matches every method.                                                                         |
| `ANY /metrics`                                                        | Prometheus text. Registered only when `prometheus.enable` is true (default false), at `prometheus.path` (default `/metrics`).               |
| `GET /debug/` and the `/debug/pprof...` and `/debug/vars` routes      | Go profiler from chi v5.5.0 `middleware.Profiler`, mounted only when `pprof.enable` is true (upstream default true).                        |

CORS in `server/http.go` answers `OPTIONS` preflights for `GET` and `POST`. It does not add operations. The live config sets `pprof.enable: false` and `prometheus.enable: false`.

## Rivals

Checked 7 Dec 2026. GitHub repository search, npm, and the web did not show a dedicated MCP server for 0xERR0R/blocky.

[drslid/FirstBoot](https://github.com/drslid/FirstBoot) (0 stars) is a Rust VPS-hardening installer. It can install WireGuard and Blocky, and it ships its own MCP server (`firstboot-mcp`, 22 tools). The Blocky-related tools are `block_status`, `why_blocked`, `block_allow`, and `block_deny`. Each one runs a fixed `firstboot block ...` command against the one server FirstBoot manages. They do not call Blocky's OpenAPI: no timed or per-group disable, no list refresh, no cache flush, no `POST /api/query`, and no `GET /api/stats`. This connector speaks to any Blocky 0.38.0 HTTP listener. FirstBoot does not.

Generic DNS MCPs (lookups, WHOIS, RDAP) are not Blocky controllers. `getblocky.com` is a different product (Shopify pages) and is not 0xERR0R/blocky.

## License

MIT. Copyright (c) 2026 Issah Abubakari. Upstream Blocky remains Apache-2.0. See `LICENSE`.
