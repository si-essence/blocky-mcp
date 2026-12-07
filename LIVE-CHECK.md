# Live check

Real 0xERR0R/blocky **v0.38.0** (`blocky version` reports `v0.38.0`, build `20261204-214409`, amd64). The release asset `blocky_v0.38.0_Linux_x86_64.tar.gz` was checked against `blocky_checksums.txt` from the same GitHub release (`sha256sum -c`: OK). No Docker. Nothing bound port 53. `/etc/resolv.conf` was not changed.

Loopback only:

| Process           | Bind                                                  | What it is                                                                                                                                                                                                                                                                                                 |
| ----------------- | ----------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `stub-dns.mjs`    | `127.0.0.1:15354` udp+tcp                             | **LOCAL STUB DNS (not Blocky)**. Fixed A answer `192.0.2.50`. Log line says it is a stub.                                                                                                                                                                                                                  |
| `blocky`          | DNS `127.0.0.1:15353` udp+tcp, HTTP `127.0.0.1:14000` | Real Blocky. `statistics.enable: true`. `pprof.enable: false`. `prometheus.enable: false`. Upstream `127.0.0.1:15354` with `upstreams.init.strategy: blocking` and `bootstrapDns` pointed at the stub. Lists are local files under `runtime/`, `blocking.loading.refreshPeriod: 0s`, `strategy: blocking`. |
| `blocky` (second) | DNS `127.0.0.1:15355`, HTTP `127.0.0.1:14002`         | Same binary, `statistics.enable: false`, for the real HTTP 503.                                                                                                                                                                                                                                            |
| `auth-proxy.mjs`  | `127.0.0.1:14001`                                     | **LOOPBACK BEARER PROXY (not Blocky)**. Header `x-blocky-auth-proxy: loopback-bearer-not-blocky`. Forwards to port 14000.                                                                                                                                                                                  |

`BLOCKY_URL` is the proxy. `BLOCKY_DIRECT_URL` is Blocky itself. The throwaway bearer lives in `runtime/bearer` (mode 0600) and is not printed.

## Results

`scripts/live-check.mjs` was green three times, with `stop.sh` and `start.sh` between runs. Each run: **22 passed, 0 failed**.

Blocked name `blocked.example` returned `responseType: BLOCKED` (`A (0.0.0.0)`). Allowed name `allowed.example` resolved through the stub: runs 2 and 3 returned `responseType: RESOLVED` and `reason` `RESOLVED (tcp+udp:127.0.0.1:15354)` with `A (192.0.2.50)`. Run 1 returned `CACHED` for that same address because a probe query had already filled the cache. UDP queries to `127.0.0.1:15353` matched: blocked `0.0.0.0`, allowed `192.0.2.50`.

Disable for `45s` on group `ads` set `enabled: false` with `disabledGroups: ["ads"]` and `autoEnableInSec` about 44. Enable restored `enabled: true`. List refresh and cache flush returned empty HTTP 200 (`ok: true`). Stats on the main instance returned a real summary. Stats on the second instance returned HTTP 503 `statistics are disabled`, and the connector reported `[upstream] blocky-mcp HTTP 503 unavailable: statistics are disabled`. The connector logs that line because the tool result is an error. The check still passed.

## Status codes

| Code | Live                   | Where                                                                                                                                                                     |
| ---- | ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 200  | Real Blocky            | Status, query, enable, disable, list refresh, cache flush, stats. Proxy with the bearer adds the proxy header.                                                            |
| 400  | Real Blocky            | `POST /api/query` with type `NOT_A_TYPE` (`unknown query type`). `GET /api/blocking/disable?groups=not-a-real-group` (`group 'not-a-real-group' is unknown`). Plain text. |
| 401  | Real proxy, not Blocky | `GET /api/blocking/status` on port 14001 with no bearer. Body `unauthorized`. Header `x-blocky-auth-proxy: loopback-bearer-not-blocky`.                                   |
| 404  | Real Blocky (chi)      | `GET /api/does-not-exist` body `404 page not found`.                                                                                                                      |
| 503  | Real Blocky            | `GET /api/stats` when statistics are off. Plain text `statistics are disabled`. Also through the connector.                                                               |
| 403  | Simulated              | Vitest. Blocky 0.38.0 does not emit 403.                                                                                                                                  |
| 422  | Simulated              | Vitest. Blocky 0.38.0 does not emit 422.                                                                                                                                  |
| 429  | Simulated              | Vitest, including `Retry-After`. Not retried.                                                                                                                             |
| 500  | Not triggered          | List refresh of the local files returned 200. The client maps 500 as upstream and does not retry.                                                                         |

Direct Blocky responses have no `x-blocky-auth-proxy` header.

## Rerun

```bash
/workspace/tools/blocky/stop.sh
/workspace/tools/blocky/start.sh
cd /workspace/connectors/blocky
export BLOCKY_URL=http://127.0.0.1:14001
export BLOCKY_DIRECT_URL=http://127.0.0.1:14000
export BLOCKY_NOSTATS_URL=http://127.0.0.1:14002
export BLOCKY_DNS_PORT=15353
export BLOCKY_BEARER_TOKEN_FILE=/workspace/tools/blocky/runtime/bearer
node scripts/live-check.mjs
/workspace/tools/blocky/stop.sh
```

`npm run ci` and `npm run format:check` do not start Blocky.

## Not covered live

DoH (`/dns-query`), Prometheus (`/metrics`), and pprof (`/debug`) were left off or unused. Basic-auth redaction is unit-tested. The live proxy checks a bearer only. No public resolvers were configured.
