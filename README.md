# Port Scan History Service

A REST API that runs nmap against a host, stores the results, and tells you what changed since
the last scan.

> *As an engineer I'd like to understand what ports are accessible on a given host to ensure
> that firewall rules have been applied correctly while debugging. I'd also like to understand
> the history of that host to see if anything has recently changed.*

You `POST` one or more targets; each becomes an asynchronous nmap scan. `GET` a scan for every
port's state (`OPEN`, `CLOSED`, `FILTERED`, ...), a host's history for its completed scans, and
the host's **diff** for exactly what changed between two scans: a port that newly opened, one
that closed, one that moved from `CLOSED` to `FILTERED` because a firewall rule changed. The
diff only compares ports that *both* scans looked at, so a narrower scan never reports ports
as "closed" just because it didn't check them.

Design and scaling to 1M req/s, with [architecture diagrams](docs): [DESIGN.md](DESIGN.md) ·
Every decision and its alternative: [DECISIONS.md](DECISIONS.md)

---

## Prerequisites

Docker with Docker Compose. Nothing else: nmap, Java and Postgres all run in containers.

## Quickstart

```bash
docker compose up --build
# The first build downloads Maven dependencies and takes a few minutes. Then wait until the
# api container is healthy (Postgres starts first; the API ~10 s after):
curl -s localhost:8080/actuator/health
# {"status":"UP","groups":["liveness","readiness"]}
```

Port 8080 already taken? `API_PORT=18080 docker compose up --build`, then use `localhost:18080`.

---

## API by example

All examples below are real responses from this build, captured against the compose stack.
The targets are `db` (the Postgres container) and a throwaway container, both on the compose
network: **you can run every example without scanning anything outside your machine.**

### `POST /api/v1/scans`: queue scans (202 Accepted)

```bash
curl -s -i -X POST localhost:8080/api/v1/scans \
  -H 'Content-Type: application/json' \
  -d '{"targets":["db","127.0.0.1"],"portRange":"5430-5434"}'
```
```
HTTP/1.1 202
Content-Type: application/json

{"scans":[{"scanId":"00783503-73f0-467d-ba86-6c206538ca6b","target":"db","status":"QUEUED","deduplicated":false},{"scanId":"31ead52c-79d8-4180-957d-7cd20c858b75","target":"127.0.0.1","status":"QUEUED","deduplicated":false}]}
```

`portRange` (`"1-1024"` or a single port `"80"`) and `scanType` (`TCP_CONNECT` | `TCP_SYN` |
`UDP`) are optional and default to `1-1024` and `TCP_CONNECT`. Submitting a scan identical to
one still queued or running returns that scan's id with `"deduplicated": true`.

An invalid target rejects the whole request, nothing is queued, and the input is echoed back
escaped and truncated:

```bash
curl -s -X POST localhost:8080/api/v1/scans -H 'Content-Type: application/json' \
  -d '{"targets":["127.0.0.1","exa mple.com"]}'
```
```json
{"type":"https://portscan.local/errors/invalid-target","title":"Invalid target","status":400,"detail":"'exa mple.com' is not a valid IP address or hostname","instance":"/api/v1/scans"}
```

### `GET /api/v1/scans/{scanId}`: one scan, every port

```bash
curl -s localhost:8080/api/v1/scans/00783503-73f0-467d-ba86-6c206538ca6b
```
```json
{
    "scanId": "00783503-73f0-467d-ba86-6c206538ca6b",
    "target": "db",
    "status": "COMPLETED",
    "scanType": "TCP_CONNECT",
    "portRange": "5430-5434",
    "resolvedIp": "172.24.0.2",
    "requestedAt": "2026-12-04T06:54:21.150342Z",
    "startedAt": "2026-12-04T06:54:21.213639Z",
    "completedAt": "2026-12-04T06:54:21.340102Z",
    "durationMs": 126,
    "nmapVersion": "7.80",
    "openPorts": [5432],
    "ports": [
        { "port": 5430, "protocol": "TCP", "state": "CLOSED", "service": "radec-corp" },
        { "port": 5431, "protocol": "TCP", "state": "CLOSED", "service": "park-agent" },
        { "port": 5432, "protocol": "TCP", "state": "OPEN",   "service": "postgresql" },
        { "port": 5433, "protocol": "TCP", "state": "CLOSED", "service": "pyrrho" },
        { "port": 5434, "protocol": "TCP", "state": "CLOSED", "service": "sgi-arrayd" }
    ]
}
```

`status` moves `QUEUED -> RUNNING -> COMPLETED`, or ends `FAILED` / `TIMED_OUT` with a
`failureReason` such as `unresolvable`, `queue_full` or `insufficient_privilege: ...`.
`openPorts` answers "what is reachable" at a glance; `ports` lists every port nmap reported a
state for, because `CLOSED` (host answered, nothing listening) vs `FILTERED` (something dropped
the packet) is the answer when debugging a firewall.

### `GET /api/v1/hosts/{target}/scans?limit=20&offset=0`: history

Completed scans only, newest first. `limit` is capped at 100; the response shows the effective
value.

```bash
curl -s 'localhost:8080/api/v1/hosts/db/scans?limit=20&offset=0'
```
```json
{
    "target": "db",
    "limit": 20,
    "offset": 0,
    "scans": [
        {
            "scanId": "00783503-73f0-467d-ba86-6c206538ca6b",
            "target": "db",
            "status": "COMPLETED",
            "scanType": "TCP_CONNECT",
            "portRange": "5430-5434",
            "resolvedIp": "172.24.0.2",
            "requestedAt": "2026-12-04T06:54:21.150342Z",
            "startedAt": "2026-12-04T06:54:21.213639Z",
            "completedAt": "2026-12-04T06:54:21.340102Z",
            "durationMs": 126,
            "nmapVersion": "7.80"
        }
    ]
}
```

### `GET /api/v1/hosts/{target}/diff[?from={scanId}&to={scanId}]`: what changed

Without parameters: the two most recent completed scans. With both: those two scans, in that
order (404 unless both are completed scans of this host). With only one completed scan it is
still a 200, just with nothing to compare yet:

```bash
curl -s localhost:8080/api/v1/hosts/db/diff
```
```json
{
    "target": "db",
    "insufficientHistory": true,
    "resolvedIpChanged": false,
    "to": {
        "scanId": "00783503-73f0-467d-ba86-6c206538ca6b",
        "completedAt": "2026-12-04T06:54:21.340102Z",
        "resolvedIp": "172.24.0.2",
        "portRange": "5430-5434"
    },
    "changes": []
}
```

---

## Walkthrough: two scans, one diff

Start a throwaway "server" on the compose network listening on 8080 and 8443, scan it, change
which ports are open (as a firewall change would), scan again, and ask what changed.

```bash
# 1. A target we control: busybox nc listening on 8080 and 8443
docker run -d --rm --name portscan-demo --network portscan_default alpine:3 \
  sh -c 'nc -lk -p 8080 -e true & nc -lk -p 8443 -e true & wait'

# 2. First scan (wait a couple of seconds for it to complete)
curl -s -X POST localhost:8080/api/v1/scans -H 'Content-Type: application/json' \
  -d '{"targets":["portscan-demo"],"portRange":"8000-8500"}'
# -> {"scans":[{"scanId":"58a7cdd3-169a-4b59-b167-3163d3a0a0f3", ... "status":"QUEUED" ...}]}
#    once COMPLETED: "openPorts": [8080, 8443]

# 3. "Change the firewall": close 8443, open 8081
docker exec portscan-demo sh -c 'pkill -f "[n]c -lk -p 8443"'
docker exec -d portscan-demo nc -lk -p 8081 -e true

# 4. Second scan, then the diff
curl -s -X POST localhost:8080/api/v1/scans -H 'Content-Type: application/json' \
  -d '{"targets":["portscan-demo"],"portRange":"8000-8500"}'
curl -s localhost:8080/api/v1/hosts/portscan-demo/diff
```
```json
{
    "target": "portscan-demo",
    "insufficientHistory": false,
    "comparedRange": "8000-8500",
    "resolvedIpChanged": false,
    "from": {
        "scanId": "58a7cdd3-169a-4b59-b167-3163d3a0a0f3",
        "completedAt": "2026-12-04T06:54:25.752348Z",
        "resolvedIp": "172.24.0.4",
        "portRange": "8000-8500"
    },
    "to": {
        "scanId": "c682bb6b-3800-4afb-9fbe-51415ce57e43",
        "completedAt": "2026-12-04T06:54:29.996009Z",
        "resolvedIp": "172.24.0.4",
        "portRange": "8000-8500"
    },
    "changes": [
        {
            "port": 8081,
            "protocol": "TCP",
            "changeType": "NEWLY_OPEN",
            "previousState": "CLOSED",
            "currentState": "OPEN",
            "currentService": "blackice-icecap"
        },
        {
            "port": 8443,
            "protocol": "TCP",
            "changeType": "NEWLY_CLOSED",
            "previousState": "OPEN",
            "currentState": "CLOSED",
            "previousService": "https-alt"
        }
    ]
}
```

```bash
# 5. Any two scans, either direction: here the same pair reversed
curl -s 'localhost:8080/api/v1/hosts/portscan-demo/diff?from=c682bb6b-3800-4afb-9fbe-51415ce57e43&to=58a7cdd3-169a-4b59-b167-3163d3a0a0f3'
# -> 8081 NEWLY_CLOSED, 8443 NEWLY_OPEN

docker rm -f portscan-demo
```

Change types, first match wins: `NEWLY_OPEN` (was not OPEN, now is) · `NEWLY_CLOSED` (was OPEN,
now isn't, including OPEN -> FILTERED) · `STATE_CHANGED` (e.g. CLOSED -> FILTERED) ·
`SERVICE_CHANGED` · `VERSION_CHANGED`. A port that only one scan reported is unknown, not
changed. `resolvedIpChanged: true` means the name now points at a different machine.

---

## Running the tests

The unit tests need only a JDK 21 and Maven; they use no Docker, network or nmap and finish
in under 10 seconds:

```bash
mvn test
```

The integration tests (`ScanLifecycleIT`, `DiffEndpointIT`) start a real Postgres with
Testcontainers and replace nmap with `FakeScanExecutor`. **They need a Docker socket** (Docker
running locally, and the current user able to reach `/var/run/docker.sock`):

```bash
mvn verify      # unit tests, then integration tests
```

What is tested is a strategy, not a coverage number: the security boundary
(`TargetValidatorTest`, named by attack), command construction, the XML parser against real
nmap output, process timeouts with a real `sleep`, the diff algorithm exhaustively, and two
end-to-end flows. Getters, DTO mapping and Spring wiring are deliberately not unit-tested.

### Against the running stack: Postman

`postman/portscan.postman_collection.json` calls every endpoint and checks each response:
parallel scans, history, diffs, every error case from the brief, typed failures, deduplication
and metrics (39 requests, 111 assertions). It only scans containers on your own machine.

1. In Postman: **Import**, then pick the file. If the API is not on `localhost:8080`, change the
   `baseUrl` collection variable. (Postman on the web needs the Postman Desktop Agent to reach
   `localhost`.)
2. **Run collection**, select folders **1-6**, and run. They need nothing else.
3. Folders **7 and 8** are the diff walkthrough above. Each starts with a terminal step,
   written in that folder's description: start the demo container, run folder 7, change its
   ports, then run folder 8.

The same collection runs headless with Newman (folders 1-6):

```bash
docker run --rm --network host -v "$PWD/postman:/etc/newman" postman/newman:6-alpine \
  run portscan.postman_collection.json \
  --folder "1. Health" --folder "2. Scan two hosts in parallel" \
  --folder "3. History and diff of one host" --folder "4. Invalid input and errors" \
  --folder "5. Typed failures and duplicate requests" --folder "6. Metrics"
```

The TCP_SYN request in folder 5 expects `insufficient_privilege`. If you enabled the
root + `NET_RAW` lines in `docker-compose.yml`, that scan completes and that one test fails.

## Configuration

Every setting can be overridden by environment variable (in `docker-compose.yml` or your shell).

| Property | Env var | Default | Meaning |
|---|---|---|---|
| `scan.worker-pool-size` | `SCAN_WORKERPOOLSIZE` | `8` | nmap processes running at once |
| `scan.queue-capacity` | `SCAN_QUEUECAPACITY` | `100` | scans waiting for a worker; beyond this, `503` |
| `scan.default-port-range` | `SCAN_DEFAULTPORTRANGE` | `1-1024` | used when a request has no `portRange` |
| `scan.default-scan-type` | `SCAN_DEFAULTSCANTYPE` | `TCP_CONNECT` | used when a request has no `scanType` |
| `scan.scan-timeout` | `SCAN_SCANTIMEOUT` | `120s` | per scan; nmap is killed after this |
| `scan.resolve-timeout` | `SCAN_RESOLVETIMEOUT` | `5s` | DNS lookup before each scan |
| `scan.max-targets-per-request` | `SCAN_MAXTARGETSPERREQUEST` | `20` | larger requests get `400` |
| `scan.history-page-size-max` | `SCAN_HISTORYPAGESIZEMAX` | `100` | cap on `?limit=` |
| `spring.datasource.url` | `SPRING_DATASOURCE_URL` | (compose sets it) | Postgres JDBC URL |

Metrics: `GET /actuator/prometheus` (`portscan_scans_submitted_total`,
`portscan_scans_completed_total`, `portscan_scans_failed_total{reason}`,
`portscan_scan_duration_seconds`, `portscan_queue_depth`, `portscan_workers_active`). Only
`health`, `info`, `metrics` and `prometheus` are exposed.

---

## Scan type and container privileges

**The default scan type is `TCP_CONNECT` (`nmap -sT`), and the container runs as an
unprivileged user (uid 10001) with every Linux capability dropped (`cap_drop: [ALL]`).** A
connect scan completes a normal TCP handshake with `connect()`, which any process may do. A
security tool that needs no privileges should hold none.

`TCP_SYN` (`nmap -sS`) is faster and quieter (it never completes the handshake), but it crafts
raw packets, which needs root **and** `CAP_NET_RAW`. Requesting it from the default container
fails cleanly rather than opaquely:

```json
{"status":"FAILED","scanType":"TCP_SYN","failureReason":"insufficient_privilege: this scan type needs raw sockets (root with CAP_NET_RAW) and the service runs unprivileged; use TCP_CONNECT, or see README 'Scan type and container privileges'. nmap said: You requested a scan type which requires root privileges.\nQUITTING!"}
```

To enable SYN scans, uncomment **both** lines in the `api` service of `docker-compose.yml`:

```yaml
    user: "0:0"
    cap_add: [NET_RAW]
```

`cap_add: [NET_RAW]` on its own is not enough: a non-root process never holds capabilities in
its effective set, whatever the container is granted. This trades away the non-root default,
which is why it is opt-in. `UDP` scans have the same requirement. (Verified against this image;
see DECISIONS.md D-08 for the matrix.)

---

## Deliberately out of scope

Each of these is a real requirement for production and a deliberate omission here.

- **Authentication / authorisation**: a Spring Security filter chain in front of `/api/**`
  (OIDC or mTLS); per-target authorisation belongs in `ScanService.submit`.
- **Multi-tenancy**: a `tenant_id` on `host`, scoping every `ScanStore` query; part of `host`'s
  unique key.
- **Per-caller rate limiting**: at the gateway, or a token bucket keyed by caller in front of
  `ScanService.submit`. Today only the global queue bound (503) protects the service.
- **Scheduled / recurring scans**: a scheduler that calls `ScanService.submit`; the diff
  endpoint already answers "what changed since last time".
- **Distributed / durable queue**: replace `ScanWorkerPool`'s in-memory queue with
  SQS/Kafka/Postgres `SKIP LOCKED`; workers become a separate deployment (DESIGN.md).
- **Retries on failure**: in `ScanWorkerPool.runScan`, for transient reasons only (DECISIONS D-23).
- **UI**: a separate client of this API.
- **Caching**: on the read path, keyed by host, invalidated on scan completion (DESIGN.md).
- Also out: OS detection, traceroute, NSE scripts, service-version detection (`-sV`, one line in
  `NmapCommandBuilder`), Kubernetes/Helm manifests, CI pipelines.

## Responsible use

**Only scan hosts you own or are explicitly authorised to scan.** Unauthorised port scanning
can breach acceptable-use policies and, in some jurisdictions, the law. The examples here scan
only containers on your own machine. For a public target, use `scanme.nmap.org`, which the Nmap
project maintains for exactly this purpose, and keep the volume modest.

## AI assistance

The implementation, tests and documentation were written with an AI coding assistant (Claude
Code) working from the author's detailed build specification; the architecture and design
decisions are the author's, and three places where real nmap output contradicted the
specification were found by running it (DECISIONS.md D-17 to D-19).
