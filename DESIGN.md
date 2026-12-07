# Design

> A million requests per second is a read-path number, not a scanning number. A scan takes
> seconds to minutes and is bounded by the network and the target. The architecture's job is
> to separate the read path — which is cacheable, stateless and genuinely scales horizontally
> — from the scan path, which is physically rate-limited, and to put a durable queue between
> them that absorbs the difference.

![Port Scan History Service at 1M requests per second](docs/architecture-at-scale.png)

*The target architecture, and the subject of sections 2–5 and 7. The read funnel across the top
is where the million requests per second actually land; the scan path below it is sized in scans
per day, because that is the unit the physics allows.*

There are two diagrams. This one is where the service is going; [the one in section 1](docs/architecture.png)
is what this repository builds and runs today. Both are committed as PNG and as editable SVG
source in [`docs/`](docs), and are regenerated with the one-liner at the end of this document.

---

## 1. Component overview (as built)

![Port Scan History Service as built](docs/architecture.png)

The same thing in text, for grepping:

```
 client
   │  HTTP/JSON, errors as application/problem+json
   ▼
 ScanController / HostController ── ApiExceptionHandler
   │
   ▼
 ScanService ── TargetValidator (allowlist; the security boundary)
   │     │
   │     └── DiffCalculator (pure function: no I/O, no clock, no Spring)
   │
   ├──▶ ScanStore ──▶ Postgres 16   host ─< scan ─< port_result   (Flyway-owned schema)
   │        ▲
   ▼        │
 ScanWorkerPool  (N threads, bounded queue; full -> scan FAILED(queue_full) + HTTP 503)
   │   per scan: mark RUNNING -> HostResolver -> ScanExecutor -> NmapXmlParser -> mark COMPLETED
   ▼
 ScanExecutor ◀── NmapScanExecutor: ProcessBuilder(argv), concurrent pipe drain, timeout + tree kill
   │                                    (FakeScanExecutor in integration tests)
   ▼
 nmap -oX - -Pn --host-timeout Ns -p A-B -sT <resolved-ip>      (uid 10001, cap_drop: ALL)
```

Two abstractions only: `ScanExecutor` (the process boundary) and `DiffCalculator` (the logic
that must be right). Everything else is a concrete class with one job, named for it.

**Request lifecycle.** `POST /scans` validates every target (all-or-nothing), upserts each host,
reuses an identical in-flight scan if there is one, otherwise commits a `QUEUED` row and hands
it to the pool, then returns 202. A worker marks it `RUNNING`, resolves the name once (that
address is stored *and* scanned), runs nmap with a hard timeout, parses the XML (whole or not
at all), and writes `COMPLETED` with one row per port, or `FAILED`/`TIMED_OUT` with a typed
reason. `GET /hosts/{t}/diff` loads two completed scans and asks `DiffCalculator`, which only
compares the ports both scans covered.

**Today's limits, stated plainly.** One instance; an in-memory queue (a crash loses queued
work, and startup reconciliation marks it failed); the worker pool shares a JVM with the API.
These are the right trade-offs for a single-team debugging tool and the wrong ones at scale.
The rest of this document is what changes.

---

## 2. Read path at scale

Reads are lookups of small, mostly immutable documents, which is the easy half.

- **Immutability is the main lever.** A `COMPLETED` scan never changes, and neither does the
  diff between two *specific* scan ids. `GET /scans/{id}` and `GET /hosts/{t}/diff?from=&to=`
  can be served with `Cache-Control: immutable` and an ETag and cached at the edge (CDN)
  forever. Only the "latest" views (`/hosts/{t}/scans`, `/hosts/{t}/diff` with no params)
  change, and only when a scan of that host completes.
- **Stateless API tier** behind a load balancer, autoscaled on CPU/RPS. Nothing in the API
  holds session state, so it scales horizontally without coordination.
- **Redis for hot hosts**: the latest diff and first history page per host, written through
  on scan completion. A few thousand hosts under active debugging is a tiny working set.
- **Read replicas** take cache misses; every read query is a per-host index lookup
  (`idx_scan_host_completed`).
- **Invalidation on scan completion**: the worker publishes `host X completed scan Y`; a
  subscriber purges `/hosts/X/*` at the CDN and refreshes Redis. Immutable URLs never need
  purging.

Rough numbers: at 1M req/s with a 99% edge hit rate, 10k req/s reach the API tier; at 95%
Redis hit rate behind that, ~500 req/s reach Postgres replicas as single-index lookups. Two
replicas handle that with room to spare.

## 3. Scan path at scale

Writes are the hard half, because each one is a real network operation against a real host.

- **Durable queue partitioned by target** (Kafka with key = host id, or SQS FIFO with message
  group = host). Partitioning by target gives per-target ordering, keeps one host's scans on
  one consumer, and makes per-target rate limits enforceable locally. It also replaces
  startup reconciliation: an unacknowledged message is redelivered.
- **Workers become their own deployment**, autoscaled on queue lag rather than CPU (a worker
  is mostly waiting on the network). Same `ScanExecutor` and parser; `ScanService.submit`
  just publishes instead of calling `ScanWorkerPool`.
- **Per-target rate limiting** (token bucket per resolved IP, in Redis): we must not become a
  DoS amplifier against one host because many callers ask about it at once. Idempotency
  already collapses identical in-flight requests; the bucket bounds the rest.
- **Worker leases** replace "fail everything older than this JVM": a `RUNNING` scan carries
  `worker_id` + `lease_until`, renewed while nmap runs; expired leases are re-queued. This is
  what makes more than one instance safe (DECISIONS D-27).
- **Privileged scanner tier, if SYN is ever the default**: a separate, network-isolated worker
  pool with `NET_RAW`, never co-located with the API. The API tier stays unprivileged.
- **Dedicated egress IPs** with reverse DNS and an abuse contact, so target owners can identify
  and allowlist the scanner.

## 4. Storage at scale

- **Shard by `host_id`.** Every query is per host (history, last two, diff), so a host's
  scans and port rows live together and no query crosses shards. Citus, or application-level
  sharding by hash of host id.
- **Store deviations, not every port.** Today a 1-1024 scan writes ~1024 `port_result` rows
  (~50 KB), because nmap's folded `<extraports>` are expanded so the diff can see them
  (DECISIONS D-18, D-34). At scale, store a per-scan default state (`closed`) plus the rows that
  differ from it, exactly as nmap's own output does: ~1024 rows become ~3. The diff expands on
  read; the API is unchanged.
- **Retention and rollup.** Keep raw XML 30 days (long enough to replay a parser fix), then
  move it to object storage. Keep port rows for 1 year; beyond that keep only scans where
  something changed (the diff against the previous scan was non-empty).
- **When to move history to a columnar store** (ClickHouse, BigQuery): when the questions
  become cross-host: "which hosts opened 3389 this week?", "fleet-wide FILTERED trend". Those
  are scans over millions of rows grouped by port, and they defeat per-host sharding. Feed it
  from the scan-completed event; Postgres stays the system of record for per-host reads.

## 5. Backpressure

Today: a fixed pool and a bounded queue. When the queue is full the request gets a 503 with
`Retry-After: 30` immediately, and the scan row is marked `FAILED(queue_full)` so nothing waits
silently. Retrying is safe because already-queued targets dedupe. That is load shedding over
unbounded growth (DECISIONS D-22): for a debugging tool, a fast "no" is better than a scan
that completes after the engineer has gone home.

At scale the same principle moves outward: admission control at submit time from queue lag
(reject when estimated wait > N minutes), per-caller quotas at the gateway, and a deadline on
each queued scan (drop it unstarted if it waited longer than anyone would care).

## 6. Failure modes

| Failure | What happens today | At scale |
|---|---|---|
| nmap hangs | Process timeout (`scan-timeout`) kills it and its children: `TIMED_OUT` | same |
| Target drops everything | `-Pn` scans anyway; ports `FILTERED`; `--host-timeout` caps it | same |
| Host times out inside nmap | nmap says host "up" with no ports: treated as `TIMED_OUT`, never as an empty result | same |
| DNS slow / NXDOMAIN | 5s resolve timeout: `FAILED(unresolvable)`, no nmap run | same |
| Truncated / garbled XML | Parser throws: `FAILED(parse_error)`, raw output kept for replay | same |
| SYN without privileges | `FAILED(insufficient_privilege)` naming the fix | n/a (separate tier) |
| Queue full | `503` + `FAILED(queue_full)` | admission control |
| API process killed mid-scan | Next startup: `FAILED(orphaned_by_restart)` | lease expiry re-queues |
| Graceful shutdown | Workers interrupted, nmap killed: `FAILED(interrupted)` | message un-acked, redelivered |
| Postgres down | Submit: 500. Worker can't record outcome: logged, reconciled at restart | replicas + failover |
| Duplicate submissions | Idempotent while in flight (small race, DECISIONS D-25) | unique partial index |
| Hostname moves to another IP | Diff flags `resolvedIpChanged: true` | same |
| nmap upgrade changes output | `nmap_version` stored per scan | flag version changes in the diff |

## 7. Capacity arithmetic

Measured while building this: 10,000 ports against a container on the same Docker network in
~0.23 s end to end (including writing 10,000 rows); 501 ports in ~40 ms; 100 ports against an
unreachable, all-filtered address in ~21 s. Those are the extremes: a nearby host that answers
immediately, and a host that drops everything. Real Internet targets sit in between: assume a
**mean of 20 s** and a **p99 at the 120 s timeout**.

A worker node is network-bound, not CPU-bound: a connect scan spends its life waiting for
SYN-ACKs. Assume **32 concurrent nmap processes per 4 vCPU / 8 GB node** (≈30-50 MB RSS each,
plus file-descriptor headroom; measure before trusting this).

```
scans/hour/node = concurrency × 3600 s / mean duration
                = 32 × 3600 / 20
                = 5,760 scans/hour/node

workers for N scans/day:
  N = 1,000,000/day  → 41,667/hour → 41,667 / 5,760 ≈ 7.2 → 8 nodes
  + 50% headroom for p99-heavy hours and node loss         → 12 nodes

worst case (every scan hits the 120 s timeout):
  32 × 3600 / 120 = 960 scans/hour/node → 44 nodes for the same N
```

So the scan tier is sized in tens of nodes for a million scans a day, and the queue absorbs
bursts: 41,667 scans queued in a burst drain in an hour at 12 nodes. Compare the read path: a
million *reads per second* is served mostly from cache. The scan tier never sees that number,
which is the point of the opening paragraph.

## 8. What to measure, what to page on

All exported at `/actuator/prometheus`.

**Page on:**
1. **Sustained growth of `portscan_queue_depth`** (e.g. positive slope for 10 minutes). Workers
   can't keep up: under-provisioned, or stuck. Every caller's latency is growing.
2. **Rate of `portscan_scans_failed_total{reason="timeout"}`** above baseline. Either the
   network path is degraded or nmap is hanging; either way results are not being produced.

**Ticket, not page:** `reason="nmap_error"` or `"parse_error"` (often an nmap upgrade, so check
`nmap_version`); `"insufficient_privilege"` (a misconfigured deployment); `"queue_full"` (capacity
planning); `portscan_scan_duration_seconds` p99 creeping toward the timeout;
`portscan_workers_active` pinned at the pool size (saturated, but not yet queueing).

**Not alerted:** `unresolvable` is usually user error.

## 9. Abuse controls

A port scanner as a service is an attack tool if it is exposed carelessly. Before this leaves a
single team:

- **Authentication and authorisation** on every endpoint; scans attributed to a caller.
- **Target ownership**: each tenant may scan only ranges and domains it has proven it controls
  (e.g. a DNS TXT record), checked in `ScanService.submit`.
- **Deny internal ranges by default**: RFC 1918, loopback, link-local, and especially cloud
  metadata (`169.254.169.254`), plus the service's own cluster CIDRs. Otherwise this is an SSRF
  primitive into our own network (the README demo scans the compose network on purpose). Check
  the **resolved IP**, after `HostResolver` in `ScanWorkerPool`, not the name, or DNS
  rebinding walks straight past it. Scanning the resolved address (DECISIONS D-12) keeps that
  check honest.
- **Rate limits per caller and per target** (section 3), so the service can't be pointed at
  one victim by many callers.
- **Audit log** of who scanned what, when, from which egress IP.
- **Identifiable egress** with reverse DNS and an abuse contact.
- Already in place: allowlist validation, argv execution, unprivileged connect scans, bounded
  queue, no NSE scripts or OS detection.

---

## 10. Regenerating the diagrams

`docs/architecture.svg` and `docs/architecture-at-scale.svg` are the sources; the PNGs beside
them are committed so the diagrams render on any Git host. Edit the SVG, then re-render with
the same container the rest of the project uses — no local toolchain required:

```bash
docker run --rm -e U="$(id -u):$(id -g)" -v "$PWD/docs:/d" alpine:3 sh -c \
  'apk add --no-cache rsvg-convert ttf-dejavu >/dev/null
   for f in architecture architecture-at-scale; do
     rsvg-convert -z 2 "/d/$f.svg" -o "/d/$f.png" && chown "$U" "/d/$f.png"
   done'
```
