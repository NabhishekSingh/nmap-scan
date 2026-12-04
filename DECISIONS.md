# Decisions

Append-only. One entry per decision: what was chosen, why, what was rejected, and what would
flip it. Entries marked **(deviation)** depart from the original build spec because real nmap
output contradicted an assumption in it; each says what the spec said and why it changed.

---

## D-01 · Java 21
Decision: Java 21 (LTS). Records for values, sealed-free plain classes for behaviour.
Why: the author's strongest language, which matters when the code is defended and modified
live. Records make the domain model and DTOs short; virtual threads drain process pipes cheaply.
Rejected: Go (smaller binary, natural fit for process wrangling) and Python (fastest to write).
Would change if: the team owning it works in a different language; nothing here is Java-specific.

## D-02 · Spring Boot 3.3 with Maven
Decision: Spring Boot 3.3.x, built with Maven.
Why: mature and legible; Actuator gives health and Prometheus metrics for free; Maven's POM
reads aloud more easily than a Gradle Kotlin DSL.
Rejected: Quarkus/Micronaut (faster startup, less familiar to most reviewers); Gradle.
Would change if: startup time or memory mattered, e.g. scale-to-zero workers.

## D-03 · PostgreSQL 16
Decision: Postgres, schema `host -> scan -> port_result`.
Why: the data is relational and queried relationally ("last two completed scans of host X").
JSONB keeps the raw output next to the parsed rows. `INET` types the resolved address.
Official image, and Testcontainers runs the same engine in tests.
Rejected: a document store (history and diff queries become application code); SQLite (no
concurrent writers from the worker pool).
Would change if: history volume outgrew a single Postgres. See DESIGN.md, "Storage at scale".

## D-04 · Flyway owns the schema; Hibernate only validates
Decision: `V1__init.sql` creates the schema; `ddl-auto: validate`.
Why: the schema is a reviewed artefact with comments explaining each column. Validation makes
entity/schema drift fail at startup instead of at the first query.
Rejected: `ddl-auto: update` (schema becomes an accident of the entity classes).
Would change if: never, for a service with real data.

## D-05 · Asynchronous execution: accept, then poll
Decision: `POST /scans` queues and returns immediately; clients poll `GET /scans/{id}`.
Why: a scan takes seconds to minutes. Holding an HTTP request open that long ties up
connections and fails on any proxy timeout.
Rejected: synchronous scans (simple, but breaks on real port ranges); webhooks/SSE (more
moving parts than a debugging tool needs).
Would change if: scans became sub-second, or clients needed push notification.

## D-06 · 202 Accepted rather than 201 Created
Decision: `POST /scans` returns 202.
Why: the scan is accepted and pending, not created in its final state.
Rejected: 201 with a Location header, which implies the resource is complete. (One request can
also create several scans, so there is no single Location.)
Would change if: scans became fast enough to complete synchronously (<1s), which they are not
for any realistic port range.

## D-07 · Default scan type TCP_CONNECT; container runs non-root with no capabilities
Decision: the default is `nmap -sT`. The image runs as uid 10001; compose sets `cap_drop: [ALL]`.
Why: a connect scan uses ordinary `connect()` calls and needs no privileges, so a security
tool can run with none. A compromise of the API process gets no raw sockets.
Rejected: SYN scan by default (faster and quieter, but needs root plus `CAP_NET_RAW`).
Would change if: scan throughput became the bottleneck and the deployment could isolate a
privileged scanner tier from the API (see DESIGN.md).

## D-08 · TCP_SYN is supported, opt-in, and fails with a typed reason
Decision: `TCP_SYN` (`-sS`) is accepted; without privileges the scan fails with
`failure_reason = "insufficient_privilege: ..."`, naming the fix.
Why: an opaque "nmap exited with 1" teaches nobody anything. Enabling SYN takes two
compose lines: `user: "0:0"` and `cap_add: [NET_RAW]`.
Note: Docker's default capability set already includes `NET_RAW`, so `cap_add` alone
changes nothing for a non-root user: a process running as a uid other than 0 never holds
capabilities in its effective set. What actually blocks SYN here is the non-root user (and
our `cap_drop: [ALL]`). Hence both lines. Verified with this image's nmap 7.80:

| Container runs as | Capabilities | `nmap -sS` result |
|---|---|---|
| uid 10001 | default + `NET_RAW` | "requires root privileges" -> `insufficient_privilege` |
| root | `cap_drop: [ALL]` only | "dnet: Failed to open device eth0" -> `insufficient_privilege` |
| root | `cap_drop: [ALL]` + `cap_add: [NET_RAW]` | SYN scan completes |
Rejected: `setcap cap_net_raw+eip` on the nmap binary (keeps uid 10001, but with
`cap_drop: [ALL]` the kernel refuses to exec a binary whose file capabilities exceed the
bounding set, which would break the default TCP_CONNECT path too).
Would change if: SYN became the default, in which case it belongs in a separate scanner image.

## D-09 · argv-array execution, never a shell
Decision: `ProcessBuilder(List<String>)`; `NmapCommandBuilder` returns a List, never a String.
Why: with no shell there is no shell syntax to inject. `;`, `&&`, `$()` and backticks are
inert characters in a single argv element.
Rejected: `sh -c` with quoting/escaping (one missed case away from RCE).
Would change if: never.

## D-10 · Allowlist validation, not a denylist
Decision: a target must be a strict dotted-quad IPv4, an IPv6 literal, or a hostname matching
`LABEL(\.LABEL)*\.?` where a label is `[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?`.
**The allowlist regex is the defence**, not a list of bad characters.
Why: a denylist fails open: forget one character, or one encoding, and it passes. An allowlist
fails closed. Every accepted form starts with a letter, digit or `:`, so a target can never
begin with `-` and be read by nmap as an option (argv injection needs no shell).
Validation does no I/O: `InetAddress` is only consulted for strings already shaped like IPv6
literals, which it parses without a DNS fallback.
Rejected: denylisting `;|&$\`` and friends; letting `InetAddress.getByName` "validate" (it
resolves DNS, and accepts forms such as `127.1`).
Would change if: we needed IDN input; then convert to punycode first and validate the result.

## D-11 · Defence in depth: validation *and* argv execution
Decision: both, and neither is treated as sufficient alone.
Why: the validator stops option injection (`-oN /etc/passwd` has no shell metacharacters);
argv execution stops shell injection even if the validator had a bug. Different failure modes.
Rejected: relying on either alone.

## D-12 · Scan the resolved IP, not the hostname
Decision: `HostResolver` resolves once per scan (5s timeout); nmap is given that address.
Why: if nmap resolved the name again, it could scan a different machine than the one stored
in `scan.resolved_ip`, and the diff's `resolvedIpChanged` would be wrong.
Rejected: passing the hostname through (one resolution fewer, but two sources of truth).
Would change if: we needed nmap's own multi-address handling for one name.

## D-13 · The `port_range` column
Decision: every scan stores the range it actually scanned.
Why: the single most important column. Without it, a diff cannot tell "this port closed" from
"we didn't look at this port this time". The diff compares only the intersection of ranges.
Rejected: inferring coverage from which ports have rows (nmap doesn't report every port).

## D-14 · `resolved_ip` and `nmap_version` columns
Decision: store both per scan.
Why: a hostname can move to a different machine between scans; a diff across that is
misleading, so it is flagged (`resolvedIpChanged`). A diff spanning an nmap upgrade may be a
tool artefact. The version is stored and shown per scan; surfacing a `nmapVersionChanged` flag
in the diff is a three-line change if wanted.

## D-15 · Store both raw output (JSONB) and parsed rows
Decision: `scan.raw_output` holds `{format, exitCode, elapsedMs, xml}`; `port_result` holds
parsed rows.
Why: rows serve queries. The raw XML lets a future parser fix be replayed against historical
scans; D-18 is exactly that kind of fix. The XML sits in a small JSON envelope because the
column is JSONB, and the envelope carries the exit code and timing alongside it.
Rejected: rows only (bugs in the parser destroy history irrecoverably); raw only (every query
re-parses XML).
Would change if: storage cost bit; then move raw output to object storage and keep a pointer.

## D-16 · A pure `DiffCalculator`; callers choose the scans
Decision: `DiffCalculator` is a final class with no dependencies, no I/O and no clock.
`ScanService.diffForTarget` (latest two) and `ScanService.diffBetween` (two ids) both call it.
Why: the most-examined code in the service is testable as plain function calls. "Diff two
arbitrary scans" is the likeliest change request, so it exists from day one.
Rejected: diff logic in SQL (hard to test, hard to read); a calculator that loads its own data.

## D-17 · Absence is "unknown", not "changed": for ports, services and versions (deviation, minor)
Decision: a port reported by only one scan is skipped. A service or version that is null
(not reported) on one side is not a change either.
Spec said: "states equal, service differs -> SERVICE_CHANGED".
Why it changed: nmap names services for individually listed ports but not for ports folded
into `<extraports>`. The same CLOSED port is `{service: "radec-corp"}` in a 5-port scan and
`{service: null}` in a 10,000-port scan. A literal "differs" check reported four spurious
SERVICE_CHANGED entries in a real run. "Unknown is not a change" is the same rule the spec
already applies to ports.
Would change if: we needed to report "service detection stopped working", which would be a
separate flag.

## D-18 · Expand nmap's `<extraports>` into port rows (deviation)
Decision: `NmapXmlParser` turns `<extraports state="closed" count="1021">` into one row per
folded port, when it can tell which ports those are.
Spec said: "nmap omits ports it didn't report on; absence is unknown".
Why it changed: nmap does not omit them; it folds ports that share the majority state into
one summary element. Under the spec's rule, a port moving into or out of that majority
(the exact firewall change the user story asks about) is present on one side only and gets
skipped. A real two-scan run showed an empty diff for a port that opened and one that closed.
How: nmap 7.9x lists the folded ports in `extrareasons@ports`. nmap 7.80 (the version in the
runtime image) does not; with a single folded state, every scanned port (`scaninfo@services`)
not listed individually must be in it. With several folded states and no port lists, those
ports stay out: unknown, never "closed".
Cost: a 1-1024 scan stores ~1024 rows instead of ~3. See D-34.
Rejected: scanning with debug flags that disable folding (corrupts `-oX -` on stdout).

## D-19 · Strip nmap's literal DOCTYPE, keep `disallow-doctype-decl` (deviation)
Decision: before parsing, remove exactly the string `<!DOCTYPE nmaprun>`; keep every XXE
setting from the spec, including `disallow-doctype-decl = true`.
Spec said: enable `disallow-doctype-decl`.
Why it changed: every real nmap XML document contains `<!DOCTYPE nmaprun>`, so the spec's
settings reject every real scan as a parse error (hand-written fixtures without a DOCTYPE would
hide this). Stripping that one literal keeps the strongest setting: any *other* DOCTYPE, such
as one declaring entities, still fails, and a test proves it.
Rejected: allowing DOCTYPEs and relying on the external-entity flags alone (weaker).

## D-20 · A host nmap gave up on is TIMED_OUT, not an empty COMPLETED scan
Decision: host `up` with no `<ports>` element means TIMEOUT.
Why: with `-Pn`, nmap 7.80 reports a host that hit `--host-timeout` as "up", with no ports and
exit code 0. Stored as COMPLETED with zero ports, it would become the "latest scan" and every
later diff would compare against nothing. (Host `down` with no ports is a real, completed
answer; with `-Pn` nmap never says "down".)

## D-21 · `-Pn`: skip host discovery
Decision: always pass `-Pn`.
Why: firewall debugging is the use case, and many hosts drop ICMP. Without `-Pn` nmap would
call them "down" and scan no ports at all. An unreachable host instead shows every port
FILTERED, which is the honest answer.
Rejected: host discovery (faster on dead hosts, wrong answer on firewalled ones).

## D-22 · Load shedding over unbounded queue growth
Decision: fixed worker pool + bounded `ArrayBlockingQueue`. A full queue marks the scan
FAILED(`queue_full`) and returns 503 with `Retry-After`.
Why: callers get a fast, honest failure rather than a silent multi-minute wait. For a
debugging tool that is the right way round. Memory stays bounded.
Rejected: unbounded queue (latency and memory grow without limit); `CallerRunsPolicy` (runs
nmap on a Tomcat thread, holding the HTTP request for minutes).
Would change if: scans were batch jobs nobody waits on; then a durable queue (DESIGN.md).

## D-23 · No retries on failed scans
Decision: a failed or timed-out scan stays failed; the caller resubmits.
Why: most failures are deterministic (unresolvable, insufficient privilege, a host that always
times out); retrying them burns worker time. A timeout retried automatically doubles the load
on exactly the targets that are already slow.
Would change if: transient failures (DNS flaps) showed up in `portscan_scans_failed_total`;
then retry `unresolvable` once with backoff, in the worker.

## D-24 · All-or-nothing target validation
Decision: if any target is invalid, the whole request is rejected and nothing is queued. The
size limit is checked before validation.
Why: easier to reason about than partial success. The caller gets one error naming the
offender instead of a mixed response to untangle. Size first: it is cheap and stops a huge
request before any work.
Rejected: per-target results with partial acceptance.

## D-25 · Idempotency: reuse an in-flight scan
Decision: if a QUEUED or RUNNING scan exists for the same host, scan type and port range,
return its id with `deduplicated: true`.
Why: a double-clicked button or a retried request should not run nmap twice. It also makes a
503 safe to retry: already-queued targets dedupe.
Known gap: two simultaneous requests can both miss the check and both insert (the index is
not unique).
Would change if: duplicates mattered; make `idx_scan_host_active` a UNIQUE partial index on
`(host_id, scan_type, port_range)` and catch the violation.

## D-26 · Fewer than two scans is 200 `insufficientHistory`, not 404
Decision: `GET /hosts/{t}/diff` with 0 or 1 completed scans returns 200, `insufficientHistory:
true`, empty `changes`. 404 only for a host never submitted.
Why: "nothing to compare yet" is a valid answer about a host that exists. A 404 would make
clients treat a normal state as an error and would be indistinguishable from a typo.

## D-27 · Restart reconciliation fails QUEUED as well as RUNNING scans
Decision: on `ApplicationReadyEvent`, scans requested before this JVM started and still
QUEUED/RUNNING become FAILED(`orphaned_by_restart`).
Why: the in-memory queue and nmap children died with the old process. The spec named RUNNING;
QUEUED rows are just as dead, and the idempotency check would hand their ids out forever.
Assumes: a single instance. With several, this would fail another instance's live scans; the
fix is a worker lease/heartbeat column (DESIGN.md).

## D-28 · UUID scan ids
Decision: `scan.id` is a random UUID generated in Java.
Why: client-visible ids that leak no volume information and can be generated before insert.
Rejected: BIGSERIAL (reveals how many scans exist; guessable).

## D-29 · Partial indexes, queried with literal predicates
Decision: `idx_scan_host_completed ... WHERE status = 'COMPLETED'` and
`idx_scan_host_active ... WHERE status IN ('QUEUED','RUNNING')`; the queries that use them are
native SQL repeating those predicates as literals.
Why: failed scans are excluded from history and diffs at the query layer, and the indexes stay
small. Postgres only uses a partial index when it can prove the query predicate implies the
index predicate, which it cannot do through a bound parameter.

## D-30 · `InetAddress` mapped natively to INET
Decision: `@JdbcTypeCode(SqlTypes.INET) InetAddress resolvedIp`.
Why: shorter to explain than either option in the spec (a String column with a `::inet` cast,
or a custom converter): Hibernate 6 supports it out of the box, and the column stays typed.

## D-31 · One contiguous port range per scan
Decision: `PortRange(from, to)`; `"80"` means `80-80`. No `"22,80,443"` lists.
Why: intersection of two ranges is two lines and obviously correct, and intersection is what
makes the diff sound.
Would change if: users needed port sets; then `PortRange` becomes a sorted set of ranges and
`intersect` becomes a merge.

## D-32 · Host identity is the normalised target string
Decision: targets are stripped and lower-cased; that string is the host's identity. Read
endpoints normalise the path the same way.
Why: `Scanme.Nmap.org` and `scanme.nmap.org` share one history (DNS is case-insensitive).
Rejected: identity by resolved IP (one machine behind many names, or one name across many
machines, are both normal).
Known gap: `::1` and `0::1` are different hosts; `example.com.` and `example.com` too.

## D-33 · `IllegalArgumentException` maps to 400
Decision: bad port range, too many targets and bad paging throw `IllegalArgumentException`,
which the advice maps to 400 `invalid-request`.
Why: the spec allows two custom exceptions. Value types rejecting bad input with IAE is the
standard Java contract, and the only places one can reach a controller are input parsing. The
worker thread never surfaces exceptions to HTTP.
Would change if: an internal IAE ever leaked as a 400; then add an `InvalidRequestException`.

## D-34 · Store every port state, not just open ports
Decision: one `port_result` row per port with a known state (after D-18's expansion).
Why: CLOSED vs FILTERED is itself the answer when debugging a firewall, and the diff needs
both sides. A 1-1024 scan is ~1024 rows (~50 KB), written in ~11 batched round trips.
Would change if: scans of 1-65535 became common; then store a per-scan default state plus
deviations, the way nmap's `<extraports>` does (DESIGN.md).

## D-35 · Configuration, not constants
Decision: every tunable is a `scan.*` property bound to a validated record, overridable by
environment variable.
Why: "change the concurrency", "make the timeout configurable" become one-line edits, and bad
values fail at startup.

## D-36 · No service-version detection (`-sV`)
Decision: the command shape has no `-sV`.
Why: `-sV` multiplies scan time and sends application-level probes; the user story is about
reachability. Consequence: `VERSION_CHANGED` is implemented and tested, but stays quiet in
production until `-sV` is added (one line in `NmapCommandBuilder`).

## D-37 · Exactly two interfaces
Decision: `ScanExecutor` (implemented by `NmapScanExecutor`, faked by `FakeScanExecutor`) and
the `DiffCalculator` seam (a pure class; it needs no interface to be substituted in tests).
`HostResolver`, `ScanStore` and the rest are concrete classes.
Why: an interface with one implementation and no test double is ceremony. Integration tests
avoid DNS by using IP literals and `localhost`, so `HostResolver` needs no fake.

## D-38 · Testcontainers 1.21.4, overriding Boot 3.3's managed version
Decision: `<testcontainers.version>1.21.4</testcontainers.version>`.
Why: Docker Engine 29 raised its minimum API version; the 1.19.x line Boot 3.3 manages fails
with "client version 1.32 is too old".

## D-39 · Integration tests are tagged and run by `mvn verify`
Decision: `*IT` classes carry `@Tag("integration")`; surefire excludes the tag, failsafe runs it.
Why: `mvn test` stays well under 10 seconds with no Docker socket; integration tests run on
demand or in CI.

## D-40 · Failure reasons beyond the spec's list
Decision: in addition to `timeout`, `unresolvable`, `nmap_error`, `queue_full`, `parse_error`
and `orphaned_by_restart`, there are `insufficient_privilege`, `interrupted` (graceful
shutdown mid-scan) and `internal_error`.
Why: the privilege failure is a typed outcome (D-08); an interrupted scan is not an nmap fault
and should not inflate the `nmap_error` alert. All reasons are pre-registered at zero.

## D-41 · Host port is overridable: `${API_PORT:-8080}:8080`
Decision: compose publishes 8080 by default; `API_PORT=18080 docker compose up` moves it.
Why: 8080 is a popular port; the demo machine already had something on it. The compose
project name is pinned (`name: portscan`) so the network is always `portscan_default`.
