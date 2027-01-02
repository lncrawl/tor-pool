# Changelog

All notable changes are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

`ghcr.io/lncrawl/tor-pool:latest` is the newest release below; `:edge` is the tip of `main`. See the [releasing notes](.claude/skills/releasing/SKILL.md) for what each tag means.

## [0.7.0] - 2027-01-02

### Added

- **All instances can be restarted at once**, with **Restart all** on the Instances page or `POST /api/pool/restart`. Instances that take no traffic restart first and together, so a pool that is down recovers without a restart of the container. The others follow one at a time, and the sweep stops if one does not come back, so the pool keeps serving.

### Fixed

- **A pool whose saved Tor state went bad recovers by itself.** An instance whose start stalls is now wiped at once. The first try used to keep the state, and when the healthcheck restarted the container before the second, every instance stalled at 0% again, for good.

## [0.6.0] - 2026-12-31

### Added

- **Idle instances are probed.** After `PROBE_INTERVAL` without traffic, 5 minutes by default, the pool opens a connection through an instance to `PROBE_TARGET` and closes it again without sending anything. That confirms the exit IP, which used to stay unknown until the first request, and a dead exit is replaced before a caller meets it. If no other instance reaches the target either, none is blamed. **This is the first traffic the pool makes on its own**, to `check.torproject.org:443` unless you change it. Set `PROBE_INTERVAL=0` to turn it off.
- **Instances that share an exit IP are reported** as `exit_shared_with` in the API, in the dashboard, and through the `torpool_distinct_exits` metric.
- **`probe` in each instance's API answer**, with `torpool_instance_probe_success` and `torpool_instance_probe_latency_ms`.
- **An exit that one site refuses stays in service for the others.** Send `host` with a `blocked` or `captcha` report, and with the rotation as `?host=`. The pool then keeps that site off the exit for `BURN_TTL`, 1 hour by default, where one strict site used to quarantine every instance. If a site has refused every exit, the pool gives one instance a new one. **A client that sends `host` has to rotate too**, since its reports alone no longer take the instance out of service. `scraper` does both from the release after 1.22.2. Set `BURN_TTL=0` to turn it off.
- **`burnt_sites` in each instance's API answer**, with a tag in the dashboard and `torpool_instance_burnt_sites`.
- **The audit log survives a restart.** It is kept in `events.jsonl` in `DATA_DIR`, bounded to the newest 2000 events, and "pool started" marks each start. **It names session keys and the sites that clients report**, so mind who gets a copy of the volume.
- **The dashboard links to the API docs.**

### Changed

- **Failed connections no longer quarantine an instance whose exit works.** A client going through a list of dead hosts could quarantine the whole pool in seconds. The pool now probes the instance first and drops those failures if it gets through. Captchas, blocks and unclassified reports still act at once.
- **`GET /api/events` returns up to 2000 events** with `limit`, and a larger number is cut to that. It was 200, and a larger number was ignored. The dashboard shows more of the log too.

## [0.5.1] - 2026-12-28

### Fixed

- **Session ports follow a resized pool.** Only the instances present at boot had one, yet the API gave out a `session_port` for every instance, so a browser on a newer one failed to connect. Growing the pool now opens the ports, shrinking it closes them, and `session_port` is left out when nothing is listening. **In Docker, publish a range that covers the largest size you resize to**, since the host only reaches published ports.
- **A resize is refused when its ports would collide with another listener**, as the same `POOL_SIZE` already was at boot. Such a pool grew by instances that could never start.

## [0.5.0] - 2026-12-27

### Security

- **Other websites can no longer drive an open pool through your browser.** With `AUTH_DISABLED`, which `compose.yml` sets, any page you had open could resize the pool, restart instances or read the session table. Cross-site requests are now refused, and an open pool answers only to an address, `localhost`, a name without a dot or one listed in the new `ALLOWED_HOSTS`. **If you reach an open pool under a domain name, add it to `ALLOWED_HOSTS`.** So does a reverse proxy that serves plain HTTP and rewrites `Host`, with authentication on or off.
- **Nothing issued while `AUTH_DISABLED` is set works after it is cleared.** A session from the login endpoint used to stay valid for `LOGIN_TTL`, and a token forever. Sessions now die with the process and `POST /api/tokens` answers `409` until authentication is on.
- **The HTTP proxy limits the size of response headers.** A site reached over plain HTTP, or the exit relay in front of it, could make the pool buffer without end.
- **`compose.yml` no longer falls back to `admin` / `admin`.** An unset `ADMIN_PASSWORD` generates one and prints it once, as the binary always did, and the sign-in form no longer suggests `admin`. **If you signed in with the default, set `ADMIN_PASSWORD` or read the new one from the log.**
- **A short `ADMIN_PASSWORD` or `PROXY_TOKEN` is reported at every boot.** Both are still accepted.
- **API request bodies and session keys are bounded**, and responses forbid framing and content sniffing.
- **Workflow jobs get read-only tokens** unless they publish.

### Fixed

- **A destination that is down no longer quarantines a healthy instance.** Retrying one dead link counted against the exit on every try; it now counts once per `FAILURE_WINDOW`.

## [0.4.1] - 2026-12-25

### Security

- **An empty `ADMIN_PASSWORD=` in `.env` now generates a password, as documented.** `compose.yml` turned it back into `admin`, so copying `.env.example` and setting `AUTH_DISABLED=false` left the dashboard open to the obvious guess. **If you deploy that way, set a password or read the new one from the log.**
- **The HTTP proxy limits the size of request headers.** One client could make it buffer without end.

### Fixed

- **Closing a dashboard tab can no longer crash the pool.** An event sent at that moment panicked and took every Tor process down with it.
- **An instance whose repair fails is tried again**, with a stronger step each time. One failed command or stalled bootstrap used to leave it out of service.
- **Restarts, resizes and repairs no longer trip over each other.** A retired instance could start again on ports that already belonged to its successor.
- **An operator's restart or release takes effect at once** instead of waiting for a repair that is in backoff.
- **Simultaneous first requests for a new session land on one instance** instead of several.
- **A quarantined instance no longer keeps the sessions pinned to it.**
- **The HTTP proxy survives servers that close idle connections**, answers `Expect: 100-continue`, and passes on responses that have no declared length. These gave a 502 or a hang.
- **Exits are no longer blamed for what they did not do**: a client that aborts its upload, or a destination that times out.
- **`docker stop` no longer waits for open dashboards**, and an API port that is already in use stops the boot instead of leaving a pool nobody can manage.

### Changed

- **Much less work per request.** Assigning a new session with a full table takes 5 µs instead of 1.2 ms, moving an instance's sessions takes 0.8 ms instead of 76 ms, and a proxied connection allocates a tenth of the memory.
- **Restarting an instance that another action is already working on may answer `409`.**
- **A session table that is full no longer evicts sessions with a request in flight** while an idle one is left.

## [0.4.0] - 2026-08-12

### Added

- **`EXIT_TTL` queues an instance for rotation once it has held one exit identity for too long**, defaulting to 3 hours. It catches the exit nothing reports: a relay a target site has quietly started scoring is not broken, so the failure ladder never hears about it and the instance keeps that IP indefinitely. **A queued instance rotates only once no session is pinned to it** — the clock never changes the exit IP under a caller that asked to be sticky — so it is a floor on an identity's age rather than a period, and `SESSION_TTL` is what frees an abandoned instance. One instance rotates at a time however many fall due together, and each instance reports `rotate_pending` so a queue held up by its sessions explains itself. Set `EXIT_TTL=0` for the previous behaviour, where an exit lasts until it fails or is rotated by hand.
- **`SESSION_PORT_BASE` — one credential-free SOCKS port per instance**, at base+N, for callers that cannot send a username. A browser is the case that forced it: Chrome refuses `--proxy-server` outright when the URL carries credentials, and Firefox cannot supply them either. Dropping the username instead would fall back to `DEFAULT_SESSION` and key by client IP, so a browser and the crawler reusing its work would land on two instances and two exit relays — and a clearance replayed from an address that did not earn it reads as the site refusing you. `GET /api/sessions/{key}` now answers with `session_port` so a caller is told its port rather than computing one from a setting it cannot see. Requires `AUTH_DISABLED` and refuses to start without it, since a credential-free port beside listeners that demand a password would undo them silently.

## [0.3.0] - 2026-07-31

### Added

- **`AUTH_DISABLED=true` turns off every credential check** — SOCKS5, the HTTP proxy's `407` and the API's bearer token — so a plain `socks5h://127.0.0.1:9250` works and the dashboard opens straight to the pool. **Only set it where nothing else can reach the ports**: whoever can open a socket gets your Tor bandwidth, the session table and the ability to restart instances. `GET /api/auth/status` reports whether authentication is required.
- **Typed failure reports.** `POST /api/sessions/{key}/failure` accepts `kind`: `captcha`, `blocked`, `rate_limited`, `transport` or `other`. A captcha means the exit IP is burnt, so two reports quarantine the instance; a 429 means the exit still works, so it counts for less than one and never trips `QUARANTINE_CONSECUTIVE`. `reason` still works, and a bodyless `POST` is still worth one ordinary failure.
- **`failure_score`, `quarantine_score` and `failures_by_kind`** in each instance's health, with matching `torpool_*` metrics — the score, not the report count, is what says how close an instance is to quarantine.
- **Documentation at [lncrawl.github.io/tor-pool](https://lncrawl.github.io/tor-pool/)**, built from `docs/` on every push to `main`.

### Changed

- **`compose.yml` defaults to `AUTH_DISABLED=true`**, since it publishes every port to `127.0.0.1`. **If you deploy from a checkout of this repo, set `AUTH_DISABLED=false` in your `.env` before upgrading** — a restart otherwise turns authentication off, and if you had widened a `*_PUBLISH` line the pool becomes reachable and unauthenticated in the same step. The image's own default is still `false`, so `docker run` and your own compose file are unaffected.
- **Tokens and token ids are base62** — `tp_` plus 22 alphanumerics instead of base64url. Same bits, no `-` or `_` for a terminal to word-break or a double-click to half-select. Tokens issued before this keep working.
- **`DELETE /api/sessions/{key}` needs `proxy`, not `admin`**, so a client can release the session it created. A scraper holds a `proxy` token by design, so until now every session it opened sat in its slot until `SESSION_TTL`, and enough of them ran the pool out of capacity. `GET /api/sessions` stays `admin`.

### Fixed

- **The dashboard no longer polls the session list from a hidden tab.** Opening Sessions started a 3-second `GET /api/sessions` loop that then ran for the life of the page.
- **The Python examples in `README.md` and `docs/scraper.md` run against `lncrawl-scraper` 1.x**, and the stickiness promise now names `PIN_EXIT_RELAY` — without it one instance can hand a caller more than one exit IP.

## [0.2.0] - 2026-07-29

Authentication. **Every existing caller breaks until it presents a credential** — see the migration note below.

### Breaking

- **The proxy password is now a credential.** The SOCKS5 username is still the session key, but the password — previously read and discarded — must be a token. A caller offering no credentials is refused during the SOCKS5 handshake, and the HTTP proxy answers `407` with a `Proxy-Authenticate` challenge.

  ```
  before   socks5h://my-session:x@host:9250
  after    socks5h://my-session:tp_7Kq2mXvR8nB4jL6wYtZaPc@host:9250
  ```

- **The REST API and dashboard require a credential.** `GET /health`, `GET /metrics`, `POST /api/auth/login` and the dashboard's static assets stay public; everything else under `/api/` answers `401`. An unmatched `/api/` path is authenticated before it `404`s, so the surface no longer reports which endpoints exist.

No released `lncrawl-scraper` is affected: its tor-pool support is still unreleased and carries a `token` field from the start.

**Migrating.** On the first boot after upgrading, a dashboard password and a `proxy`-scoped token are generated and printed once to the container log. Take the token and use it as the password in every proxy URL. To provision them from config instead, set `ADMIN_PASSWORD` and `PROXY_TOKEN`. Both live in `DATA_DIR`, so mount the volume or they are regenerated on every recreate.

### Added

- **Issued tokens.** Mint, name, scope and revoke credentials from the dashboard's new Tokens tab. Only a digest is stored, so a secret is shown exactly once. Revoking takes effect immediately — before the change reaches disk, so it cannot be undone by a restart.
- **Two scopes.** `proxy` covers traffic plus the session routes a caller uses to manage its own sessions; `admin` covers everything. Give a scraper `proxy`: under `admin` the credential in its config could also resize the pool and read every session key.
- **A sign-in screen**, and `ADMIN_USER`/`ADMIN_PASSWORD` to configure the operator login. Changing either invalidates every outstanding session immediately, which is the answer to a credential exposure — there is no separate "sign out everywhere".
- **`PROXY_TOKEN`**, a proxy credential fixed by configuration for deployments provisioned from files rather than by hand. Verified like any token but never persisted, so the environment stays authoritative.
- **`LOGIN_TTL` and `LOGIN_RATE_LIMIT`.** Repeated wrong passwords from one address are refused with `429`; a wrong username and a wrong password are answered identically.
- **`auth` events** in the audit log for sign-ins and for tokens issued or revoked. Refused *proxy* credentials are logged to stderr instead: the event ring is bounded, so one entry per rejected connection would let anyone flush the audit history in seconds.
- **Weekly rebuild of the moving image tags** against the current Alpine `tor`, so a Tor security release reaches users without waiting for a tor-pool release. It refreshes `edge`, `latest`, `X.Y` and `X`, never the exact `X.Y.Z` — that one promises the same bytes every time. Each target has to boot a pool and bootstrap a circuit before it is published.

### Fixed

- **A destination Tor was never going to reach no longer quarantines the instance.** Tor refuses a private or loopback address, and that refusal was scored against the instance — three requests for `127.0.0.1` were enough to quarantine a healthy one, and enough of them emptied the pool. The request is still counted as failed; only the remediation ladder is spared. Hostnames are unaffected, since a name that will not resolve genuinely can mean a broken circuit.
- **The SOCKS5 handshake has a read deadline.** A client that connected and sent one byte held a goroutine and a file descriptor indefinitely.
- **The HTTP proxy authenticates every request on a keep-alive connection**, not just the first, so a later request cannot ride on an earlier one's credential.

### Changed

- `DEFAULT_SESSION` now decides what happens when an *authenticated* caller names no session, rather than when a caller sends no credentials.
- A session key is still not a tenancy boundary: any valid token may claim any key, so sessions separate exit identities rather than callers. Now documented rather than implied.

## [0.1.0] - 2026-07-28

The first release with notes. The earlier `v0.0.x` tags were created automatically by every push to `main`, so their numbers counted pushes rather than changes and none of them was ever accompanied by an entry here — this release is also where that stopped.

### Added

- A pool of Tor instances in one container, behind a single sticky SOCKS5 and HTTP proxy endpoint.
- **Sticky sessions.** The SOCKS5 username (or `Proxy-Authorization` user) is a session key; a caller keeps the same instance, and so the same exit IP, until it rotates. Callers with no credentials are pinned by client IP.
- **Instant rotation.** `POST /api/sessions/{key}/rotate` reassigns a session to an already-built instance, skipping Tor's ~10s NEWNYM cooldown.
- **Failure-driven remediation.** Failures are counted per instance from transport errors and from client reports, and a bad instance escalates through new circuit → wipe-restart → restart with exponential backoff.
- **Management dashboard** with live updates over SSE: instance grid with per-instance actions, sessions view, filterable audit log, and timeline charts.
- **REST API** for instances, sessions, events and history, plus live pool resize.
- Prometheus metrics at `/metrics`, and a `/health` check that reports routability rather than process health.
- Multi-arch images (`linux/amd64`, `linux/arm64`) on `ghcr.io/lncrawl/tor-pool`.
- **`PIN_EXIT_RELAY`** locks each instance to a single exit relay, so one instance really is one exit IP until it rotates. Off by default: a pinned instance depends on one relay.
- **`BOOTSTRAP_STALL_TIMEOUT`** restarts an instance that stops making bootstrap progress, keeping its state on the first attempt and wiping it on the next.
- `exit_confirmed` and `pinned_exit` on the instance API, surfaced in the dashboard: an exit no traffic has used yet is shown as the guess it is.

### Changed

- **`latest` now means the newest release, not the last push to `main`.** Every push used to bump a patch tag and move `latest`, so a README fix became a version number and unreleased work reached everyone tracking `latest`. Pushes to `main` publish `edge`; releases are cut deliberately from `CHANGELOG.md`. The weekly rebuild is gone with it — `tor` now updates when you pull a newer image rather than on a timer.
- **Conflux is off by default** (`TOR_CONFLUX`). Each set Tor pre-builds has its own exit relay and successive requests land on different sets, so one instance handed a caller several exit IPs with no rotation at all.
- **`POST /api/instances/{id}/rotate` returns as soon as the instance is out of service**, finishing Tor's cooldown in the background, instead of holding the request open for up to ~13 seconds.

### Fixed

- **Rotation no longer drops requests in flight.** Retiring an instance's circuits spared only the ones carrying a *connected* stream, so a request still waiting for its exit to reach the destination had its circuit closed underneath it. Measured at 4–5% of requests failing while rotating under load, against 0% at rest. Any circuit with a stream on it is now left standing, whatever state that stream is in.
- **A rotation no longer quarantines the instance it rotated.** The failures a rotation causes were scored against the instance, so a few rotations were enough to quarantine a healthy one — whose remediation rotated it again. Failures inside an instance's own rotation window are no longer counted against it.
- **`POST /api/pool/rotate` keeps the pool serving.** It rotated every instance at once, leaving nothing to route to for a second or two. It now sweeps one instance at a time and returns immediately, reporting whether a sweep was already running.
- **The reported exit IP no longer jumps after a rotation.** Tor holds several exit-bearing circuits and builds more preemptively, and the API named whichever looked newest — an exit no traffic had used. Only a circuit carrying a stream now confirms an exit, an inferred one can never displace a confirmed one, and `exit_confirmed` says which it is.
- **A session is no longer routed to an instance that is mid-rotation.** Diverting covered the sessions pinned when the rotation began, but not the ones arriving during it.
- **A stalled bootstrap is now remediated.** Tor can wedge part-way through with a live process, which neither the supervisor nor the failure ladder catches, leaving the pool quietly under strength — instances were observed sitting at 45% indefinitely. See `BOOTSTRAP_STALL_TIMEOUT`.
- **The maintenance loop cannot be stalled by a control port.** The exit poll shared a loop with session sweeping and process supervision, and one instance's NEWNYM cooldown blocked all three for up to ten seconds — a pool-wide rotation, for tens of seconds. Control commands also had no I/O deadline, so a Tor that stopped answering wedged it forever.
- **HTTP proxy: keep-alive requests are routed individually.** A client sending requests for several hosts down one proxy connection had the second delivered to the first host. Each request is now routed and dialled on its own, which also means a rotation takes effect on the next plain request rather than when the client happens to reconnect.
- **HTTP proxy: IPv6 destinations work.** A bracketed literal was passed to Tor as a hostname to resolve.
- A control connection lost while Tor keeps running is redialled, instead of leaving an instance that serves traffic but can never be rotated or report its exit again.
- Rotating an instance that has not bootstrapped is refused with 409 rather than spending the NEWNYM cooldown on a Tor with no circuits — which silently swallowed the rotation asked for once it was ready.
- Rotating a session that lands back on its own instance (a one-instance pool, or one instance routable) now rotates that instance's circuit, instead of reporting success while changing nothing.
- Instance indexes are reused instead of counted upwards, so enough resizes can no longer hand an instance a SOCKS port that is another instance's control port.
- Remediation backoff grows with the attempts at the current rung, not with the instance's lifetime count — an instance that misbehaved last week no longer starts at maximum backoff.
- Retired instances no longer leave their per-instance counters behind, a resize honours `SPAWN_STAGGER`, `POST /api/instances/{id}/drain` answers 404 for an instance that does not exist, and `?newnym=1` is accepted alongside `?newnym=true`.
- Fixed data races on an instance's process handle during a restart, and on the NEWNYM cooldown timestamp.

[0.7.0]: https://github.com/lncrawl/tor-pool/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/lncrawl/tor-pool/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/lncrawl/tor-pool/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/lncrawl/tor-pool/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/lncrawl/tor-pool/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/lncrawl/tor-pool/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/lncrawl/tor-pool/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/lncrawl/tor-pool/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/lncrawl/tor-pool/releases/tag/v0.1.0
