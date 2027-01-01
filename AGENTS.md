# AGENTS.md

**tor-pool** runs a pool of `tor` instances in one container, behind one proxy endpoint, a REST API and a dashboard. It is one Go
binary that runs as PID 1. The goal behind everything: **a caller stays on one instance until it asks to rotate.** Its main user is
[lncrawl/scraper](https://github.com/lncrawl/scraper). [lncrawl/tor-proxy](https://github.com/lncrawl/tor-proxy) is a separate
project: copy nothing between the two.

## Commands

```bash
gofmt -l . && go vet ./... && go test ./...   # the gate. gofmt must print nothing
docker run --rm -v "$PWD":/app -w /app golangci/golangci-lint golangci-lint run
docker compose up -d --build && docker compose logs --tail 50
```

It runs only in Docker. A change is done after the gate, golangci-lint, and a container run that uses what you touched. Tests use a
fake tor (`internal/tortest`), never the network. More is in [docs/development.md](docs/development.md).

## Skills

In `.claude/skills/<name>/SKILL.md`: `tor-control` before anything that touches a control port, and `releasing` before a release or a
change to the workflows.

## Where things are

```text
cmd/torpool/      the entry point
internal/config/  settings, defaults, validation. The only place for a default
internal/tor/     torrc, the control port, SOCKS, the tor processes
internal/pool/    the states of an instance, sessions, assignment, remediation, burns
internal/proxy/   the SOCKS5 and HTTP listeners
internal/auth/    credentials, tokens, scopes
internal/server/  the API, the event stream, the dashboard files
internal/stats/   time series and the audit log
web/              the dashboard (React, AntD, Recharts)
```

## Conventions

- Wrap errors with `fmt.Errorf("doing x: %w", err)`, and compare with `errors.Is` or `errors.As`. Validation collects all problems
  with `errors.Join`.
- `log/slog` with attributes. An instance is always the attribute `instance`.
- Hold a mutex briefly, never across a network call or a wait for a process. Every goroutine ends with its `context.Context`.
- No dependency without a reason. Read `internal/auth/jwt.go` before you touch the tokens, and keep its negative tests.
- Docs name the constant that holds a number, and do not repeat the number. Their links are relative, and `docs.yml` checks them.
- A comment says why, never what.
- `CHANGELOG.md` becomes the release notes. Never wrap a line in it. An entry is a bold sentence and the shortest reason that would stop
  someone from undoing it.
- **Never commit or push unless the user asks for it in that moment.** Draft the message instead: an imperative subject without a type
  prefix, bullets for a change that is not trivial, no AI attribution.

## Invariants

Breaking one gives a container that looks healthy and is not. Code cites them by number, so **never renumber**.

1. **Listeners bind `0.0.0.0` in the container.** What is exposed is decided where the port is published.
2. **The SOCKS and control ports of an instance are loopback, and never published.** They have no password.
3. **A wipe waits until the tor process has exited** before it deletes the `DataDirectory`.
4. **A proxy connection stays on its instance for life.** Rotation affects new connections only, so a client drops its kept-alive ones
   after it. This is the most common mistake in an integration.
5. **`NEWNYM` has a cooldown that tor does not report.** Inside it tor answers `250 OK` and does nothing. Use `Control.Newnym`, which
   waits, on the one long-lived connection of the instance. It also retires nothing by itself: a rotation has to close the old circuits
   (`CloseRetiredCircuits`).
6. **A circuit with *any* stream on it carries a request**, also in `SENTCONNECT` or `RESOLVE_WAIT`. Closing it fails that request. Which
   circuits are busy, and where the instance goes out, are two questions (`tor-control` skill).
7. **A rotation is not blamed for the failures it causes.** `Pool.RecordFailure` drops those in its window and a grace period.
8. **Rotate one instance at a time.**
9. **One instance is not one exit IP.** Tor holds several circuits and picks for each stream. `ConfluxEnabled 0` and `PIN_EXIT_RELAY` reduce
   it. An exit without a stream on it is a guess: keep `confirmed`, and never let a guess replace a confirmed exit.
10. **Tor can stall while it starts, with a healthy process.** `BOOTSTRAP_STALL_TIMEOUT` counts time without progress, never time in all.
11. **Session keys are not trusted**, with or without authentication, and any valid token may use any key. Bound the table
    (`MAX_SESSIONS`), and never put a key into a log message, a torrc or a command without escaping it.
12. **The ports of instances must not meet those of the listeners.** `internal/config` checks it at the start and at every resize: add a new
    listener there. An index maps to fixed ports, so indexes are reused, never counted upwards.
13. **The size of the pool changes while it runs.** Never keep a slice of instances or an index. What exists for each instance follows
    `Fleet.OnChange`, not `POOL_SIZE`.
14. **Nothing on a request path may wait for a control port**, nor take the mutex of the credential store, which sits behind an fsync.
    Pollers give up instead of queueing, and the slow half of a rotation runs in the background.
15. **Authentication is closed by default, because the routes are a table.** Each names a scope, and a test walks the table. Never register a
    handler outside of it. Public are only `/health`, `/metrics`, login, status and the static files.
16. **`AUTH_DISABLED` is no second code path.** The routes and the guard stay, and `internal/auth` stops refusing. Only the listeners read the
    flag themselves, as they challenge before they verify. A username that is sent is still the session key. The dashboard waits for "nothing
    to connect with", not for "no token".
17. **The credential is a header, never a cookie.** Where none is asked for (login, and everything under `AUTH_DISABLED`), `Server.protect`
    refuses requests from other sites, and an open pool answers only to a known `Host` (`ALLOWED_HOSTS`). Do not check `Host` with
    authentication on, nor for `/health` and `/metrics`. Nothing here encrypts, so keep the advice to publish on loopback.
18. **A refused credential is logged, never an event.** The ring of events is bounded, and a guesser would flush it. Only what an operator does
    is an event.
19. **A generated credential is base62, drawn by rejection sampling** (`randomBase62`), not with `%`, and not base64url.
20. **A failure report counts by its kind.** A rate limit follows the traffic and not the exit, so `KindRateLimited` stays out of the two paths
    that act on one report. A captcha quarantines in two. Changing `baselineWeight` changes every pool that sends no `kind`. The endpoint
    accepts a `POST` without a body and unknown text, both as `KindOther`.
21. **What is promised about weights holds at every `QUARANTINE_FAILURES`**, so test over a range of it. No single report crosses the
    threshold, except when it is 1. `QUARANTINE_CONSECUTIVE` does not look at the kind, so never call a weight *the* threshold.
22. **A scheduled rotation yields to sessions.** `EXIT_TTL` is how long an *unused* exit lives at least. An instance with a session, idle or not,
    waits. The clock starts again at each attempt (`endRotation`), also a failed one, and at a restart (`resetExitAge`).
23. **One job owns an instance at a time** (`internal/pool/state.go`). A job that was replaced stops with `ErrSuperseded` and changes nothing.
24. **A retired instance never starts again**, as its ports go to another. `Close` retires, not `Stop`, and the index stays reserved until the
    process has exited.
25. **Nothing an open pool hands out outlives `AUTH_DISABLED`.** Its JWTs are signed with a key that dies with the process, and `Mint` refuses.
26. **What an untrusted party sends is bounded before it is kept**, also the response headers of a site. `http.ReadRequest` and
    `http.ReadResponse` have no limit, so each read sits on an `io.LimitedReader` that is reset for each message and lifted for the body.
27. **A destination that is down counts once per window against an instance**, not once per try. The first failure counts, since an exit that
    resolves nothing fails for all. A general failure or a timeout is about the path, and always counts.
28. **A probe is neither traffic nor a failure report.** It pins no session, and calls neither `RecordSuccess` nor `health.recordFailure`. It
    condemns an instance only after another one reached the target. Never wait for one in `RecordFailure`. A result belongs to one exit
    (`newIdentity`).
29. **What one site refuses is remembered for that site, and scored only for its first exit** (`internal/pool/burns.go`), or a site that refuses
    all of Tor quarantines the pool. Burns go by exit *IP*, only from a confirmed exit, and are bounded and expire. `freshExit` helps a site
    with none left: it is limited in rate, and yields to any rotation.
30. **The audit log is written behind the request path, and losing its file is never fatal.** `EventLog.Add` only wakes the writer and never
    takes the mutex of the journal. After a failed append the next write replaces the file whole. Numbers go on from the file.
