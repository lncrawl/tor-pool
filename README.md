<div align="center">

# tor-pool

**A pool of Tor exits behind one sticky endpoint — that heals itself when an exit gets blocked.**

[![CI](https://github.com/lncrawl/tor-pool/actions/workflows/ci.yml/badge.svg)](https://github.com/lncrawl/tor-pool/actions/workflows/ci.yml)
[![Release](https://github.com/lncrawl/tor-pool/actions/workflows/release.yml/badge.svg)](https://github.com/lncrawl/tor-pool/actions/workflows/release.yml)
[![CodeQL](https://github.com/lncrawl/tor-pool/actions/workflows/codeql.yml/badge.svg)](https://github.com/lncrawl/tor-pool/actions/workflows/codeql.yml)
[![Docs](https://github.com/lncrawl/tor-pool/actions/workflows/docs.yml/badge.svg)](https://lncrawl.github.io/tor-pool/)
[![License](https://img.shields.io/github/license/lncrawl/tor-pool)](LICENSE)

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img alt="The tor-pool dashboard" src="docs/images/overview-light.png">
</picture>

One container runs several Tor instances behind **one** SOCKS5 or HTTP port. Each caller
stays on the same instance until it asks to move. When an exit starts failing, the pool
stops using it, moves its callers elsewhere, and repairs it.

- **Sticky by session.** The proxy username is a session key: same key, same instance.
- **Instant rotation.** Moving a session to an instance that is already connected takes
  milliseconds, not the ~10 seconds Tor makes you wait between circuit changes.
- **Self-healing.** Failing, stalled and crashed instances are replaced without you, and
  your client can report the blocks a proxy cannot see.
- **Live dashboard.** Watch exit IPs, traffic and failures; rotate, restart or resize while
  it runs.
- **Closed by default.** The proxy and the API both need a credential, generated on first
  boot.
- **Small.** One Go binary with no third-party dependencies, in a ~15 MB image download.

> [!WARNING]
> There is no TLS: passwords and tokens travel in cleartext. Publish the ports to
> `127.0.0.1` only, as below, unless something that terminates TLS sits in front.

## Quick start

```bash
docker run -d --name tor-pool \
  -v tor_data:/var/lib/tor \
  -p 127.0.0.1:9250:9250 \
  -p 127.0.0.1:9251:9251 \
  -p 127.0.0.1:8080:8080 \
  ghcr.io/lncrawl/tor-pool:latest
```

Keep the volume: it holds the generated credentials, and without it every new container
makes new ones. The first boot prints them once:

```
docker logs tor-pool
#   dashboard    admin / 6b242a0eaf04f629d03ab557ab653c9d
#   proxy token  tp_o6e4G3fwgKYfXMU2svTy7g
```

The pool serves as soon as its first instance has connected, usually within 30 seconds. The
username is any session key you like; the password is the token:

```bash
T=tp_o6e4G3fwgKYfXMU2svTy7g

curl --socks5-hostname alice:$T@127.0.0.1:9250 https://check.torproject.org/api/ip
# {"IsTor":true,"IP":"185.220.101.5"}

curl --socks5-hostname bob:$T@127.0.0.1:9250 https://check.torproject.org/api/ip
# {"IsTor":true,"IP":"192.42.116.19"}   ← another session, another instance

curl -XPOST -H "Authorization: Bearer $T" localhost:8080/api/sessions/alice/rotate
curl --socks5-hostname alice:$T@127.0.0.1:9250 https://check.torproject.org/api/ip
# {"IsTor":true,"IP":"94.142.244.16"}   ← alice moved
```

The dashboard is at <http://localhost:8080>.

### With compose

Copy [`.env.example`](.env.example) to `.env` and run `docker compose up -d`.

[`compose.yml`](compose.yml) publishes to `127.0.0.1` only and therefore sets
`AUTH_DISABLED=true`: no token, no sign-in. Set it to `false` before you widen any
`*_PUBLISH`.

### Image tags

| Tag | What it is |
| --- | --- |
| `:latest` | The newest [release](https://github.com/lncrawl/tor-pool/releases) |
| `:X.Y.Z` | One release, for a deployment you want to be reproducible |
| `:edge` | The tip of `main` |

## Is this the right tool?

It is, if:

- **A session has to keep its exit**, such as a login or a paginated crawl that is
  challenged when its address changes.
- **You want to move on demand**, without waiting for Tor.
- **Sites block you in ways a proxy cannot see.** A 403 or a captcha arrives inside TLS, so
  only your client knows, and something has to act on its report.

If any exit will do and you only want requests spread out, round-robin over a few Tor
containers is simpler. And this is **not anonymity**: it changes your exit IP, and does
nothing about your TLS fingerprint, your cookies or what you send.

## Use it from a client

It is an ordinary proxy. SOCKS5 is on 9250 and HTTP on 9251, with the same credentials:

```python
import httpx

token = "tp_7Kq2mXvR8nB4jL6wYtZaPc"
api = "http://127.0.0.1:8080/api/sessions/my-session"
auth = {"Authorization": f"Bearer {token}"}

with httpx.Client(proxy=f"socks5h://my-session:{token}@127.0.0.1:9250") as client:
    r = client.get("https://example.com")

if r.status_code == 403:
    httpx.post(f"{api}/failure", headers=auth, json={"kind": "blocked", "host": "example.com"})
    httpx.post(f"{api}/rotate", headers=auth, params={"host": "example.com"})
```

Three things to get right:

- **Open a new connection after rotating.** A connection keeps its exit for its whole life,
  so a client that reuses an old one looks as if the rotation did nothing.
- **Use `socks5h`, not `socks5`**, so that names are resolved inside Tor.
- **Report blocks by kind, and say which site it was.** The pool then keeps that site off the
  exit and lets every other site go on using it. `rate_limited` barely counts, because the exit
  still works. See [failure reports](docs/api.md#post-apisessionskeyfailure).

A caller that sends a token but no session key is pinned by its IP address, which
`DEFAULT_SESSION` changes. For a browser, which cannot send proxy credentials at all, see
[a port per instance](docs/configuration.md#a-port-per-instance).

### From scraper

[`lncrawl-scraper`](https://github.com/lncrawl/scraper) rotates and reports blocks by
itself:

```python
from scraper import Scraper, ScraperConfig, TorPoolSpec

config = ScraperConfig(exits=[TorPoolSpec(token="tp_7Kq2mXvR8nB4jL6wYtZaPc")])
with Scraper(origin="https://example.com", config=config) as s:
    s.get_json("https://example.com/api")        # sticky exit

    key = s.memory.key("https://example.com/")   # the pool session is per origin
    s.exits.rotate(key)                          # instant move to another exit
```

More in [Using it from scraper](docs/scraper.md).

## How it works

```mermaid
flowchart LR
  A["scraper<br/>user = alice"] -->|SOCKS5 :9250| B
  C["curl<br/>user = bob"] -->|HTTP :9251| B
  B{{"torpool<br/>session → instance"}}
  B --> D["tor 0"]
  B --> E["tor 1"]
  B --> F["tor N"]
  D --> G((Tor network))
  E --> G
  F --> G
  H["dashboard + API<br/>:8080"] -.->|rotate · drain<br/>quarantine · resize| B
```

**One instance is not always one exit IP.** Tor keeps several circuits and may switch
between them, so a session can occasionally see its address change without a rotation. Set
`PIN_EXIT_RELAY=true` to lock each instance to one exit. It is off by default because a
pinned instance is only as good as that one relay.

**Failures come from two sides.** The pool sees refused connections, resets and timeouts
itself. Your client reports the rest. Enough of them, weighed by kind, and the instance is
quarantined, its sessions move, and it is repaired:

```mermaid
stateDiagram-v2
  [*] --> healthy
  healthy --> degraded: failures accruing
  degraded --> healthy: a probe gets through
  degraded --> quarantined: threshold hit
  quarantined --> remediating
  remediating --> probation: new circuit, then wipe-restart,<br/>then restart with backoff
  probation --> healthy: survives a request
  probation --> quarantined: fails once — the fix did not work
```

The repair gets stronger only if the instance keeps failing: one that misbehaved last week
starts again with a new circuit. Tor processes that crash, or that stall while connecting,
are restarted separately.

**Idle instances are checked.** The pool opens a test connection through an instance nobody
has used for a while, so a dead exit is replaced before a caller meets it. The same test runs
before failed connections quarantine an instance, because the site may be what is down.

**One site's block stays with that site.** When a client says which site refused it, sessions
for that site avoid the exit for `BURN_TTL` and all others keep it. The instance is quarantined
only if several sites agree.

**Old exits are retired too.** An instance that has held one exit for `EXIT_TTL` gets a new
circuit, but only once no session is using it.

[Architecture](docs/architecture.md) has the reasoning behind each of these.

## Configuration

Everything is an environment variable. The common ones:

| Variable | Default | What it does |
| --- | --- | --- |
| `POOL_SIZE` | 5 | Tor instances to run, at roughly 30–40 MB of memory each |
| `ADMIN_PASSWORD` | generated | Dashboard password |
| `PROXY_TOKEN` | generated | A fixed proxy token; must start with `tp_` |
| `AUTH_DISABLED` | `false` | Turn off every credential check. `compose.yml` sets it to `true` |
| `ALLOWED_HOSTS` | none | Domain names an open pool's API answers to. Addresses, `localhost` and compose service names need no entry |
| `SESSION_TTL` | 10m | Forget a session after this long idle |
| `EXIT_TTL` | 3h | Replace an unused instance's exit after this long; `0` turns it off |
| `PIN_EXIT_RELAY` | `false` | Lock each instance to one exit relay |
| `PROBE_INTERVAL` | 5m | Test an instance that has been idle this long; `0` turns it off |
| `BURN_TTL` | 1h | Keep a site off an exit it refused for this long; `0` turns it off |
| `QUARANTINE_FAILURES` | 5 | Unexplained failures within `FAILURE_WINDOW` before quarantine |
| `TOR_EXIT_NODES` | — | Restrict exits, for example `{us},{ca}` |

[Configuration](docs/configuration.md) explains the choices, [`.env.example`](.env.example)
lists every variable, and [`internal/config/config.go`](internal/config/config.go) is the
source of truth for defaults.

## Dashboard

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/instances-dark.png">
  <img alt="Instances view" src="docs/images/instances-light.png">
</picture>

## API

| Endpoint | What it does |
| --- | --- |
| `GET /api/pool` | Summary and effective config |
| `GET /api/instances` | Every instance: state, exit IP, traffic, health |
| `POST /api/instances/{id}/rotate` \| `/restart` \| `/quarantine` \| `/release` \| `/drain` | Act on one instance |
| `POST /api/pool/resize` | Grow or shrink while running |
| `POST /api/sessions/{key}/rotate` | Move a session to another instance |
| `POST /api/sessions/{key}/failure` | Report a block you observed, as `captcha`, `blocked`, `rate_limited`, `transport` or `other` |
| `POST /api/auth/login` | Sign in, returns a session credential |
| `GET` \| `POST /api/tokens` \| `DELETE /api/tokens/{id}` | Issue and revoke proxy tokens |
| `GET /api/events` | Audit log, kept across restarts |
| `GET /api/stream` | Live updates over SSE |
| `GET /metrics` | Prometheus |
| `GET /health` | 503 when nothing can serve |

Requests carry `Authorization: Bearer <token>`. Full reference with examples:
[docs/api.md](docs/api.md).

## Security

- **`AUTH_DISABLED` is for loopback only.** Whoever can reach the ports gets your Tor
  bandwidth, the session table and control of the pool. The container cannot tell whether
  it is exposed, so it only warns. `curl localhost:8080/api/auth/status` shows whether
  authentication is on.
- **Other websites cannot drive the API through your browser.** Cross-site requests are
  refused, and an open pool answers only to an address, `localhost`, a name without a dot
  or one listed in `ALLOWED_HOSTS`. A script or `curl` is not affected.
- **Give clients a `proxy` token, not an `admin` one.** It carries traffic and manages
  sessions, but cannot resize the pool or restart instances.
- **A session key is not a boundary.** Any valid token may use any key, so sessions
  separate exits, not tenants.
- **Never publish the instance ports.** Tor's own SOCKS and control ports stay inside the
  container.

## Docs

Searchable at **[lncrawl.github.io/tor-pool](https://lncrawl.github.io/tor-pool/)**:

[Configuration](docs/configuration.md) ·
[API](docs/api.md) ·
[Architecture](docs/architecture.md) ·
[Operations](docs/operations.md) ·
[Using it from scraper](docs/scraper.md) ·
[Development](docs/development.md) ·
[Changelog](CHANGELOG.md)

Contributions are welcome. Read [AGENTS.md](AGENTS.md) first: it covers the conventions and
the invariants that break silently. Licensed under [MIT](LICENSE).
