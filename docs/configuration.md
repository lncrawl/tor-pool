# Configuration

Every setting is an environment variable. [`.env.example`](../.env.example) is the
annotated list and [`internal/config/config.go`](../internal/config/config.go) holds the
defaults — this page explains *why* you would change something, not what the current
value is.

## Sizing the pool

`POOL_SIZE` is the number of independent exit identities. Each Tor instance costs
roughly 30–40 MB of RAM and a little CPU while bootstrapping.

More instances give more concurrent exits and more headroom when some are quarantined.
They do not make any single request faster. Size it to how many distinct identities you
need at once, plus slack for ones being remediated.

`MIN_READY` lets the pool serve before every instance has bootstrapped. Bootstrapping is
network-bound and mostly parallel, so a pool of ten is usable in about the time one
takes.

`SPAWN_STAGGER` spaces out the launches so N simultaneous consensus fetches do not
compete at boot, or on a runtime resize.

`BOOTSTRAP_STALL_TIMEOUT` restarts an instance that has stopped making progress towards
being usable. Tor can wedge part-way through bootstrap with a perfectly healthy process,
and nothing else catches it: the supervisor sees a running Tor, and an instance that takes
no traffic never records a failure for the ladder to act on — so the pool quietly runs
under strength. The first restart keeps the state directory; a second wipes it, because a
poisoned cached consensus is the usual cause. Set it to `0` to disable the check.

## Authentication

`AUTH_DISABLED=true` switches off every credential check at once. The SOCKS5 listener
accepts a client that offers no authentication method, the HTTP listener stops answering
`407`, and the API answers without a bearer token — so `socks5h://127.0.0.1:9250` works
with no userinfo at all and the dashboard opens straight to the pool instead of a sign-in
screen. A caller that still sends a credential is unaffected: the password is ignored, and
the username beside it is still read as the session key, so an existing scraper keeps its
stickiness without being reconfigured.

It exists for a pool on the machine you are working on, where provisioning a token to talk
to your own container buys nothing. Do not set it on anything another machine can reach.
There is no partial version of this: whoever can open a socket gets your Tor bandwidth, the
session table, and the ability to restart instances, and unlike a weak password there is
nothing left for them to guess. Note that the question is decided by how the **host**
publishes the ports, not by `BIND_HOST` — inside a container the bind has to be `0.0.0.0`
for a port mapping to reach it at all, so the process cannot tell you whether you are
exposed. It is not validated for that reason.

Credentials are still generated, logged and stored on first boot while the flag is set, so
removing it is a restart rather than a second round of setup — the password and bootstrap
token printed at that first boot are the ones that will work. Startup prints a banner
saying checking is off, and the dashboard header shows an `auth disabled` tag in place of the
sign-out control. The Tokens tab is hidden and `POST /api/tokens` answers `409`: nobody was
verified, so the request could be anyone's, and a token would still be there after the flag
goes. Tokens issued before the flag was set are kept and start working again when it goes.
A session from the login endpoint does not: it is signed with a key that lasts only as long
as the process.

An open API has no credential for a hostile web page to be missing, so two checks stand in
for one. A request a browser marks as coming from another site is refused. And the API
answers only when the `Host` header is an address, `localhost`, a name without a dot (a
compose service name) or a name listed in `ALLOWED_HOSTS`, which is what stops a page from
pointing its own hostname at the pool and reading it as same-origin. Set
`ALLOWED_HOSTS=pool.lan` to reach an open pool under a domain name, or `*` to answer to any.
`/health`, `/metrics` and the dashboard's files are not subject to it. The cross-site check
stays on with authentication enabled, where it protects the login endpoint; a reverse proxy
that rewrites `Host` and serves plain HTTP needs its public name in `ALLOWED_HOSTS` for the
dashboard to pass it.

`ADMIN_USER` and `ADMIN_PASSWORD` are the dashboard login. Leaving the password unset is
a real option rather than an insecure one: the first boot generates a 128-bit password,
prints it once, and stores only its digest — which is safe precisely because a random
password of that size is not a dictionary target. A password you supply is compared in
memory and never written anywhere, so nothing on disk can be attacked offline. The
trade-off is that a generated one only survives while `DATA_DIR` does. A password that is
short, or the same as the username, is accepted and reported at every boot.

Changing either variable invalidates every dashboard session immediately, which is what
you want after a credential is exposed and is why there is no separate "sign out
everywhere".

`LOGIN_TTL` is how long a session lasts; there is no refresh, so it is the whole
lifetime. Longer is more convenient and leaves a stolen credential usable for longer.

`LOGIN_RATE_LIMIT` bounds wrong passwords per minute from one address. Behind a reverse
proxy every caller shares the proxy's address, so the limit becomes global — set it
higher there, or accept that one attacker can lock out the operator.

`PROXY_TOKEN` fixes a proxy credential in configuration, for deployments provisioned from
files rather than by hand. Make it long and random: nothing limits guesses at a proxy
token, and a short one is reported at every boot. It is verified like any minted token but never persisted,
because the environment is authoritative: seeding it into the store would leave a stale
value working after the variable changed. Everything else is minted in the dashboard,
where a token can also be revoked individually — which is the reason tokens exist rather
than one shared secret.

## Sessions

`DEFAULT_SESSION` decides what happens when an authenticated caller names no session:

- `ip` — pin per client IP. Plain `curl` is sticky. The default.
- `random` — a new instance per connection. Nothing is sticky; use it when you want
  spray-and-pray behaviour.
- `shared` — every anonymous caller shares one session and therefore one exit.

`SESSION_TTL` unpins an idle session. A session with a request in flight is never
considered idle, however old.

`MAX_SESSIONS` bounds the table. Session keys are untrusted input — a caller cycling
keys would otherwise grow it without limit.

`DRAIN_ON_ROTATE` moves an instance's sessions onto other instances when that instance is
rotated, which is on by default: rotating is a statement that the exit is spent, and its
callers would otherwise sit on the one instance that has just discarded its circuits.
Turn it off when a session's stickiness matters more than its exit — a login the target
site has tied to one IP, say. Either way, connections already in flight keep the instance
they were dialled through; only the next one moves.

Independently of this setting, a *new* session is never pinned to an instance that is
mid-rotation unless there is nothing else to pin it to — the sequence is mark, divert,
then rotate, so requests arriving during a rotation are not handed an instance without
circuits.

## A port per instance

A session is named by the proxy username, and some callers have no way to send one: Chrome
refuses `--proxy-server` outright when the URL carries credentials, and Firefox offers no way
to supply them either.

Dropping the username is not the answer. An anonymous connection falls back to
`DEFAULT_SESSION`, which keys by client IP — so a browser and the crawler reusing its
work become two sessions on two instances, and therefore two exit relays. Whatever the
browser earned is then replayed from an address that never earned it, which reads as the
site refusing you rather than as a routing mistake.

`SESSION_PORT_BASE` opens one listener per instance instead, each pinned to its own and
taking no credentials. Ask the API which instance a session is on and it hands back the
port to use:

```console
$ curl -s localhost:8080/api/sessions/my-session | jq '{instance, session_port}'
{ "instance": 3, "session_port": 19603 }
```

Point the browser at `socks5://<host>:19603` and it shares an exit relay with everything
else on `my-session`. Connections still route through the pool, so they are scored and
attributed like any other; they are accounted under `instance-3` rather than under the
session, since the session is the one thing this port is not choosing by.

The listeners follow the pool: resizing it at runtime opens a port for each instance added
and closes it for each one retired. `session_port` is left out of the answer when nothing is
listening for that instance, so read a missing field as "not available" and never work the
number out yourself. A size whose session ports would run into another port is refused, the
same as it would be at boot.

**In Docker, an open port is not necessarily a reachable one.** Compose publishes ports when
it creates the container, and the pool cannot see what was published. After growing past the
published range, a caller on the host is given a `session_port` that is open inside the
container and refuses the connection from outside. Publish a range that covers the largest
size you will resize to, not just `POOL_SIZE`:

```yaml
ports:
  - '127.0.0.1:19600-19619:19600-19619' # SESSION_PORT_BASE=19600, up to 20 instances
```

Callers on the same Docker network reach every open port without publishing any.

Requires `AUTH_DISABLED`, and refuses to start otherwise — a credential-free port
alongside listeners that demand a password would undo them silently.

## Scheduled rotation

`EXIT_TTL` is how long an instance may hold one exit identity before the pool queues it for
a new circuit. It exists for the failure the ladder cannot pre-empt: an exit a target site
has quietly started scoring is not *broken*, so nothing reports it, and the instance keeps
that IP until something finally fails hard enough to be counted.

**A queued instance rotates only once no session is pinned to it.** A session asked to be
sticky, and its exit IP is the identity it was promised — rotating underneath one would
break the promise the whole pool is built around, so the clock never outranks a caller.
Read `EXIT_TTL` as a floor on an identity's age rather than as a period: an instance under
steady traffic rotates when its callers ask it to, and `SESSION_TTL` is what eventually
frees one whose callers have gone. A pinned session with no request in flight still counts;
so does a session that would be unpinned seconds later.

Instances rotate one at a time, however many fall due together — a whole pool signalled at
once has nothing holding circuits for a second or two, which is the state a pool exists to
prevent. Rotations are visible in the event log, and an instance waiting on its sessions
shows as `rotate queued` in the dashboard with `rotate_pending` in the API, so a queue that
is not draining is always explained by the session count beside it.

Shortening it suits a target that scores IP reputation. The cost is real: every rotation
spends a working exit, discards a warmed circuit and pays Tor's `NEWNYM` cooldown, and the
replacement comes from the same few thousand exit relays, so a relay a site dislikes comes
back around. Set it to `0` to disable the schedule entirely and keep each exit until it
fails or an operator rotates it.

Note that without `PIN_EXIT_RELAY` an instance may serve more than one exit IP inside a
single identity anyway, because Tor picks between the exit-bearing circuits it holds — see
the note under `PIN_EXIT_RELAY` below. `EXIT_TTL` bounds the age of the identity, not the
number of IPs seen during it.

That is also where the default's length comes from. With pinning off, Tor's own circuit
timers move the exit well inside a default `EXIT_TTL` — a circuit that has carried a request
stops taking new ones at `TOR_MAX_CIRCUIT_DIRTINESS`, and one that never carried any expires
under Tor's clean-circuit timers — so the schedule adds little on an unpinned pool. With
`PIN_EXIT_RELAY` on it is the only thing that retires an identity at all, because the pin
holds the exit across every rebuild Tor makes. Shorten it if you want the schedule to pace
exit changes rather than backstop them.

## Health and remediation

Two thresholds, because they catch different failures:

- `QUARANTINE_CONSECUTIVE` catches a hard-dead instance fast. It is blind to what the
  failures were, so it caps every report that blames the exit — a caller failing with no
  success in between hits this one first, whatever it reports.
- `QUARANTINE_FAILURES` within `FAILURE_WINDOW` catches an instance failing half its
  requests, which never accumulates consecutive failures but is just as unusable. It
  counts *unclassified* failures: a typed report weighs more or less than one, so a
  captcha spends several of them and a rate limit less than one. No single report can
  cross the threshold on its own unless you set this to `1`. See
  [architecture.md](architecture.md#failure-accounting) for the weights.

Tune both down for an aggressive target site, up if you see healthy instances being
quarantined for transient network noise.

Failed *connections* go through one more step. A dial that times out says as much about the
destination as about the exit, so before they quarantine an instance the pool opens a
connection of its own through it. If that works, the failures are dropped and the instance
stays in service. Reports of a captcha or a block are acted on at once, because those came
back through the exit. See [Probing](#probing).

`ESCALATION_WINDOW` is how long a remediation is remembered. Fail again inside it and
the ladder escalates; fail long after and it starts again at the cheapest rung.

`REMEDIATION_BACKOFF` and `MAX_REMEDIATION_BACKOFF` bound the delay on the last rung, so
a permanently broken instance stops consuming restarts.

## Exits a site has refused

`BURN_TTL` is how long the pool remembers that a site refused an exit. It applies when a client
[names the site](api.md#post-apisessionskeyfailure) in a `blocked` or `captcha` report. The site
is then kept off that exit, other sites go on using it, and the instance stays in service.

Shorten it if your target forgives quickly, or if the dashboard shows most exits as burnt for
sites that would accept them again. Lengthen it if clients keep being sent back to exits that
are still refused. `BURN_TTL=0` turns it off, and every report counts against the instance
whichever site it names.

## Probing

An idle instance knows little about itself. Tor only confirms which exit it uses while a
connection is open, and a dead exit looks the same as a healthy one until something tries to
use it. So an instance that has carried no traffic for `PROBE_INTERVAL` is probed: the pool
connects through it to `PROBE_TARGET`, reads the exit relay while the connection is open,
notes how long it took, and closes it. Nothing is sent.

A probe is not a request. It pins no session, so it never holds up `EXIT_TTL`. It counts
neither as a failure nor as the success that ends a probation. What it can do is take an
instance out of service: when probes keep failing and **another instance still reaches the
target**, the instance is quarantined and repaired before a caller runs into it. If no other
instance gets through either, the target or your own network is what is down, and nobody is
blamed. A pool of one instance therefore only reports failed probes.

`PROBE_TARGET` is a `host:port`. The default is run by the Tor Project for clients to check
their circuits against. Point it at a host of your own if you prefer, but pick one that
accepts connections from Tor exits: one that refuses some of them makes working instances
look broken. An onion service is refused, since reaching one involves no exit.

`PROBE_INTERVAL=0` turns all of it off, including the check before a quarantine. The pool
then makes no connections of its own, and failed connections quarantine an instance
directly.

## Circuit policy

`TOR_EXIT_NODES` and `TOR_EXCLUDE_EXIT_NODES` take Tor's own syntax, e.g. `{us},{ca}`.
Narrow policies shrink the usable relay set, which makes circuits slower to build and
exits less diverse. `TOR_STRICT_NODES` makes the policy mandatory rather than a
preference — with a narrow list that can leave an instance unable to build a circuit at
all.

`TOR_MAX_CIRCUIT_DIRTINESS` is how long a circuit is reused, and therefore how long an
exit IP stays put. It defaults to far longer than Tor's own ten minutes, because Tor's
default would change the exit under a caller that never asked to rotate. The cost is
linkability: more requests share one observable identity. That is the point here and the
opposite of what a privacy-focused client wants.

`TOR_CONFLUX` turns Tor's multipath circuits back on. It is off by default, unlike in Tor
itself, because circuit lifetime is only half of what makes an exit IP stable: Tor holds
several exit-bearing circuits at once and picks between them per stream, and each conflux
set it pre-builds is another distinct exit relay in that pool. With it on, one instance was
observed handing a caller two exit IPs inside a minute with no rotation at all.

`PIN_EXIT_RELAY` goes the whole way: once an instance has an exit, the pool locks Tor to
that relay and closes the standing circuits that leave through a different one, so *one
instance is one exit IP* until it is rotated. A rotation releases the pin, excludes the
relay it just left, and locks the replacement Tor chooses.

It is off by default because it is a real trade. A pinned instance depends on one relay:
if that relay is slow, or rejects the destination port, every request on the instance
suffers until the failure ladder rotates it. Turn it on when a stable exit identity per
instance matters more than that — a session the target site has tied to one IP — and leave
it off when you would rather have Tor spread the load itself.

`TOR_EXTRA_CONFIG` is appended verbatim to every instance's torrc, for anything not
modelled above.

## Ports

`SOCKS_PORT`, `HTTP_PORT` and `API_PORT` are the published listeners; setting
`HTTP_PORT` to empty disables the HTTP proxy.

`INSTANCE_PORT_BASE` is where the per-instance Tor ports live. They stay on container
loopback and are never published. The pool validates at boot that this range cannot
overlap a listener and refuses to start if it does — a Tor child binding over a listener
would otherwise look like a network fault.

## Observability

`HISTORY_RESOLUTION` and `HISTORY_WINDOW` size the in-memory time series behind the
dashboard charts. They are in memory and reset when the container restarts. The audit log is
kept in `DATA_DIR` and does not.

`LOG_LEVEL` at `debug` includes Tor's own notice-level lines, which is what you want
when an instance will not bootstrap.
