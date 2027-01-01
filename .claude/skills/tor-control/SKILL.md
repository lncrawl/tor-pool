---
name: tor-control
description: The Tor control port as tor-pool uses it. Read before touching internal/tor/control.go, or anything about NEWNYM, circuits or exit IPs.
---

# The Tor control port

A line-based text protocol, of which `internal/tor/control.go` has the part we need. Here is what is easy to get wrong.

## Connecting and replies

- We use the cookie, sent as hex: `AUTHENTICATE <hex>`. **It is written after the port opens**, so `Connect` waits until the file is not
  empty, and then dials.
- A line is a code, a separator and text. `-` means more lines, `+` a payload that ends with a line of only `.`, and a space the last line.
  A doubled dot at the start of a payload line is one dot.
- **An error can come in the middle**: `250-...` and then `552 ...` is a failure. Keep the code and the message of tor (`ControlError`).

## GETINFO

| Key                      | Gives                                          | Note                                                        |
| ------------------------ | ---------------------------------------------- | ----------------------------------------------------------- |
| `status/bootstrap-phase` | `... PROGRESS=100 ...`                         | It can fall back, which is no error                         |
| `circuit-status`         | a line for each circuit                        | `TIME_CREATED` dates it, in UTC without a zone. The order does not |
| `stream-status`          | `<id> <state> <circuit> host:port`             | Circuit `0` for `NEW` and `NEWRESOLVE`, a real one otherwise |
| `ns/id/<fingerprint>`    | the relay                                      | Field 7 of the `r` line is the IP                           |
| `ip-to-country/<ip>`     | a country code                                 | Alpine's `tor` has the database                             |

A payload ends with a line `OK`, which has to be removed.

**`stream-status` answers two questions.** Mixing them up cost 4 to 5% of requests during a rotation:

- *Where does the instance go out?* Only streams that are `SUCCEEDED` (`attachedCircuitIDs`).
- *Which circuits must stay open?* Those of every stream with a circuit that is not `0` (`busyCircuitIDs`). `SENTCONNECT` is a request that
  waits for its destination. If the key cannot be read, close nothing.

## Which exit does an instance have?

`selectExit` chooses a circuit, and its last hop gives the relay, the IP and the country, at no cost in Tor traffic:

1. the circuit with a stream on it. **Only this is evidence** (`confirmed`)
2. the exit reported last time, while a circuit to it stands. Without this the answer jumps between relays at each poll
3. the newest circuit by `TIME_CREATED`

2 and 3 are guesses, and never replace a confirmed answer.

- Count only `BUILT` circuits with `PURPOSE=GENERAL` or `CONFLUX_LINKED`. The second kind carries traffic too. `IS_INTERNAL` in `BUILD_FLAGS`
  means that there is no exit.
- Leave out circuits from before the last NEWNYM.
- A hop is `$FINGERPRINT~Name` **or** `$FINGERPRINT=Name`.
- **Right after the start or a NEWNYM there may be none.** Say "unknown", never the old exit, and do not use `EXTENDCIRCUIT 0`.

## One instance, several exits

Tor picks a circuit for each stream, so the IP of a caller can change without a rotation.

- `ConfluxEnabled 0` is our default, and removes most of that.
- `PIN_EXIT_RELAY` sets `ExitNodes=$<fp> StrictNodes=1`. **It counts only for circuits made afterwards**, so `CloseCircuitsExceptExit` closes the
  others. For a rotation, the old relay goes into `ExcludeExitNodes` while tor picks a new one.

## NEWNYM

- **Inside the cooldown (`NewnymCooldown`, 10 s) tor answers `250 OK` and does nothing**, and it never says how much is left. Use
  `Control.Newnym(ctx)`, which waits, never `Signal("NEWNYM")`.
- The time is counted from the last one *this connection* sent, so **keep one connection for each instance**, and let nothing else send one.
- **It closes nothing.** While the old circuits stand, tor makes no new ones, and traffic still leaves through them. So
  `CloseRetiredCircuits` closes those from before it, except the ones with any stream. An idle `CONNECT` tunnel has a stream too.
- An open proxy connection keeps its old exit until it is closed.

## SETCONF

- **Options that belong together go in one command** (`SetConfAll`): `ExitNodes` with `StrictNodes`.
- An option without a value goes back to its default.
- **What a user can influence goes through `quoteControlValue`**, which quotes it and removes newlines. A newline would start a second command.

## Locks and failures

`Control` is not safe for several goroutines. `Instance` uses it through `withControl`, behind `ctrlMu`.

- **Never wait while you hold the lock.** `Instance.Newnym` waits without it, and checks again.
- Pollers use `tryWithControl`, which gives up if the lock is taken.
- Every command has a deadline.
- **After an I/O failure the connection is `Broken`**, as the rest of the old reply would be read as the next one. The instance dials again. A
  refusal by tor is a complete reply, and breaks nothing.
